//! The local SQLite replica, sequencer, leases, outbox and audit log.
//!
//! One file, thirteen `STRICT` tables (spec §7.2), WAL journaling with
//! `synchronous = NORMAL` and `foreign_keys = ON`. Every statement here uses
//! runtime `sqlx::query`, never a compile-time macro, so the crate builds
//! without a live database.
//!
//! Three guarantees this crate is responsible for:
//!
//! * **Monotonic sequences.** [`Store::next_seq`] hands out a dense, gap-free
//!   counter per `(project, channel)`. Two peers asking at the same instant get
//!   two different numbers, and no number is ever reused.
//! * **Single-holder leases.** [`Store::lease_acquire`] runs under
//!   `BEGIN IMMEDIATE`, so of two concurrent acquisitions on one path exactly
//!   one succeeds and the other is told who holds it.
//! * **Write-ahead outbox.** [`Store::enqueue`] commits a frame to disk before
//!   any send is attempted, so a crash at any point loses no message and a
//!   duplicate send is deduplicated by the primary key.

#![deny(missing_docs)]

pub mod event_store;
pub mod projections;
#[cfg(test)]
mod repair_journal_fixture;
pub mod schema;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};

/// How long the outbox keeps an unacknowledged frame before it may be dropped
/// (spec G2: `OUTBOX_RETENTION_DAYS`).
pub const OUTBOX_RETENTION_DAYS: u64 = 7;

/// How long SQLite waits for a competing write lock before reporting busy.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum bounded retries on `SQLITE_BUSY` / `SQLITE_LOCKED` during open/init.
const INIT_MAX_RETRIES: usize = 5;

/// What happened to an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditResult {
    /// The action completed.
    Ok,
    /// The action was refused by policy.
    Denied,
    /// The action was attempted and failed.
    Error,
}

impl AuditResult {
    /// The stable database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// A failure from the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite returned `SQLITE_BUSY` or `SQLITE_LOCKED`; the caller may retry.
    #[error("store busy: {0}")]
    Busy(String),
    /// The database rejected a statement.
    #[error("database error: {0}")]
    Sqlx(sqlx::Error),
    /// A protocol-level refusal, e.g. a revoked peer.
    #[error("{0}")]
    Protocol(#[from] peerpact_proto::ProtoError),
    /// The path is leased by another holder.
    #[error("path {rel_path} is leased by {holder} until {expires_at}")]
    LeaseHeld {
        /// The current holder's fingerprint.
        holder: String,
        /// The path in question.
        rel_path: String,
        /// When the lease expires, milliseconds since the Unix epoch.
        expires_at: i64,
    },
    /// The project or channel does not exist on this replica.
    #[error("unknown {kind}: {id}")]
    Unknown {
        /// What was looked up, e.g. `"project"`.
        kind: &'static str,
        /// The id that was not found.
        id: String,
    },
    /// The database additive schema is newer than this binary understands.
    #[error("unsupported schema version {found}; maximum supported is {max_supported}")]
    UnsupportedSchemaVersion {
        /// Version found in the migration ledger or requested by the caller.
        found: u32,
        /// Highest version supported by this binary.
        max_supported: u32,
    },
    /// A stored migration name or checksum differs from the binary's migration.
    #[error(
        "migration checksum/name mismatch at version {version}: expected {expected}, found {found}"
    )]
    MigrationChecksumMismatch {
        /// Migration version.
        version: u32,
        /// Expected checksum.
        expected: String,
        /// Stored checksum.
        found: String,
    },
    /// A migration step failed and its transaction was rolled back.
    #[error("migration {version} failed: {message}")]
    MigrationFailed {
        /// Migration version.
        version: u32,
        /// Bounded error description.
        message: String,
    },
    /// Event append expected a stale or future stream version.
    #[error(
        "stream {stream_kind}/{stream_id} version conflict: expected {expected}, actual {actual}"
    )]
    StreamVersionConflict {
        /// Stream family.
        stream_kind: String,
        /// Stream identifier.
        stream_id: String,
        /// Expected stream version.
        expected: i64,
        /// Current stream version.
        actual: i64,
    },
    /// A local event envelope failed schema, size, or secret/path validation.
    #[error("invalid local event: {0}")]
    EventValidation(String),
    /// A value read back from the database did not parse.
    #[error("corrupt row: {0}")]
    Corrupt(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        if is_sqlite_busy(&err) {
            Self::Busy(err.to_string())
        } else {
            Self::Sqlx(err)
        }
    }
}

/// Return `true` when `err` represents SQLite lock contention (`SQLITE_BUSY` or
/// `SQLITE_LOCKED`).
#[must_use]
pub fn is_sqlite_busy(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        if let Some(code) = db_err.code() {
            if code == "5" || code == "6" {
                return true;
            }
            if let Ok(num) = code.parse::<u32>() {
                let primary = num & 0xff;
                if primary == 5 || primary == 6 {
                    return true;
                }
            }
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("database is locked") || msg.contains("database table is locked")
}

fn is_missing_table_error(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return db_err
            .message()
            .to_ascii_lowercase()
            .contains("no such table");
    }
    false
}

impl StoreError {
    /// Return `true` when this failure was caused by SQLite lock contention
    /// (`SQLITE_BUSY` or `SQLITE_LOCKED`) and may succeed on retry.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        match self {
            Self::Busy(_) => true,
            Self::Sqlx(err) => is_sqlite_busy(err),
            Self::Protocol(_)
            | Self::LeaseHeld { .. }
            | Self::Unknown { .. }
            | Self::Corrupt(_)
            | Self::UnsupportedSchemaVersion { .. }
            | Self::MigrationChecksumMismatch { .. }
            | Self::MigrationFailed { .. }
            | Self::StreamVersionConflict { .. }
            | Self::EventValidation(_) => false,
        }
    }

    /// The protocol error code this failure maps onto, when it has one.
    ///
    /// Infrastructure failures (a disk error, lock contention, a missing row)
    /// return `None`: they are not part of the twelve-code wire vocabulary and
    /// must not be dressed up as one.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::LeaseHeld { .. } => Some(ErrorCode::LeaseHeld),
            Self::Protocol(e) => Some(e.code),
            Self::Busy(_)
            | Self::Sqlx(_)
            | Self::Unknown { .. }
            | Self::Corrupt(_)
            | Self::UnsupportedSchemaVersion { .. }
            | Self::MigrationChecksumMismatch { .. }
            | Self::MigrationFailed { .. }
            | Self::StreamVersionConflict { .. }
            | Self::EventValidation(_) => None,
        }
    }
}

/// A held file lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The project the path belongs to.
    pub project_id: String,
    /// POSIX relative path inside the workspace binding.
    pub rel_path: String,
    /// The holder's fingerprint.
    pub holder_fp: String,
    /// When the lease was acquired, milliseconds since the Unix epoch.
    pub acquired_at: i64,
    /// When the lease expires, milliseconds since the Unix epoch.
    pub expires_at: i64,
}

/// A row of the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic row id.
    pub entry_id: i64,
    /// Who acted: `"system"`, `"user"`, or a fingerprint.
    pub actor: String,
    /// What they did, e.g. `"lease.acquire"`.
    pub action: String,
    /// What they did it to.
    pub target: Option<String>,
    /// The outcome.
    pub result: String,
    /// Free-form JSON detail.
    pub detail_json: Option<String>,
    /// When it happened, milliseconds since the Unix epoch.
    pub created_at: i64,
}

/// A board message as stored locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    /// The message id.
    pub msg_id: String,
    /// The project.
    pub project_id: String,
    /// The channel.
    pub channel_id: String,
    /// The sequencer-assigned number, if any.
    pub seq: Option<i64>,
    /// The author's fingerprint.
    pub author_fp: String,
    /// The message kind.
    pub kind: String,
    /// The plaintext JSON body.
    pub body_json: String,
    /// The sequence number this message replies to.
    pub ref_seq: Option<i64>,
    /// Creation time at the author.
    pub created_at: i64,
    /// Arrival time on this replica.
    pub received_at: i64,
}

/// A message about to be written to the replica.
///
/// Borrowed rather than owned so the tool layer can build one from the strings
/// it already has, and grouped rather than passed as ten arguments so a caller
/// cannot put `author_fp` where `kind` goes and still compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMessage<'a> {
    /// The message id, unique per replica.
    pub msg_id: &'a str,
    /// The project.
    pub project_id: &'a str,
    /// The channel.
    pub channel_id: &'a str,
    /// The sequencer-assigned number, if any.
    pub seq: Option<i64>,
    /// The author's fingerprint.
    pub author_fp: &'a str,
    /// The message kind.
    pub kind: &'a str,
    /// The plaintext JSON body.
    pub body_json: &'a str,
    /// The sequence number this message replies to.
    pub ref_seq: Option<i64>,
    /// Creation time at the author.
    pub created_at: i64,
}

/// Result of compacting and pruning acknowledged artifact `Pull` outbox rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullCompactionOutcome {
    /// Number of acked `Pull` rows whose `frame_blob` was reclaimed in-place.
    pub compacted_blobs: usize,
    /// Number of oldest acked `Pull` rows pruned from `outbox` beyond the retention window.
    pub pruned_rows: usize,
    /// Number of acked `Pull` rows retained in `outbox` after compaction.
    pub retained_rows: usize,
    /// Cumulative count of pruned acked `Pull` rows recorded in `artifact.pull.compaction_receipt`.
    pub receipt_total_pruned: u64,
}

/// Schema version for [`ScopedProjectBackup`].
pub const SCOPED_BACKUP_SCHEMA: u32 = 1;

/// Exported row from `projects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedProjectRow {
    /// Project identifier.
    pub project_id: String,
    /// Human-readable name.
    pub name: String,
    /// Optional Git repository URL.
    pub repo_url: Option<String>,
    /// Optional Git repository owner.
    pub repo_owner: Option<String>,
    /// Optional Git repository name.
    pub repo_name: Option<String>,
    /// Wrapped project content key (project-scoped, never device private key).
    pub content_key_wrapped: Option<Vec<u8>>,
    /// Designated sequencer peer fingerprint.
    pub sequencer_peer: Option<String>,
    /// Last assigned sequence number.
    pub last_seq: i64,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
    /// Last update timestamp (ms UTC).
    pub updated_at: i64,
}

/// Exported row from `peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedPeerRow {
    /// Project identifier.
    pub project_id: String,
    /// Peer short fingerprint.
    pub fingerprint: String,
    /// Display name.
    pub display_name: String,
    /// Optional GitHub username.
    pub github_username: Option<String>,
    /// OS/architecture triple.
    pub os_arch: String,
    /// Pinned role (`owner`, `collaborator`, `observer`).
    pub role: String,
    /// Ed25519 verifying public key bytes.
    pub pubkey: Vec<u8>,
    /// Pairing timestamp (ms UTC).
    pub paired_at: i64,
    /// Last seen timestamp (ms UTC).
    pub last_seen_at: Option<i64>,
    /// Trust state (`pinned`, `pending`, `revoked`).
    pub trust_state: String,
}

/// Exported row from `channels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedChannelRow {
    /// Channel identifier.
    pub channel_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Channel name.
    pub name: String,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
}

/// Exported row from `messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedMessageRow {
    /// Message identifier.
    pub msg_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Channel identifier.
    pub channel_id: String,
    /// Assigned sequence number.
    pub seq: Option<i64>,
    /// Author fingerprint.
    pub author_fp: String,
    /// Message kind.
    pub kind: String,
    /// Plaintext JSON body.
    pub body_json: String,
    /// Replied-to sequence number.
    pub ref_seq: Option<i64>,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
    /// Arrival timestamp (ms UTC).
    pub received_at: i64,
}

/// Exported row from `tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedTaskRow {
    /// Task identifier.
    pub task_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Task title.
    pub title: String,
    /// Serialized contract JSON.
    pub contract_json: String,
    /// Lifecycle state.
    pub state: String,
    /// Author fingerprint.
    pub author_fp: String,
    /// Assignee fingerprint.
    pub assignee_fp: Option<String>,
    /// Verifier fingerprint.
    pub verifier_fp: Option<String>,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
    /// Update timestamp (ms UTC).
    pub updated_at: i64,
}

/// Exported row from `boost_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedBoostSessionRow {
    /// Boost session identifier.
    pub boost_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Requester fingerprint.
    pub requester_fp: String,
    /// Responder fingerprint.
    pub responder_fp: String,
    /// Escalated question.
    pub question: String,
    /// Max rounds allowed.
    pub max_rounds: i64,
    /// Turn budget.
    pub turn_budget: i64,
    /// Rounds used.
    pub rounds_used: i64,
    /// Session state.
    pub state: String,
    /// Optional conclusion text.
    pub conclusion: Option<String>,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
    /// Update timestamp (ms UTC).
    pub updated_at: i64,
}

/// Exported row from `file_leases`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedFileLeaseRow {
    /// Project identifier.
    pub project_id: String,
    /// POSIX relative path.
    pub rel_path: String,
    /// Holder fingerprint.
    pub holder_fp: String,
    /// Acquisition timestamp (ms UTC).
    pub acquired_at: i64,
    /// Expiry timestamp (ms UTC).
    pub expires_at: i64,
    /// Optional reason.
    pub reason: Option<String>,
}

/// Exported row from `telemetry_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedTelemetryEventRow {
    /// Event identifier.
    pub event_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Telemetry kind.
    pub kind: String,
    /// Severity label.
    pub severity: String,
    /// Related peer fingerprint.
    pub peer_fp: Option<String>,
    /// Structured JSON detail.
    pub detail_json: Option<String>,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
}

/// Exported row from `thread_projections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedThreadProjectionRow {
    /// Owner fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Project identifier.
    pub project_id: String,
    /// Associated worktree identifier.
    pub worktree_id: Option<String>,
    /// Thread title.
    pub title: String,
    /// Thread state.
    pub state: String,
    /// Active turn identifier.
    pub active_turn_id: Option<String>,
    /// Last projected event sequence.
    pub last_event_seq: i64,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
    /// Update timestamp (ms UTC).
    pub updated_at: i64,
}

/// Exported row from `turn_projections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedTurnProjectionRow {
    /// Owner fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Provider session identifier.
    pub provider_session_id: Option<String>,
    /// Turn ordinal.
    pub ordinal: i64,
    /// Turn state.
    pub state: String,
    /// Baseline checkpoint identifier.
    pub baseline_checkpoint: Option<String>,
    /// Final checkpoint identifier.
    pub final_checkpoint: Option<String>,
    /// Start timestamp (ms UTC).
    pub started_at: i64,
    /// End timestamp (ms UTC).
    pub ended_at: Option<i64>,
    /// Last projected event sequence.
    pub last_event_seq: i64,
}

/// Exported row from `turn_item_projections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedTurnItemProjectionRow {
    /// Owner fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Item identifier.
    pub item_id: String,
    /// Item kind.
    pub item_kind: String,
    /// Redacted summary.
    pub redacted_summary: String,
    /// Optional native reference.
    pub native_ref: Option<String>,
    /// Item payload JSON.
    pub payload_json: String,
    /// Last projected event sequence.
    pub last_event_seq: i64,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
}

/// Exported row from `checkpoint_projections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCheckpointProjectionRow {
    /// Owner fingerprint.
    pub owner_fp: String,
    /// Thread identifier.
    pub thread_id: String,
    /// Turn identifier.
    pub turn_id: String,
    /// Checkpoint identifier.
    pub checkpoint_id: String,
    /// Baseline turn identifier.
    pub baseline_turn_id: Option<String>,
    /// Final turn identifier.
    pub final_turn_id: Option<String>,
    /// Checkpoint state.
    pub state: String,
    /// Capture timestamp (ms UTC).
    pub captured_at: i64,
    /// Last projected event sequence.
    pub last_event_seq: i64,
}

/// Exported row from `worktree_projections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedWorktreeProjectionRow {
    /// Owner fingerprint.
    pub owner_fp: String,
    /// Project identifier.
    pub project_id: String,
    /// Worktree identifier.
    pub worktree_id: String,
    /// Git branch name.
    pub branch: Option<String>,
    /// Head checkpoint identifier.
    pub head_checkpoint: Option<String>,
    /// Worktree state.
    pub state: String,
    /// Last projected event sequence.
    pub last_event_seq: i64,
    /// Creation timestamp (ms UTC).
    pub created_at: i64,
    /// Update timestamp (ms UTC).
    pub updated_at: i64,
}

/// Exported row from `project_memberships`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedProjectMembershipRow {
    /// Project identifier.
    pub project_id: String,
    /// Full subject Ed25519 public key hex.
    pub subject_pubkey: String,
    /// Subject short fingerprint.
    pub subject_fp: String,
    /// Full authority Ed25519 public key hex.
    pub authority_pubkey: String,
    /// Monotonic membership generation.
    pub generation: i64,
    /// Membership operation (`grant`, `revoke`, `leave`).
    pub op: String,
    /// Membership role (`owner`, `collaborator`, `observer`).
    pub role: String,
    /// Issued-at timestamp (ms UTC).
    pub issued_at_ms: i64,
    /// Optional expiration timestamp (ms UTC).
    pub expires_at_ms: Option<i64>,
    /// Canonical signed record JSON.
    pub record_json: String,
    /// Signature hex.
    pub signature_hex: String,
    /// Local record timestamp (ms UTC).
    pub recorded_at_ms: i64,
}

/// Exported row from `membership_watermarks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedMembershipWatermarkRow {
    /// Project identifier.
    pub project_id: String,
    /// Full subject Ed25519 public key hex.
    pub subject_pubkey: String,
    /// Monotonic observed timestamp watermark (ms UTC).
    pub max_observed_at_ms: i64,
    /// Highest verified membership generation observed.
    pub max_generation: i64,
    /// Last update timestamp (ms UTC).
    pub updated_at_ms: i64,
}

/// Exported channel sequence counter (`seq.<project_id>.<channel_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedChannelSeq {
    /// Full `local_device` key (`seq.<project_id>.<channel_id>`).
    pub key: String,
    /// Sequence counter string value.
    pub value: String,
}

/// Integrity-checked canonical payload of [`ScopedProjectBackup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedProjectBackupPayload {
    /// Backup format schema version (`1`).
    pub schema: u32,
    /// Target project identifier.
    pub project_id: String,
    /// Export timestamp (ms UTC).
    pub exported_at_ms: i64,
    /// Additive schema version of the source replica.
    pub additive_schema_version: u32,
    /// The single exported project row.
    pub project: ExportedProjectRow,
    /// Project peers.
    pub peers: Vec<ExportedPeerRow>,
    /// Project channels.
    pub channels: Vec<ExportedChannelRow>,
    /// Project board messages.
    pub messages: Vec<ExportedMessageRow>,
    /// Project tasks.
    pub tasks: Vec<ExportedTaskRow>,
    /// Project boost sessions.
    pub boost_sessions: Vec<ExportedBoostSessionRow>,
    /// Project file leases.
    pub file_leases: Vec<ExportedFileLeaseRow>,
    /// Project telemetry events.
    pub telemetry_events: Vec<ExportedTelemetryEventRow>,
    /// Project graph thread projections.
    pub thread_projections: Vec<ExportedThreadProjectionRow>,
    /// Project graph turn projections.
    pub turn_projections: Vec<ExportedTurnProjectionRow>,
    /// Project graph turn-item projections.
    pub turn_item_projections: Vec<ExportedTurnItemProjectionRow>,
    /// Project checkpoint projections.
    pub checkpoint_projections: Vec<ExportedCheckpointProjectionRow>,
    /// Project worktree projections.
    pub worktree_projections: Vec<ExportedWorktreeProjectionRow>,
    /// Project timed membership records.
    pub project_memberships: Vec<ExportedProjectMembershipRow>,
    /// Project membership clock watermarks.
    pub membership_watermarks: Vec<ExportedMembershipWatermarkRow>,
    /// Per-channel sequence counters scoped strictly to `project_id`.
    pub channel_seqs: Vec<ExportedChannelSeq>,
}

/// Project-scoped replica backup bundle (excludes unrelated projects, private
/// device keys, `workspace_bindings`, `outbox`, `audit_log`, and `direct_wake_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedProjectBackup {
    /// Canonical project-scoped payload.
    pub payload: ScopedProjectBackupPayload,
    /// BLAKE3 hex digest over the serialized canonical payload.
    pub checksum_blake3: String,
}

impl ScopedProjectBackup {
    /// Compute the canonical BLAKE3 digest of `payload` and construct a bundle.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] if canonical serialization fails.
    pub fn seal(payload: ScopedProjectBackupPayload) -> Result<Self, StoreError> {
        let bytes = serde_json::to_vec(&payload)
            .map_err(|err| StoreError::Corrupt(format!("backup serialize failed: {err}")))?;
        let checksum_blake3 = blake3::hash(&bytes).to_hex().to_string();
        Ok(Self {
            payload,
            checksum_blake3,
        })
    }

    /// Verify schema version, BLAKE3 checksum, and strict project-scope isolation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnsupportedSchemaVersion`] on unknown backup schema,
    /// or [`StoreError::Protocol`] / [`StoreError::Corrupt`] on checksum mismatch
    /// or cross-project contamination.
    pub fn verify_integrity(&self) -> Result<(), StoreError> {
        if self.payload.schema != SCOPED_BACKUP_SCHEMA {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: self.payload.schema,
                max_supported: SCOPED_BACKUP_SCHEMA,
            });
        }
        let pid = self.payload.project_id.trim();
        if pid.is_empty() || pid != self.payload.project_id {
            return Err(StoreError::Corrupt("invalid backup project_id".to_owned()));
        }
        let bytes = serde_json::to_vec(&self.payload)
            .map_err(|err| StoreError::Corrupt(format!("backup serialize failed: {err}")))?;
        let expected = blake3::hash(&bytes).to_hex().to_string();
        if expected != self.checksum_blake3 {
            return Err(StoreError::Protocol(peerpact_proto::ProtoError::new(
                ErrorCode::HashMismatch,
                "scoped project backup checksum mismatch",
            )));
        }
        if self.payload.project.project_id != pid
            || self.payload.peers.iter().any(|r| r.project_id != pid)
            || self.payload.channels.iter().any(|r| r.project_id != pid)
            || self.payload.messages.iter().any(|r| r.project_id != pid)
            || self.payload.tasks.iter().any(|r| r.project_id != pid)
            || self
                .payload
                .boost_sessions
                .iter()
                .any(|r| r.project_id != pid)
            || self.payload.file_leases.iter().any(|r| r.project_id != pid)
            || self
                .payload
                .telemetry_events
                .iter()
                .any(|r| r.project_id != pid)
            || self
                .payload
                .thread_projections
                .iter()
                .any(|r| r.project_id != pid)
            || self
                .payload
                .worktree_projections
                .iter()
                .any(|r| r.project_id != pid)
            || self
                .payload
                .project_memberships
                .iter()
                .any(|r| r.project_id != pid)
            || self
                .payload
                .membership_watermarks
                .iter()
                .any(|r| r.project_id != pid)
        {
            return Err(StoreError::Corrupt(
                "scoped project backup contains cross-project rows".to_owned(),
            ));
        }
        let mut channel_projects: BTreeMap<&str, &str> = BTreeMap::new();
        let mut own_channel_ids: BTreeSet<&str> = BTreeSet::new();
        let own_channel_prefix = format!("{pid}:");
        for ch in &self.payload.channels {
            if ch.project_id != pid {
                return Err(StoreError::Corrupt(
                    "scoped project backup contains cross-project rows".to_owned(),
                ));
            }
            if ch.channel_id.contains(':') && !ch.channel_id.starts_with(&own_channel_prefix) {
                return Err(StoreError::Corrupt(format!(
                    "scoped project backup channel {} uses foreign project prefix",
                    ch.channel_id
                )));
            }
            channel_projects.insert(ch.channel_id.as_str(), ch.project_id.as_str());
            own_channel_ids.insert(ch.channel_id.as_str());
        }
        for seq in &self.payload.channel_seqs {
            if !is_scoped_channel_seq_key(pid, &seq.key, &own_channel_ids) {
                return Err(StoreError::Corrupt(format!(
                    "scoped project backup contains non-project local_device key: {}",
                    seq.key
                )));
            }
            parse_channel_seq(&seq.key, &seq.value)?;
        }
        for msg in &self.payload.messages {
            if !own_channel_ids.contains(msg.channel_id.as_str()) {
                return Err(StoreError::Corrupt(format!(
                    "scoped project backup message {} references missing channel {}",
                    msg.msg_id, msg.channel_id
                )));
            }
            if let Some(&ch_pid) = channel_projects.get(msg.channel_id.as_str()) {
                if ch_pid != pid {
                    return Err(StoreError::Corrupt(format!(
                        "scoped project backup message {} references cross-project channel {}",
                        msg.msg_id, msg.channel_id
                    )));
                }
            }
        }
        let thread_keys: BTreeSet<(&str, &str)> = self
            .payload
            .thread_projections
            .iter()
            .map(|t| (t.owner_fp.as_str(), t.thread_id.as_str()))
            .collect();
        let turn_keys: BTreeSet<(&str, &str, &str)> = self
            .payload
            .turn_projections
            .iter()
            .map(|t| {
                (
                    t.owner_fp.as_str(),
                    t.thread_id.as_str(),
                    t.turn_id.as_str(),
                )
            })
            .collect();
        for turn in &self.payload.turn_projections {
            if !thread_keys.contains(&(turn.owner_fp.as_str(), turn.thread_id.as_str())) {
                return Err(StoreError::Corrupt(format!(
                    "scoped project backup contains orphan turn_projection ({}, {}, {})",
                    turn.owner_fp, turn.thread_id, turn.turn_id
                )));
            }
        }
        for item in &self.payload.turn_item_projections {
            if !thread_keys.contains(&(item.owner_fp.as_str(), item.thread_id.as_str()))
                || !turn_keys.contains(&(
                    item.owner_fp.as_str(),
                    item.thread_id.as_str(),
                    item.turn_id.as_str(),
                ))
            {
                return Err(StoreError::Corrupt(format!(
                    "scoped project backup contains orphan turn_item_projection ({}, {}, {}, {})",
                    item.owner_fp, item.thread_id, item.turn_id, item.item_id
                )));
            }
        }
        for ck in &self.payload.checkpoint_projections {
            if !thread_keys.contains(&(ck.owner_fp.as_str(), ck.thread_id.as_str())) {
                return Err(StoreError::Corrupt(format!(
                    "scoped project backup contains orphan checkpoint_projection ({}, {}, {}, {})",
                    ck.owner_fp, ck.thread_id, ck.turn_id, ck.checkpoint_id
                )));
            }
        }
        Ok(())
    }
}

/// Summary of rows restored by [`Store::restore_project_scope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRestoreReport {
    /// Restored project identifier.
    pub project_id: String,
    /// Number of peer rows restored.
    pub peers_restored: usize,
    /// Number of channel rows restored.
    pub channels_restored: usize,
    /// Number of message rows restored.
    pub messages_restored: usize,
    /// Number of task rows restored.
    pub tasks_restored: usize,
    /// Number of checkpoint projection rows restored.
    pub checkpoints_restored: usize,
    /// Number of membership rows restored.
    pub memberships_restored: usize,
}

/// The local replica.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    /// Open (or create) the replica at `path`, apply the frozen v1 schema if needed,
    /// and return it. Additive migrations are validated read-only but not applied.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`] when the file
    /// cannot be opened or the schema cannot be applied, and fails closed on an
    /// unsupported additive schema or migration checksum mismatch.
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_internal(path, false).await
    }

    /// Open (or create) the replica and apply all supported additive migrations.
    /// The v1 `local_device.schema_version` compatibility floor remains `"1"`.
    ///
    /// # Errors
    ///
    /// Returns a store error when opening or applying the additive migration fails.
    pub async fn open_with_additive_migrations(path: &Path) -> Result<Self, StoreError> {
        Self::open_internal(path, true).await
    }

    async fn open_internal(path: &Path, apply_additive: bool) -> Result<Self, StoreError> {
        let opts = Self::connect_options()
            .filename(path)
            .create_if_missing(true);
        let pool = retry_on_busy(|| async {
            SqlitePoolOptions::new()
                .max_connections(8)
                .connect_with(opts.clone())
                .await
                .map_err(StoreError::from)
        })
        .await?;
        let store = Self::init(pool).await?;
        if apply_additive {
            store.apply_additive_migrations().await?;
        }
        Ok(store)
    }

    /// Open a single-connection in-memory replica. Intended for tests and for
    /// ephemeral probes; production uses [`Store::open`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`] when the
    /// connection or schema fails.
    pub async fn open_in_memory() -> Result<Self, StoreError> {
        let opts = Self::connect_options().filename(":memory:");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        Self::init(pool).await
    }

    /// Open a single-connection in-memory replica and apply v2/v3 additive migrations.
    ///
    /// # Errors
    ///
    /// Returns a store error when connection, v1 schema, or additive migration fails.
    pub async fn open_in_memory_with_additive_migrations() -> Result<Self, StoreError> {
        let store = Self::open_in_memory().await?;
        store.apply_additive_migrations().await?;
        Ok(store)
    }

    fn connect_options() -> SqliteConnectOptions {
        SqliteConnectOptions::new()
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT)
    }

    async fn init(pool: SqlitePool) -> Result<Self, StoreError> {
        retry_on_busy(|| Self::check_and_migrate(&pool)).await?;
        Ok(Self { pool })
    }

    async fn check_and_migrate(pool: &SqlitePool) -> Result<(), StoreError> {
        let mut conn = pool.acquire().await?;
        let version: Result<Option<String>, sqlx::Error> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE k = 'schema_version'")
                .fetch_optional(&mut *conn)
                .await;
        let needs_migrate = match version {
            Ok(Some(v)) => v != schema::SCHEMA_VERSION,
            Ok(None) => true,
            Err(err) => {
                if is_sqlite_busy(&err) {
                    return Err(StoreError::from(err));
                }
                if is_missing_table_error(&err) {
                    true
                } else {
                    return Err(StoreError::from(err));
                }
            }
        };
        if needs_migrate {
            schema::migrate(&mut conn).await?;
        }
        drop(conn);
        // Read-only ledger validation preserves exact v1-only open behavior while
        // rejecting newer/tampered additive databases before any caller uses them.
        schema::inspect_additive_schema(pool).await?;
        Ok(())
    }

    /// Apply all supported additive migrations up to v3.
    ///
    /// # Errors
    ///
    /// Returns a store error on migration failure or unsupported/tampered schema.
    pub async fn apply_additive_migrations(&self) -> Result<u32, StoreError> {
        self.apply_additive_migrations_up_to(schema::CURRENT_ADDITIVE_SCHEMA_VERSION)
            .await
    }

    /// Apply additive migrations sequentially through `target_version`.
    ///
    /// # Errors
    ///
    /// Returns a store error on migration failure or unsupported/tampered schema.
    pub async fn apply_additive_migrations_up_to(
        &self,
        target_version: u32,
    ) -> Result<u32, StoreError> {
        schema::apply_additive_migrations_with_specs(
            &self.pool,
            &schema::ADDITIVE_MIGRATIONS,
            target_version,
        )
        .await
    }

    /// Highest additive migration version currently applied (`1` for v1-only).
    ///
    /// # Errors
    ///
    /// Returns a store error when ledger inspection fails.
    pub async fn additive_schema_version(&self) -> Result<u32, StoreError> {
        schema::inspect_additive_schema(&self.pool).await
    }

    /// Whether the additive durable event journal is installed.
    ///
    /// # Errors
    ///
    /// Returns a store error when ledger inspection fails.
    pub async fn has_additive_event_store(&self) -> Result<bool, StoreError> {
        Ok(self.additive_schema_version().await? >= 2)
    }

    /// The underlying pool, for callers that need a bespoke query.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// The active journal mode, as SQLite reports it (lowercase, e.g. `"wal"`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the pragma cannot be read.
    pub async fn journal_mode(&self) -> Result<String, StoreError> {
        let row = sqlx::query("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await?;
        let mode: String = row.try_get(0)?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Whether foreign key enforcement is on for this connection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the pragma cannot be read.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, StoreError> {
        let value: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&self.pool)
            .await?;
        Ok(value != 0)
    }

    /// Every table name in the schema, sorted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when `sqlite_master` cannot be read.
    pub async fn table_names(&self) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row.try_get::<String, _>(0)?);
        }
        Ok(out)
    }

    /// Read a local-only key from `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn get_local(&self, key: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT v FROM local_device WHERE k = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            None => Ok(None),
            Some(row) => Ok(Some(row.try_get::<String, _>(0)?)),
        }
    }

    /// Write a local-only key into `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn set_local(&self, key: &str, value: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Register a project, or update its name and repo if it already exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn upsert_project(
        &self,
        project_id: &str,
        name: &str,
        repo_url: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        sqlx::query(
            "INSERT INTO projects (project_id, name, repo_url, last_seq, created_at, updated_at)
             VALUES (?, ?, ?, 0, ?, ?)
             ON CONFLICT(project_id) DO UPDATE SET
               name = excluded.name,
               repo_url = excluded.repo_url,
               updated_at = excluded.updated_at",
        )
        .bind(project_id)
        .bind(name)
        .bind(repo_url)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Register a channel if it is not present yet.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails, for example because
    /// the project does not exist (foreign key) or the name is taken.
    pub async fn ensure_channel(
        &self,
        channel_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO channels (channel_id, project_id, name, created_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(project_id, name) DO NOTHING",
        )
        .bind(channel_id)
        .bind(project_id)
        .bind(name)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The next sequence number for `(project_id, channel_id)`.
    ///
    /// The first call for a channel returns `1`; each later call returns exactly
    /// one more than the last, whatever the order of concurrent callers. The
    /// counter lives in `local_device`, so the replicated schema stays exactly
    /// as specified.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the counter cannot be read or written,
    /// and [`StoreError::Corrupt`] when the stored counter is not an integer.
    pub async fn next_seq(&self, project_id: &str, channel_id: &str) -> Result<u64, StoreError> {
        let key = format!("seq.{project_id}.{channel_id}");
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = Self::bump_counter(&mut conn, &key).await;
        match outcome {
            Ok(value) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(value)
            }
            Err(err) => {
                // The original failure is the useful one; the connection is
                // discarded by the pool either way.
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    async fn bump_counter(conn: &mut sqlx::SqliteConnection, key: &str) -> Result<u64, StoreError> {
        let current: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
            .bind(key)
            .fetch_optional(&mut *conn)
            .await?;
        let next = match current {
            None => 1u64,
            Some(text) => {
                let parsed: u64 = text
                    .parse()
                    .map_err(|_| StoreError::Corrupt(format!("sequence counter {text}")))?;
                parsed
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Corrupt("sequence counter overflow".to_owned()))?
            }
        };
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(key)
        .bind(next.to_string())
        .execute(&mut *conn)
        .await?;
        Ok(next)
    }

    /// Acquire or renew the lease on `(project_id, rel_path)`.
    ///
    /// Runs under `BEGIN IMMEDIATE`. A live lease held by another fingerprint is
    /// a [`StoreError::LeaseHeld`]; an expired one is taken over; the same
    /// holder renews in place.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, [`StoreError::LeaseHeld`] when
    /// another live holder has the path, and [`StoreError::Sqlx`] if the
    /// transaction fails.
    pub async fn lease_acquire(
        &self,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        ttl_s: u64,
    ) -> Result<Lease, StoreError> {
        self.lease_acquire_with_reason(project_id, rel_path, holder_fp, ttl_s, None)
            .await
    }

    /// Acquire or renew a single-holder file lease with an optional `reason`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, [`StoreError::LeaseHeld`] when
    /// another live holder has the path, and [`StoreError::Sqlx`] if the
    /// transaction fails.
    pub async fn lease_acquire_with_reason(
        &self,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        ttl_s: u64,
        reason: Option<&str>,
    ) -> Result<Lease, StoreError> {
        let canonical = peerpact_proto::canonical_lease_key(rel_path)?;
        let now = now_ms();
        let ttl_ms = i64::try_from(ttl_s)
            .map_err(|_| StoreError::Corrupt("ttl overflow".to_owned()))?
            .saturating_mul(1000);
        let expires_at = now.saturating_add(ttl_ms);

        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = Self::acquire_in_tx(
            &mut conn, project_id, &canonical, holder_fp, now, expires_at, reason,
        )
        .await;
        match outcome {
            Ok(lease) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(lease)
            }
            Err(err) => {
                // Keep the original error.
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    async fn acquire_in_tx(
        conn: &mut sqlx::SqliteConnection,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        now: i64,
        expires_at: i64,
        reason: Option<&str>,
    ) -> Result<Lease, StoreError> {
        let existing = sqlx::query(
            "SELECT holder_fp, acquired_at, expires_at FROM file_leases
             WHERE project_id = ? AND rel_path = ?",
        )
        .bind(project_id)
        .bind(rel_path)
        .fetch_optional(&mut *conn)
        .await?;

        let acquired_at = match existing {
            None => {
                sqlx::query(
                    "INSERT INTO file_leases
                       (project_id, rel_path, holder_fp, acquired_at, expires_at, reason)
                     VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(project_id)
                .bind(rel_path)
                .bind(holder_fp)
                .bind(now)
                .bind(expires_at)
                .bind(reason)
                .execute(&mut *conn)
                .await?;
                now
            }
            Some(row) => {
                let current_holder: String = row.try_get("holder_fp")?;
                let current_acquired: i64 = row.try_get("acquired_at")?;
                let current_expires: i64 = row.try_get("expires_at")?;
                let same_holder = current_holder == holder_fp;
                if !same_holder && current_expires > now {
                    return Err(StoreError::LeaseHeld {
                        holder: current_holder,
                        rel_path: rel_path.to_owned(),
                        expires_at: current_expires,
                    });
                }
                let acquired_at = if same_holder { current_acquired } else { now };
                sqlx::query(
                    "UPDATE file_leases
                     SET holder_fp = ?, acquired_at = ?, expires_at = ?, reason = ?
                     WHERE project_id = ? AND rel_path = ?",
                )
                .bind(holder_fp)
                .bind(acquired_at)
                .bind(expires_at)
                .bind(reason)
                .bind(project_id)
                .bind(rel_path)
                .execute(&mut *conn)
                .await?;
                acquired_at
            }
        };

        Ok(Lease {
            project_id: project_id.to_owned(),
            rel_path: rel_path.to_owned(),
            holder_fp: holder_fp.to_owned(),
            acquired_at,
            expires_at,
        })
    }

    /// Release a lease held by `holder_fp`.
    ///
    /// Releasing a path nobody holds is a no-op. Releasing someone else's live
    /// lease is [`StoreError::LeaseHeld`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, [`StoreError::LeaseHeld`] when
    /// another holder owns the path, and [`StoreError::Sqlx`] if the
    /// transaction fails.
    pub async fn lease_release(
        &self,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
    ) -> Result<(), StoreError> {
        let canonical = peerpact_proto::canonical_lease_key(rel_path)?;
        let now = now_ms();
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = Self::release_in_tx(&mut conn, project_id, &canonical, holder_fp, now).await;
        match outcome {
            Ok(()) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(())
            }
            Err(err) => {
                // Keep the original error.
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    async fn release_in_tx(
        conn: &mut sqlx::SqliteConnection,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let existing = sqlx::query(
            "SELECT holder_fp, expires_at FROM file_leases WHERE project_id = ? AND rel_path = ?",
        )
        .bind(project_id)
        .bind(rel_path)
        .fetch_optional(&mut *conn)
        .await?;
        match existing {
            None => Ok(()),
            Some(row) => {
                let current_holder: String = row.try_get("holder_fp")?;
                let current_expires: i64 = row.try_get("expires_at")?;
                if current_holder != holder_fp && current_expires > now {
                    return Err(StoreError::LeaseHeld {
                        holder: current_holder,
                        rel_path: rel_path.to_owned(),
                        expires_at: current_expires,
                    });
                }
                sqlx::query("DELETE FROM file_leases WHERE project_id = ? AND rel_path = ?")
                    .bind(project_id)
                    .bind(rel_path)
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            }
        }
    }

    /// Read a lease without taking it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, and [`StoreError::Sqlx`] when the
    /// query fails.
    pub async fn lease_get(
        &self,
        project_id: &str,
        rel_path: &str,
    ) -> Result<Option<Lease>, StoreError> {
        let canonical = peerpact_proto::canonical_lease_key(rel_path)?;
        let row = sqlx::query(
            "SELECT holder_fp, acquired_at, expires_at FROM file_leases
             WHERE project_id = ? AND rel_path = ?",
        )
        .bind(project_id)
        .bind(&canonical)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            None => Ok(None),
            Some(row) => Ok(Some(Lease {
                project_id: project_id.to_owned(),
                rel_path: canonical,
                holder_fp: row.try_get("holder_fp")?,
                acquired_at: row.try_get("acquired_at")?,
                expires_at: row.try_get("expires_at")?,
            })),
        }
    }

    /// Write a frame to the outbox before it is sent.
    ///
    /// Re-enqueuing an existing `msg_id` is a no-op: the first payload wins and
    /// the ack state is preserved, so a retry cannot resurrect an acked message.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn enqueue(
        &self,
        msg_id: &str,
        project_id: &str,
        frame: &[u8],
    ) -> Result<(), StoreError> {
        self.enqueue_to(msg_id, project_id, None, frame).await
    }

    /// Write a frame destined for one peer to the outbox.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn enqueue_to(
        &self,
        msg_id: &str,
        project_id: &str,
        peer_fp: Option<&str>,
        frame: &[u8],
    ) -> Result<(), StoreError> {
        let now = now_ms();
        sqlx::query(
            "INSERT INTO outbox
               (msg_id, project_id, peer_fp, frame_blob, attempts, next_attempt_at, acked_at, created_at)
             VALUES (?, ?, ?, ?, 0, ?, NULL, ?)
             ON CONFLICT(msg_id) DO NOTHING",
        )
        .bind(msg_id)
        .bind(project_id)
        .bind(peer_fp)
        .bind(frame)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically enqueue an authenticated artifact data frame and its local
    /// audit marker. Only this explicit path is eligible for post-ACK payload
    /// compaction; ordinary messages retain their existing bytes and semantics.
    /// Reusing an existing message id does not relabel or overwrite it.
    /// # Errors
    /// Returns a store error when the transaction fails.
    pub async fn enqueue_artifact_data_to(
        &self,
        msg_id: &str,
        project_id: &str,
        peer_fp: &str,
        frame: &[u8],
        transfer_id: &str,
        index: u32,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.pool.begin().await?;
        let inserted=sqlx::query(
            "INSERT INTO outbox (msg_id,project_id,peer_fp,frame_blob,attempts,next_attempt_at,acked_at,created_at)
             VALUES (?,?,?,?,0,?,NULL,?) ON CONFLICT(msg_id) DO NOTHING")
            .bind(msg_id).bind(project_id).bind(peer_fp).bind(frame).bind(now).bind(now)
            .execute(&mut *tx).await?;
        if inserted.rows_affected() == 1 {
            let marker = serde_json::json!({"state":"pending","transfer_id":transfer_id,"index":index,"project_id":project_id,"peer_fp":peer_fp});
            sqlx::query("INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v")
             .bind(format!("artifact.outbox.{msg_id}")).bind(marker.to_string()).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Atomically enqueue an authenticated artifact `Pull` request frame and its
    /// local durability marker (`artifact.pull.outbox.<msg_id>`). Once acknowledged,
    /// its `frame_blob` is reclaimed in-place and oldest acked `Pull` rows may be
    /// pruned beyond a retention window via [`Store::compact_acked_artifact_pulls`]
    /// while preserving an aggregate ACK/compaction receipt.
    ///
    /// # Errors
    ///
    /// Returns a store error when the transaction fails.
    pub async fn enqueue_artifact_pull_to(
        &self,
        msg_id: &str,
        project_id: &str,
        peer_fp: &str,
        frame: &[u8],
        transfer_id: &str,
        index: u32,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO outbox (msg_id,project_id,peer_fp,frame_blob,attempts,next_attempt_at,acked_at,created_at)
             VALUES (?,?,?,?,0,?,NULL,?) ON CONFLICT(msg_id) DO NOTHING",
        )
        .bind(msg_id)
        .bind(project_id)
        .bind(peer_fp)
        .bind(frame)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 1 {
            let marker = serde_json::json!({
                "state": "pending",
                "kind": "pull",
                "transfer_id": transfer_id,
                "index": index,
                "project_id": project_id,
                "peer_fp": peer_fp,
            });
            sqlx::query(
                "INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            )
            .bind(format!("artifact.pull.outbox.{msg_id}"))
            .bind(marker.to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Mark a frame as acknowledged by its peer.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the update fails.
    pub async fn ack(&self, msg_id: &str) -> Result<(), StoreError> {
        let data_key = format!("artifact.outbox.{msg_id}");
        let pull_key = format!("artifact.pull.outbox.{msg_id}");
        let key = if self.get_local(&data_key).await?.is_some() {
            data_key
        } else if self.get_local(&pull_key).await?.is_some() {
            pull_key
        } else {
            // Ordinary outbox retains its exact old payload.
            sqlx::query("UPDATE outbox SET acked_at = ? WHERE msg_id = ? AND acked_at IS NULL")
                .bind(now_ms())
                .bind(msg_id)
                .execute(&self.pool)
                .await?;
            return Ok(());
        };
        let at = now_ms();
        let mut tx = self.pool.begin().await?;
        // Acquire the write lock before reading the actual ACKed payload. A
        // concurrent reseal cannot change the digest after this point.
        let payload: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE outbox SET acked_at=? WHERE msg_id=? AND acked_at IS NULL RETURNING frame_blob",
        )
        .bind(at)
        .bind(msg_id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(payload) = payload {
            let value: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
                .bind(&key)
                .fetch_one(&mut *tx)
                .await?;
            let mut marker: serde_json::Value = serde_json::from_str(&value).map_err(|_| {
                StoreError::Protocol(peerpact_proto::ProtoError::new(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "artifact outbox marker malformed",
                ))
            })?;
            if marker.get("state").and_then(serde_json::Value::as_str) != Some("pending") {
                return Err(StoreError::Protocol(peerpact_proto::ProtoError::new(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "artifact outbox marker state invalid",
                )));
            }
            marker["state"] = serde_json::json!("acked");
            marker["sealed_blake3"] =
                serde_json::json!(blake3::hash(&payload).to_hex().to_string());
            marker["sealed_bytes"] = serde_json::json!(payload.len());
            marker["acked_at"] = serde_json::json!(at);
            sqlx::query("UPDATE local_device SET v=? WHERE k=?")
                .bind(marker.to_string())
                .bind(&key)
                .execute(&mut *tx)
                .await?;
            // Keep msg_id, recipient, project and ACK time; reclaim only the
            // large authenticated artifact payload. No pending bytes are cleared.
            sqlx::query("UPDATE outbox SET frame_blob=X'' WHERE msg_id=? AND acked_at=?")
                .bind(msg_id)
                .bind(at)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Bounded, idempotent compaction of acknowledged artifact `Pull` outbox rows.
    ///
    /// - Never modifies or deletes unacknowledged (`acked_at IS NULL`) rows.
    /// - Never modifies or deletes ordinary board/control/artifact-data rows.
    /// - Retains the newest `retain_recent` acked `Pull` rows in `outbox`, pruning
    ///   at most `max_prune` oldest acked `Pull` rows per call while recording a
    ///   durable aggregate receipt under `artifact.pull.compaction_receipt` in
    ///   `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Protocol`] if the
    /// compaction transaction or receipt state is invalid.
    pub async fn compact_acked_artifact_pulls(
        &self,
        retain_recent: usize,
        max_prune: usize,
    ) -> Result<PullCompactionOutcome, StoreError> {
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

        let outcome = async {
            // Step 1: reclaim any acked Pull rows that still hold non-empty blobs.
            let uncompacted: Vec<(String, Vec<u8>, i64)> = sqlx::query_as(
                "SELECT o.msg_id, o.frame_blob, o.acked_at
                 FROM local_device d
                 INNER JOIN outbox o ON o.msg_id = substr(d.k, 22)
                 WHERE d.k >= 'artifact.pull.outbox.' AND d.k < 'artifact.pull.outbox/'
                   AND o.acked_at IS NOT NULL AND length(o.frame_blob) > 0",
            )
            .fetch_all(&mut *conn)
            .await?;

            let mut compacted_blobs = 0usize;
            for (msg_id, payload, acked_at) in uncompacted {
                let key = format!("artifact.pull.outbox.{msg_id}");
                let value: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                    .bind(&key)
                    .fetch_one(&mut *conn)
                    .await?;
                let mut marker: serde_json::Value = serde_json::from_str(&value).map_err(|_| {
                    StoreError::Protocol(peerpact_proto::ProtoError::new(
                        ErrorCode::HashMismatch,
                        "artifact pull outbox marker malformed",
                    ))
                })?;
                if marker.get("state").and_then(serde_json::Value::as_str) == Some("pending") {
                    marker["state"] = serde_json::json!("acked");
                    marker["sealed_blake3"] =
                        serde_json::json!(blake3::hash(&payload).to_hex().to_string());
                    marker["sealed_bytes"] = serde_json::json!(payload.len());
                    marker["acked_at"] = serde_json::json!(acked_at);
                    sqlx::query("UPDATE local_device SET v = ? WHERE k = ?")
                        .bind(marker.to_string())
                        .bind(&key)
                        .execute(&mut *conn)
                        .await?;
                }
                sqlx::query(
                    "UPDATE outbox SET frame_blob = X'' WHERE msg_id = ? AND acked_at IS NOT NULL",
                )
                .bind(&msg_id)
                .execute(&mut *conn)
                .await?;
                compacted_blobs += 1;
            }

            // Step 2: prune oldest acked Pull rows beyond `retain_recent`, bounded by `max_prune`.
            let acked_pulls: Vec<(String, i64, String)> = sqlx::query_as(
                "SELECT o.msg_id, o.acked_at, d.v
                 FROM local_device d
                 INNER JOIN outbox o ON o.msg_id = substr(d.k, 22)
                 WHERE d.k >= 'artifact.pull.outbox.' AND d.k < 'artifact.pull.outbox/'
                   AND o.acked_at IS NOT NULL AND length(o.frame_blob) = 0
                 ORDER BY o.acked_at ASC, o.rowid ASC",
            )
            .fetch_all(&mut *conn)
            .await?;

            let existing_receipt_raw: Option<String> =
                sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                    .bind("artifact.pull.compaction_receipt")
                    .fetch_optional(&mut *conn)
                    .await?;
            let mut receipt: serde_json::Value = match existing_receipt_raw {
                Some(raw) => serde_json::from_str(&raw).map_err(|_| {
                    StoreError::Corrupt("artifact.pull.compaction_receipt malformed".to_owned())
                })?,
                None => serde_json::json!({"total_pruned": 0u64}),
            };
            let mut total_pruned = receipt
                .get("total_pruned")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);

            let excess = acked_pulls.len().saturating_sub(retain_recent);
            let to_prune = excess.min(max_prune);
            let mut pruned_rows = 0usize;
            for (msg_id, acked_at, marker_raw) in acked_pulls.iter().take(to_prune) {
                let marker: serde_json::Value = serde_json::from_str(marker_raw).map_err(|_| {
                    StoreError::Protocol(peerpact_proto::ProtoError::new(
                        ErrorCode::HashMismatch,
                        "artifact pull outbox marker malformed",
                    ))
                })?;
                if marker.get("state").and_then(serde_json::Value::as_str) != Some("acked") {
                    continue;
                }
                let deleted =
                    sqlx::query("DELETE FROM outbox WHERE msg_id = ? AND acked_at IS NOT NULL")
                        .bind(msg_id)
                        .execute(&mut *conn)
                        .await?;
                if deleted.rows_affected() == 1 {
                    sqlx::query("DELETE FROM local_device WHERE k = ?")
                        .bind(format!("artifact.pull.outbox.{msg_id}"))
                        .execute(&mut *conn)
                        .await?;
                    total_pruned = total_pruned.saturating_add(1);
                    pruned_rows += 1;
                    receipt["total_pruned"] = serde_json::json!(total_pruned);
                    receipt["last_msg_id"] = serde_json::json!(msg_id);
                    receipt["last_acked_at"] = serde_json::json!(acked_at);
                    receipt["last_transfer_id"] = marker
                        .get("transfer_id")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    receipt["last_index"] = marker
                        .get("index")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    receipt["last_sealed_blake3"] = marker
                        .get("sealed_blake3")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    receipt["updated_at_ms"] = serde_json::json!(now_ms());
                }
            }
            if pruned_rows > 0 {
                sqlx::query(
                    "INSERT INTO local_device (k, v) VALUES (?, ?)
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                )
                .bind("artifact.pull.compaction_receipt")
                .bind(receipt.to_string())
                .execute(&mut *conn)
                .await?;
            }

            Ok(PullCompactionOutcome {
                compacted_blobs,
                pruned_rows,
                retained_rows: acked_pulls.len().saturating_sub(pruned_rows),
                receipt_total_pruned: total_pruned,
            })
        }
        .await;

        match outcome {
            Ok(res) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(res)
            }
            Err(err) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    /// Count frames still waiting for an ack.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn pending_count(&self) -> Result<i64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    /// Record how many times a frame has been attempted and when to try again.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the update fails.
    pub async fn record_attempt(
        &self,
        msg_id: &str,
        next_attempt_at: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ? WHERE msg_id = ?",
        )
        .bind(next_attempt_at)
        .bind(msg_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The retained payload and attempt count of an outbox row. An acknowledged
    /// compacted artifact payload is absent; its audit marker and ACK row remain.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn outbox_frame(&self, msg_id: &str) -> Result<Option<(Vec<u8>, i64)>, StoreError> {
        let row = sqlx::query(
            "SELECT frame_blob, attempts FROM outbox WHERE msg_id = ? \
             AND NOT (acked_at IS NOT NULL AND length(frame_blob)=0 AND EXISTS(\
               SELECT 1 FROM local_device WHERE k IN ('artifact.outbox.'||outbox.msg_id, 'artifact.pull.outbox.'||outbox.msg_id)\
             ))",
        )
        .bind(msg_id)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            None => Ok(None),
            Some(row) => {
                let blob: Vec<u8> = row.try_get("frame_blob")?;
                let attempts: i64 = row.try_get("attempts")?;
                Ok(Some((blob, attempts)))
            }
        }
    }

    /// Append an entry to the local audit log.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        result: AuditResult,
        detail_json: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, result, detail_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(result.as_str())
        .bind(detail_json)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The most recent `limit` audit entries, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn audit_tail(&self, limit: i64) -> Result<Vec<AuditEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT entry_id, actor, action, target, result, detail_json, created_at
             FROM audit_log ORDER BY entry_id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AuditEntry {
                entry_id: row.try_get("entry_id")?,
                actor: row.try_get("actor")?,
                action: row.try_get("action")?,
                target: row.try_get("target")?,
                result: row.try_get("result")?,
                detail_json: row.try_get("detail_json")?,
                created_at: row.try_get("created_at")?,
            });
        }
        out.reverse();
        Ok(out)
    }

    /// Store a board message. Re-storing the same `msg_id` is a no-op, which is
    /// what makes at-least-once delivery safe.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn insert_message(&self, message: &NewMessage<'_>) -> Result<(), StoreError> {
        self.insert_message_if_new(message).await.map(|_| ())
    }

    /// True only for the writer that inserted this message. A duplicate must
    /// not notify an agent again, even if two transports deliver it concurrently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn insert_message_if_new(
        &self,
        message: &NewMessage<'_>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "INSERT INTO messages
               (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(msg_id) DO NOTHING",
        )
        .bind(message.msg_id)
        .bind(message.project_id)
        .bind(message.channel_id)
        .bind(message.seq)
        .bind(message.author_fp)
        .bind(message.kind)
        .bind(message.body_json)
        .bind(message.ref_seq)
        .bind(message.created_at)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Board messages after `since_seq`, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn messages_since(
        &self,
        project_id: &str,
        channel_id: &str,
        since_seq: i64,
        limit: i64,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let rows = sqlx::query(
            "SELECT msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
                    created_at, received_at
             FROM messages
             WHERE project_id = ? AND channel_id = ? AND seq IS NOT NULL AND seq > ?
             ORDER BY seq ASC LIMIT ?",
        )
        .bind(project_id)
        .bind(channel_id)
        .bind(since_seq)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(StoredMessage {
                msg_id: row.try_get("msg_id")?,
                project_id: row.try_get("project_id")?,
                channel_id: row.try_get("channel_id")?,
                seq: row.try_get("seq")?,
                author_fp: row.try_get("author_fp")?,
                kind: row.try_get("kind")?,
                body_json: row.try_get("body_json")?,
                ref_seq: row.try_get("ref_seq")?,
                created_at: row.try_get("created_at")?,
                received_at: row.try_get("received_at")?,
            });
        }
        Ok(out)
    }

    /// The highest sequence number assigned so far for a channel.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn high_seq(&self, project_id: &str, channel_id: &str) -> Result<i64, StoreError> {
        let key = format!("seq.{project_id}.{channel_id}");
        let value: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        match value {
            None => Ok(0),
            Some(text) => text
                .parse()
                .map_err(|_| StoreError::Corrupt(format!("sequence counter {text}"))),
        }
    }

    /// Export all replica state strictly scoped to `project_id` from one
    /// consistent SQLite read snapshot.
    ///
    /// Never exports unrelated projects, private device keys, `outbox`,
    /// `audit_log`, `workspace_bindings`, or `direct_wake_*` grants.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unknown`] if `project_id` does not exist, or
    /// [`StoreError::Sqlx`] / [`StoreError::Corrupt`] on read or checksum failure.
    pub async fn export_project_scope(
        &self,
        project_id: &str,
    ) -> Result<ScopedProjectBackup, StoreError> {
        self.export_project_scope_with_after_channels_hook(project_id, || async {})
            .await
    }

    /// Export all replica state strictly scoped to `project_id` within a single
    /// `BEGIN DEFERRED` SQLite read transaction, invoking `after_channels`
    /// immediately after reading `channels` while holding the read snapshot.
    ///
    /// This seam enables deterministic WAL snapshot-isolation tests without
    /// altering production query order or isolation semantics.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unknown`] if `project_id` does not exist, or
    /// [`StoreError::Sqlx`] / [`StoreError::Corrupt`] /
    /// [`StoreError::UnsupportedSchemaVersion`] /
    /// [`StoreError::MigrationChecksumMismatch`] on read or integrity failure.
    pub async fn export_project_scope_with_after_channels_hook<F, Fut>(
        &self,
        project_id: &str,
        after_channels: F,
    ) -> Result<ScopedProjectBackup, StoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let pid = project_id.trim();
        if pid.is_empty() || pid != project_id {
            return Err(StoreError::Unknown {
                kind: "project",
                id: project_id.to_owned(),
            });
        }
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN DEFERRED").execute(&mut *conn).await?;

        let outcome = async {
            // Execute the first read immediately inside `BEGIN DEFERRED` so
            // SQLite pins one shared WAL snapshot across schema inspection and
            // every table read through `local_device` `seq.%`.
            let additive_schema_version = inspect_additive_schema_in_tx(&mut conn).await?;

            let project_row = sqlx::query(
                "SELECT project_id, name, repo_url, repo_owner, repo_name, content_key_wrapped,
                        sequencer_peer, last_seq, created_at, updated_at
                 FROM projects WHERE project_id = ?",
            )
            .bind(pid)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StoreError::Unknown {
                kind: "project",
                id: pid.to_owned(),
            })?;

            let project = ExportedProjectRow {
                project_id: project_row.try_get("project_id")?,
                name: project_row.try_get("name")?,
                repo_url: project_row.try_get("repo_url")?,
                repo_owner: project_row.try_get("repo_owner")?,
                repo_name: project_row.try_get("repo_name")?,
                content_key_wrapped: project_row.try_get("content_key_wrapped")?,
                sequencer_peer: project_row.try_get("sequencer_peer")?,
                last_seq: project_row.try_get("last_seq")?,
                created_at: project_row.try_get("created_at")?,
                updated_at: project_row.try_get("updated_at")?,
            };

            let peer_rows = sqlx::query(
                "SELECT project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
                        paired_at, last_seen_at, trust_state
                 FROM peers WHERE project_id = ? ORDER BY fingerprint ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut peers = Vec::with_capacity(peer_rows.len());
            for row in peer_rows {
                peers.push(ExportedPeerRow {
                    project_id: row.try_get("project_id")?,
                    fingerprint: row.try_get("fingerprint")?,
                    display_name: row.try_get("display_name")?,
                    github_username: row.try_get("github_username")?,
                    os_arch: row.try_get("os_arch")?,
                    role: row.try_get("role")?,
                    pubkey: row.try_get("pubkey")?,
                    paired_at: row.try_get("paired_at")?,
                    last_seen_at: row.try_get("last_seen_at")?,
                    trust_state: row.try_get("trust_state")?,
                });
            }

            let channel_rows = sqlx::query(
                "SELECT channel_id, project_id, name, created_at
                 FROM channels WHERE project_id = ? ORDER BY channel_id ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut channels = Vec::with_capacity(channel_rows.len());
            for row in channel_rows {
                channels.push(ExportedChannelRow {
                    channel_id: row.try_get("channel_id")?,
                    project_id: row.try_get("project_id")?,
                    name: row.try_get("name")?,
                    created_at: row.try_get("created_at")?,
                });
            }

            after_channels().await;

            let message_rows = sqlx::query(
                "SELECT msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
                        created_at, received_at
                 FROM messages WHERE project_id = ? ORDER BY created_at ASC, msg_id ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut messages = Vec::with_capacity(message_rows.len());
            for row in message_rows {
                messages.push(ExportedMessageRow {
                    msg_id: row.try_get("msg_id")?,
                    project_id: row.try_get("project_id")?,
                    channel_id: row.try_get("channel_id")?,
                    seq: row.try_get("seq")?,
                    author_fp: row.try_get("author_fp")?,
                    kind: row.try_get("kind")?,
                    body_json: row.try_get("body_json")?,
                    ref_seq: row.try_get("ref_seq")?,
                    created_at: row.try_get("created_at")?,
                    received_at: row.try_get("received_at")?,
                });
            }

            let task_rows = sqlx::query(
                "SELECT task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                        verifier_fp, created_at, updated_at
                 FROM tasks WHERE project_id = ? ORDER BY created_at ASC, task_id ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut tasks = Vec::with_capacity(task_rows.len());
            for row in task_rows {
                tasks.push(ExportedTaskRow {
                    task_id: row.try_get("task_id")?,
                    project_id: row.try_get("project_id")?,
                    title: row.try_get("title")?,
                    contract_json: row.try_get("contract_json")?,
                    state: row.try_get("state")?,
                    author_fp: row.try_get("author_fp")?,
                    assignee_fp: row.try_get("assignee_fp")?,
                    verifier_fp: row.try_get("verifier_fp")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                });
            }

            let boost_rows = sqlx::query(
                "SELECT boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                        turn_budget, rounds_used, state, conclusion, created_at, updated_at
                 FROM boost_sessions WHERE project_id = ? ORDER BY created_at ASC, boost_id ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut boost_sessions = Vec::with_capacity(boost_rows.len());
            for row in boost_rows {
                boost_sessions.push(ExportedBoostSessionRow {
                    boost_id: row.try_get("boost_id")?,
                    project_id: row.try_get("project_id")?,
                    requester_fp: row.try_get("requester_fp")?,
                    responder_fp: row.try_get("responder_fp")?,
                    question: row.try_get("question")?,
                    max_rounds: row.try_get("max_rounds")?,
                    turn_budget: row.try_get("turn_budget")?,
                    rounds_used: row.try_get("rounds_used")?,
                    state: row.try_get("state")?,
                    conclusion: row.try_get("conclusion")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                });
            }

            let lease_rows = sqlx::query(
                "SELECT project_id, rel_path, holder_fp, acquired_at, expires_at, reason
                 FROM file_leases WHERE project_id = ? ORDER BY rel_path ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut file_leases = Vec::with_capacity(lease_rows.len());
            for row in lease_rows {
                file_leases.push(ExportedFileLeaseRow {
                    project_id: row.try_get("project_id")?,
                    rel_path: row.try_get("rel_path")?,
                    holder_fp: row.try_get("holder_fp")?,
                    acquired_at: row.try_get("acquired_at")?,
                    expires_at: row.try_get("expires_at")?,
                    reason: row.try_get("reason")?,
                });
            }

            let telemetry_rows = sqlx::query(
                "SELECT event_id, project_id, kind, severity, peer_fp, detail_json, created_at
                 FROM telemetry_events WHERE project_id = ? ORDER BY created_at ASC, event_id ASC",
            )
            .bind(pid)
            .fetch_all(&mut *conn)
            .await?;
            let mut telemetry_events = Vec::with_capacity(telemetry_rows.len());
            for row in telemetry_rows {
                telemetry_events.push(ExportedTelemetryEventRow {
                    event_id: row.try_get("event_id")?,
                    project_id: row.try_get("project_id")?,
                    kind: row.try_get("kind")?,
                    severity: row.try_get("severity")?,
                    peer_fp: row.try_get("peer_fp")?,
                    detail_json: row.try_get("detail_json")?,
                    created_at: row.try_get("created_at")?,
                });
            }

            let mut thread_projections = Vec::new();
            let mut turn_projections = Vec::new();
            let mut turn_item_projections = Vec::new();
            let mut checkpoint_projections = Vec::new();
            let mut worktree_projections = Vec::new();
            let mut project_memberships = Vec::new();
            let mut membership_watermarks = Vec::new();

            if additive_schema_version >= 3 {
                let thr_rows = sqlx::query(
                    "SELECT owner_fp, thread_id, project_id, worktree_id, title, state,
                            active_turn_id, last_event_seq, created_at, updated_at
                     FROM thread_projections WHERE project_id = ?
                     ORDER BY owner_fp ASC, thread_id ASC",
                )
                .bind(pid)
                .fetch_all(&mut *conn)
                .await?;
                for row in thr_rows {
                    thread_projections.push(ExportedThreadProjectionRow {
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

                let thread_keys: BTreeSet<(String, String)> = thread_projections
                    .iter()
                    .map(|t| (t.owner_fp.clone(), t.thread_id.clone()))
                    .collect();

                if !thread_keys.is_empty() {
                    let turn_rows = sqlx::query(
                        "SELECT owner_fp, thread_id, turn_id, provider_session_id, ordinal, state,
                                baseline_checkpoint, final_checkpoint, started_at, ended_at, last_event_seq
                         FROM turn_projections
                         ORDER BY owner_fp ASC, thread_id ASC, ordinal ASC",
                    )
                    .fetch_all(&mut *conn)
                    .await?;
                    for row in turn_rows {
                        let owner_fp: String = row.try_get("owner_fp")?;
                        let thread_id: String = row.try_get("thread_id")?;
                        if thread_keys.contains(&(owner_fp.clone(), thread_id.clone())) {
                            turn_projections.push(ExportedTurnProjectionRow {
                                owner_fp,
                                thread_id,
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
                    }

                    let item_rows = sqlx::query(
                        "SELECT owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary,
                                native_ref, payload_json, last_event_seq, created_at
                         FROM turn_item_projections
                         ORDER BY owner_fp ASC, thread_id ASC, turn_id ASC, item_id ASC",
                    )
                    .fetch_all(&mut *conn)
                    .await?;
                    for row in item_rows {
                        let owner_fp: String = row.try_get("owner_fp")?;
                        let thread_id: String = row.try_get("thread_id")?;
                        if thread_keys.contains(&(owner_fp.clone(), thread_id.clone())) {
                            turn_item_projections.push(ExportedTurnItemProjectionRow {
                                owner_fp,
                                thread_id,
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
                    }

                    if additive_schema_version >= 4 {
                        let ck_rows = sqlx::query(
                            "SELECT owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id,
                                    final_turn_id, state, captured_at, last_event_seq
                             FROM checkpoint_projections
                             ORDER BY owner_fp ASC, thread_id ASC, turn_id ASC, checkpoint_id ASC",
                        )
                        .fetch_all(&mut *conn)
                        .await?;
                        for row in ck_rows {
                            let owner_fp: String = row.try_get("owner_fp")?;
                            let thread_id: String = row.try_get("thread_id")?;
                            if thread_keys.contains(&(owner_fp.clone(), thread_id.clone())) {
                                checkpoint_projections.push(ExportedCheckpointProjectionRow {
                                    owner_fp,
                                    thread_id,
                                    turn_id: row.try_get("turn_id")?,
                                    checkpoint_id: row.try_get("checkpoint_id")?,
                                    baseline_turn_id: row.try_get("baseline_turn_id")?,
                                    final_turn_id: row.try_get("final_turn_id")?,
                                    state: row.try_get("state")?,
                                    captured_at: row.try_get("captured_at")?,
                                    last_event_seq: row.try_get("last_event_seq")?,
                                });
                            }
                        }
                    }
                }

                if additive_schema_version >= 4 {
                    let wt_rows = sqlx::query(
                        "SELECT owner_fp, project_id, worktree_id, branch, head_checkpoint, state,
                                last_event_seq, created_at, updated_at
                         FROM worktree_projections WHERE project_id = ?
                         ORDER BY owner_fp ASC, worktree_id ASC",
                    )
                    .bind(pid)
                    .fetch_all(&mut *conn)
                    .await?;
                    for row in wt_rows {
                        worktree_projections.push(ExportedWorktreeProjectionRow {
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
                }

                if additive_schema_version >= 7 {
                    let mem_rows = sqlx::query(
                        "SELECT project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
                                op, role, issued_at_ms, expires_at_ms, record_json, signature_hex,
                                recorded_at_ms
                         FROM project_memberships WHERE project_id = ?
                         ORDER BY subject_pubkey ASC",
                    )
                    .bind(pid)
                    .fetch_all(&mut *conn)
                    .await?;
                    for row in mem_rows {
                        project_memberships.push(ExportedProjectMembershipRow {
                            project_id: row.try_get("project_id")?,
                            subject_pubkey: row.try_get("subject_pubkey")?,
                            subject_fp: row.try_get("subject_fp")?,
                            authority_pubkey: row.try_get("authority_pubkey")?,
                            generation: row.try_get("generation")?,
                            op: row.try_get("op")?,
                            role: row.try_get("role")?,
                            issued_at_ms: row.try_get("issued_at_ms")?,
                            expires_at_ms: row.try_get("expires_at_ms")?,
                            record_json: row.try_get("record_json")?,
                            signature_hex: row.try_get("signature_hex")?,
                            recorded_at_ms: row.try_get("recorded_at_ms")?,
                        });
                    }

                    let wm_rows = sqlx::query(
                        "SELECT project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
                         FROM membership_watermarks WHERE project_id = ?
                         ORDER BY subject_pubkey ASC",
                    )
                    .bind(pid)
                    .fetch_all(&mut *conn)
                    .await?;
                    for row in wm_rows {
                        membership_watermarks.push(ExportedMembershipWatermarkRow {
                            project_id: row.try_get("project_id")?,
                            subject_pubkey: row.try_get("subject_pubkey")?,
                            max_observed_at_ms: row.try_get("max_observed_at_ms")?,
                            max_generation: row.try_get("max_generation")?,
                            updated_at_ms: row.try_get("updated_at_ms")?,
                        });
                    }
                }
            }

            // Export ONLY per-project channel sequence counters (`seq.<project_id>.<channel_id>`),
            // filtering in Rust to avoid SQL LIKE wildcard surprises and dotted-prefix sibling leaks.
            let own_channel_ids: BTreeSet<&str> = channels
                .iter()
                .map(|c| c.channel_id.as_str())
                .collect();
            let other_projects: Vec<String> =
                sqlx::query_scalar("SELECT project_id FROM projects WHERE project_id != ?")
                    .bind(pid)
                    .fetch_all(&mut *conn)
                    .await?;
            let dot_prefix = format!("{pid}.");
            let sibling_seq_prefixes: Vec<String> = other_projects
                .into_iter()
                .filter(|op| op.starts_with(&dot_prefix))
                .map(|op| format!("seq.{op}."))
                .collect();
            let other_channel_rows: Vec<(String, String)> =
                sqlx::query_as("SELECT project_id, channel_id FROM channels WHERE project_id != ?")
                    .bind(pid)
                    .fetch_all(&mut *conn)
                    .await?;
            let other_seq_keys: BTreeSet<String> = other_channel_rows
                .into_iter()
                .map(|(op, och)| format!("seq.{op}.{och}"))
                .collect();
            let seq_rows =
                sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'seq.%' ORDER BY k ASC")
                    .fetch_all(&mut *conn)
                    .await?;
            let mut channel_seqs = Vec::new();
            for row in seq_rows {
                let k: String = row.try_get("k")?;
                if is_scoped_channel_seq_key(pid, &k, &own_channel_ids)
                    && !other_seq_keys.contains(&k)
                    && !sibling_seq_prefixes.iter().any(|pref| k.starts_with(pref))
                {
                    channel_seqs.push(ExportedChannelSeq {
                        key: k,
                        value: row.try_get("v")?,
                    });
                }
            }

            ScopedProjectBackup::seal(ScopedProjectBackupPayload {
                schema: SCOPED_BACKUP_SCHEMA,
                project_id: pid.to_owned(),
                exported_at_ms: now_ms(),
                additive_schema_version,
                project,
                peers,
                channels,
                messages,
                tasks,
                boost_sessions,
                file_leases,
                telemetry_events,
                thread_projections,
                turn_projections,
                turn_item_projections,
                checkpoint_projections,
                worktree_projections,
                project_memberships,
                membership_watermarks,
                channel_seqs,
            })
        }
        .await;

        match outcome {
            Ok(backup) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(backup)
            }
            Err(err) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    /// Restore a verified [`ScopedProjectBackup`] into this replica atomically.
    ///
    /// Preserves all unrelated projects and all private device keys in
    /// `local_device`. Fails closed on integrity/checksum/scope mismatch.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on integrity failure, unsupported schema, or
    /// database transaction failure.
    pub async fn restore_project_scope(
        &self,
        backup: &ScopedProjectBackup,
    ) -> Result<ProjectRestoreReport, StoreError> {
        backup.verify_integrity()?;
        let p = &backup.payload;
        let target_ver = self.additive_schema_version().await?;
        if p.additive_schema_version > target_ver {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: p.additive_schema_version,
                max_supported: target_ver,
            });
        }

        self.restore_project_scope_inner::<fn(
            Option<&str>,
            &[ExportedProjectMembershipRow],
            &[ExportedMembershipWatermarkRow],
        ) -> Result<(), StoreError>>(backup, None)
            .await
    }

    /// Restore a verified [`ScopedProjectBackup`] into this replica atomically
    /// only after matching `expected_project_id` and validating authority pin
    /// and membership/watermark rows inside the write transaction.
    ///
    /// Preserves all unrelated projects and all private device keys in
    /// `local_device`. Reads the pinned membership authority from
    /// `local_device` (`project_membership_authority.v1.<hex(project_id)>`)
    /// under `BEGIN IMMEDIATE` and runs `verify_authority_and_records` before
    /// any `INSERT` or `UPDATE`. Any error rolls back the entire transaction
    /// with zero changes.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on project mismatch, integrity failure,
    /// unsupported schema, verifier callback error, or database transaction
    /// failure.
    pub async fn restore_project_scope_verified<F>(
        &self,
        expected_project_id: &str,
        backup: &ScopedProjectBackup,
        verify_authority_and_records: F,
    ) -> Result<ProjectRestoreReport, StoreError>
    where
        F: FnOnce(
            Option<&str>,
            &[ExportedProjectMembershipRow],
            &[ExportedMembershipWatermarkRow],
        ) -> Result<(), StoreError>,
    {
        let expected = expected_project_id.trim();
        if expected.is_empty()
            || expected != expected_project_id
            || expected != backup.payload.project_id
            || expected != backup.payload.project.project_id
        {
            return Err(StoreError::Protocol(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                format!(
                    "restore_project_mismatch: expected '{expected_project_id}', archive has '{}'",
                    backup.payload.project_id
                ),
            )));
        }
        backup.verify_integrity()?;
        let p = &backup.payload;
        let target_ver = self.additive_schema_version().await?;
        if p.additive_schema_version > target_ver {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: p.additive_schema_version,
                max_supported: target_ver,
            });
        }

        self.restore_project_scope_inner(backup, Some(verify_authority_and_records))
            .await
    }

    async fn restore_project_scope_inner<F>(
        &self,
        backup: &ScopedProjectBackup,
        verify_authority_and_records: Option<F>,
    ) -> Result<ProjectRestoreReport, StoreError>
    where
        F: FnOnce(
            Option<&str>,
            &[ExportedProjectMembershipRow],
            &[ExportedMembershipWatermarkRow],
        ) -> Result<(), StoreError>,
    {
        let p = &backup.payload;
        let pid = p.project_id.as_str();
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

        let outcome = async {
            let target_ver = inspect_additive_schema_in_tx(&mut conn).await?;
            if p.additive_schema_version > target_ver {
                return Err(StoreError::UnsupportedSchemaVersion {
                    found: p.additive_schema_version,
                    max_supported: target_ver,
                });
            }

            if let Some(verify) = verify_authority_and_records {
                let auth_key = format!(
                    "project_membership_authority.v1.{}",
                    encode_hex_lower(pid.as_bytes())
                );
                let raw_pin: Option<String> =
                    sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                        .bind(&auth_key)
                        .fetch_optional(&mut *conn)
                        .await?;
                verify(
                    raw_pin.as_deref(),
                    &p.project_memberships,
                    &p.membership_watermarks,
                )?;
            }

            sqlx::query(
                "INSERT INTO projects (
                    project_id, name, repo_url, repo_owner, repo_name, content_key_wrapped,
                    sequencer_peer, last_seq, created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(project_id) DO UPDATE SET
                    name = excluded.name,
                    repo_url = excluded.repo_url,
                    repo_owner = excluded.repo_owner,
                    repo_name = excluded.repo_name,
                    content_key_wrapped = excluded.content_key_wrapped,
                    sequencer_peer = excluded.sequencer_peer,
                    last_seq = MAX(projects.last_seq, excluded.last_seq),
                    updated_at = MAX(projects.updated_at, excluded.updated_at)
                 WHERE projects.project_id = excluded.project_id",
            )
            .bind(&p.project.project_id)
            .bind(&p.project.name)
            .bind(&p.project.repo_url)
            .bind(&p.project.repo_owner)
            .bind(&p.project.repo_name)
            .bind(&p.project.content_key_wrapped)
            .bind(&p.project.sequencer_peer)
            .bind(p.project.last_seq)
            .bind(p.project.created_at)
            .bind(p.project.updated_at)
            .execute(&mut *conn)
            .await?;

            // Apply monotonic watermarks BEFORE memberships and peers so stale
            // generations fail closed and cannot resurrect revoked identities.
            let mut incoming_mem_gens: BTreeMap<String, i64> = BTreeMap::new();
            if target_ver >= 7 {
                for row in &p.membership_watermarks {
                    let wm_subjects: Vec<String> = sqlx::query_scalar(
                        "SELECT subject_pubkey FROM membership_watermarks
                         WHERE project_id = ? AND LOWER(subject_pubkey) = LOWER(?)",
                    )
                    .bind(pid)
                    .bind(&row.subject_pubkey)
                    .fetch_all(&mut *conn)
                    .await?;
                    for live_subj in wm_subjects {
                        if live_subj != row.subject_pubkey {
                            return Err(restore_version_unsupported(format!(
                                "case-mismatched watermark subject_pubkey {} conflicts with live {}",
                                row.subject_pubkey, live_subj
                            )));
                        }
                    }
                    sqlx::query(
                        "INSERT INTO membership_watermarks (
                            project_id, subject_pubkey, max_observed_at_ms, max_generation,
                            updated_at_ms
                         ) VALUES (?, ?, ?, ?, ?)
                         ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
                            max_observed_at_ms = MAX(membership_watermarks.max_observed_at_ms, excluded.max_observed_at_ms),
                            max_generation = MAX(membership_watermarks.max_generation, excluded.max_generation),
                            updated_at_ms = MAX(membership_watermarks.updated_at_ms, excluded.updated_at_ms)
                         WHERE membership_watermarks.project_id = excluded.project_id",
                    )
                    .bind(&row.project_id)
                    .bind(&row.subject_pubkey)
                    .bind(row.max_observed_at_ms)
                    .bind(row.max_generation)
                    .bind(row.updated_at_ms)
                    .execute(&mut *conn)
                    .await?;
                }

                for row in &p.project_memberships {
                    let wm_max_gen: Option<i64> = sqlx::query_scalar(
                        "SELECT MAX(max_generation) FROM membership_watermarks
                         WHERE project_id = ? AND LOWER(subject_pubkey) = LOWER(?)",
                    )
                    .bind(pid)
                    .bind(&row.subject_pubkey)
                    .fetch_one(&mut *conn)
                    .await?;
                    if let Some(max_gen) = wm_max_gen {
                        if row.generation < max_gen {
                            return Err(restore_version_unsupported(format!(
                                "stale membership generation {} below watermark {} for {}",
                                row.generation, max_gen, row.subject_pubkey
                            )));
                        }
                    }

                    let existing_mems = sqlx::query(
                        "SELECT subject_pubkey, subject_fp, authority_pubkey, generation, op, role,
                                issued_at_ms, expires_at_ms, record_json, signature_hex
                         FROM project_memberships
                         WHERE project_id = ? AND LOWER(subject_pubkey) = LOWER(?)",
                    )
                    .bind(pid)
                    .bind(&row.subject_pubkey)
                    .fetch_all(&mut *conn)
                    .await?;
                    for live in existing_mems {
                        let live_subj: String = live.try_get("subject_pubkey")?;
                        if live_subj != row.subject_pubkey {
                            return Err(restore_version_unsupported(format!(
                                "case-mismatched membership subject_pubkey {} conflicts with live {live_subj}",
                                row.subject_pubkey
                            )));
                        }
                        let live_gen: i64 = live.try_get("generation")?;
                        let live_op: String = live.try_get("op")?;
                        if row.generation < live_gen {
                            return Err(restore_version_unsupported(format!(
                                "stale membership generation {} below live generation {} for {}",
                                row.generation, live_gen, row.subject_pubkey
                            )));
                        }
                        if row.generation == live_gen {
                            if live_op == "revoke" && row.op != "revoke" {
                                return Err(restore_version_unsupported(format!(
                                    "cannot overwrite live revoke at generation {} for {}",
                                    live_gen, row.subject_pubkey
                                )));
                            }
                            let live_fp: String = live.try_get("subject_fp")?;
                            let live_auth: String = live.try_get("authority_pubkey")?;
                            let live_role: String = live.try_get("role")?;
                            let live_issued: i64 = live.try_get("issued_at_ms")?;
                            let live_expires: Option<i64> = live.try_get("expires_at_ms")?;
                            let live_record: String = live.try_get("record_json")?;
                            let live_sig: String = live.try_get("signature_hex")?;
                            let identical = live_fp == row.subject_fp
                                && live_auth == row.authority_pubkey
                                && live_op == row.op
                                && live_role == row.role
                                && live_issued == row.issued_at_ms
                                && live_expires == row.expires_at_ms
                                && live_record == row.record_json
                                && live_sig == row.signature_hex;
                            if !identical {
                                return Err(restore_version_unsupported(format!(
                                    "conflicting membership record at generation {} for {}",
                                    live_gen, row.subject_pubkey
                                )));
                            }
                        }
                    }

                    sqlx::query(
                        "INSERT INTO project_memberships (
                            project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
                            op, role, issued_at_ms, expires_at_ms, record_json, signature_hex,
                            recorded_at_ms
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
                            subject_fp = excluded.subject_fp,
                            authority_pubkey = excluded.authority_pubkey,
                            generation = excluded.generation,
                            op = excluded.op,
                            role = excluded.role,
                            issued_at_ms = excluded.issued_at_ms,
                            expires_at_ms = excluded.expires_at_ms,
                            record_json = excluded.record_json,
                            signature_hex = excluded.signature_hex,
                            recorded_at_ms = MAX(project_memberships.recorded_at_ms, excluded.recorded_at_ms)
                         WHERE project_memberships.project_id = excluded.project_id",
                    )
                    .bind(&row.project_id)
                    .bind(&row.subject_pubkey)
                    .bind(&row.subject_fp)
                    .bind(&row.authority_pubkey)
                    .bind(row.generation)
                    .bind(&row.op)
                    .bind(&row.role)
                    .bind(row.issued_at_ms)
                    .bind(row.expires_at_ms)
                    .bind(&row.record_json)
                    .bind(&row.signature_hex)
                    .bind(row.recorded_at_ms)
                    .execute(&mut *conn)
                    .await?;

                    incoming_mem_gens.insert(row.subject_pubkey.to_ascii_lowercase(), row.generation);
                }
            }

            for row in &p.peers {
                let existing_peers = sqlx::query(
                    "SELECT fingerprint, pubkey, trust_state FROM peers
                     WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?)",
                )
                .bind(pid)
                .bind(&row.fingerprint)
                .fetch_all(&mut *conn)
                .await?;
                let had_existing_peer = !existing_peers.is_empty();
                for live in existing_peers {
                    let live_fp: String = live.try_get("fingerprint")?;
                    let live_pubkey: Vec<u8> = live.try_get("pubkey")?;
                    let live_trust: String = live.try_get("trust_state")?;
                    if live_pubkey != row.pubkey {
                        return Err(restore_path_conflict(format!(
                            "peer pubkey mismatch for ({pid}, {})",
                            row.fingerprint
                        )));
                    }
                    if live_trust == "revoked" && row.trust_state != "revoked" {
                        return Err(restore_version_unsupported(format!(
                            "cannot downgrade revoked peer ({pid}, {}) to {}",
                            row.fingerprint, row.trust_state
                        )));
                    }
                    if live_fp != row.fingerprint {
                        return Err(restore_path_conflict(format!(
                            "peer fingerprint case mismatch for ({pid}, {}) vs live {live_fp}",
                            row.fingerprint
                        )));
                    }
                }
                if target_ver >= 7 && row.trust_state != "revoked" {
                    let pubkey_hex_lower = encode_hex_lower(&row.pubkey);
                    let mem_rows = sqlx::query(
                        "SELECT subject_pubkey, generation, op FROM project_memberships
                         WHERE project_id = ?
                           AND (LOWER(subject_fp) = LOWER(?) OR LOWER(subject_pubkey) = ?)",
                    )
                    .bind(pid)
                    .bind(&row.fingerprint)
                    .bind(&pubkey_hex_lower)
                    .fetch_all(&mut *conn)
                    .await?;
                    for mem in mem_rows {
                        let subj_pubkey: String = mem.try_get("subject_pubkey")?;
                        let mem_gen: i64 = mem.try_get("generation")?;
                        let mem_op: String = mem.try_get("op")?;
                        if mem_op != "grant" {
                            return Err(restore_version_unsupported(format!(
                                "cannot resurrect peer ({pid}, {}) with live membership op {mem_op}",
                                row.fingerprint
                            )));
                        }
                        let subj_lower = subj_pubkey.to_ascii_lowercase();
                        let allowed = incoming_mem_gens
                            .get(&subj_lower)
                            .is_some_and(|&g| g >= mem_gen);
                        if !allowed {
                            return Err(restore_version_unsupported(format!(
                                "cannot restore peer ({pid}, {}) without membership generation >= {mem_gen}",
                                row.fingerprint
                            )));
                        }
                    }
                    if !had_existing_peer {
                        let wm_max_gen: Option<i64> = sqlx::query_scalar(
                            "SELECT MAX(max_generation) FROM membership_watermarks
                             WHERE project_id = ? AND LOWER(subject_pubkey) = ?",
                        )
                        .bind(pid)
                        .bind(&pubkey_hex_lower)
                        .fetch_one(&mut *conn)
                        .await?;
                        if let Some(max_gen) = wm_max_gen.filter(|&g| g > 0) {
                            let allowed = incoming_mem_gens
                                .get(&pubkey_hex_lower)
                                .is_some_and(|&g| g >= max_gen);
                            if !allowed {
                                return Err(restore_version_unsupported(format!(
                                    "cannot resurrect peer ({pid}, {}) below watermark generation {max_gen}",
                                    row.fingerprint
                                )));
                            }
                        }
                    }
                }

                sqlx::query(
                    "INSERT INTO peers (
                        project_id, fingerprint, display_name, github_username, os_arch, role,
                        pubkey, paired_at, last_seen_at, trust_state
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(project_id, fingerprint) DO UPDATE SET
                        display_name = excluded.display_name,
                        github_username = excluded.github_username,
                        os_arch = excluded.os_arch,
                        role = excluded.role,
                        pubkey = excluded.pubkey,
                        paired_at = excluded.paired_at,
                        last_seen_at = CASE
                            WHEN peers.last_seen_at IS NULL THEN excluded.last_seen_at
                            WHEN excluded.last_seen_at IS NULL THEN peers.last_seen_at
                            ELSE MAX(peers.last_seen_at, excluded.last_seen_at)
                        END,
                        trust_state = excluded.trust_state
                     WHERE peers.project_id = excluded.project_id",
                )
                .bind(&row.project_id)
                .bind(&row.fingerprint)
                .bind(&row.display_name)
                .bind(&row.github_username)
                .bind(&row.os_arch)
                .bind(&row.role)
                .bind(&row.pubkey)
                .bind(row.paired_at)
                .bind(row.last_seen_at)
                .bind(&row.trust_state)
                .execute(&mut *conn)
                .await?;
            }

            for row in &p.channels {
                ensure_row_project_matches(
                    &mut conn,
                    "SELECT project_id FROM channels WHERE channel_id = ?",
                    &row.channel_id,
                    pid,
                    "channels",
                    &row.channel_id,
                )
                .await?;
                sqlx::query(
                    "INSERT INTO channels (channel_id, project_id, name, created_at)
                     VALUES (?, ?, ?, ?)
                     ON CONFLICT(channel_id) DO UPDATE SET
                        name = excluded.name
                     WHERE channels.project_id = excluded.project_id",
                )
                .bind(&row.channel_id)
                .bind(&row.project_id)
                .bind(&row.name)
                .bind(row.created_at)
                .execute(&mut *conn)
                .await?;
            }

            for row in &p.messages {
                ensure_row_project_matches(
                    &mut conn,
                    "SELECT project_id FROM messages WHERE msg_id = ?",
                    &row.msg_id,
                    pid,
                    "messages",
                    &row.msg_id,
                )
                .await?;
                ensure_row_project_matches(
                    &mut conn,
                    "SELECT project_id FROM channels WHERE channel_id = ?",
                    &row.channel_id,
                    pid,
                    "channels",
                    &row.channel_id,
                )
                .await?;
                sqlx::query(
                    "INSERT INTO messages (
                        msg_id, project_id, channel_id, seq, author_fp, kind, body_json,
                        ref_seq, created_at, received_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(msg_id) DO NOTHING",
                )
                .bind(&row.msg_id)
                .bind(&row.project_id)
                .bind(&row.channel_id)
                .bind(row.seq)
                .bind(&row.author_fp)
                .bind(&row.kind)
                .bind(&row.body_json)
                .bind(row.ref_seq)
                .bind(row.created_at)
                .bind(row.received_at)
                .execute(&mut *conn)
                .await?;
            }

            for row in &p.tasks {
                ensure_row_project_matches(
                    &mut conn,
                    "SELECT project_id FROM tasks WHERE task_id = ?",
                    &row.task_id,
                    pid,
                    "tasks",
                    &row.task_id,
                )
                .await?;
                sqlx::query(
                    "INSERT INTO tasks (
                        task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                        verifier_fp, created_at, updated_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(task_id) DO UPDATE SET
                        title = excluded.title,
                        contract_json = excluded.contract_json,
                        state = excluded.state,
                        assignee_fp = excluded.assignee_fp,
                        verifier_fp = excluded.verifier_fp,
                        updated_at = excluded.updated_at
                     WHERE tasks.project_id = excluded.project_id",
                )
                .bind(&row.task_id)
                .bind(&row.project_id)
                .bind(&row.title)
                .bind(&row.contract_json)
                .bind(&row.state)
                .bind(&row.author_fp)
                .bind(&row.assignee_fp)
                .bind(&row.verifier_fp)
                .bind(row.created_at)
                .bind(row.updated_at)
                .execute(&mut *conn)
                .await?;
            }

            for row in &p.boost_sessions {
                ensure_row_project_matches(
                    &mut conn,
                    "SELECT project_id FROM boost_sessions WHERE boost_id = ?",
                    &row.boost_id,
                    pid,
                    "boost_sessions",
                    &row.boost_id,
                )
                .await?;
                sqlx::query(
                    "INSERT INTO boost_sessions (
                        boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                        turn_budget, rounds_used, state, conclusion, created_at, updated_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(boost_id) DO UPDATE SET
                        rounds_used = excluded.rounds_used,
                        state = excluded.state,
                        conclusion = excluded.conclusion,
                        updated_at = excluded.updated_at
                     WHERE boost_sessions.project_id = excluded.project_id",
                )
                .bind(&row.boost_id)
                .bind(&row.project_id)
                .bind(&row.requester_fp)
                .bind(&row.responder_fp)
                .bind(&row.question)
                .bind(row.max_rounds)
                .bind(row.turn_budget)
                .bind(row.rounds_used)
                .bind(&row.state)
                .bind(&row.conclusion)
                .bind(row.created_at)
                .bind(row.updated_at)
                .execute(&mut *conn)
                .await?;
            }

            for row in &p.file_leases {
                sqlx::query(
                    "INSERT INTO file_leases (
                        project_id, rel_path, holder_fp, acquired_at, expires_at, reason
                     ) VALUES (?, ?, ?, ?, ?, ?)
                     ON CONFLICT(project_id, rel_path) DO UPDATE SET
                        holder_fp = excluded.holder_fp,
                        acquired_at = excluded.acquired_at,
                        expires_at = excluded.expires_at,
                        reason = excluded.reason
                     WHERE file_leases.project_id = excluded.project_id",
                )
                .bind(&row.project_id)
                .bind(&row.rel_path)
                .bind(&row.holder_fp)
                .bind(row.acquired_at)
                .bind(row.expires_at)
                .bind(&row.reason)
                .execute(&mut *conn)
                .await?;
            }

            for row in &p.telemetry_events {
                ensure_row_project_matches(
                    &mut conn,
                    "SELECT project_id FROM telemetry_events WHERE event_id = ?",
                    &row.event_id,
                    pid,
                    "telemetry_events",
                    &row.event_id,
                )
                .await?;
                sqlx::query(
                    "INSERT INTO telemetry_events (
                        event_id, project_id, kind, severity, peer_fp, detail_json, created_at
                     ) VALUES (?, ?, ?, ?, ?, ?, ?)
                     ON CONFLICT(event_id) DO NOTHING",
                )
                .bind(&row.event_id)
                .bind(&row.project_id)
                .bind(&row.kind)
                .bind(&row.severity)
                .bind(&row.peer_fp)
                .bind(&row.detail_json)
                .bind(row.created_at)
                .execute(&mut *conn)
                .await?;
            }

            if target_ver >= 3 {
                for row in &p.thread_projections {
                    let existing_pid: Option<String> = sqlx::query_scalar(
                        "SELECT project_id FROM thread_projections
                         WHERE owner_fp = ? AND thread_id = ?",
                    )
                    .bind(&row.owner_fp)
                    .bind(&row.thread_id)
                    .fetch_optional(&mut *conn)
                    .await?;
                    if let Some(existing_pid) = existing_pid {
                        if existing_pid != pid {
                            return Err(restore_path_conflict(format!(
                                "thread_projections ({}, {}) belongs to project {existing_pid}, not {pid}",
                                row.owner_fp, row.thread_id
                            )));
                        }
                    }
                    sqlx::query(
                        "INSERT INTO thread_projections (
                            owner_fp, thread_id, project_id, worktree_id, title, state,
                            active_turn_id, last_event_seq, created_at, updated_at
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(owner_fp, thread_id) DO UPDATE SET
                            worktree_id = excluded.worktree_id,
                            title = excluded.title,
                            state = excluded.state,
                            active_turn_id = excluded.active_turn_id,
                            last_event_seq = excluded.last_event_seq,
                            updated_at = excluded.updated_at
                         WHERE thread_projections.project_id = excluded.project_id",
                    )
                    .bind(&row.owner_fp)
                    .bind(&row.thread_id)
                    .bind(&row.project_id)
                    .bind(&row.worktree_id)
                    .bind(&row.title)
                    .bind(&row.state)
                    .bind(&row.active_turn_id)
                    .bind(row.last_event_seq)
                    .bind(row.created_at)
                    .bind(row.updated_at)
                    .execute(&mut *conn)
                    .await?;
                }

                for row in &p.turn_projections {
                    ensure_thread_parent_matches_project(
                        &mut conn,
                        &row.owner_fp,
                        &row.thread_id,
                        pid,
                        "turn_projections",
                    )
                    .await?;
                    sqlx::query(
                        "INSERT INTO turn_projections (
                            owner_fp, thread_id, turn_id, provider_session_id, ordinal, state,
                            baseline_checkpoint, final_checkpoint, started_at, ended_at, last_event_seq
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(owner_fp, thread_id, turn_id) DO UPDATE SET
                            state = excluded.state,
                            baseline_checkpoint = excluded.baseline_checkpoint,
                            final_checkpoint = excluded.final_checkpoint,
                            ended_at = excluded.ended_at,
                            last_event_seq = excluded.last_event_seq",
                    )
                    .bind(&row.owner_fp)
                    .bind(&row.thread_id)
                    .bind(&row.turn_id)
                    .bind(&row.provider_session_id)
                    .bind(row.ordinal)
                    .bind(&row.state)
                    .bind(&row.baseline_checkpoint)
                    .bind(&row.final_checkpoint)
                    .bind(row.started_at)
                    .bind(row.ended_at)
                    .bind(row.last_event_seq)
                    .execute(&mut *conn)
                    .await?;
                }

                for row in &p.turn_item_projections {
                    ensure_thread_parent_matches_project(
                        &mut conn,
                        &row.owner_fp,
                        &row.thread_id,
                        pid,
                        "turn_item_projections",
                    )
                    .await?;
                    sqlx::query(
                        "INSERT INTO turn_item_projections (
                            owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary,
                            native_ref, payload_json, last_event_seq, created_at
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(owner_fp, thread_id, turn_id, item_id) DO NOTHING",
                    )
                    .bind(&row.owner_fp)
                    .bind(&row.thread_id)
                    .bind(&row.turn_id)
                    .bind(&row.item_id)
                    .bind(&row.item_kind)
                    .bind(&row.redacted_summary)
                    .bind(&row.native_ref)
                    .bind(&row.payload_json)
                    .bind(row.last_event_seq)
                    .bind(row.created_at)
                    .execute(&mut *conn)
                    .await?;
                }
            }

            if target_ver >= 4 {
                for row in &p.checkpoint_projections {
                    ensure_thread_parent_matches_project(
                        &mut conn,
                        &row.owner_fp,
                        &row.thread_id,
                        pid,
                        "checkpoint_projections",
                    )
                    .await?;
                    sqlx::query(
                        "INSERT INTO checkpoint_projections (
                            owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id,
                            final_turn_id, state, captured_at, last_event_seq
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(owner_fp, thread_id, turn_id, checkpoint_id) DO UPDATE SET
                            baseline_turn_id = excluded.baseline_turn_id,
                            final_turn_id = excluded.final_turn_id,
                            state = excluded.state,
                            last_event_seq = excluded.last_event_seq",
                    )
                    .bind(&row.owner_fp)
                    .bind(&row.thread_id)
                    .bind(&row.turn_id)
                    .bind(&row.checkpoint_id)
                    .bind(&row.baseline_turn_id)
                    .bind(&row.final_turn_id)
                    .bind(&row.state)
                    .bind(row.captured_at)
                    .bind(row.last_event_seq)
                    .execute(&mut *conn)
                    .await?;
                }

                for row in &p.worktree_projections {
                    sqlx::query(
                        "INSERT INTO worktree_projections (
                            owner_fp, project_id, worktree_id, branch, head_checkpoint, state,
                            last_event_seq, created_at, updated_at
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(owner_fp, project_id, worktree_id) DO UPDATE SET
                            branch = excluded.branch,
                            head_checkpoint = excluded.head_checkpoint,
                            state = excluded.state,
                            last_event_seq = excluded.last_event_seq,
                            updated_at = excluded.updated_at
                         WHERE worktree_projections.project_id = excluded.project_id",
                    )
                    .bind(&row.owner_fp)
                    .bind(&row.project_id)
                    .bind(&row.worktree_id)
                    .bind(&row.branch)
                    .bind(&row.head_checkpoint)
                    .bind(&row.state)
                    .bind(row.last_event_seq)
                    .bind(row.created_at)
                    .bind(row.updated_at)
                    .execute(&mut *conn)
                    .await?;
                }
            }

            if !p.channel_seqs.is_empty() {
                let other_projects: Vec<String> =
                    sqlx::query_scalar("SELECT project_id FROM projects WHERE project_id != ?")
                        .bind(pid)
                        .fetch_all(&mut *conn)
                        .await?;
                let dot_prefix = format!("{pid}.");
                let sibling_seq_prefixes: Vec<String> = other_projects
                    .into_iter()
                    .filter(|op| op.starts_with(&dot_prefix))
                    .map(|op| format!("seq.{op}."))
                    .collect();
                let other_channel_rows: Vec<(String, String)> = sqlx::query_as(
                    "SELECT project_id, channel_id FROM channels WHERE project_id != ?",
                )
                .bind(pid)
                .fetch_all(&mut *conn)
                .await?;
                let other_seq_keys: BTreeSet<String> = other_channel_rows
                    .into_iter()
                    .map(|(op, och)| format!("seq.{op}.{och}"))
                    .collect();
                for seq in &p.channel_seqs {
                    if other_seq_keys.contains(&seq.key)
                        || sibling_seq_prefixes
                            .iter()
                            .any(|pref| seq.key.starts_with(pref))
                    {
                        return Err(restore_path_conflict(format!(
                            "channel sequence key {} collides with another project",
                            seq.key
                        )));
                    }
                }
            }

            for seq in &p.channel_seqs {
                let incoming = parse_channel_seq(&seq.key, &seq.value)?;
                let existing_raw: Option<String> =
                    sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                        .bind(&seq.key)
                        .fetch_optional(&mut *conn)
                        .await?;
                let merged = match existing_raw {
                    Some(raw) => parse_channel_seq(&seq.key, &raw)?.max(incoming),
                    None => incoming,
                };
                sqlx::query(
                    "INSERT INTO local_device (k, v) VALUES (?, ?)
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                )
                .bind(&seq.key)
                .bind(merged.to_string())
                .execute(&mut *conn)
                .await?;
            }

            Ok(ProjectRestoreReport {
                project_id: p.project_id.clone(),
                peers_restored: p.peers.len(),
                channels_restored: p.channels.len(),
                messages_restored: p.messages.len(),
                tasks_restored: p.tasks.len(),
                checkpoints_restored: p.checkpoint_projections.len(),
                memberships_restored: p.project_memberships.len(),
            })
        }
        .await;

        match outcome {
            Ok(report) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(report)
            }
            Err(err) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }
}

async fn inspect_additive_schema_in_tx(
    conn: &mut sqlx::SqliteConnection,
) -> Result<u32, StoreError> {
    let exists: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master \
         WHERE type = 'table' AND name = 'schema_migrations'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if exists == 0 {
        return Ok(1);
    }

    let rows =
        sqlx::query("SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC")
            .fetch_all(&mut *conn)
            .await?;

    let mut highest = 1u32;
    for row in rows {
        let version_i: i64 = row.try_get("version")?;
        let name: String = row.try_get("name")?;
        let checksum: String = row.try_get("checksum")?;
        let version = u32::try_from(version_i).map_err(|_| StoreError::MigrationFailed {
            version: 0,
            message: format!("invalid negative schema_migrations version {version_i}"),
        })?;
        if version > schema::CURRENT_ADDITIVE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: version,
                max_supported: schema::CURRENT_ADDITIVE_SCHEMA_VERSION,
            });
        }
        if version < 2 {
            return Err(StoreError::MigrationFailed {
                version,
                message: format!("unexpected v1 or invalid ledger version {version}"),
            });
        }
        let Some(spec) = schema::ADDITIVE_MIGRATIONS
            .iter()
            .find(|s| s.version == version)
        else {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: version,
                max_supported: schema::CURRENT_ADDITIVE_SCHEMA_VERSION,
            });
        };
        let expected = schema::migration_checksum(spec.sql);
        if name != spec.name || checksum != expected {
            return Err(StoreError::MigrationChecksumMismatch {
                version,
                expected,
                found: checksum,
            });
        }
        highest = highest.max(version);
    }
    Ok(highest)
}

fn restore_path_conflict(detail: String) -> StoreError {
    StoreError::Protocol(peerpact_proto::ProtoError::new(
        ErrorCode::PathConflict,
        detail,
    ))
}

fn restore_version_unsupported(detail: String) -> StoreError {
    StoreError::Protocol(peerpact_proto::ProtoError::new(
        ErrorCode::VersionUnsupported,
        detail,
    ))
}

fn is_scoped_channel_seq_key(pid: &str, key: &str, own_channel_ids: &BTreeSet<&str>) -> bool {
    let Some(suffix) = key
        .strip_prefix("seq.")
        .and_then(|rest| rest.strip_prefix(pid))
        .and_then(|rest| rest.strip_prefix('.'))
    else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    if let Some(slug) = suffix
        .strip_prefix(pid)
        .and_then(|rest| rest.strip_prefix(':'))
    {
        return !slug.is_empty() && !slug.contains('.') && !slug.contains(':');
    }
    if !suffix.contains('.') && !suffix.contains(':') {
        return true;
    }
    !suffix.contains(':') && own_channel_ids.contains(suffix)
}

fn parse_channel_seq(key: &str, raw: &str) -> Result<i64, StoreError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StoreError::Corrupt(format!(
            "invalid sequence counter {key}: {raw}"
        )));
    }
    raw.parse::<i64>()
        .map_err(|_| StoreError::Corrupt(format!("invalid sequence counter {key}: {raw}")))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(lo));
        }
    }
    out
}

async fn ensure_row_project_matches(
    conn: &mut sqlx::SqliteConnection,
    sql: &str,
    row_key: &str,
    expected_pid: &str,
    table: &str,
    id: &str,
) -> Result<(), StoreError> {
    let existing_pid: Option<String> = sqlx::query_scalar(sql)
        .bind(row_key)
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(existing_pid) = existing_pid {
        if existing_pid != expected_pid {
            return Err(restore_path_conflict(format!(
                "{table} {id} belongs to project {existing_pid}, not {expected_pid}"
            )));
        }
    }
    Ok(())
}

async fn ensure_thread_parent_matches_project(
    conn: &mut sqlx::SqliteConnection,
    owner_fp: &str,
    thread_id: &str,
    expected_pid: &str,
    child_table: &str,
) -> Result<(), StoreError> {
    let owner_pid: Option<String> = sqlx::query_scalar(
        "SELECT project_id FROM thread_projections WHERE owner_fp = ? AND thread_id = ?",
    )
    .bind(owner_fp)
    .bind(thread_id)
    .fetch_optional(&mut *conn)
    .await?;
    if owner_pid.as_deref() != Some(expected_pid) {
        return Err(restore_path_conflict(format!(
            "{child_table} parent thread ({owner_fp}, {thread_id}) missing or owned by another project"
        )));
    }
    Ok(())
}

async fn retry_on_busy<T, F, Fut>(mut op: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, StoreError>>,
{
    const BACKOFF_MS: [u64; INIT_MAX_RETRIES] = [20, 40, 80, 120, 160];
    let mut attempt = 0usize;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if err.is_busy() && attempt < INIT_MAX_RETRIES => {
                let base_ms = BACKOFF_MS.get(attempt).copied().unwrap_or(160);
                let jitter_ms = u64::from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |delta| delta.subsec_millis() % 17),
                );
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(base_ms + jitter_ms)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(delta) => i64::try_from(delta.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}
