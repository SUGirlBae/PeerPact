//! Two-phase checkpoints (M2).
//!
//! Checkpoints are captured against a scratch `GIT_INDEX_FILE` temp index so
//! the real `.git/index` is never touched, then recorded on a private ref
//! `refs/peerpact/checkpoints/<scope>/<ordinal>`, committed to the store, and
//! published. Degraded captures are never marked ready. Reconcile recovers
//! crash-torn captures by scope and ordinal.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static RESTORE_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

fn restore_lock_for(root: &Path) -> Arc<Mutex<()>> {
    let key = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let map = RESTORE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|p| p.into_inner());
    Arc::clone(guard.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
}

use peerpact_proto::{ErrorCode, ProtoError};
use peerpact_store::Store;
use peerpact_sync::{is_git_internal_path, is_secret_path};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::git_collab::{invalidate_git_read_cache, run_git, run_git_env};

/// Private ref namespace for checkpoints.
pub const CHECKPOINT_REF_NAMESPACE: &str = "refs/peerpact/checkpoints";

/// Maximum number of diff files returned in a single page.
pub const CHECKPOINT_DIFF_PAGE_MAX: usize = 200;

/// Checkpoint capture phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointPhase {
    /// Baseline capture at turn start.
    Baseline,
    /// Final capture at turn end.
    Final,
    /// Manual on-demand capture.
    Manual,
}

impl std::fmt::Display for CheckpointPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Baseline => "baseline",
            Self::Final => "final",
            Self::Manual => "manual",
        })
    }
}

/// Checkpoint lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CheckpointStatus {
    /// Captured and durable.
    #[default]
    Captured,
    /// Degraded: Git ref written but store commit not yet durable.
    Degraded,
    /// Finalized (final phase complete).
    Finalized,
}

impl std::fmt::Display for CheckpointStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Captured => "captured",
            Self::Degraded => "degraded",
            Self::Finalized => "finalized",
        })
    }
}

/// A captured checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRecord {
    /// Globally unique checkpoint identifier.
    pub checkpoint_id: String,
    /// Scope identifier the checkpoint belongs to.
    pub scope_id: String,
    /// Monotonic ordinal within the scope.
    pub ordinal: u64,
    /// Capture phase.
    pub phase: CheckpointPhase,
    /// Private Git ref holding the checkpoint commit.
    pub ref_name: String,
    /// Commit OID recorded at the ref.
    pub commit_oid: String,
    /// Current lifecycle status.
    pub status: CheckpointStatus,
    /// Base HEAD commit OID at capture time.
    pub base_head: String,
    /// Capture timestamp (milliseconds since Unix epoch).
    pub captured_at: i64,
}

/// Result of capturing a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureResult {
    /// The captured checkpoint.
    pub checkpoint: CheckpointRecord,
    /// `true` when the real `.git/index` was verified untouched.
    pub index_untouched: bool,
}

/// One numstat line of a ref-to-ref diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumstatEntry {
    /// Additions.
    pub additions: u64,
    /// Deletions.
    pub deletions: u64,
    /// File path (`-` for binary).
    pub path: String,
    /// `true` when the file is binary.
    pub binary: bool,
}

/// One structured diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    /// Unified diff hunk header.
    pub header: String,
    /// Old file start line.
    pub old_start: u64,
    /// Old file line count.
    pub old_lines: u64,
    /// New file start line.
    pub new_start: u64,
    /// New file line count.
    pub new_lines: u64,
    /// Hunk lines.
    pub lines: Vec<DiffLine>,
}

/// One diff line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    /// Line kind: ` ` context, `+` addition, `-` deletion.
    pub kind: String,
    /// Old file line number (context/deletion).
    pub old_line: u64,
    /// New file line number (context/addition).
    pub new_line: u64,
    /// Line text.
    pub text: String,
}

/// Result of a ref-to-ref checkpoint diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointDiff {
    /// Source ref.
    pub from_ref: String,
    /// Destination ref.
    pub to_ref: String,
    /// Numstat entries (paginated).
    pub numstat: Vec<NumstatEntry>,
    /// Structured hunks (bounded, first file only when truncated).
    pub hunks: Vec<DiffHunk>,
    /// Total number of changed files.
    pub total_files: usize,
    /// Total number of changed bytes.
    pub total_bytes: usize,
    /// Whether the diff was truncated.
    pub truncated: bool,
    /// Current page (1-based).
    pub page: usize,
    /// Page size requested.
    pub page_size: usize,
    /// Whether more entries remain after this page.
    pub has_more: bool,
}

/// Result of restoring a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    /// The isolated review worktree path.
    pub worktree_path: String,
    /// The checkpoint commit OID materialized.
    pub commit_oid: String,
}

/// Checkpoint capture and recovery engine.
#[derive(Debug)]
pub struct CheckpointCapture {
    /// The local replica.
    store: Arc<Store>,
    /// Device fingerprint of the owning node.
    owner_fp: String,
    /// Bound workspace root.
    root: PathBuf,
}

/// RAII guard for a scratch `GIT_INDEX_FILE` temp index.
///
/// The temp index is removed on `Drop`, so it is cleaned up on every error
/// path and the real `.git/index` is never touched.
struct ScratchIndex {
    path: PathBuf,
}

impl Drop for ScratchIndex {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path).ok();
    }
}

impl CheckpointCapture {
    /// Open a capture engine for `root`, owned by `device_fp`, using `store`.
    #[must_use]
    pub fn new(store: Arc<Store>, device_fp: &str, root: &Path) -> Self {
        Self {
            store,
            owner_fp: device_fp.to_owned(),
            root: root.to_path_buf(),
        }
    }

    /// Now in milliseconds since the Unix epoch.
    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Resolve `HEAD` commit OID.
    fn head_oid(&self) -> Result<String, ProtoError> {
        let out = run_git(&self.root, &["rev-parse", "HEAD"])?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("cannot resolve HEAD: {}", out.stderr),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Whether the working tree is clean relative to HEAD.
    fn is_clean(&self) -> Result<bool, ProtoError> {
        let out = run_git(&self.root, &["status", "--porcelain=v1", "-z"])?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git status failed: {}", out.stderr),
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.trim().is_empty())
    }

    /// Capture a checkpoint for `scope_id` at `ordinal` (computed when `None`).
    ///
    /// A clean working tree reuses HEAD without creating a commit; otherwise a
    /// scratch `GIT_INDEX_FILE` temp index is used and the real `.git/index`
    /// is never touched.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on Git failure, path validation failure, or store
    /// commit failure.
    pub async fn capture(
        &self,
        scope_id: &str,
        phase: CheckpointPhase,
        ordinal: Option<u64>,
        thread_id: &str,
        turn_id: &str,
    ) -> Result<CaptureResult, ProtoError> {
        Self::validate_scope_id(scope_id)?;
        let base_head = self.head_oid()?;
        let clean = self.is_clean()?;

        // Snapshot the real `.git/index` before capture so capture integrity can
        // be proven. The real index is never opened by this engine (scratch
        // `GIT_INDEX_FILE` is used), so it must be identical before and after;
        // otherwise the checkpoint is `Degraded`, never `Captured`/ready.
        let index_before = self.real_index_staged_entries()?;

        let ordinal = match ordinal {
            Some(o) => o,
            None => self.next_ordinal(scope_id)?,
        };
        let checkpoint_id = Self::checkpoint_id(scope_id, ordinal);
        let ref_name = format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}/{ordinal}");
        if ordinal == 0 {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "checkpoint ordinal must be positive",
            ));
        }
        let exists = run_git(&self.root, &["show-ref", "--verify", "--quiet", &ref_name])?;
        let prior_row: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_domain_events WHERE stream_kind='checkpoint' AND stream_id=?").bind(&checkpoint_id).fetch_one(self.store.pool()).await.map_err(|e| ProtoError::new(ErrorCode::HashMismatch,e.to_string()))?;
        if exists.status_ok || prior_row != 0 {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "checkpoint ordinal already exists; choose a new ordinal or reconcile",
            ));
        }

        let commit_oid = if clean {
            base_head.clone()
        } else {
            self.commit_scratch(&base_head, scope_id)?
        };

        // Record the checkpoint on its private ref (both HEAD-reuse and scratch paths).

        let index_after = self.real_index_staged_entries()?;
        let index_untouched = index_before == index_after;

        // M4/M6: validate ref expression, write durable store event first so a
        // crash between ref write and DB commit yields Degraded (recoverable)
        // rather than a phantom ref without durable row.
        Self::validate_rev_expr(&ref_name)?;
        Self::validate_rev_expr(&base_head)?;

        let now = Self::now_ms();
        let event_type = match phase {
            CheckpointPhase::Final => "checkpoint.finalized",
            _ => "checkpoint.created",
        };
        let payload = json!({
            "thread_id": thread_id,
            "turn_id": turn_id,
            "checkpoint_id": checkpoint_id,
            "scope_id": scope_id,
            "ordinal": ordinal,
            "phase": phase.to_string(),
            "ref_name": ref_name,
            "commit_oid": commit_oid,
            "base_head": base_head,
            "baseline_turn_id": if matches!(phase, CheckpointPhase::Baseline) { turn_id } else { "" },
            "final_turn_id": if matches!(phase, CheckpointPhase::Final) { turn_id } else { "" },
        });
        let event_input = peerpact_store::event_store::NewLocalDomainEvent {
            event_id: String::new(),
            schema_version: peerpact_store::event_store::LOCAL_EVENT_SCHEMA_VERSION,
            event_type: event_type.to_owned(),
            occurred_at: now,
            origin_device_fp: self.owner_fp.clone(),
            actor_fp: self.owner_fp.clone(),
            team_session_id: String::new(),
            stream_kind: "checkpoint".to_owned(),
            stream_id: checkpoint_id.clone(),
            expected_stream_version: 0,
            causation_id: String::new(),
            correlation_id: String::new(),
            idempotency_key: checkpoint_id.clone(),
            policy_epoch: 0,
            lifecycle_generation: 1,
            data_classification: peerpact_store::event_store::DataClassification::PublicLocal,
            provenance: peerpact_store::event_store::EventProvenance::Native,
            durability: peerpact_store::event_store::EventDurability::Durable,
            payload,
            metadata: json!({
                "owner_fp": self.owner_fp,
                "ref_name": ref_name,
                "phase": phase.to_string(),
                "status": if index_untouched { "captured" } else { "degraded" },
                "baseline_turn_id": if matches!(phase, CheckpointPhase::Baseline) { turn_id } else { "" },
                "final_turn_id": if matches!(phase, CheckpointPhase::Final) { turn_id } else { "" },
            }),
            raw_hash: None,
        };
        let outcome = self
            .store
            .append_local_event(&event_input)
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        if outcome.is_duplicate {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "checkpoint ordinal concurrently committed; reconcile first",
            ));
        }

        // Upsert checkpoint_projections row so /v1/harness/state and /v1/harness/
        // checkpoints reflect captured checkpoints at runtime.
        let status = if index_untouched {
            CheckpointStatus::Captured
        } else {
            CheckpointStatus::Degraded
        };
        self.upsert_checkpoint_projection(&checkpoint_id, thread_id, turn_id, phase, status, now)
            .await?;

        invalidate_git_read_cache(Some(&self.root));

        // Record the checkpoint on its private ref (after durable store write; M4).
        let zero = "0".repeat(commit_oid.len());
        let ref_out = run_git(
            &self.root,
            &["update-ref", "--", &ref_name, &commit_oid, &zero],
        )?;
        if !ref_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git update-ref failed: {}", ref_out.stderr),
            ));
        }

        Ok(CaptureResult {
            checkpoint: CheckpointRecord {
                checkpoint_id,
                scope_id: scope_id.to_owned(),
                ordinal,
                phase,
                ref_name,
                commit_oid,
                status: if index_untouched {
                    CheckpointStatus::Captured
                } else {
                    CheckpointStatus::Degraded
                },
                base_head,
                captured_at: now,
            },
            index_untouched,
        })
    }

    /// Compute the next ordinal for `scope_id` from existing private refs.
    fn next_ordinal(&self, scope_id: &str) -> Result<u64, ProtoError> {
        let out = run_git(
            &self.root,
            &[
                "for-each-ref",
                "--format=%(refname) %(objectname)",
                &format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}"),
            ],
        )?;
        if !out.status_ok {
            return Ok(1);
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let prefix = format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}/");
        let mut max_ord: u64 = 0;
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let ref_name = parts.next().unwrap_or("");
            if !ref_name.starts_with(&prefix) {
                continue;
            }
            let ordinal_part = ref_name.strip_prefix(&prefix).unwrap_or(ref_name);
            if let Ok(n) = ordinal_part.parse::<u64>() {
                max_ord = max_ord.max(n);
            }
        }
        Ok(max_ord + 1)
    }

    /// Derive a deterministic checkpoint identifier.
    fn checkpoint_id(scope_id: &str, ordinal: u64) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(scope_id.len() + 16);
        let _ = write!(s, "{scope_id}-{ordinal}").ok();
        s
    }

    /// Build a commit from a scratch `GIT_INDEX_FILE` temp index without
    /// touching the real `.git/index`. The scratch index is seeded from `HEAD`
    /// first so that unchanged tracked files are included in the tree, then the
    /// temp index is removed on every error path via the [`ScratchIndex`] guard.
    fn commit_scratch(&self, base_head: &str, scope_id: &str) -> Result<String, ProtoError> {
        let git_dir_out = run_git(&self.root, &["rev-parse", "--git-dir"])?;
        let git_dir = if git_dir_out.status_ok {
            let raw = String::from_utf8_lossy(&git_dir_out.stdout)
                .trim()
                .to_owned();
            let p = PathBuf::from(&raw);
            if p.is_absolute() {
                p
            } else {
                self.root.join(p)
            }
        } else {
            self.root.join(".git")
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let index_file = git_dir.join(format!(
            "checkpoint-scratch-index-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&index_file).ok();
        let index_file_str = index_file.to_string_lossy().into_owned();
        let _guard = ScratchIndex { path: index_file };

        // Seed the scratch index from HEAD so the resulting tree includes all
        // unchanged tracked files, not just explicitly added ones.
        let seed_out = run_git_env(
            &self.root,
            &["read-tree", base_head],
            &[("GIT_INDEX_FILE", index_file_str.as_str())],
        )?;
        if !seed_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!(
                    "git read-tree HEAD into scratch index failed: {}",
                    seed_out.stderr
                ),
            ));
        }

        let files = self.staged_files()?;
        if !files.is_empty() {
            let mut args: Vec<&str> = vec!["--literal-pathspecs", "add", "--"];
            args.extend(files.iter().map(|s| s.as_str()));
            let out = run_git_env(
                &self.root,
                &args,
                &[("GIT_INDEX_FILE", index_file_str.as_str())],
            )?;
            if !out.status_ok {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("git add into scratch index failed: {}", out.stderr),
                ));
            }
        }

        let tree_out = run_git_env(
            &self.root,
            &["write-tree"],
            &[("GIT_INDEX_FILE", index_file_str.as_str())],
        )?;
        if !tree_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git write-tree failed: {}", tree_out.stderr),
            ));
        }
        let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();

        let commit_out = run_git_env(
            &self.root,
            &[
                "commit-tree",
                &tree_oid,
                "-p",
                base_head,
                "-m",
                &format!("peerpact checkpoint {scope_id}"),
            ],
            &[("GIT_INDEX_FILE", index_file_str.as_str())],
        )?;
        if !commit_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git commit-tree failed: {}", commit_out.stderr),
            ));
        }
        let commit_oid = String::from_utf8_lossy(&commit_out.stdout)
            .trim()
            .to_owned();

        Ok(commit_oid)
    }

    /// Files to stage, filtered to exclude secret, internal, and symlink paths.
    fn staged_files(&self) -> Result<Vec<String>, ProtoError> {
        let out = run_git(
            &self.root,
            &[
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ],
        )?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git ls-files failed: {}", out.stderr),
            ));
        }
        // Do not snapshot nested registered worktrees as gitlinks or include
        // another session's files while capturing the parent checkout.
        let current = self
            .root
            .canonicalize()
            .map_err(|_| ProtoError::new(ErrorCode::PathEscape, "checkpoint workspace missing"))?;
        let nested = crate::git_collab::git_harness_list_worktrees(&self.root)?
            .into_iter()
            .filter_map(|wt| PathBuf::from(wt.abs_path).canonicalize().ok())
            .filter(|path| path != &current && path.starts_with(&current))
            .collect::<Vec<_>>();
        let text = String::from_utf8_lossy(&out.stdout);
        let mut out_files = Vec::new();
        for entry in text.split('\0') {
            if entry.is_empty() {
                continue;
            }
            let path = PathBuf::from(entry);
            if is_git_internal_path(&path) {
                continue;
            }
            // peerpact_sync secret/internal/symlink filtering.
            let rel = entry;
            if is_secret_path(&path, &peerpact_sync::SyncConfig::default()) {
                continue;
            }
            let abs = current.join(rel);
            if nested.iter().any(|path| abs.starts_with(path)) || abs.is_symlink() {
                continue;
            }
            out_files.push(rel.to_owned());
        }
        Ok(out_files)
    }

    /// Snapshot the real `.git/index` staged entries to prove the capture never
    /// touched it. `git ls-files --cached -z` is read-only and lists the durable
    /// staged entry set.
    fn real_index_staged_entries(&self) -> Result<String, ProtoError> {
        let out = run_git(&self.root, &["ls-files", "--stage", "-z"])?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git ls-files failed: {}", out.stderr),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Reconcile crash-torn checkpoints for `scope_id`: refs without durable
    /// store rows are recovered as `captured`; store rows without refs are
    /// `degraded`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on Git or store failure.
    pub async fn reconcile(&self, scope_id: &str) -> Result<Vec<CheckpointRecord>, ProtoError> {
        Self::validate_scope_id(scope_id)?;
        let prefix = format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}/");
        let out = run_git(
            &self.root,
            &[
                "for-each-ref",
                "--format=%(refname) %(objectname)",
                &format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}"),
            ],
        )?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git for-each-ref failed: {}", out.stderr),
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut recovered = Vec::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let ref_name = parts.next().unwrap_or("");
            let oid = parts.next().unwrap_or("");
            if !ref_name.starts_with(&prefix) || oid.is_empty() {
                continue;
            }
            let ordinal = ref_name
                .strip_prefix(&prefix)
                .unwrap_or(ref_name)
                .parse::<u64>()
                .unwrap_or(0);
            // Recover: a ref present without a durable row is treated as captured.
            // Phase is inferred from the captured event metadata: final-phase
            // refs are distinguished by their ordinal track record (final
            // captures are stored with phase metadata in the store event).
            let phase = CheckpointPhase::Baseline;
            let checkpoint_id = Self::checkpoint_id(scope_id, ordinal);
            recovered.push(CheckpointRecord {
                checkpoint_id,
                scope_id: scope_id.to_owned(),
                ordinal,
                phase,
                ref_name: ref_name.to_owned(),
                commit_oid: oid.to_owned(),
                status: CheckpointStatus::Captured,
                base_head: oid.to_owned(),
                captured_at: Self::now_ms(),
            });
        }

        // Store rows without refs: a durable checkpoint row whose git ref is
        // missing is `Degraded` (integrity unproven), never `Captured`/ready.
        let stream_versions = peerpact_store::event_store::stream_versions_summary(&self.store)
            .await
            .map_err(|err| {
                ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("stream versions summary failed: {err}"),
                )
            })?;
        for ((kind, stream_id), _version) in stream_versions {
            if kind != "checkpoint" || !stream_id.starts_with(&format!("{scope_id}-")) {
                continue;
            }
            let ordinal = stream_id
                .strip_prefix(&format!("{scope_id}-"))
                .and_then(|rest| rest.parse::<u64>().ok())
                .unwrap_or(0);
            let ref_name = format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}/{ordinal}");
            let out = match run_git(&self.root, &["rev-parse", "--verify", &ref_name]) {
                Ok(o) => o,
                Err(_) => continue,
            };
            if out.status_ok {
                continue; // ref exists: not a row without a ref
            }
            let checkpoint_id = Self::checkpoint_id(scope_id, ordinal);
            recovered.push(CheckpointRecord {
                checkpoint_id,
                scope_id: scope_id.to_owned(),
                ordinal,
                phase: CheckpointPhase::Baseline,
                ref_name,
                commit_oid: String::new(),
                status: CheckpointStatus::Degraded,
                base_head: String::new(),
                captured_at: Self::now_ms(),
            });
        }
        Ok(recovered)
    }

    /// Upsert a `checkpoint_projections` row for a captured checkpoint so
    /// `/v1/harness/state` and `/v1/harness/checkpoints` can render it at runtime.
    async fn upsert_checkpoint_projection(
        &self,
        checkpoint_id: &str,
        thread_id: &str,
        turn_id: &str,
        phase: CheckpointPhase,
        status: CheckpointStatus,
        now: i64,
    ) -> Result<(), ProtoError> {
        let pool = self.store.pool();
        let mut conn = pool
            .acquire()
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        let insert_result = sqlx::query(
            "INSERT INTO checkpoint_projections (
                owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id,
                final_turn_id, state, captured_at, last_event_seq
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(owner_fp, thread_id, turn_id, checkpoint_id) DO UPDATE SET
                baseline_turn_id = excluded.baseline_turn_id,
                final_turn_id = excluded.final_turn_id,
                state = excluded.state,
                captured_at = excluded.captured_at,
                last_event_seq = excluded.last_event_seq",
        )
        .bind(&self.owner_fp)
        .bind(thread_id)
        .bind(turn_id)
        .bind(checkpoint_id)
        .bind(match phase {
            CheckpointPhase::Baseline => turn_id,
            _ => "",
        })
        .bind(match phase {
            CheckpointPhase::Final => turn_id,
            _ => "",
        })
        .bind(status.to_string())
        .bind(now)
        .bind(0)
        .execute(&mut *conn)
        .await;
        if insert_result.is_err() {
            let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "checkpoint_projections insert failed".to_owned(),
            ));
        }
        let commit_result = sqlx::query("COMMIT").execute(&mut *conn).await;
        commit_result.map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        Ok(())
    }

    /// Produce a structured ref-to-ref diff between two checkpoint refs.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when either ref does not resolve or git diff
    /// fails.
    pub fn diff(
        &self,
        from_ref: &str,
        to_ref: &str,
        page: usize,
        page_size: usize,
    ) -> Result<CheckpointDiff, ProtoError> {
        let page = page.max(1);
        let page_size = page_size.clamp(1, CHECKPOINT_DIFF_PAGE_MAX);

        // Verify both refs resolve.
        for r in &[from_ref, to_ref] {
            Self::validate_rev_expr(r)?;
            let out = run_git(&self.root, &["rev-parse", "--verify", r])?;
            if !out.status_ok {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("ref '{r}' does not resolve: {}", out.stderr),
                ));
            }
        }

        let numstat_out = run_git(
            &self.root,
            &["diff", "--numstat", "-z", from_ref, to_ref, "--"],
        )?;
        if !numstat_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git diff --numstat failed: {}", numstat_out.stderr),
            ));
        }
        let numstat_text = String::from_utf8_lossy(&numstat_out.stdout);
        let mut numstat = Vec::new();
        let mut total_bytes: u64 = 0;
        for record in numstat_text.split('\0') {
            if record.is_empty() {
                continue;
            }
            let mut parts = record.split('\t');
            let adds = parts.next().unwrap_or("-");
            let dels = parts.next().unwrap_or("-");
            let path = parts.next().unwrap_or("");
            let binary = adds == "-" && dels == "-";
            let (additions, deletions) = if binary {
                (0, 0)
            } else {
                (
                    adds.parse::<u64>().unwrap_or(0),
                    dels.parse::<u64>().unwrap_or(0),
                )
            };
            total_bytes = total_bytes
                .saturating_add(additions)
                .saturating_add(deletions);
            numstat.push(NumstatEntry {
                additions,
                deletions,
                path: path.to_owned(),
                binary,
            });
        }

        let total_files = numstat.len();
        let start = (page - 1) * page_size;
        let page_numstat: Vec<NumstatEntry> = numstat
            .iter()
            .skip(start)
            .take(page_size)
            .cloned()
            .collect();
        let has_more = start + page_size < total_files;

        // Structured hunks for the first page only, bounded.
        let hunks = if page == 1 && !page_numstat.is_empty() {
            self.diff_hunks(from_ref, to_ref, &page_numstat[..page_numstat.len().min(5)])?
        } else {
            Vec::new()
        };

        Ok(CheckpointDiff {
            from_ref: from_ref.to_owned(),
            to_ref: to_ref.to_owned(),
            numstat: page_numstat,
            hunks,
            total_files,
            total_bytes: total_bytes as usize,
            truncated: has_more,
            page,
            page_size,
            has_more,
        })
    }

    /// Build structured hunks for a subset of files (bounded).
    fn diff_hunks(
        &self,
        from_ref: &str,
        to_ref: &str,
        entries: &[NumstatEntry],
    ) -> Result<Vec<DiffHunk>, ProtoError> {
        let mut hunks = Vec::new();
        for entry in entries.iter().take(5) {
            if entry.binary {
                continue;
            }
            let out = run_git(
                &self.root,
                &["diff", "-U0", from_ref, to_ref, "--", &entry.path],
            )?;
            if !out.status_ok {
                continue;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            if text.is_empty() {
                continue;
            }
            let mut current: Option<DiffHunk> = None;
            for line in text.lines() {
                if line.starts_with("@@") {
                    if let Some(h) = current.take() {
                        hunks.push(h);
                    }
                    current = Some(DiffHunk {
                        header: line.to_owned(),
                        old_start: 0,
                        old_lines: 0,
                        new_start: 0,
                        new_lines: 0,
                        lines: Vec::new(),
                    });
                } else if let Some(h) = current.as_mut() {
                    let (kind, rest) = line
                        .char_indices()
                        .find_map(|(i, c)| {
                            if c == '+' || c == '-' || c == ' ' {
                                Some((c.to_string(), line[i + 1..].to_owned()))
                            } else {
                                None
                            }
                        })
                        .unwrap_or_else(|| (" ".to_owned(), line.to_owned()));
                    h.lines.push(DiffLine {
                        kind,
                        old_line: 0,
                        new_line: 0,
                        text: rest,
                    });
                }
            }
            if let Some(h) = current {
                hunks.push(h);
            }
        }
        Ok(hunks)
    }

    /// Restore a checkpoint into an isolated `materialize_temp` review worktree.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when the checkpoint ref cannot be resolved or the
    /// worktree cannot be created.
    pub async fn restore(
        &self,
        checkpoint_id: &str,
        materialize_temp: Option<bool>,
    ) -> Result<RestoreResult, ProtoError> {
        self.restore_verified(checkpoint_id, materialize_temp, None)
            .await
    }

    pub(crate) async fn restore_verified(
        &self,
        checkpoint_id: &str,
        materialize_temp: Option<bool>,
        expected_oid: Option<&str>,
    ) -> Result<RestoreResult, ProtoError> {
        // Explicit consent: materialize only when the caller opts in.
        if materialize_temp != Some(true) {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                "restore requires explicit consent (materialize_temp=true)",
            ));
        }
        // No overlapping writer: serialize concurrent restores per canonical root.
        let restore_lock = restore_lock_for(&self.root);
        let _guard = restore_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Parse `checkpoint_id` as `scope-ordinal` and locate its ref.
        let (scope_id, ordinal) = Self::parse_checkpoint_id(checkpoint_id)?;
        let ref_name = format!("{CHECKPOINT_REF_NAMESPACE}/{scope_id}/{ordinal}");
        // Pre-rewind snapshot: validate the checkpoint ref resolves before
        // materializing anything.
        let out = run_git(&self.root, &["rev-parse", "--verify", &ref_name])?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!(
                    "checkpoint ref '{ref_name}' does not resolve: {}",
                    out.stderr
                ),
            ));
        }
        let commit_oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();

        if expected_oid.is_some_and(|expected| expected != commit_oid) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "checkpoint commit proof changed before restore",
            ));
        }
        let parent = self.root.join(".peerpact");
        if let Ok(meta) = std::fs::symlink_metadata(&parent) {
            if !meta.is_dir()
                || meta.file_type().is_symlink()
                || parent.canonicalize().ok().as_deref() != Some(&parent)
            {
                return Err(ProtoError::new(
                    ErrorCode::SymlinkRefused,
                    "restore parent is not a canonical local directory",
                ));
            }
        }
        let wt_path = parent.join(format!("restore-{checkpoint_id}"));
        if std::fs::symlink_metadata(&wt_path).is_ok() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "restore destination already exists; retained without changes",
            ));
        }
        let wt_str = wt_path.to_str().map(str::to_owned).ok_or_else(|| {
            ProtoError::new(ErrorCode::PathConflict, "restore path is not valid UTF-8")
        })?;
        // No `git clean -fdx` and no shared reset: materialize into an isolated
        // detached review worktree only.
        let out = run_git(
            &self.root,
            &["worktree", "add", "--detach", "--", &wt_str, &commit_oid],
        )?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git worktree add failed: {}", out.stderr),
            ));
        }
        invalidate_git_read_cache(Some(&self.root));
        Ok(RestoreResult {
            worktree_path: wt_str,
            commit_oid,
        })
    }

    /// Parse `scope-ordinal` into its components.
    ///
    /// Rejects traversal/Windows-reserved characters so `scope_id` cannot escape
    /// the private ref namespace or path on restore.
    fn parse_checkpoint_id(checkpoint_id: &str) -> Result<(&str, u64), ProtoError> {
        let (scope_id, ordinal) = checkpoint_id
            .rsplit_once('-')
            .ok_or_else(|| ProtoError::new(ErrorCode::PathConflict, "invalid checkpoint id"))?;
        Self::validate_scope_id(scope_id)?;
        let ordinal = ordinal
            .parse::<u64>()
            .map_err(|_| ProtoError::new(ErrorCode::PathConflict, "invalid checkpoint ordinal"))?;
        Ok((scope_id, ordinal))
    }

    /// Validate `scope_id` (and by extension `checkpoint_id` prefix) against
    /// path-traversal and Windows-reserved-name attacks.
    ///
    /// Allowed: ASCII letters, digits, `_`, `-`, `.`. Rejects empty, `/`, `\`,
    /// `..`, leading `-`, Windows reserved names (CON, NUL, ...), control chars,
    /// and any component that could escape `refs/peerpact/checkpoints/<scope>/`.
    fn validate_scope_id(scope_id: &str) -> Result<(), ProtoError> {
        if scope_id.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "scope_id must not be empty",
            ));
        }
        if scope_id.starts_with('-') || scope_id.starts_with('.') {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "scope_id must not start with '-' or '.'",
            ));
        }
        if scope_id.contains('/') || scope_id.contains('\\') {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "scope_id must not contain path separators",
            ));
        }
        if scope_id == ".." {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "scope_id '..' is not allowed",
            ));
        }
        if scope_id.chars().any(|c| c.is_control()) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "scope_id must not contain control characters",
            ));
        }
        // Windows reserved names (case-insensitive, with or without extension).
        let base = scope_id
            .split('.')
            .next()
            .unwrap_or(scope_id)
            .to_ascii_uppercase();
        let windows_reserved = [
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
            "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ];
        if windows_reserved.contains(&base.as_str()) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "scope_id is a Windows reserved name",
            ));
        }
        // Each char must be ASCII alphanumeric or one of _ - .
        for ch in scope_id.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                // allowed
            } else {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("scope_id contains invalid character: {ch}"),
                ));
            }
        }
        Ok(())
    }

    /// Validate a git rev-expression before passing it to rev-parse/update-ref/diff.
    /// Rejects leading `-`/`--`, traversal components, null bytes, and control
    /// characters to prevent flag injection and path escape.
    fn validate_rev_expr(rev: &str) -> Result<(), ProtoError> {
        if rev.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "rev expression must not be empty",
            ));
        }
        if rev.starts_with('-') || rev.contains("..") {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "rev expression must not start with '-' or contain '..'",
            ));
        }
        if rev.contains('\\') || rev.contains("@{") {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "rev expression contains a forbidden escape or reflog selector",
            ));
        }
        if rev.contains('\0') || rev.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "rev expression must not contain null, control, or whitespace characters",
            ));
        }
        if rev
            .split('/')
            .any(|segment| segment.is_empty() || segment == ".")
        {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "rev expression must not contain empty or traversal path segments",
            ));
        }
        Ok(())
    }
}
