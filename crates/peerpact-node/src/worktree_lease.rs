//! Durable worktree lease registry (M2).
//!
//! Leases are provisioned under a `(common_dir, branch)` lock. The Git worktree
//! is locked with `git worktree lock --reason <unique>`, a durable
//! `worktree.claimed` event and a `worktree_projections` row are written before
//! the worktree cwd is returned, and the UI event stream is published after
//! commit (INV-11). Reconcile marks moved or expired leases `quarantined`;
//! release/reap enforce the owner/epoch fence (R2) and never force-delete
//! shared or unknown worktrees.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use blake3;
use peerpact_proto::{ErrorCode, ProtoError};
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex as TokioMutex;

use crate::events::{UiEvent, UiEventStream};
use crate::git_collab::{
    git_harness_create_worktree, invalidate_git_read_cache, run_git, validate_harness_worktree_path,
};

/// Map from `(common_dir, branch)` to its async lease mutex.
type LeaseLockMap = HashMap<(String, String), Arc<TokioMutex<()>>>;

/// Default lease time-to-live in seconds (1 hour).
pub const DEFAULT_LEASE_TTL_SECONDS: i64 = 3_600;

/// `local_device` key prefix for persisted lease metadata.
const LEASE_KV_PREFIX: &str = "worktree.lease";

/// Event type written when a worktree lease is claimed.
const WORKTREE_CLAIMED_EVENT: &str = "worktree.claimed";

/// Lifecycle state of a worktree lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LeaseState {
    /// The worktree is claimed and locked.
    #[default]
    Claimed,
    /// The worktree moved, expired, or disappeared; quarantined, not deleted.
    Quarantined,
    /// The worktree was released by its owner.
    Released,
}

impl LeaseState {
    /// Stable string representation of the lease state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::Quarantined => "quarantined",
            Self::Released => "released",
        }
    }
}

impl std::fmt::Display for LeaseState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Claimed => "claimed",
            Self::Quarantined => "quarantined",
            Self::Released => "released",
        })
    }
}

/// A durable worktree lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeLease {
    /// Globally unique worktree identifier.
    pub worktree_id: String,
    /// Device fingerprint of the owning node.
    pub owner_fp: String,
    /// Project identifier.
    pub project_id: String,
    /// Git branch name.
    pub branch: String,
    /// Base reference the worktree was created from.
    pub base_ref: String,
    /// Base HEAD commit OID at provision time.
    pub base_head: String,
    /// Canonical Git common directory (lock scope with `branch`).
    pub common_dir: String,
    /// Absolute worktree path (the cwd returned to callers).
    pub abs_path: String,
    /// Monotonic lease epoch, bumped on `renew`.
    pub lease_epoch: u64,
    /// Lease expiry timestamp (milliseconds since Unix epoch).
    pub lease_expires_at: i64,
    /// Current lifecycle state.
    pub state: LeaseState,
    /// Creation timestamp (milliseconds since Unix epoch).
    pub created_at: i64,
    /// Last update timestamp (milliseconds since Unix epoch).
    pub updated_at: i64,
}

/// Result of provisioning a worktree lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionResult {
    /// The durable lease.
    pub lease: WorktreeLease,
    /// The worktree cwd returned to the caller.
    pub cwd: String,
}

/// Result of renewing a lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewResult {
    /// The updated lease.
    pub lease: WorktreeLease,
    /// Whether the epoch was actually bumped.
    pub epoch_bumped: bool,
}

/// Durable worktree lease registry.
///
/// Lease metadata is persisted in `local_device` KV and the `worktree_projections`
/// table. The in-process lock is keyed by `(common_dir, branch)` so concurrent
/// provisions of the same branch are serialized.
#[derive(Debug)]
pub struct LeaseRegistry {
    /// The local replica.
    store: Arc<Store>,
    /// Device fingerprint of the owning node.
    owner_fp: String,
    /// Bound workspace root.
    root: PathBuf,
    /// Canonical Git common directory.
    common_dir: String,
    /// Exact project when opened from a project-bound operation.
    project_id: Option<String>,
    /// Per-`(common_dir, branch)` async mutexes.
    locks: Arc<Mutex<LeaseLockMap>>,
    /// Lease time-to-live in seconds.
    lease_ttl_seconds: i64,
    /// Optional UI event stream. When set, a `worktree.claimed` invalidation is
    /// published after the durable claim commits (INV-11).
    ui_events: Option<Arc<UiEventStream>>,
}

impl LeaseRegistry {
    /// Open a registry for `root`, owned by `device_fp`, using `store`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PathEscape`] when `root` is not a Git repository or
    /// the common directory cannot be resolved.
    pub async fn new(
        store: Arc<Store>,
        device_fp: &str,
        root: &Path,
        lease_ttl_seconds: i64,
    ) -> Result<Self, ProtoError> {
        let root = root
            .canonicalize()
            .map_err(|_| ProtoError::new(ErrorCode::PathEscape, "workspace no longer resolves"))?;
        let common_dir = Self::common_dir(&root)?;
        Ok(Self {
            store: Arc::clone(&store),
            owner_fp: device_fp.to_owned(),
            root,
            common_dir,
            project_id: None,
            locks: Arc::new(Mutex::new(HashMap::new())),
            lease_ttl_seconds,
            ui_events: None,
        })
    }

    /// Restrict this registry to the exact project selected by the caller.
    pub fn for_project(mut self, project_id: &str) -> Self {
        self.project_id = Some(project_id.to_owned());
        self
    }

    fn matches_scope(&self, lease: &WorktreeLease) -> bool {
        let path = Path::new(&lease.abs_path);
        if lease.owner_fp != self.owner_fp
            || self
                .project_id
                .as_ref()
                .is_some_and(|p| p != &lease.project_id)
            || path == self.root
            || !path.starts_with(&self.root)
        {
            return false;
        }
        // Old rows used a root-relative common dir (e.g. `.git`). Only
        // resolve it under the already bound canonical root, never cwd.
        let common = Path::new(&lease.common_dir);
        let common = if common.is_absolute() {
            common.to_path_buf()
        } else {
            self.root.join(common)
        };
        common
            .canonicalize()
            .ok()
            .is_some_and(|p| p.to_str() == Some(self.common_dir.as_str()))
    }

    fn check_live(&self, lease: &WorktreeLease) -> Result<(), ProtoError> {
        if lease.state != LeaseState::Claimed || lease.lease_expires_at <= Self::now_ms() {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "worktree lease is not live; reconcile first",
            ));
        }
        let path = Path::new(&lease.abs_path);
        if path.canonicalize().ok().as_deref() != Some(path)
            || Self::common_dir(path)? != self.common_dir
        {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "worktree moved or belongs to a different repository",
            ));
        }
        // The durable claim is not sufficient if the physical Git lock was
        // lost (including failed compensation followed by a store failure).
        invalidate_git_read_cache(Some(&self.root));
        let locked = crate::git_collab::git_harness_list_worktrees(&self.root)?
            .iter()
            .any(|wt| {
                wt.locked && Path::new(&wt.abs_path).canonicalize().ok().as_deref() == Some(path)
            });
        if !locked {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "worktree Git lock is not verified; quarantine or reconcile before continuing",
            ));
        }
        Ok(())
    }

    /// Attach a UI event stream so a `worktree.claimed` invalidation is
    /// published after the durable claim commits (INV-11).
    pub fn with_ui_events(mut self, stream: Arc<UiEventStream>) -> Self {
        self.ui_events = Some(stream);
        self
    }

    /// Resolve the Git common directory for `root`.
    pub(crate) fn common_dir(root: &Path) -> Result<String, ProtoError> {
        let out = run_git(root, &["rev-parse", "--git-common-dir"])?;
        if !out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!(
                    "cannot resolve common directory for {}: {}",
                    root.display(),
                    out.stderr
                ),
            ));
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if raw.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!("empty common directory for {}", root.display()),
            ));
        }
        let path = Path::new(&raw);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        path.canonicalize()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .ok_or_else(|| {
                ProtoError::new(
                    ErrorCode::PathEscape,
                    "cannot canonicalize Git common directory",
                )
            })
    }

    /// Get-or-create the per-`(common_dir, branch)` async mutex.
    ///
    /// The guarding `std::sync::Mutex` is held only briefly (synchronously) and
    /// is never held across a Git subprocess or `.await`.
    fn per_key_lock(&self, branch: &str) -> Arc<TokioMutex<()>> {
        let key = (self.common_dir.clone(), branch.to_owned());
        let mut guard = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&key) {
            Arc::clone(existing)
        } else {
            let lock = Arc::new(TokioMutex::new(()));
            guard.insert(key.clone(), Arc::clone(&lock));
            lock
        }
    }

    /// Now in milliseconds since the Unix epoch.
    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Persist lease metadata to `local_device` KV.
    async fn persist_lease_kv(&self, lease: &WorktreeLease) -> Result<(), ProtoError> {
        let key = format!("{LEASE_KV_PREFIX}.{}", lease.worktree_id);
        let value = serde_json::to_string(lease).map_err(|err| {
            ProtoError::new(ErrorCode::HashMismatch, format!("serialize lease: {err}"))
        })?;
        self.store
            .set_local(&key, &value)
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        Ok(())
    }

    /// Load lease metadata from `local_device` KV.
    async fn load_lease_kv(&self, worktree_id: &str) -> Result<Option<WorktreeLease>, ProtoError> {
        let key = format!("{LEASE_KV_PREFIX}.{worktree_id}");
        let raw = match self.store.get_local(&key).await {
            Ok(raw) => raw,
            Err(err) => return Err(ProtoError::new(ErrorCode::HashMismatch, err.to_string())),
        };
        let Some(raw) = raw else {
            return Ok(None);
        };
        serde_json::from_str(&raw).map(Some).map_err(|err| {
            ProtoError::new(ErrorCode::HashMismatch, format!("deserialize lease: {err}"))
        })
    }

    /// Write the durable `worktree.claimed` event plus the `worktree_projections`
    /// row, then persist the full lease to KV. All commits complete before this
    /// returns; the caller must publish to the UI event stream afterward.
    async fn write_claim_durable(&self, lease: &WorktreeLease) -> Result<(), ProtoError> {
        let now = Self::now_ms();
        let event_input = peerpact_store::event_store::NewLocalDomainEvent {
            event_id: String::new(),
            schema_version: peerpact_store::event_store::LOCAL_EVENT_SCHEMA_VERSION,
            event_type: WORKTREE_CLAIMED_EVENT.to_owned(),
            occurred_at: now,
            origin_device_fp: self.owner_fp.clone(),
            actor_fp: self.owner_fp.clone(),
            team_session_id: String::new(),
            stream_kind: "worktree.claimed".to_owned(),
            stream_id: lease.worktree_id.clone(),
            expected_stream_version: 0,
            causation_id: String::new(),
            correlation_id: String::new(),
            idempotency_key: lease.worktree_id.clone(),
            policy_epoch: 0,
            lifecycle_generation: 1,
            data_classification: peerpact_store::event_store::DataClassification::PublicLocal,
            provenance: peerpact_store::event_store::EventProvenance::Native,
            durability: peerpact_store::event_store::EventDurability::Durable,
            payload: json!({
                "worktree_id": lease.worktree_id,
                "project_id": lease.project_id,
                "branch": lease.branch,
                "base_ref": lease.base_ref,
                "base_head": lease.base_head,
                "state": "claimed",
            }),
            metadata: json!({
                "owner_fp": self.owner_fp,
                "common_dir": lease.common_dir,
                "worktree_dir": lease.abs_path,
                "lease_epoch": lease.lease_epoch,
                "lease_expires_at": lease.lease_expires_at,
            }),
            raw_hash: None,
        };
        let outcome = self
            .store
            .append_local_event(&event_input)
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        let _ = outcome;

        // Upsert the worktree_projections row in its own short transaction.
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
            "INSERT INTO worktree_projections (
                owner_fp, project_id, worktree_id, branch, head_checkpoint,
                state, last_event_seq, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(owner_fp, project_id, worktree_id) DO UPDATE SET
                branch = excluded.branch,
                head_checkpoint = excluded.head_checkpoint,
                state = excluded.state,
                last_event_seq = excluded.last_event_seq,
                updated_at = excluded.updated_at",
        )
        .bind(&self.owner_fp)
        .bind(&lease.project_id)
        .bind(&lease.worktree_id)
        .bind(&lease.branch)
        .bind(&lease.base_head)
        .bind(lease.state.as_str())
        .bind(outcome.event.sequence)
        .bind(now)
        .bind(now)
        .execute(&mut *conn)
        .await;
        if insert_result.is_err() {
            let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "worktree_projections insert failed".to_owned(),
            ));
        }
        let commit_result = sqlx::query("COMMIT").execute(&mut *conn).await;
        commit_result.map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;

        // Persist the full lease metadata to KV.
        self.persist_lease_kv(lease).await?;
        Ok(())
    }

    /// Update the `worktree_projections` row for an existing lease (used by
    /// `release`/`reap`/`reconcile` so projections stay consistent with KV).
    async fn update_worktree_projection(&self, lease: &WorktreeLease) -> Result<(), ProtoError> {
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
            "INSERT INTO worktree_projections (
                owner_fp, project_id, worktree_id, branch, head_checkpoint,
                state, last_event_seq, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(owner_fp, project_id, worktree_id) DO UPDATE SET
                branch = excluded.branch,
                head_checkpoint = excluded.head_checkpoint,
                state = excluded.state,
                last_event_seq = excluded.last_event_seq,
                updated_at = excluded.updated_at",
        )
        .bind(&self.owner_fp)
        .bind(&lease.project_id)
        .bind(&lease.worktree_id)
        .bind(&lease.branch)
        .bind(&lease.base_head)
        .bind(lease.state.as_str())
        .bind(lease.updated_at)
        .bind(lease.created_at)
        .bind(lease.updated_at)
        .execute(&mut *conn)
        .await;
        if insert_result.is_err() {
            let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "worktree_projections update failed".to_owned(),
            ));
        }
        let commit_result = sqlx::query("COMMIT").execute(&mut *conn).await;
        commit_result.map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        Ok(())
    }

    /// Provision a new worktree lease under the `(common_dir, branch)` lock.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PathConflict`], [`ErrorCode::PathEscape`], or
    /// [`ErrorCode::SymlinkRefused`] for invalid paths, or a Git error code on
    /// failure.
    pub async fn provision(
        &self,
        project_id: &str,
        branch: &str,
        path: &str,
        base_ref: Option<&str>,
    ) -> Result<ProvisionResult, ProtoError> {
        if self.project_id.as_deref().is_some_and(|p| p != project_id) {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                "worktree project does not match scoped registry",
            ));
        }
        let clean_branch = branch.trim();
        if clean_branch.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "branch must not be empty",
            ));
        }

        let (_norm_rel, abs_path) = validate_harness_worktree_path(&self.root, path)?;
        if abs_path.exists() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("worktree path '{}' already exists", path),
            ));
        }

        let base_ref = base_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("HEAD");
        let base_head = {
            let out = run_git(&self.root, &["rev-parse", "--verify", base_ref])?;
            if !out.status_ok {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!(
                        "base reference '{base_ref}' does not resolve: {}",
                        out.stderr
                    ),
                ));
            }
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        let lock = self.per_key_lock(clean_branch);
        let _guard = lock.lock().await;

        let abs_str = abs_path.to_str().map(str::to_owned).ok_or_else(|| {
            ProtoError::new(ErrorCode::PathConflict, "worktree path is not valid UTF-8")
        })?;
        let abs_git_str = crate::git_collab::git_cli_path_str(&abs_path)?;

        let out =
            git_harness_create_worktree(&self.root, path, Some(clean_branch), Some(base_ref))?;
        let _ = out;

        let reason = format!("peerpact lease {}", Self::worktree_id_for(&abs_str));
        let lock_out = run_git(
            &self.root,
            &["worktree", "lock", "--reason", &reason, &abs_git_str],
        )?;
        if !lock_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git worktree lock failed: {}", lock_out.stderr),
            ));
        }

        let now = Self::now_ms();
        let lease = WorktreeLease {
            worktree_id: Self::worktree_id_for(&abs_str),
            owner_fp: self.owner_fp.clone(),
            project_id: project_id.to_owned(),
            branch: clean_branch.to_owned(),
            base_ref: base_ref.to_owned(),
            base_head,
            common_dir: self.common_dir.clone(),
            abs_path: abs_str.clone(),
            lease_epoch: 1,
            lease_expires_at: now + (self.lease_ttl_seconds * 1000),
            state: LeaseState::Claimed,
            created_at: now,
            updated_at: now,
        };

        self.write_claim_durable(&lease).await?;

        // Publish after commit (INV-11): a `worktree.claimed` UI invalidation is
        // published only once the durable claim has committed, then invalidate
        // the Git read cache.
        if let Some(stream) = &self.ui_events {
            let now = Self::now_ms();
            stream.push(UiEvent {
                ui_event_seq: 0,
                origin_device_fp: self.owner_fp.clone(),
                project_id: lease.project_id.clone(),
                panel: "peers".to_owned(),
                kind: WORKTREE_CLAIMED_EVENT.to_owned(),
                entity_id: Some(lease.worktree_id.clone()),
                durable: true,
                projection_epoch: stream.projection_epoch(),
                occurred_at: now,
                durable_seq: None,
            });
        }
        invalidate_git_read_cache(Some(&self.root));

        Ok(ProvisionResult {
            lease: lease.clone(),
            cwd: abs_str,
        })
    }

    /// Derive a stable worktree identifier from its absolute path.
    #[must_use]
    pub fn worktree_id_for(abs_path: &str) -> String {
        let hash = blake3::hash(abs_path.as_bytes());
        hex::encode(&hash.as_bytes()[..8])
    }

    /// Load a lease by identifier from KV.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when the store cannot be read.
    pub async fn get_lease(&self, worktree_id: &str) -> Result<Option<WorktreeLease>, ProtoError> {
        Ok(self
            .load_lease_kv(worktree_id)
            .await?
            .filter(|lease| self.matches_scope(lease)))
    }

    /// List all known leases for the owner from the `worktree_projections` rows
    /// and KV metadata.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when the store cannot be read.
    pub async fn list_leases(&self) -> Result<Vec<WorktreeLease>, ProtoError> {
        let projections = self
            .store
            .list_worktree_projections(&self.owner_fp)
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        let mut out = Vec::new();
        for proj in projections {
            if let Some(lease) = self.get_lease(&proj.worktree_id).await? {
                out.push(lease);
            }
        }
        out.sort_by_key(|l| std::cmp::Reverse(l.updated_at));
        Ok(out)
    }

    /// Release a lease owned by this node, enforcing the owner/epoch fence (R2).
    ///
    /// The worktree is unlocked and removed, and the lease is marked `released`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LeaseHeld`] when the lease is not owned by this node
    /// or the supplied `lease_epoch` does not match the current epoch.
    pub async fn release(
        &self,
        worktree_id: &str,
        lease_epoch: u64,
    ) -> Result<WorktreeLease, ProtoError> {
        let mut lease = self.get_lease(worktree_id).await?.ok_or_else(|| {
            ProtoError::new(ErrorCode::LeaseHeld, "unknown scoped worktree lease")
        })?;
        if lease.owner_fp != self.owner_fp {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "worktree is leased by another owner",
            ));
        }
        if lease.lease_epoch != lease_epoch {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "stale lease epoch; renew before releasing",
            ));
        }
        self.check_live(&lease)?;
        let abs_path = &lease.abs_path;
        let abs_git_str = crate::git_collab::git_cli_path_str(Path::new(abs_path))?;
        let status = run_git(
            Path::new(abs_path),
            &["status", "--porcelain=v1", "-uall", "-z"],
        )?;
        if !status.status_ok || !status.stdout.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                "worktree is dirty or cannot be verified; retained without deletion",
            ));
        }
        let unlock_out = run_git(&self.root, &["worktree", "unlock", &abs_git_str])?;
        if !unlock_out.status_ok {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("git worktree unlock failed: {}", unlock_out.stderr),
            ));
        }
        // Git itself rechecks cleanliness. Never force a removal; re-lock on
        // failure, because another local process may have edited since status.
        let remove_out = run_git(&self.root, &["worktree", "remove", &abs_git_str]);
        if !remove_out.as_ref().is_ok_and(|o| o.status_ok) {
            let reason = format!("peerpact lease {}", lease.worktree_id);
            let relocked = run_git(
                &self.root,
                &["worktree", "lock", "--reason", &reason, &abs_git_str],
            )
            .is_ok_and(|out| out.status_ok);
            invalidate_git_read_cache(Some(&self.root));
            if relocked {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    "git worktree remove refused; worktree retained and relocked",
                ));
            }
            // Do not claim that the retained worktree is protected by Git.
            // Quarantine the durable lease; neither release nor renew may
            // accept it. If storage also fails, check_live still verifies the
            // physical lock before any subsequent release/renew action.
            lease.state = LeaseState::Quarantined;
            lease.updated_at = Self::now_ms();
            self.persist_lease_kv(&lease).await.map_err(|_| ProtoError::new(
                ErrorCode::HashMismatch,
                "worktree removal and relock failed; quarantine persistence failed; inspect manually",
            ))?;
            self.update_worktree_projection(&lease).await.map_err(|_| ProtoError::new(
                ErrorCode::HashMismatch,
                "worktree removal and relock failed; lease quarantined but projection update failed",
            ))?;
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "worktree removal and relock failed; lease quarantined; inspect manually",
            ));
        }
        lease.state = LeaseState::Released;
        lease.updated_at = Self::now_ms();
        self.persist_lease_kv(&lease).await?;
        // Update the durable projection so `rebuild_core_projections` and the UI
        // state stay consistent after restart.
        self.update_worktree_projection(&lease).await?;
        invalidate_git_read_cache(Some(&self.root));
        Ok(lease)
    }

    /// Reap a lease, enforcing the owner/epoch fence (R2). A cross-owner force
    /// reap is always refused.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LeaseHeld`] on ownership or epoch mismatch.
    pub async fn reap(
        &self,
        worktree_id: &str,
        lease_epoch: u64,
        _force: bool,
    ) -> Result<WorktreeLease, ProtoError> {
        // Reap shares the same ownership/epoch fence as release; force never
        // bypasses cross-owner protection.
        self.release(worktree_id, lease_epoch).await
    }

    /// Renew a lease, bumping `lease_epoch` and `lease_expires_at`, enforcing
    /// the owner/epoch fence (R2).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LeaseHeld`] on ownership or epoch mismatch.
    pub async fn renew(
        &self,
        worktree_id: &str,
        lease_epoch: u64,
    ) -> Result<RenewResult, ProtoError> {
        let mut lease = self.get_lease(worktree_id).await?.ok_or_else(|| {
            ProtoError::new(ErrorCode::LeaseHeld, "unknown scoped worktree lease")
        })?;
        if lease.owner_fp != self.owner_fp {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "worktree is leased by another owner",
            ));
        }
        if lease.lease_epoch != lease_epoch {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "stale lease epoch; re-read the lease before renewing",
            ));
        }
        self.check_live(&lease)?;
        let now = Self::now_ms();
        lease.lease_epoch = lease.lease_epoch.saturating_add(1);
        lease.lease_expires_at = now + (self.lease_ttl_seconds * 1000);
        lease.updated_at = now;
        self.persist_lease_kv(&lease).await?;
        self.update_worktree_projection(&lease).await?;
        Ok(RenewResult {
            lease: lease.clone(),
            epoch_bumped: true,
        })
    }

    /// Reconcile persisted leases against live `git worktree list`, marking
    /// moved or expired leases `quarantined`. Shared or unknown worktrees are
    /// never force-deleted.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on Git or store failure.
    pub async fn reconcile(&self) -> Result<Vec<WorktreeLease>, ProtoError> {
        invalidate_git_read_cache(Some(&self.root));
        let worktrees = crate::git_collab::git_harness_list_worktrees(&self.root)?;
        let now = Self::now_ms();
        let mut changed = Vec::new();
        let projections = self
            .store
            .list_worktree_projections(&self.owner_fp)
            .await
            .map_err(|err| ProtoError::new(ErrorCode::HashMismatch, err.to_string()))?;
        let live: Vec<_> = worktrees.iter().collect();
        for proj in projections {
            let Some(mut lease) = self.get_lease(&proj.worktree_id).await? else {
                continue;
            };
            if lease.state != LeaseState::Claimed {
                continue;
            }
            let still_live = live.iter().any(|wt| {
                wt.locked
                    && Path::new(&wt.abs_path).canonicalize().ok().as_deref()
                        == Some(Path::new(&lease.abs_path))
            });
            let expired = lease.lease_expires_at < now;
            if !still_live || expired {
                lease.state = LeaseState::Quarantined;
                lease.updated_at = now;
                self.persist_lease_kv(&lease).await?;
                // M14: update projection so KV and worktree_projections stay
                // quarantined-consistent after restart/rebuild.
                self.update_worktree_projection(&lease).await?;
                changed.push(lease.clone());
            }
        }
        Ok(changed)
    }
}
