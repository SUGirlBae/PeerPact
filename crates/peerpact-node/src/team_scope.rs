//! Local, durable task/session ownership. Reuses SQLite local-device KV and the
//! existing worktree lease; this is a cooperative Git operation fence, not an OS
//! sandbox or a distributed lock. Only opaque coordination IDs are exposed.
use std::path::Path;

use peerpact_proto::{ErrorCode, ProtoError};
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};
use subtle::ConstantTimeEq;

use crate::tools::{GitWorkspaceScope, Node};
use crate::worktree_lease::{LeaseRegistry, DEFAULT_LEASE_TTL_SECONDS};
use std::sync::Arc;

const MAX_CLAIMS: usize = 256;
const MAX_TTL_SECONDS: i64 = 3_600;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct TaskSession {
    pub(crate) conversation_id: String,
    pub(crate) team_run_id: String,
    pub(crate) task_id: String,
    pub(crate) worktree_id: String,
    pub(crate) owned_paths: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Claim {
    pub(crate) claim_id: String,
    pub(crate) generation: u64,
    pub(crate) project_id: String,
    pub(crate) owner_key: String,
    pub(crate) session: TaskSession,
    pub(crate) branch: String,
    pub(crate) base_commit: String,
    pub(crate) worktree_epoch: u64,
    pub(crate) expires_at: i64,
    pub(crate) released_at: Option<i64>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    claim: Claim,
    token_digest: String,
}

#[derive(Default, Deserialize, Serialize)]
struct Ledger {
    generation: u64,
    records: Vec<Record>,
}

fn error(detail: &str) -> ProtoError {
    ProtoError::new(ErrorCode::ConsentRequired, detail)
}
fn store_error(e: impl std::fmt::Display) -> ProtoError {
    ProtoError::new(
        ErrorCode::HashMismatch,
        format!("task ownership store: {e}"),
    )
}
fn ledger_key(node: &Node, root: &Path) -> Result<String, ProtoError> {
    let common = LeaseRegistry::common_dir(root)?;
    Ok(format!(
        "team.scope.v1.{}",
        blake3::hash(format!("{}\n{common}", node.public_identity().signing_key).as_bytes())
            .to_hex()
    ))
}
fn digest(token: &str) -> Result<String, ProtoError> {
    let bytes =
        hex::decode(token).map_err(|_| error("local capability must be a 32-byte hex value"))?;
    if bytes.len() != 32 {
        return Err(error("local capability must be a 32-byte hex value"));
    }
    Ok(blake3::hash(&bytes).to_hex().to_string())
}
fn same_token(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn live(claim: &Claim, now: i64) -> bool {
    claim.released_at.is_none() && claim.expires_at > now
}
fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}
fn overlaps(a: &str, b: &str) -> bool {
    // Treat case-only paths as overlapping even on case-sensitive hosts;
    // collaborators may use case-insensitive worktrees.
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    a == b
        || a.strip_prefix(&b).is_some_and(|s| s.starts_with('/'))
        || b.strip_prefix(&a).is_some_and(|s| s.starts_with('/'))
}
async fn load(tx: &mut Transaction<'_, Sqlite>, key: &str) -> Result<Ledger, ProtoError> {
    let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(store_error)?;
    raw.map(|r| serde_json::from_str(&r).map_err(store_error))
        .unwrap_or_else(|| Ok(Ledger::default()))
}
async fn save(
    tx: &mut Transaction<'_, Sqlite>,
    key: &str,
    ledger: &Ledger,
) -> Result<(), ProtoError> {
    sqlx::query(
        "INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
    )
    .bind(key)
    .bind(serde_json::to_string(ledger).map_err(store_error)?)
    .execute(&mut **tx)
    .await
    .map_err(store_error)?;
    Ok(())
}
async fn validate(
    session: &mut TaskSession,
    node: &Node,
    scope: &GitWorkspaceScope,
) -> Result<(String, String, u64, i64), ProtoError> {
    if ![
        &session.conversation_id,
        &session.team_run_id,
        &session.task_id,
        &session.worktree_id,
    ]
    .into_iter()
    .all(|s| id_ok(s))
        || session.owned_paths.is_empty()
        || session.owned_paths.len() > 64
    {
        return Err(error(
            "exact opaque conversation/run/task/worktree IDs and 1–64 owned paths required",
        ));
    }
    let registry = LeaseRegistry::new(
        Arc::new(node.store.clone()),
        &node.device_fp,
        &scope.root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await?
    .for_project(&scope.project_id);
    let lease = registry
        .get_lease(&session.worktree_id)
        .await?
        .ok_or_else(|| error("no exact scoped worktree lease"))?;
    if lease.state.as_str() != "claimed" || lease.lease_expires_at <= peerpact_store::now_ms() {
        return Err(error("worktree lease is not live"));
    }
    let path = Path::new(&lease.abs_path);
    if path.canonicalize().ok().as_deref() != Some(path)
        || LeaseRegistry::common_dir(path)? != LeaseRegistry::common_dir(&scope.root)?
    {
        return Err(error("worktree path or repository changed"));
    }
    let current = crate::git_collab::run_git(path, &["branch", "--show-current"])?;
    if !current.status_ok || String::from_utf8_lossy(&current.stdout).trim() != lease.branch {
        return Err(error("worktree branch changed"));
    }
    for p in &mut session.owned_paths {
        // Validate against the owning checkout (not the most recently selected project).
        peerpact_proto::lease::normalize_portable_segments(p, false)?;
        *p = Node::canonical_lease_path_at(Some(path), p)?;
    }
    session.owned_paths.sort();
    session.owned_paths.dedup();
    Ok((
        lease.branch,
        lease.base_head,
        lease.lease_epoch,
        lease.lease_expires_at,
    ))
}

pub(crate) async fn list(node: &Node, scope: &GitWorkspaceScope) -> Result<Vec<Claim>, ProtoError> {
    let key = ledger_key(node, &scope.root)?;
    let mut tx = node.store.pool().begin().await.map_err(store_error)?;
    let ledger = load(&mut tx, &key).await?;
    let now = peerpact_store::now_ms();
    Ok(ledger
        .records
        .into_iter()
        .filter(|r| r.claim.project_id == scope.project_id && live(&r.claim, now))
        .map(|r| r.claim)
        .collect())
}

/// Any active task on this repository blocks generic checkout mutations. A
/// UI/host should route its writer to the claimed worktree; a direct local Git
/// process remains outside this cooperative fence.
pub(crate) async fn deny_generic_mutation(
    node: &Node,
    root: &Path,
    worktree_id: Option<&str>,
) -> Result<(), ProtoError> {
    let key = ledger_key(node, root)?;
    let mut tx = node.store.pool().begin().await.map_err(store_error)?;
    if load(&mut tx, &key).await?.records.iter().any(|r| {
        live(&r.claim, peerpact_store::now_ms())
            && worktree_id.is_none_or(|id| id == r.claim.session.worktree_id)
    }) {
        return Err(ProtoError::new(
            ErrorCode::LeaseHeld,
            "active task session owns this workspace/worktree; settle or handoff first",
        ));
    }
    Ok(())
}

pub(crate) async fn claim(
    node: &Node,
    scope: &GitWorkspaceScope,
    mut session: TaskSession,
    token: &str,
    ttl_seconds: i64,
    previous: Option<(&str, u64, &str)>,
) -> Result<Claim, ProtoError> {
    if !(1..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(error("task lease TTL must be 1–3600 seconds"));
    }
    let (branch, base_commit, worktree_epoch, worktree_expiry) =
        validate(&mut session, node, scope).await?;
    let remote_check = crate::task_status::check_claim(
        node,
        scope,
        &session.task_id,
        &branch,
        &session.owned_paths,
    )
    .await;
    let token_digest = digest(token)?;
    let owner_key = node.public_identity().signing_key;
    let claim_id = blake3::hash(
        &serde_json::to_vec(&(
            &scope.project_id,
            &owner_key,
            &session.conversation_id,
            &session.team_run_id,
            &session.task_id,
            &session.worktree_id,
        ))
        .map_err(store_error)?,
    )
    .to_hex()
    .to_string();
    let key = ledger_key(node, &scope.root)?;
    let mut tx = node
        .store
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(store_error)?;
    let registered: Option<(String, String)> = sqlx::query_as(
        "SELECT COALESCE(assignee_fp,''), state FROM tasks WHERE project_id=? AND task_id=?",
    )
    .bind(&scope.project_id)
    .bind(&session.task_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(store_error)?;
    if !registered.is_some_and(|(assignee, state)| {
        assignee == node.device_fp && matches!(state.as_str(), "accepted" | "active")
    }) {
        return Err(error(
            "task must be accepted/active and assigned to this node in the selected project",
        ));
    }
    let mut ledger = load(&mut tx, &key).await?;
    let now = peerpact_store::now_ms();
    if worktree_expiry <= now {
        return Err(error("worktree lease expired before claim"));
    }
    let previous_index = if let Some((id, generation, old_token)) = previous {
        let wanted = digest(old_token)?;
        let index = ledger
            .records
            .iter()
            .position(|r| {
                r.claim.claim_id == id
                    && r.claim.generation == generation
                    && r.claim.project_id == scope.project_id
                    && same_token(&r.token_digest, &wanted)
            })
            .ok_or_else(|| error("invalid source task lease capability or generation"))?;
        let prev = &ledger.records[index].claim;
        if prev.session.worktree_id != session.worktree_id
            || prev.branch != branch
            || prev.worktree_epoch != worktree_epoch
        {
            return Err(error(
                "handoff must retain exact live worktree lease and branch",
            ));
        }
        Some(index)
    } else {
        None
    };
    if let Some(existing) = ledger.records.iter().find(|r| {
        r.claim.claim_id == claim_id
            && same_token(&r.token_digest, &token_digest)
            && live(&r.claim, now)
    }) {
        if existing.claim.session != session || existing.claim.worktree_epoch != worktree_epoch {
            return Err(error("retry differs from original task claim"));
        }
        if let Some(i) = previous_index {
            if ledger.records[i].claim.released_at.is_none() {
                return Err(error("handoff source not settled"));
            }
        }
        return Ok(existing.claim.clone());
    }
    remote_check?;
    if previous_index.is_some_and(|i| !live(&ledger.records[i].claim, now)) {
        return Err(error("source task lease is stale"));
    }
    if ledger
        .records
        .iter()
        .any(|r| same_token(&r.token_digest, &token_digest))
    {
        return Err(error("capability cannot be reused"));
    }
    for (i, record) in ledger.records.iter().enumerate() {
        if Some(i) == previous_index || !live(&record.claim, now) {
            continue;
        }
        if record.claim.branch == branch
            || record.claim.session.worktree_id == session.worktree_id
            || record
                .claim
                .session
                .owned_paths
                .iter()
                .any(|a| session.owned_paths.iter().any(|b| overlaps(a, b)))
        {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "another task/session owns the branch, worktree or overlapping file scope",
            ));
        }
    }
    if let Some(i) = previous_index {
        ledger.records[i].claim.released_at = Some(now);
    }
    // Retain settled retry records for at least one lifetime; never prune live claims.
    if ledger.records.len() >= MAX_CLAIMS {
        ledger.records.retain(|r| {
            live(&r.claim, now)
                || r.claim.released_at.unwrap_or(r.claim.expires_at) > now - 3_600_000
        });
    }
    if ledger.records.len() >= MAX_CLAIMS {
        return Err(ProtoError::new(
            ErrorCode::RateLimited,
            "too many recent task leases",
        ));
    }
    ledger.generation = ledger
        .generation
        .checked_add(1)
        .ok_or_else(|| error("task lease generation exhausted"))?;
    let claim = Claim {
        claim_id,
        generation: ledger.generation,
        project_id: scope.project_id.clone(),
        owner_key,
        session,
        branch,
        base_commit,
        worktree_epoch,
        expires_at: (now + ttl_seconds * 1000).min(worktree_expiry),
        released_at: None,
    };
    ledger.records.push(Record {
        claim: claim.clone(),
        token_digest,
    });
    save(&mut tx, &key, &ledger).await?;
    tx.commit().await.map_err(store_error)?;
    node.task_status_due
        .store(0, std::sync::atomic::Ordering::Release);
    let kind = if previous.is_some() {
        "task.ownership.handoff"
    } else {
        "task.ownership.claimed"
    };
    node.notify_ui(
        &scope.project_id,
        "workflow",
        kind,
        Some(claim.claim_id.clone()),
        true,
        None,
    );
    Ok(claim)
}

pub(crate) async fn release(
    node: &Node,
    scope: &GitWorkspaceScope,
    id: &str,
    generation: u64,
    token: &str,
) -> Result<Claim, ProtoError> {
    let key = ledger_key(node, &scope.root)?;
    let wanted = digest(token)?;
    let mut tx = node
        .store
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(store_error)?;
    let mut ledger = load(&mut tx, &key).await?;
    let r = ledger
        .records
        .iter_mut()
        .find(|r| {
            r.claim.claim_id == id
                && r.claim.generation == generation
                && r.claim.project_id == scope.project_id
                && same_token(&r.token_digest, &wanted)
        })
        .ok_or_else(|| error("invalid task claim capability or generation"))?;
    let changed = r.claim.released_at.is_none();
    if changed {
        r.claim.released_at = Some(peerpact_store::now_ms());
    }
    let claim = r.claim.clone();
    save(&mut tx, &key, &ledger).await?;
    tx.commit().await.map_err(store_error)?;
    if changed {
        node.task_status_due
            .store(0, std::sync::atomic::Ordering::Release);
        node.notify_ui(
            &scope.project_id,
            "workflow",
            "task.ownership.released",
            Some(claim.claim_id.clone()),
            true,
            None,
        );
    }
    Ok(claim)
}

/// Resolve the caller's exact live worktree claim without exposing its capability.
/// The enclosing Git handler holds the same repository mutex as claim/release.
pub(crate) async fn worktree_for_claim(
    node: &Node,
    scope: &GitWorkspaceScope,
    id: &str,
    generation: u64,
    token: &str,
) -> Result<(std::path::PathBuf, Claim), ProtoError> {
    let key = ledger_key(node, &scope.root)?;
    let wanted = digest(token)?;
    let mut tx = node.store.pool().begin().await.map_err(store_error)?;
    let ledger = load(&mut tx, &key).await?;
    let claim = ledger
        .records
        .into_iter()
        .find(|r| {
            r.claim.claim_id == id
                && r.claim.generation == generation
                && r.claim.project_id == scope.project_id
                && r.claim.owner_key == node.public_identity().signing_key
                && live(&r.claim, peerpact_store::now_ms())
                && same_token(&r.token_digest, &wanted)
        })
        .map(|r| r.claim)
        .ok_or_else(|| error("task capability/generation is not live in this project"))?;
    let assignee_state: Option<(String, String)> = sqlx::query_as(
        "SELECT COALESCE(assignee_fp,''),state FROM tasks WHERE project_id=? AND task_id=?",
    )
    .bind(&claim.project_id)
    .bind(&claim.session.task_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(store_error)?;
    if !assignee_state.is_some_and(|(fp, state)| {
        fp == node.device_fp && matches!(state.as_str(), "accepted" | "active")
    }) {
        return Err(error("task assignment or state changed"));
    }
    drop(tx);
    let mut session = claim.session.clone();
    let (branch, base, epoch, _) = validate(&mut session, node, scope).await?;
    if session != claim.session
        || branch != claim.branch
        || base != claim.base_commit
        || epoch != claim.worktree_epoch
    {
        return Err(error(
            "worktree lease or scope changed; reacquire task ownership",
        ));
    }
    let registry = LeaseRegistry::new(
        Arc::new(node.store.clone()),
        &node.device_fp,
        &scope.root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await?
    .for_project(&scope.project_id);
    let lease = registry
        .get_lease(&session.worktree_id)
        .await?
        .ok_or_else(|| error("worktree lease disappeared"))?;
    let path = std::path::PathBuf::from(lease.abs_path);
    let ancestry = crate::git_collab::run_git(
        &path,
        &["merge-base", "--is-ancestor", &claim.base_commit, "HEAD"],
    )?;
    if !ancestry.status_ok {
        return Err(error("worktree HEAD no longer descends from claimed base"));
    }
    Ok((path, claim))
}

pub(crate) fn validate_commit_paths(
    root: &Path,
    claim: &Claim,
    requested: &[String],
    expected_head: &str,
) -> Result<(), ProtoError> {
    if requested.is_empty() || expected_head.is_empty() {
        return Err(error(
            "task commit requires explicit owned paths and expected HEAD",
        ));
    }
    let head = crate::git_collab::run_git(root, &["rev-parse", "--verify", "HEAD"])?;
    if !head.status_ok || String::from_utf8_lossy(&head.stdout).trim() != expected_head {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "task HEAD changed; re-read before committing",
        ));
    }
    let staged = crate::git_collab::run_git(
        root,
        &["diff", "--cached", "--name-only", "-z", "--no-renames"],
    )?;
    if !staged.status_ok {
        return Err(error("cannot verify staged paths"));
    }
    let staged =
        String::from_utf8(staged.stdout).map_err(|_| error("staged paths are not valid UTF-8"))?;
    for path in requested
        .iter()
        .map(String::as_str)
        .chain(staged.split('\0').filter(|p| !p.is_empty()))
    {
        peerpact_proto::lease::normalize_portable_segments(path, false)?;
        let path = Node::canonical_lease_path_at(Some(root), path)?;
        if !claim.session.owned_paths.iter().any(|owned| {
            path == *owned || path.strip_prefix(owned).is_some_and(|s| s.starts_with('/'))
        }) {
            return Err(ProtoError::new(
                ErrorCode::LeaseHeld,
                "task commit includes paths outside its owned scope",
            ));
        }
    }
    Ok(())
}
