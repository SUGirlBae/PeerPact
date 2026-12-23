//! Experimental opt-in signed projection of the existing local team ledger.
//! No remote task execution, distributed lock, or new database.
use crate::{
    direct_wake::{bound_pin, AuthenticatedBoard},
    peer::{frame::PeerFrame, sync::InboundOutcome},
    team_scope::{self, Claim},
    tools::{GitWorkspaceScope, Node},
};
use peerpact_crypto::PublicIdentity;
use peerpact_proto::{ErrorCode, ProtoError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Sqlite, Transaction};
use std::sync::atomic::Ordering;

pub(crate) const KIND: &str = "graph.task.status.v1";
const POLICY: &str = "task.status.policy.v1.";
const REMOTE: &str = "task.status.remote.v1.";
const OUT: &str = "task.status.outgoing.v1.";
const STRICT_FRESH: i64 = 120_000;
const ADVISORY_FRESH: i64 = 660_000;
const ADVISORY_HEARTBEAT: i64 = 600_000;
const HISTORY: i64 = 86_400_000;
const MAX_PEERS: usize = 64;
const MAX_STRICT: usize = 6;
const MAX_REPORT: usize = 48_000;
const MAX_CLAIMS: usize = 32;
type Result<T> = std::result::Result<T, ErrorCode>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub(crate) project_id: String,
    repo_alias: String,
    #[serde(default)]
    binding_digest: Option<String>,
    #[serde(default)]
    share_task_status: bool,
    #[serde(default)]
    share_branch_metadata: bool,
    #[serde(default)]
    share_file_metadata: bool,
    #[serde(default)]
    accept_branch_metadata: bool,
    #[serde(default)]
    accept_file_metadata: bool,
    #[serde(default)]
    require_clear_remote_status: bool,
    #[serde(default)]
    share_with: Vec<PublicIdentity>,
    #[serde(default)]
    accept_from: Vec<PublicIdentity>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Ownership {
    claim_id: String,
    generation: u64,
    task_handle: String,
    conversation_handle: String,
    run_handle: String,
    worktree_handle: String,
    epoch: u64,
    expires_at: i64,
    file_count: usize,
    branch: Option<String>,
    base_commit: Option<String>,
    paths: Option<Vec<String>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: u8,
    project_id: String,
    repo_alias: String,
    owner: PublicIdentity,
    revision: u64,
    generated_at_ms: i64,
    withdrawn: bool,
    coordinated: bool,
    complete: bool,
    branch_metadata: bool,
    file_metadata: bool,
    claims: Vec<Ownership>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Signed {
    observation: Observation,
    signature: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Received {
    received_at_ms: i64,
    signed: Signed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Queued {
    peer: PublicIdentity,
    revision: u64,
    msg_id: String,
    content_digest: String,
    queued_at_ms: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Outgoing {
    signed: Signed,
    queued: Vec<Queued>,
}

fn db(_: impl std::fmt::Debug) -> ErrorCode {
    ErrorCode::HashMismatch
}
fn error(code: ErrorCode, text: &str) -> ProtoError {
    ProtoError::new(code, text)
}
fn hash(s: &str) -> String {
    blake3::hash(s.as_bytes()).to_hex().to_string()
}
fn key(prefix: &str, project: &str) -> String {
    format!("{prefix}{}", hash(project))
}
fn remote_prefix(project: &str) -> String {
    format!("{}.", key(REMOTE, project))
}
fn remote_key(project: &str, id: &PublicIdentity) -> String {
    format!("{}{}", remote_prefix(project), id.signing_key)
}
fn safe_text(s: &str) -> bool {
    crate::egress_guard::inspect_and_redact(s, crate::egress_guard::EgressMode::AutoRedact)
        .is_ok_and(|o| o.redacted_count == 0)
}
fn label(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        && safe_text(s)
}
fn hex_valid(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn oid(s: &str) -> bool {
    hex_valid(s, 40) || hex_valid(s, 64)
}
fn valid_identity(p: &PublicIdentity) -> bool {
    hex_valid(&p.signing_key, 64) && hex_valid(&p.static_key, 64)
}
fn valid_path(path: &str) -> bool {
    path.len() <= 160
        && safe_text(path)
        && peerpact_proto::lease::normalize_portable_segments(path, false).is_ok()
        && peerpact_proto::canonical_lease_key(path).is_ok_and(|p| p == path)
}
fn valid_branch(branch: &str) -> bool {
    branch.len() <= 128
        && safe_text(branch)
        && crate::git_collab::validate_branch_name(branch).is_ok()
        && peerpact_proto::canonical_lease_key(branch).is_ok()
}
fn valid_policy(n: &Node, p: &Policy) -> bool {
    let own = n.public_identity();
    let ids = |list: &[PublicIdentity]| {
        list.len() <= MAX_PEERS
            && list.iter().enumerate().all(|(i, id)| {
                id != &own
                    && valid_identity(id)
                    && !list[..i].iter().any(|old| {
                        old.signing_key == id.signing_key || old.fingerprint == id.fingerprint
                    })
            })
    };
    label(&p.project_id, 128)
        && label(&p.repo_alias, 80)
        && ids(&p.share_with)
        && ids(&p.accept_from)
        && (!p.require_clear_remote_status
            || (p.share_task_status
                && p.share_branch_metadata
                && p.share_file_metadata
                && p.accept_branch_metadata
                && p.accept_file_metadata
                && !p.accept_from.is_empty()
                && p.accept_from.len() <= MAX_STRICT
                && p.accept_from.iter().all(|id| p.share_with.contains(id))))
}
async fn pin(
    tx: &mut Transaction<'_, Sqlite>,
    n: &Node,
    project: &str,
    id: &PublicIdentity,
) -> Result<bool> {
    let Ok((actual, role, scope)) = n.pinned_peer_identity(&id.fingerprint.to_hex()) else {
        return Ok(false);
    };
    if &actual != id || scope != project || !matches!(role.as_str(), "owner" | "collaborator") {
        return Ok(false);
    }
    bound_pin(tx, n, project, id, &role).await.map_err(db)
}
async fn policy(
    tx: &mut Transaction<'_, Sqlite>,
    n: &Node,
    project: &str,
) -> Result<Option<Policy>> {
    let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
        .bind(key(POLICY, project))
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
    match raw {
        None => Ok(None),
        Some(raw) => {
            let p: Policy = serde_json::from_str(&raw).map_err(db)?;
            if p.project_id != project || !valid_policy(n, &p) {
                return Err(ErrorCode::ConsentRequired);
            }
            Ok(Some(p))
        }
    }
}
fn binding(n: &Node, s: &GitWorkspaceScope) -> Result<String> {
    let common = crate::worktree_lease::LeaseRegistry::common_dir(&s.root).map_err(|e| e.code)?;
    let bytes = serde_json::to_vec(&(
        &s.project_id,
        &s.root,
        common,
        n.public_identity().signing_key,
    ))
    .map_err(db)?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}
fn binding_ok(n: &Node, p: &Policy, s: Option<&GitWorkspaceScope>) -> bool {
    !p.share_task_status
        || s.and_then(|s| binding(n, s).ok())
            .is_some_and(|h| p.binding_digest.as_deref() == Some(&h))
}
pub(crate) async fn install_policy(n: &Node, mut p: Policy) -> Result<()> {
    if !valid_policy(n, &p) {
        return Err(ErrorCode::ConsentRequired);
    }
    let scope = if p.share_task_status {
        Some(n.git_scope(Some(&p.project_id)).await.map_err(|e| e.code)?)
    } else {
        None
    };
    p.binding_digest = scope.as_ref().map(|s| binding(n, s)).transpose()?;
    let _guard = n.task_status_lock.lock().await;
    let mut tx = n
        .store
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db)?;
    if policy(&mut tx, n, &p.project_id).await?.is_none() {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_device WHERE k LIKE 'task.status.policy.v1.%'",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if count >= 16 {
            return Err(ErrorCode::RateLimited);
        }
    }
    for id in p.share_with.iter().chain(&p.accept_from) {
        if !pin(&mut tx, n, &p.project_id, id).await? {
            return Err(ErrorCode::ConsentRequired);
        }
    }
    sqlx::query(
        "INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
    )
    .bind(key(POLICY, &p.project_id))
    .bind(serde_json::to_string(&p).map_err(db)?)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    n.task_status_due.store(0, Ordering::Release);
    n.notify_ui(
        &p.project_id,
        "workflow",
        "task.status.policy",
        None,
        true,
        None,
    );
    Ok(())
}
pub(crate) async fn configured(n: &Node, project: &str) -> bool {
    let Ok(mut tx) = n.store.pool().begin().await else {
        return false;
    };
    policy(&mut tx, n, project).await.is_ok_and(|p| p.is_some())
}
fn opaque(domain: &str, parts: &[&str]) -> String {
    blake3::hash(&serde_json::to_vec(&(domain, parts)).unwrap_or_default())
        .to_hex()
        .to_string()
}
fn task_handle(project: &str, task: &str) -> String {
    opaque("task-status.task.v1", &[project, task])
}
fn project_claim(p: &Policy, c: &Claim) -> Option<Ownership> {
    if p.share_file_metadata && !c.session.owned_paths.iter().all(|p| valid_path(p)) {
        return None;
    }
    if p.share_branch_metadata && (!valid_branch(&c.branch) || !oid(&c.base_commit)) {
        return None;
    }
    Some(Ownership {
        claim_id: c.claim_id.clone(),
        generation: c.generation,
        task_handle: task_handle(&c.project_id, &c.session.task_id),
        conversation_handle: opaque(
            "task-status.conversation.v1",
            &[&c.project_id, &c.owner_key, &c.session.conversation_id],
        ),
        run_handle: opaque(
            "task-status.run.v1",
            &[&c.project_id, &c.owner_key, &c.session.team_run_id],
        ),
        worktree_handle: opaque(
            "task-status.worktree.v1",
            &[&c.project_id, &c.owner_key, &c.session.worktree_id],
        ),
        epoch: c.worktree_epoch,
        expires_at: c.expires_at,
        file_count: c.session.owned_paths.len(),
        branch: p.share_branch_metadata.then(|| c.branch.clone()),
        base_commit: p.share_branch_metadata.then(|| c.base_commit.clone()),
        paths: p.share_file_metadata.then(|| c.session.owned_paths.clone()),
    })
}
fn signed_bytes(o: &Observation) -> Result<Vec<u8>> {
    let mut b = b"peerpact-task-status-v1\0".to_vec();
    b.extend(serde_json::to_vec(o).map_err(db)?);
    Ok(b)
}
fn sign(n: &Node, o: Observation) -> Result<Signed> {
    let signature = hex::encode(n.identity().sign(&signed_bytes(&o)?));
    Ok(Signed {
        observation: o,
        signature,
    })
}
fn verify(s: &Signed) -> Result<()> {
    let sig = hex::decode(&s.signature).map_err(|_| ErrorCode::ConsentRequired)?;
    s.observation
        .owner
        .verify(&signed_bytes(&s.observation)?, &sig)
        .map_err(|_| ErrorCode::ConsentRequired)
}
fn valid_observation(o: &Observation, now: i64) -> bool {
    if o.schema != 1
        || !label(&o.project_id, 128)
        || !label(&o.repo_alias, 80)
        || !valid_identity(&o.owner)
        || o.revision == 0
        || o.generated_at_ms > now.saturating_add(60_000)
        || o.claims.len() > MAX_CLAIMS
    {
        return false;
    }
    if o.withdrawn
        && (!o.claims.is_empty()
            || o.complete
            || o.branch_metadata
            || o.file_metadata
            || o.coordinated)
    {
        return false;
    }
    if o.coordinated && (!o.branch_metadata || !o.file_metadata) {
        return false;
    }
    o.claims.iter().enumerate().all(|(i, c)| {
        [
            &c.claim_id,
            &c.task_handle,
            &c.conversation_handle,
            &c.run_handle,
            &c.worktree_handle,
        ]
        .iter()
        .all(|s| hex_valid(s, 64))
            && c.generation > 0
            && c.epoch > 0
            && c.expires_at > o.generated_at_ms
            && c.expires_at <= o.generated_at_ms.saturating_add(3_660_000)
            && c.file_count > 0
            && c.file_count <= 64
            && !o.claims[..i].iter().any(|q| q.claim_id == c.claim_id)
            && if o.branch_metadata {
                c.branch.as_deref().is_some_and(valid_branch)
                    && c.base_commit.as_deref().is_some_and(oid)
            } else {
                c.branch.is_none() && c.base_commit.is_none()
            }
            && if o.file_metadata {
                c.paths
                    .as_ref()
                    .is_some_and(|p| p.len() == c.file_count && p.iter().all(|s| valid_path(s)))
            } else {
                c.paths.is_none()
            }
    })
}
fn accepted(p: &Policy, o: &Observation) -> bool {
    p.accept_from.contains(&o.owner)
        && (!o.branch_metadata || p.accept_branch_metadata)
        && (!o.file_metadata || p.accept_file_metadata)
}
fn fresh(r: &Received, now: i64, strict: bool) -> bool {
    let w = if strict { STRICT_FRESH } else { ADVISORY_FRESH };
    r.received_at_ms <= now.saturating_add(1000)
        && r.received_at_ms > now.saturating_sub(w)
        && r.signed.observation.generated_at_ms <= now.saturating_add(60_000)
        && r.signed.observation.generated_at_ms > now.saturating_sub(w)
}
fn live(c: &Ownership, now: i64) -> bool {
    c.expires_at.saturating_add(60_000) > now
}
pub(crate) async fn apply(
    n: &Node,
    project: &str,
    severity: &str,
    detail: &str,
    auth: Option<&AuthenticatedBoard>,
) -> Result<InboundOutcome> {
    if detail.len() > MAX_REPORT || severity != "info" {
        return Err(ErrorCode::ConsentRequired);
    }
    let raw: Value = serde_json::from_str(detail).map_err(|_| ErrorCode::ConsentRequired)?;
    let owner = raw
        .get("observation")
        .and_then(|o| o.get("owner"))
        .and_then(Value::as_object)
        .ok_or(ErrorCode::ConsentRequired)?;
    if owner.len() != 3
        || !["signing_key", "static_key", "fingerprint"]
            .iter()
            .all(|k| owner.get(*k).is_some_and(Value::is_string))
    {
        return Err(ErrorCode::ConsentRequired);
    }
    let s: Signed = serde_json::from_value(raw).map_err(|_| ErrorCode::ConsentRequired)?;
    let o = &s.observation;
    let auth = auth.ok_or(ErrorCode::ConsentRequired)?;
    let now = peerpact_store::now_ms();
    if o.project_id != project
        || auth.project_id != project
        || auth.identity != o.owner
        || o.owner == n.public_identity()
        || !matches!(auth.role.as_str(), "owner" | "collaborator")
        || !valid_observation(o, now)
    {
        return Err(ErrorCode::ConsentRequired);
    }
    verify(&s)?;
    let mut tx = n
        .store
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db)?;
    let p = policy(&mut tx, n, project)
        .await?
        .ok_or(ErrorCode::ConsentRequired)?;
    if !accepted(&p, o) || !pin(&mut tx, n, project, &o.owner).await? {
        return Err(ErrorCode::ConsentRequired);
    }
    if o.generated_at_ms <= now.saturating_sub(HISTORY) {
        return Ok(InboundOutcome::ignored("expired task report ignored"));
    }
    let k = remote_key(project, &o.owner);
    let old: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
        .bind(&k)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
    if let Some(raw) = old {
        let prior: Received = serde_json::from_str(&raw).map_err(db)?;
        let rev = prior.signed.observation.revision;
        if o.revision < rev || (o.revision == rev && prior.signed == s) {
            return Ok(InboundOutcome::ignored("stale or duplicate task report"));
        }
        if o.revision == rev {
            return Err(ErrorCode::HashMismatch);
        }
    } else {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM local_device WHERE k LIKE ?")
            .bind(format!("{}%", remote_prefix(project)))
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
        if count >= 128 {
            return Err(ErrorCode::RateLimited);
        }
    }
    let record = Received {
        received_at_ms: now,
        signed: s.clone(),
    };
    sqlx::query(
        "INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
    )
    .bind(k)
    .bind(serde_json::to_string(&record).map_err(db)?)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    n.notify_ui(
        project,
        "workflow",
        "task.status.remote.committed",
        Some(opaque(
            "status.report.v1",
            &[project, &o.owner.signing_key, &o.revision.to_string()],
        )),
        true,
        None,
    );
    Ok(InboundOutcome {
        written: 1,
        event: None,
        summary: "signed task metadata stored (no execution)".into(),
    })
}
async fn snapshot(n: &Node, p: &Policy, now: i64) -> Result<Observation> {
    let mut o = Observation {
        schema: 1,
        project_id: p.project_id.clone(),
        repo_alias: p.repo_alias.clone(),
        owner: n.public_identity(),
        revision: 1,
        generated_at_ms: now,
        withdrawn: !p.share_task_status,
        coordinated: p.require_clear_remote_status,
        complete: false,
        branch_metadata: p.share_task_status && p.share_branch_metadata,
        file_metadata: p.share_task_status && p.share_file_metadata,
        claims: Vec::new(),
    };
    if o.withdrawn {
        return Ok(o);
    }
    let scope = match n.try_git_scope_for_status(&p.project_id).await {
        Ok(s) => s,
        Err(e) if e.code == ErrorCode::RateLimited => return Err(e.code),
        Err(_) => return Ok(o),
    };
    if !binding_ok(n, p, Some(&scope)) {
        return Ok(o);
    }
    o.complete = true;
    for c in team_scope::list(n, &scope)
        .await
        .map_err(db)?
        .iter()
        .filter(|c| c.expires_at > now)
    {
        if o.claims.len() >= MAX_CLAIMS {
            o.complete = false;
            break;
        }
        let Some(view) = project_claim(p, c) else {
            o.complete = false;
            continue;
        };
        o.claims.push(view);
        if serde_json::to_vec(&o).map_err(db)?.len() > MAX_REPORT - 1024 {
            o.claims.pop();
            o.complete = false;
            break;
        }
    }
    o.claims.sort_by(|a, b| a.claim_id.cmp(&b.claim_id));
    Ok(o)
}
fn digest(o: &Observation) -> Result<String> {
    let mut copy = o.clone();
    copy.revision = 0;
    copy.generated_at_ms = 0;
    Ok(blake3::hash(&serde_json::to_vec(&copy).map_err(db)?)
        .to_hex()
        .to_string())
}
fn heartbeat(p: &Policy) -> i64 {
    if !p.require_clear_remote_status {
        ADVISORY_HEARTBEAT
    } else {
        45_000.max((p.accept_from.len() as i64).saturating_mul(3_600_000) / 300)
    }
}
async fn pending(n: &Node, q: &Queued, project: &str) -> Result<bool> {
    let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE msg_id=? AND project_id=? AND lower(peer_fp)=lower(?) AND acked_at IS NULL").bind(&q.msg_id).bind(project).bind(q.peer.fingerprint.to_hex()).fetch_one(n.store.pool()).await.map_err(db)?;
    Ok(count > 0)
}
async fn publish_one(n: &Node, p: &Policy, now: i64, budget: &mut usize) -> Result<bool> {
    if p.share_with.is_empty() {
        return Ok(false);
    }
    let k = key(OUT, &p.project_id);
    let old: Option<Outgoing> = n
        .store
        .get_local(&k)
        .await
        .map_err(db)?
        .map(|s| serde_json::from_str(&s).map_err(db))
        .transpose()?;
    let mut next = snapshot(n, p, now).await?;
    let current_digest = digest(&next)?;
    let (signed, prior) = match old {
        Some(old)
            if digest(&old.signed.observation)? == current_digest
                && (old.signed.observation.withdrawn
                    || now.saturating_sub(old.signed.observation.generated_at_ms)
                        < heartbeat(p)) =>
        {
            (old.signed, old.queued)
        }
        Some(old) => {
            next.revision = old
                .signed
                .observation
                .revision
                .checked_add(1)
                .ok_or(ErrorCode::RateLimited)?;
            (sign(n, next)?, old.queued)
        }
        None => (sign(n, next)?, Vec::new()),
    };
    let mut queued = Vec::new();
    for q in prior {
        if p.share_with.contains(&q.peer) || pending(n, &q, &p.project_id).await? {
            queued.push(q)
        }
    }
    let mut out = Outgoing { signed, queued };
    n.store
        .set_local(&k, &serde_json::to_string(&out).map_err(db)?)
        .await
        .map_err(db)?;
    let detail = serde_json::to_string(&out.signed).map_err(db)?;
    if detail.len() > MAX_REPORT {
        return Err(ErrorCode::RateLimited);
    }
    let frame = PeerFrame::Telemetry {
        project_id: p.project_id.clone(),
        kind: KIND.into(),
        severity: "info".into(),
        detail_json: detail,
    };
    let revision = out.signed.observation.revision;
    let mut retry = false;
    for peer in &p.share_with {
        if let Some(q) = out.queued.iter().find(|q| q.peer == *peer) {
            if q.revision == revision {
                continue;
            }
            if pending(n, q, &p.project_id).await? {
                retry = true;
                continue;
            }
            let strict = p.require_clear_remote_status && p.accept_from.contains(peer);
            if !strict
                && q.content_digest == current_digest
                && now.saturating_sub(q.queued_at_ms) < ADVISORY_HEARTBEAT
            {
                continue;
            }
        }
        if out.queued.len() >= 128 && !out.queued.iter().any(|q| q.peer == *peer) {
            retry = true;
            continue;
        }
        if *budget == 0 {
            retry = true;
            break;
        }
        let mut tx = n.store.pool().begin().await.map_err(db)?;
        if !pin(&mut tx, n, &p.project_id, peer).await? {
            continue;
        }
        drop(tx);
        *budget -= 1;
        match n.enqueue_task_status_to(&p.project_id, peer, &frame).await {
            Ok(msg_id) => {
                out.queued.retain(|q| q.peer != *peer);
                out.queued.push(Queued {
                    peer: peer.clone(),
                    revision,
                    msg_id,
                    content_digest: current_digest.clone(),
                    queued_at_ms: now,
                });
                n.store
                    .set_local(&k, &serde_json::to_string(&out).map_err(db)?)
                    .await
                    .map_err(db)?
            }
            Err(_) => retry = true,
        }
    }
    Ok(retry)
}
/// Cheap gate for existing transport maintenance ticks; no extra polling task.
pub(crate) fn maintenance_due(n: &Node) -> bool {
    n.task_status_due.load(Ordering::Acquire) <= peerpact_store::now_ms()
}
pub(crate) async fn reconcile(n: &Node) {
    let now = peerpact_store::now_ms();
    if n.kill_switch.guard().is_err() || n.task_status_due.load(Ordering::Acquire) > now {
        return;
    }
    let Ok(_guard) = n.task_status_lock.try_lock() else {
        return;
    };
    if n.task_status_due.load(Ordering::Acquire) > now {
        return;
    }
    n.task_status_due
        .store(now.saturating_add(45_000), Ordering::Release);
    let rows: Vec<String> = match sqlx::query_scalar(
        "SELECT v FROM local_device WHERE k LIKE 'task.status.policy.v1.%' ORDER BY k LIMIT 16",
    )
    .fetch_all(n.store.pool())
    .await
    {
        Ok(r) => r,
        Err(_) => {
            n.task_status_due.fetch_min(now + 1000, Ordering::AcqRel);
            return;
        }
    };
    if rows.is_empty() {
        // No configured project: stop periodic DB reads until policy install or
        // a local task transition explicitly marks work due again.
        n.task_status_due.store(i64::MAX, Ordering::Release);
        return;
    }
    let mut budget = 64;
    for raw in rows {
        let Ok(p) = serde_json::from_str::<Policy>(&raw) else {
            continue;
        };
        if valid_policy(n, &p) && !matches!(publish_one(n, &p, now, &mut budget).await, Ok(false)) {
            n.task_status_due
                .fetch_min(now.saturating_add(5000), Ordering::AcqRel);
        }
    }
}
pub(crate) fn kick(n: &Node) {
    if n.task_status_due.load(Ordering::Acquire) != 0
        || n.task_status_dispatching.swap(true, Ordering::AcqRel)
    {
        return;
    }
    let n = n.clone();
    tokio::spawn(async move {
        let configured: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM local_device WHERE k LIKE 'task.status.policy.v1.%')",
        )
        .fetch_one(n.store.pool())
        .await
        .unwrap_or(0);
        if configured != 0 && n.kill_switch.guard().is_ok() {
            // A transition can mark due while the preceding projection holds
            // the reconcile lock. Retry coalesced work promptly, but never
            // spin a process or extend the normal heartbeat when idle.
            for _ in 0..4 {
                n.flush_outbox().await;
                if n.task_status_due.load(Ordering::Acquire) != 0 || n.kill_switch.guard().is_err()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        n.task_status_dispatching.store(false, Ordering::Release);
    });
}
struct PeerView {
    peer: PublicIdentity,
    status: &'static str,
    report: Option<Received>,
}
async fn remote_views(n: &Node, project: &str) -> Result<Option<(Policy, Vec<PeerView>)>> {
    let mut tx = n.store.pool().begin().await.map_err(db)?;
    let Some(p) = policy(&mut tx, n, project).await? else {
        return Ok(None);
    };
    let now = peerpact_store::now_ms();
    let mut peers = Vec::new();
    for peer in &p.accept_from {
        if !pin(&mut tx, n, project, peer).await? {
            peers.push(PeerView {
                peer: peer.clone(),
                status: "revoked_or_unbound",
                report: None,
            });
            continue;
        }
        let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
            .bind(remote_key(project, peer))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        let report = raw
            .and_then(|s| serde_json::from_str::<Received>(&s).ok())
            .filter(|r| {
                r.signed.observation.owner == *peer
                    && r.signed.observation.project_id == project
                    && accepted(&p, &r.signed.observation)
                    && valid_observation(&r.signed.observation, now)
                    && verify(&r.signed).is_ok()
            });
        let status = match &report {
            None => "unknown",
            Some(r) if r.signed.observation.withdrawn => "withdrawn",
            Some(r) if p.require_clear_remote_status && !r.signed.observation.coordinated => {
                "advisory_only"
            }
            Some(r) if !fresh(r, now, p.require_clear_remote_status) => "stale",
            Some(r) if r.signed.observation.repo_alias != p.repo_alias => "different_repo",
            Some(r) if !r.signed.observation.complete => "incomplete",
            Some(_) => "observed",
        };
        peers.push(PeerView {
            peer: peer.clone(),
            status,
            report,
        });
    }
    Ok(Some((p, peers)))
}
fn clear(peers: &[PeerView]) -> bool {
    !peers.is_empty()
        && peers.iter().all(|p| {
            p.status == "observed"
                && p.report.as_ref().is_some_and(|r| {
                    r.signed.observation.branch_metadata && r.signed.observation.file_metadata
                })
        })
}
fn overlap(a: &str, b: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    a == b
        || a.strip_prefix(&b).is_some_and(|s| s.starts_with('/'))
        || b.strip_prefix(&a).is_some_and(|s| s.starts_with('/'))
}
fn collision(a: &Ownership, b: &Ownership) -> bool {
    a.task_handle == b.task_handle
        || a.branch
            .as_ref()
            .zip(b.branch.as_ref())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        || a.paths
            .as_ref()
            .zip(b.paths.as_ref())
            .is_some_and(|(a, b)| a.iter().any(|a| b.iter().any(|b| overlap(a, b))))
}
pub(crate) async fn check_claim(
    n: &Node,
    s: &GitWorkspaceScope,
    task: &str,
    branch: &str,
    paths: &[String],
) -> std::result::Result<(), ProtoError> {
    let Some((p, peers)) = remote_views(n, &s.project_id)
        .await
        .map_err(|e| error(e, "task status unavailable"))?
    else {
        return Ok(());
    };
    if !p.require_clear_remote_status {
        return Ok(());
    }
    if !binding_ok(n, &p, Some(s)) {
        return Err(error(
            ErrorCode::LeaseHeld,
            "coordinated project binding changed; reauthorize sharing",
        ));
    }
    if !valid_branch(branch) || paths.is_empty() || paths.iter().any(|s| !valid_path(s)) {
        return Err(error(
            ErrorCode::ConsentRequired,
            "coordinated writer needs portable shareable paths/branch",
        ));
    }
    if !clear(&peers) {
        return Err(error(
            ErrorCode::LeaseHeld,
            "coordinated mutation blocked: remote ownership unknown, stale or incomplete",
        ));
    }
    let task = task_handle(&s.project_id, task);
    let now = peerpact_store::now_ms();
    if peers
        .iter()
        .filter_map(|p| p.report.as_ref())
        .flat_map(|r| r.signed.observation.claims.iter())
        .filter(|c| live(c, now))
        .any(|c| {
            c.task_handle == task
                || c.branch
                    .as_ref()
                    .is_some_and(|b| b.eq_ignore_ascii_case(branch))
                || c.paths
                    .as_ref()
                    .is_some_and(|p| p.iter().any(|a| paths.iter().any(|b| overlap(a, b))))
        })
    {
        return Err(error(
            ErrorCode::LeaseHeld,
            "coordinated mutation blocked: overlapping remote task, branch or paths",
        ));
    }
    Ok(())
}
pub(crate) async fn deny_generic(n: &Node, project: &str) -> std::result::Result<(), ProtoError> {
    let mut tx = n
        .store
        .pool()
        .begin()
        .await
        .map_err(|e| error(db(e), "task status policy unavailable"))?;
    if policy(&mut tx, n, project)
        .await
        .map_err(|e| error(e, "task status policy unavailable"))?
        .is_some_and(|p| p.require_clear_remote_status)
    {
        return Err(error(
            ErrorCode::LeaseHeld,
            "coordinated project requires exact task-scoped writer",
        ));
    }
    Ok(())
}
pub(crate) async fn check_integration(
    n: &Node,
    s: &GitWorkspaceScope,
) -> std::result::Result<(), ProtoError> {
    let Some((p, peers)) = remote_views(n, &s.project_id)
        .await
        .map_err(|e| error(e, "task status unavailable"))?
    else {
        return Ok(());
    };
    if p.require_clear_remote_status
        && (!binding_ok(n, &p, Some(s))
            || !clear(&peers)
            || peers.iter().filter_map(|p| p.report.as_ref()).any(|r| {
                r.signed
                    .observation
                    .claims
                    .iter()
                    .any(|c| live(c, peerpact_store::now_ms()))
            }))
    {
        return Err(error(
            ErrorCode::LeaseHeld,
            "coordinated integration needs fresh settled remote ownership",
        ));
    }
    Ok(())
}
pub(crate) async fn summary(
    n: &Node,
    project: &str,
    scope: Option<&GitWorkspaceScope>,
) -> Result<Value> {
    let Some((p, peers)) = remote_views(n, project).await? else {
        return Ok(json!({"enabled":false,"coordination":"disabled","peers":[],"conflicts":[]}));
    };
    let binding_ok = binding_ok(n, &p, scope);
    let local = if binding_ok && p.share_task_status {
        match scope {
            Some(s) => team_scope::list(n, s).await.map_err(db)?,
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let local_policy = Policy {
        share_branch_metadata: true,
        share_file_metadata: true,
        ..p.clone()
    };
    let mut all: Vec<(String, Ownership)> = local
        .iter()
        .filter_map(|c| {
            project_claim(&local_policy, c).map(|c| (n.public_identity().signing_key, c))
        })
        .collect();
    let now = peerpact_store::now_ms();
    for peer in &peers {
        if matches!(peer.status, "observed" | "incomplete") {
            if let Some(r) = &peer.report {
                all.extend(
                    r.signed
                        .observation
                        .claims
                        .iter()
                        .filter(|c| live(c, now))
                        .cloned()
                        .map(|c| (peer.peer.signing_key.clone(), c)),
                );
            }
        }
    }
    let mut conflicts = Vec::new();
    let mut budget = 100_000usize;
    let mut truncated = false;
    'pairs: for (i, (owner, a)) in all.iter().enumerate() {
        for (other, b) in &all[i + 1..] {
            if owner == other {
                continue;
            }
            let cost = 1 + a
                .paths
                .as_ref()
                .map_or(0, Vec::len)
                .saturating_mul(b.paths.as_ref().map_or(0, Vec::len));
            if budget < cost || conflicts.len() >= 128 {
                truncated = true;
                break 'pairs;
            }
            budget -= cost;
            if collision(a, b) {
                conflicts.push(json!({"claim_id":a.claim_id,"other_claim_id":b.claim_id,"owner_key":owner,"other_owner_key":other}));
            }
        }
    }
    let coordination = if !conflicts.is_empty() {
        "conflict"
    } else if binding_ok && !truncated && clear(&peers) {
        "observed_clear_not_exclusive"
    } else {
        "unknown"
    };
    Ok(
        json!({"enabled":true,"binding_current":binding_ok,"require_clear_remote_status":p.require_clear_remote_status,"repo_alias":p.repo_alias,"coordination":coordination,"conflicts":conflicts,"conflict_preview_truncated":truncated,"peers":peers.iter().map(|p|{
        let report=p.report.as_ref().map(|r|{
            let o=&r.signed.observation;
            let claims:Vec<_>=o.claims.iter().take(8).map(|c|{let mut c=c.clone();if let Some(paths)=c.paths.as_mut(){paths.truncate(8)};c}).collect();
            json!({"owner":o.owner,"revision":o.revision,"generated_at_ms":o.generated_at_ms,"repo_alias":o.repo_alias,"coordinated":o.coordinated,"complete":o.complete,"withdrawn":o.withdrawn,"claims":claims,"claims_total":o.claims.len(),"preview_truncated":o.claims.len()>8||o.claims.iter().any(|c|c.paths.as_ref().is_some_and(|p|p.len()>8))})
        });json!({"identity":p.peer,"status":p.status,"report":report})
    }).collect::<Vec<_>>() }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use peerpact_crypto::Identity;
    #[test]
    fn advisory_fifty_nodes_and_strict_six_have_bounded_heartbeat() {
        let peers: Vec<_> = (0..50).map(|_| Identity::generate().public()).collect();
        let mut p = Policy {
            project_id: "test".into(),
            repo_alias: "repo".into(),
            binding_digest: None,
            share_task_status: true,
            share_branch_metadata: false,
            share_file_metadata: false,
            accept_branch_metadata: false,
            accept_file_metadata: false,
            require_clear_remote_status: false,
            share_with: peers.clone(),
            accept_from: peers,
        };
        assert!(p.share_with.len() <= MAX_PEERS);
        assert_eq!(heartbeat(&p), 600_000);
        assert_eq!(p.share_with.len() as i64 * 3_600_000 / heartbeat(&p), 300);
        p.require_clear_remote_status = true;
        p.accept_from.truncate(MAX_STRICT);
        assert_eq!(heartbeat(&p), 72_000);
        assert!(heartbeat(&p) < STRICT_FRESH);
        assert_eq!(p.accept_from.len() as i64 * 3_600_000 / heartbeat(&p), 300);
    }
    #[test]
    fn replayed_receive_timestamp_cannot_make_old_signed_report_fresh() {
        let now = 1_800_000_000_000;
        let mut r = Received {
            received_at_ms: now,
            signed: Signed {
                signature: String::new(),
                observation: Observation {
                    schema: 1,
                    project_id: "test".into(),
                    repo_alias: "repo".into(),
                    owner: Identity::generate().public(),
                    revision: 1,
                    generated_at_ms: now - STRICT_FRESH - 1,
                    withdrawn: false,
                    coordinated: true,
                    complete: true,
                    branch_metadata: true,
                    file_metadata: true,
                    claims: Vec::new(),
                },
            },
        };
        assert!(!fresh(&r, now, true));
        r.signed.observation.generated_at_ms = now;
        r.received_at_ms = now - STRICT_FRESH - 1;
        assert!(!fresh(&r, now, true));
        r.received_at_ms = now;
        assert!(fresh(&r, now, true));
    }
}
