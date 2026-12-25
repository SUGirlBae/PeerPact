//! Explicitly opted-in structural Board observations. Neither an observation nor
//! its receipt is a Board message or an agent event. The two endpoints attest
//! separately; a remote receipt is a recipient report, not local delivery proof.
use peerpact_store::{NewMessage, StoreError};
use std::{collections::BTreeMap, sync::atomic::Ordering};

use peerpact_crypto::PublicIdentity;
use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use sqlx::{Row, Sqlite, Transaction};

use crate::{
    direct_wake::{bound_pin, AuthenticatedBoard},
    peer::{
        frame::{BoardMarker, PeerFrame},
        sync::InboundOutcome,
    },
    tools::Node,
};

pub(crate) const KIND: &str = "graph.board.observe.v1";
pub(crate) const PENDING: &str = "graph.board.pending.v1";
const MAX_PENDING_GLOBAL: i64 = 4096;
const DRAIN_BATCH: i64 = 32;
pub(crate) const MARKER: &str = "graph.observe.alpha.v1";
const TTL_MS: i64 = 86_400_000;
const MAX_PEERS: usize = 16;
const MAX_ROWS: i64 = 512;
const MAX_PROJECT_LEN: usize = 128;

type Result<T> = std::result::Result<T, ErrorCode>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    project_id: String,
    #[serde(default)]
    share_board_edges: bool,
    share_with: Vec<PublicIdentity>,
    accept_from: Vec<PublicIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    LocalPersisted,
    RecipientPersisted,
}

impl Phase {
    const fn label(self) -> &'static str {
        match self {
            Self::LocalPersisted => "intent",
            Self::RecipientPersisted => "receipt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: u8,
    project_id: String,
    edge_id: String,
    from: PublicIdentity,
    to: PublicIdentity,
    phase: Phase,
    created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct VisibleEdge {
    pub edge_id: String,
    pub from_fp: String,
    pub to_fp: String,
    pub ts_ms: i64,
    pub seq: i64,
    pub recipient_reported: bool,
}

fn valid_project(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PROJECT_LEN
        && p.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}
fn valid_hash(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn policy_key(p: &str) -> String {
    format!(
        "graph.observation.v1.{}",
        blake3::hash(p.as_bytes()).to_hex()
    )
}
fn is_sqlite_busy_err(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Database(db_err) => {
            if matches!(
                db_err.code().as_deref(),
                Some("5" | "6" | "261" | "517" | "518")
            ) {
                return true;
            }
            let msg = db_err.message().to_ascii_lowercase();
            msg.contains("database is locked")
                || msg.contains("database is busy")
                || msg.contains("table is locked")
        }
        _ => false,
    }
}

fn classify_db_err(err: sqlx::Error, op: &'static str) -> ErrorCode {
    if is_sqlite_busy_err(&err) {
        tracing::warn!(
            diag = "graph_obs.db_busy",
            op,
            "graph observation deferred on sqlite busy"
        );
        ErrorCode::RateLimited
    } else {
        tracing::warn!(
            diag = "graph_obs.db_storage",
            op,
            "graph observation storage error"
        );
        ErrorCode::HashMismatch
    }
}

fn serialize_err(_: serde_json::Error, op: &'static str) -> ErrorCode {
    tracing::warn!(
        diag = "graph_obs.db_storage",
        op,
        "graph observation serialization error"
    );
    ErrorCode::HashMismatch
}

async fn begin_immediate_write_tx<'a>(
    node: &'a Node,
    op: &'static str,
) -> Result<Transaction<'a, Sqlite>> {
    let mut tx = node
        .store
        .pool()
        .begin()
        .await
        .map_err(|err| classify_db_err(err, op))?;
    // Acquire RESERVED before any SELECT (matching roster::begin_live_membership_tx)
    // so SQLite honors busy_timeout instead of returning SQLITE_BUSY_SNAPSHOT.
    sqlx::query("UPDATE local_device SET v = v WHERE k = ?")
        .bind("__peerpact_graph_obs_write_lock__")
        .execute(&mut *tx)
        .await
        .map_err(|err| classify_db_err(err, op))?;
    Ok(tx)
}

async fn begin_immediate_store_tx<'a>(
    node: &'a Node,
) -> std::result::Result<Transaction<'a, Sqlite>, StoreError> {
    let mut tx = node.store.pool().begin().await?;
    sqlx::query("UPDATE local_device SET v = v WHERE k = ?")
        .bind("__peerpact_graph_obs_write_lock__")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

fn allowed_role(role: &str) -> bool {
    matches!(role, "collaborator" | "owner")
}

async fn current_pin(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    project: &str,
    identity: &PublicIdentity,
    op: &'static str,
) -> Result<bool> {
    let Ok((actual, role, scope)) = node.pinned_peer_identity(&identity.fingerprint.to_hex())
    else {
        return Ok(false);
    };
    if &actual != identity || scope != project || !allowed_role(&role) {
        return Ok(false);
    }
    bound_pin(tx, node, project, identity, &role)
        .await
        .map_err(|err| match err {
            StoreError::Sqlx(sqlx_err) => classify_db_err(sqlx_err, op),
            _ => {
                tracing::warn!(
                    diag = "graph_obs.db_storage",
                    op,
                    "graph observation storage error"
                );
                ErrorCode::HashMismatch
            }
        })
}

fn valid_policy(node: &Node, p: &Policy) -> bool {
    let own = node.public_identity();
    let valid = |ids: &[PublicIdentity]| {
        ids.len() <= MAX_PEERS
            && ids.iter().enumerate().all(|(i, id)| {
                id != &own
                    && valid_hash(&id.signing_key)
                    && valid_hash(&id.static_key)
                    && !ids[..i].iter().any(|old| old.signing_key == id.signing_key)
            })
    };
    valid_project(&p.project_id) && valid(&p.share_with) && valid(&p.accept_from)
}

/// Local control endpoint only. Empty lists withdraw approval; a caller must
/// supply exact reciprocal bound-v2 identities. No wildcard project or peer.
pub(crate) async fn install_policy(node: &Node, p: Policy) -> Result<()> {
    if !valid_policy(node, &p) {
        return Err(ErrorCode::ConsentRequired);
    }
    let _reconcile = node.graph_pending_lock.lock().await;
    let mut tx = begin_immediate_write_tx(node, "install_policy").await?;
    for id in p.share_with.iter().chain(&p.accept_from) {
        if !current_pin(&mut tx, node, &p.project_id, id, "install_policy").await? {
            return Err(ErrorCode::ConsentRequired);
        }
    }
    sqlx::query(
        "INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
    )
    .bind(policy_key(&p.project_id))
    .bind(serde_json::to_string(&p).map_err(|err| serialize_err(err, "install_policy"))?)
    .execute(&mut *tx)
    .await
    .map_err(|err| classify_db_err(err, "install_policy"))?;
    tx.commit()
        .await
        .map_err(|err| classify_db_err(err, "install_policy"))?;
    node.notify_ui(
        &p.project_id,
        "graph",
        "graph.observation.policy",
        None,
        false,
        None,
    );
    Ok(())
}

async fn policy(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    project: &str,
    op: &'static str,
) -> Result<Option<Policy>> {
    let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
        .bind(policy_key(project))
        .fetch_optional(&mut **tx)
        .await
        .map_err(|err| classify_db_err(err, op))?;
    Ok(raw
        .and_then(|s| serde_json::from_str::<Policy>(&s).ok())
        .filter(|p| p.project_id == project && valid_policy(node, p)))
}

/// A project operator can opt in once; a per-post false always suppresses
/// sharing. No policy or private/broadcast post => no automatic marker.
pub(crate) async fn prepare_markers(
    node: &Node,
    project: &str,
    directed: bool,
    request: Option<bool>,
    markers: &mut Vec<BoardMarker>,
) {
    if !directed || request == Some(false) {
        markers.retain(|m| m.kind != MARKER);
        return;
    }
    if consent(markers) {
        return;
    }
    let automatic = if request == Some(true) {
        true
    } else {
        let mut tx = match node.store.pool().begin().await {
            Ok(v) => v,
            Err(_) => return,
        };
        let enabled = policy(&mut tx, node, project, "prepare_markers")
            .await
            .ok()
            .flatten()
            .is_some_and(|p| p.share_board_edges && !p.share_with.is_empty());
        if tx.rollback().await.is_err() {
            // Optional metadata emission must not proceed on a failed policy
            // transaction, and diagnostics must not contain project or policy data.
            tracing::warn!("graph policy transaction cleanup failed; metadata omitted");
            return;
        }
        enabled
    };
    if automatic {
        markers.push(BoardMarker {
            kind: MARKER.into(),
            goal_id: None,
            task_id: None,
        });
    }
}

fn consent(markers: &[BoardMarker]) -> bool {
    markers
        .iter()
        .any(|m| m.kind == MARKER && m.goal_id.is_none() && m.task_id.is_none())
}

pub(crate) fn edge_id(
    project: &str,
    msg: &str,
    from: &PublicIdentity,
    to: &PublicIdentity,
) -> String {
    let material = serde_json::to_vec(&(
        project,
        msg,
        &from.signing_key,
        &from.static_key,
        &to.signing_key,
        &to.static_key,
    ))
    .unwrap_or_default();
    hex::encode(blake3::derive_key(
        "PeerPact graph observation edge v1",
        &material,
    ))
}

fn event_id(o: &Observation) -> String {
    let material = serde_json::to_vec(&(
        &o.project_id,
        &o.edge_id,
        &o.from.signing_key,
        &o.to.signing_key,
        o.phase.label(),
    ))
    .unwrap_or_default();
    format!(
        "graph-observed:{}",
        hex::encode(blake3::derive_key(
            "PeerPact graph observation event v1",
            &material
        ))
    )
}

/// Local-only stage. The destination is the exact observer key at consent time;
/// subsequent policy changes cannot retroactively add an observer.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingObservation {
    observation: Observation,
    observer: PublicIdentity,
}

fn store_code(code: ErrorCode) -> StoreError {
    StoreError::Protocol(code.into())
}

async fn stage(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    message: &NewMessage<'_>,
    from: PublicIdentity,
    to: PublicIdentity,
    phase: Phase,
) -> std::result::Result<bool, StoreError> {
    let project = message.project_id;
    let Some(p) = policy(tx, node, project, "stage")
        .await
        .map_err(store_code)?
    else {
        return Ok(false);
    };
    let own = node.public_identity();
    let other = if own == from { &to } else { &from };
    if !current_pin(tx, node, project, other, "stage")
        .await
        .map_err(store_code)?
    {
        return Ok(false);
    }
    let obs = Observation {
        schema: 1,
        project_id: project.into(),
        edge_id: edge_id(project, message.msg_id, &from, &to),
        from,
        to,
        phase,
        created_at_ms: message.created_at,
    };
    let now = peerpact_store::now_ms();
    sqlx::query("DELETE FROM telemetry_events WHERE kind=? AND created_at<=?")
        .bind(PENDING)
        .bind(now.saturating_sub(TTL_MS))
        .execute(&mut **tx)
        .await?;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE project_id=? AND kind=?")
            .bind(project)
            .bind(PENDING)
            .fetch_one(&mut **tx)
            .await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE kind=?")
        .bind(PENDING)
        .fetch_one(&mut **tx)
        .await?;
    let mut room = (MAX_ROWS - count).min(MAX_PENDING_GLOBAL - total);
    let mut staged = false;
    for id in p.share_with {
        if id == obs.from
            || id == obs.to
            || !current_pin(tx, node, project, &id, "stage")
                .await
                .map_err(store_code)?
        {
            continue;
        }
        if room <= 0 {
            // Saturation is intentionally bounded: do not block normal Board
            // communication solely because optional observers are backlogged.
            tracing::warn!(
                project,
                "graph pending capacity exhausted; metadata observation omitted"
            );
            break;
        }
        let pending_id = format!("graph-pending:{}:{}", event_id(&obs), id.signing_key);
        let detail = serde_json::to_string(&PendingObservation {
            observation: obs.clone(),
            observer: id.clone(),
        })
        .map_err(|_| store_code(ErrorCode::HashMismatch))?;
        let rows = sqlx::query("INSERT INTO telemetry_events(event_id,project_id,kind,severity,peer_fp,detail_json,created_at) VALUES(?,?,?,'info',?,?,?) ON CONFLICT(event_id) DO NOTHING")
            .bind(&pending_id).bind(project).bind(PENDING).bind(id.fingerprint.to_hex()).bind(detail).bind(obs.created_at_ms)
            .execute(&mut **tx).await?.rows_affected();
        if rows > 0 {
            room -= 1;
            staged = true;
        }
    }
    Ok(staged)
}

/// Atomic Board insertion helper shared by both legacy and wake-qualified routes.
/// Only this module's locally authenticated call sites can supply graph intent.
pub(crate) async fn insert_row(
    tx: &mut Transaction<'_, Sqlite>,
    message: &NewMessage<'_>,
) -> std::result::Result<bool, StoreError> {
    Ok(sqlx::query("INSERT INTO messages(msg_id,project_id,channel_id,seq,author_fp,kind,body_json,ref_seq,created_at,received_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(msg_id) DO NOTHING")
        .bind(message.msg_id).bind(message.project_id).bind(message.channel_id).bind(message.seq).bind(message.author_fp)
        .bind(message.kind).bind(message.body_json).bind(message.ref_seq).bind(message.created_at).bind(peerpact_store::now_ms())
        .execute(&mut **tx).await?.rows_affected() == 1)
}

pub(crate) async fn insert_local(
    node: &Node,
    message: &NewMessage<'_>,
    to: Option<&str>,
    markers: &[BoardMarker],
) -> std::result::Result<(), StoreError> {
    let target = to
        .filter(|_| consent(markers))
        .and_then(|fp| node.pinned_peer_identity(fp).ok())
        .filter(|(_, role, scope)| scope == message.project_id && allowed_role(role));
    let Some((target, _, _)) = target else {
        return node.store.insert_message(message).await;
    };
    let mut tx = begin_immediate_store_tx(node).await?;
    let inserted = insert_row(&mut tx, message).await?;
    let staged = if inserted {
        stage(
            &mut tx,
            node,
            message,
            node.public_identity(),
            target,
            Phase::LocalPersisted,
        )
        .await?
    } else {
        false
    };
    tx.commit().await?;
    if staged {
        node.graph_pending.store(true, Ordering::Release);
    }
    Ok(())
}

fn inbound_consent(
    message: &NewMessage<'_>,
    auth: Option<&AuthenticatedBoard>,
) -> Option<PublicIdentity> {
    let auth = auth.filter(|a| {
        a.project_id == message.project_id
            && allowed_role(&a.role)
            && a.identity.fingerprint.to_hex() == message.author_fp
    })?;
    // Body markers derive from the authenticated decoded frame; the recovery
    // record itself carries only structured metadata and exact public keys.
    let value: serde_json::Value = serde_json::from_str(message.body_json).ok()?;
    let markers: Vec<BoardMarker> = serde_json::from_value(value.get("markers")?.clone()).ok()?;
    consent(&markers).then(|| auth.identity.clone())
}

pub(crate) async fn stage_inbound(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    message: &NewMessage<'_>,
    auth: Option<&AuthenticatedBoard>,
) -> std::result::Result<bool, StoreError> {
    let Some(author) = inbound_consent(message, auth) else {
        return Ok(false);
    };
    stage(
        tx,
        node,
        message,
        author,
        node.public_identity(),
        Phase::RecipientPersisted,
    )
    .await
}

pub(crate) async fn insert_inbound(
    node: &Node,
    message: &NewMessage<'_>,
    auth: Option<&AuthenticatedBoard>,
    receipt: Option<&crate::board_receipt::persistence::InboundReceipt<'_>>,
) -> std::result::Result<bool, StoreError> {
    if receipt.is_none() && inbound_consent(message, auth).is_none() {
        return node.store.insert_message_if_new(message).await;
    }
    let mut tx = begin_immediate_store_tx(node).await?;
    let inserted = insert_row(&mut tx, message).await?;
    let staged = inserted && stage_inbound(&mut tx, node, message, auth).await?;
    if let Some(receipt) = receipt {
        if let Err(err) = receipt.stage(&mut tx, node, message, inserted).await {
            tx.rollback().await?;
            return Err(err);
        }
    }
    tx.commit().await?;
    if staged {
        node.graph_pending.store(true, Ordering::Release);
    }
    Ok(inserted)
}

async fn approved(node: &Node, pending: &PendingObservation) -> Result<bool> {
    let obs = &pending.observation;
    let own = node.public_identity();
    let other = match obs.phase {
        Phase::LocalPersisted if obs.from == own => &obs.to,
        Phase::RecipientPersisted if obs.to == own => &obs.from,
        _ => return Ok(false),
    };
    if !valid_project(&obs.project_id)
        || obs.created_at_ms <= peerpact_store::now_ms().saturating_sub(TTL_MS)
    {
        return Ok(false);
    }
    let mut tx = node
        .store
        .pool()
        .begin()
        .await
        .map_err(|err| classify_db_err(err, "approved"))?;
    let found = if let Some(p) = policy(&mut tx, node, &obs.project_id, "approved").await? {
        p.share_with.contains(&pending.observer)
            && pending.observer != obs.from
            && pending.observer != obs.to
            && current_pin(&mut tx, node, &obs.project_id, other, "approved").await?
            && current_pin(
                &mut tx,
                node,
                &obs.project_id,
                &pending.observer,
                "approved",
            )
            .await?
    } else {
        false
    };
    tx.commit()
        .await
        .map_err(|err| classify_db_err(err, "approved"))?;
    Ok(found)
}

/// Drain a bounded batch only from the existing transport flush/retry machinery.
/// The hint starts true after process restart; no ongoing query when idle.
/// Delete only after durable queue, so a crash after queue and before deletion
/// may re-seal, but observer semantic dedup remains authoritative.
pub(crate) async fn reconcile(node: &Node) {
    if !node.graph_pending.load(Ordering::Acquire) || node.kill_switch.guard().is_err() {
        return;
    }
    let Ok(_guard) = node.graph_pending_lock.try_lock() else {
        return;
    };
    if !node.graph_pending.swap(false, Ordering::AcqRel) {
        return;
    }
    let cursor = node.graph_pending_cursor.load(Ordering::Relaxed);
    let rows = sqlx::query("SELECT rowid,event_id,detail_json FROM telemetry_events WHERE kind=? AND rowid>? ORDER BY rowid LIMIT ?")
        .bind(PENDING).bind(cursor).bind(DRAIN_BATCH).fetch_all(node.store.pool()).await;
    let Ok(rows) = rows else {
        node.graph_pending.store(true, Ordering::Release);
        return;
    };
    let full = rows.len() == DRAIN_BATCH as usize;
    let next_cursor = if full {
        rows.last()
            .and_then(|r| r.try_get::<i64, _>("rowid").ok())
            .unwrap_or(0)
    } else {
        0
    };
    node.graph_pending_cursor
        .store(next_cursor, Ordering::Relaxed);
    // Rotating cursor prevents a failed observer from monopolizing a batch.
    let mut retry = full;
    for row in rows {
        let Ok(id) = row.try_get::<String, _>("event_id") else {
            retry = true;
            continue;
        };
        let pending = row
            .try_get::<String, _>("detail_json")
            .ok()
            .and_then(|s| serde_json::from_str::<PendingObservation>(&s).ok());
        let remove = if let Some(pending) = pending {
            match approved(node, &pending).await {
                Ok(false) => true,
                Err(_) => false,
                Ok(true) => {
                    let obs = pending.observation;
                    let frame = PeerFrame::Telemetry {
                        project_id: obs.project_id.clone(),
                        kind: KIND.into(),
                        severity: "info".into(),
                        detail_json: match serde_json::to_string(&obs) {
                            Ok(s) => s,
                            Err(_) => {
                                retry = true;
                                continue;
                            }
                        },
                    };
                    node.enqueue_graph_frame_to(&obs.project_id, &pending.observer, &frame)
                        .await
                        == Ok(true)
                }
            }
        } else {
            true
        };
        if remove {
            if sqlx::query("DELETE FROM telemetry_events WHERE event_id=? AND kind=?")
                .bind(id)
                .bind(PENDING)
                .execute(node.store.pool())
                .await
                .is_err()
            {
                retry = true;
            }
        } else {
            retry = true;
        }
    }
    if !retry && cursor != 0 {
        retry = sqlx::query_scalar::<_, i64>(
            "SELECT EXISTS(SELECT 1 FROM telemetry_events WHERE kind=?)",
        )
        .bind(PENDING)
        .fetch_one(node.store.pool())
        .await
        .unwrap_or(1)
            != 0;
    }
    if retry {
        node.graph_pending.store(true, Ordering::Release);
    }
}

fn observation_valid(node: &Node, o: &Observation, now: i64) -> bool {
    o.schema == 1
        && valid_project(&o.project_id)
        && valid_hash(&o.edge_id)
        && o.from != o.to
        && o.from != node.public_identity()
        && o.to != node.public_identity()
        && valid_hash(&o.from.signing_key)
        && valid_hash(&o.from.static_key)
        && valid_hash(&o.to.signing_key)
        && valid_hash(&o.to.static_key)
        && o.created_at_ms > now.saturating_sub(TTL_MS)
        && o.created_at_ms <= now.saturating_add(60_000)
}

/// Reserved telemetry kind; does NOT invoke legacy telemetry handling or EventQueue.
/// Authenticated correspondent must be one endpoint, exact phase role and project.
pub(crate) async fn apply(
    node: &Node,
    project: &str,
    severity: &str,
    detail: &str,
    auth: Option<&AuthenticatedBoard>,
) -> Result<InboundOutcome> {
    let now = peerpact_store::now_ms();
    if severity != "info" || detail.len() > 2048 {
        tracing::debug!(
            diag = "graph_obs.invalid_severity",
            "graph observation rejected"
        );
        return Err(ErrorCode::ConsentRequired);
    }
    let raw: serde_json::Value = serde_json::from_str(detail).map_err(|_| {
        tracing::debug!(
            diag = "graph_obs.malformed_payload",
            "graph observation json malformed"
        );
        ErrorCode::ConsentRequired
    })?;
    for key in ["from", "to"] {
        let obj = raw
            .get(key)
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                tracing::debug!(
                    diag = "graph_obs.malformed_payload",
                    "graph observation endpoint missing"
                );
                ErrorCode::ConsentRequired
            })?;
        if obj.len() != 3
            || !["signing_key", "static_key", "fingerprint"]
                .iter()
                .all(|k| obj.get(*k).is_some_and(serde_json::Value::is_string))
        {
            tracing::debug!(
                diag = "graph_obs.malformed_payload",
                "graph observation endpoint invalid"
            );
            return Err(ErrorCode::ConsentRequired);
        }
    }
    let o: Observation = serde_json::from_value(raw).map_err(|_| {
        tracing::debug!(
            diag = "graph_obs.malformed_payload",
            "graph observation schema invalid"
        );
        ErrorCode::ConsentRequired
    })?;
    let auth = auth.ok_or_else(|| {
        tracing::debug!(
            diag = "graph_obs.unauthenticated",
            "graph observation missing auth"
        );
        ErrorCode::ConsentRequired
    })?;
    let reporter = match o.phase {
        Phase::LocalPersisted => &o.from,
        Phase::RecipientPersisted => &o.to,
    };
    if o.project_id != project || auth.project_id != project {
        tracing::debug!(
            diag = "graph_obs.project_mismatch",
            "graph observation project mismatch"
        );
        return Err(ErrorCode::ConsentRequired);
    }
    if &auth.identity != reporter || !allowed_role(&auth.role) {
        tracing::debug!(
            diag = "graph_obs.unauthenticated",
            "graph observation reporter mismatch"
        );
        return Err(ErrorCode::ConsentRequired);
    }
    if !observation_valid(node, &o, now) {
        tracing::debug!(
            diag = "graph_obs.malformed_payload",
            "graph observation failed validation"
        );
        return Err(ErrorCode::ConsentRequired);
    }
    let mut tx = begin_immediate_write_tx(node, "apply").await?;
    let p = policy(&mut tx, node, project, "apply")
        .await?
        .ok_or_else(|| {
            tracing::debug!(
                diag = "graph_obs.policy_denied",
                "graph observation policy absent"
            );
            ErrorCode::ConsentRequired
        })?;
    if !p.accept_from.contains(reporter)
        || !p.accept_from.contains(&o.from)
        || !p.accept_from.contains(&o.to)
    {
        tracing::debug!(
            diag = "graph_obs.policy_denied",
            "graph observation peer not accepted"
        );
        return Err(ErrorCode::ConsentRequired);
    }
    if !current_pin(&mut tx, node, project, &o.from, "apply").await?
        || !current_pin(&mut tx, node, project, &o.to, "apply").await?
    {
        tracing::debug!(
            diag = "graph_obs.pin_mismatch",
            "graph observation pin mismatch"
        );
        return Err(ErrorCode::ConsentRequired);
    }
    // The write and bound retention check serialize through SQLite. Do not
    // evict within validity horizon (would let a semantically replayed event
    // count twice after eviction). Expired observations are rejected above.
    sqlx::query("DELETE FROM telemetry_events WHERE kind=? AND created_at<=?")
        .bind(KIND)
        .bind(now.saturating_sub(TTL_MS))
        .execute(&mut *tx)
        .await
        .map_err(|err| classify_db_err(err, "apply"))?;
    let id = event_id(&o);
    let existing: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE event_id=?")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| classify_db_err(err, "apply"))?;
    if existing != 0 {
        tx.commit()
            .await
            .map_err(|err| classify_db_err(err, "apply"))?;
        return Ok(InboundOutcome::ignored("graph observation duplicate"));
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE project_id=? AND kind=?")
            .bind(project)
            .bind(KIND)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| classify_db_err(err, "apply"))?;
    if count >= MAX_ROWS {
        return Err(ErrorCode::RateLimited);
    }
    let row = sqlx::query("INSERT INTO telemetry_events(event_id,project_id,kind,severity,peer_fp,detail_json,created_at) VALUES(?,?,?,'info',?,?,?)")
        .bind(&id)
        .bind(project)
        .bind(KIND)
        .bind(reporter.fingerprint.to_hex())
        .bind(serde_json::to_string(&o).map_err(|err| serialize_err(err, "apply"))?)
        .bind(o.created_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(|err| classify_db_err(err, "apply"))?;
    let _seq = row.last_insert_rowid();
    tx.commit()
        .await
        .map_err(|err| classify_db_err(err, "apply"))?;
    // Actual durable write precedes notification; no raw frame/body or model event.
    node.notify_ui(
        project,
        "graph",
        "graph.observation.committed",
        Some(o.edge_id),
        true,
        None,
    );
    Ok(InboundOutcome {
        written: 1,
        event: None,
        summary: "graph observation committed (metadata only)".into(),
    })
}

/// Query a selected project, recheck both current pins and observer grants on
/// every read; no general telemetry view, no unscoped cross-project graph.
pub(crate) async fn visible(node: &Node, project: &str) -> Result<Vec<VisibleEdge>> {
    let now = peerpact_store::now_ms();
    let mut tx = node
        .store
        .pool()
        .begin()
        .await
        .map_err(|err| classify_db_err(err, "visible"))?;
    let Some(p) = policy(&mut tx, node, project, "visible").await? else {
        return Ok(Vec::new());
    };
    // At most 16 exact peer verifications per project snapshot, not two
    // Ed25519 transcript verifications per historical report.
    let mut approved = Vec::new();
    for identity in p.accept_from {
        if current_pin(&mut tx, node, project, &identity, "visible").await? {
            approved.push(identity);
        }
    }
    let rows = sqlx::query("SELECT rowid,detail_json FROM telemetry_events WHERE kind=? AND project_id=? AND created_at>? ORDER BY rowid LIMIT 512")
        .bind(KIND)
        .bind(project)
        .bind(now.saturating_sub(TTL_MS))
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| classify_db_err(err, "visible"))?;
    let mut intents: BTreeMap<String, (Observation, i64)> = BTreeMap::new();
    let mut receipts: BTreeMap<String, Observation> = BTreeMap::new();
    for row in rows {
        let detail: String = row
            .try_get("detail_json")
            .map_err(|err| classify_db_err(err, "visible"))?;
        let Ok(o) = serde_json::from_str::<Observation>(&detail) else {
            continue;
        };
        if o.project_id != project
            || !observation_valid(node, &o, now)
            || !approved.contains(&o.from)
            || !approved.contains(&o.to)
        {
            continue;
        }
        let key = o.edge_id.clone();
        match o.phase {
            Phase::LocalPersisted => {
                intents.insert(
                    key,
                    (
                        o,
                        row.try_get("rowid")
                            .map_err(|err| classify_db_err(err, "visible"))?,
                    ),
                );
            }
            Phase::RecipientPersisted => {
                receipts.insert(key, o);
            }
        }
    }
    tx.commit()
        .await
        .map_err(|err| classify_db_err(err, "visible"))?;
    Ok(intents
        .into_iter()
        .map(|(id, (a, seq))| VisibleEdge {
            recipient_reported: receipts
                .get(&id)
                .is_some_and(|b| b.from == a.from && b.to == a.to),
            edge_id: id,
            from_fp: a.from.fingerprint.to_hex(),
            to_fp: a.to.fingerprint.to_hex(),
            ts_ms: a.created_at_ms,
            seq,
        })
        .collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::{
        bound_auth::{import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions},
        InProcessRelaySink, Ports, SealedFrame,
    };
    use peerpact_crypto::Identity;
    use peerpact_relay::Relay;
    use peerpact_store::Store;
    use serde_json::json;
    use std::{sync::Arc, time::Duration};
    const P: &str = "graph-observer-lab";

    async fn make(dir: &std::path::Path, relay: &Relay) -> Node {
        let node = Node::with_identity(
            Store::open_with_additive_migrations(&dir.join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            Identity::generate(),
            None,
            dir.join("blobs"),
        )
        .unwrap();
        relay.register_in(P, &node.device_fp).unwrap();
        node.set_sink(Arc::new(InProcessRelaySink::new(
            relay.clone(),
            node.device_fp.clone(),
        )));
        node
    }
    fn opts() -> BoundAuthOptions {
        BoundAuthOptions {
            project_id: P.into(),
            display_name: "synthetic-observer".into(),
            peer_endpoint: None,
            relay_url: None,
            ttl_secs: 600,
        }
    }
    async fn pair(a: &Node, b: &Node) {
        let open = open_bound_auth(a, opts()).await.unwrap();
        let reply = reply_bound_auth(b, &open, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(a, &reply, P, "collaborator")
            .await
            .unwrap();
    }
    async fn deliver(relay: &Relay, node: &Node, expected: usize) {
        let frames = relay.drain_in(P, &node.device_fp).unwrap();
        assert_eq!(frames.len(), expected);
        for f in frames {
            let sealed = serde_json::from_slice::<SealedFrame>(&f.ciphertext).unwrap();
            node.handle_inbound_frame(&sealed).await.unwrap();
            relay.ack_in(P, &node.device_fp, f.delivery_seq).unwrap();
        }
    }
    async fn post(a: &Node, b: &Node, marked: bool, visibility: Option<bool>) -> String {
        let mut args = json!({"project_id":P,"to":b.device_fp,"text":"PRIVATE synthetic content should never reach third observer","channel":"general","thread_id":"private-local-session-abc"});
        if marked {
            args["markers"] = json!([MARKER]);
        }
        if let Some(v) = visibility {
            args["observe_graph"] = json!(v);
        }
        let res = a.call("peerpact_board_post", &args).await;
        assert_eq!(res["ok"], true, "{res}");
        res["data"]["msg_id"].as_str().unwrap().to_owned()
    }

    async fn reopen_node(node: Node, path: &std::path::Path) -> Node {
        let own = Identity::from_secret_bytes(
            &node.identity().signing_secret_bytes(),
            &node.identity().static_secret_bytes(),
        )
        .unwrap();
        let sink = node.sink().unwrap();
        drop(node);
        let reopened = Node::with_identity(
            Store::open_with_additive_migrations(&path.join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            own,
            None,
            path.join("blobs"),
        )
        .unwrap();
        reopened.set_sink(sink);
        reopened.restore_persisted_sessions().await.unwrap();
        reopened
    }

    async fn pending_count(node: &Node) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE kind=?")
            .bind(PENDING)
            .fetch_one(node.store.pool())
            .await
            .unwrap()
    }

    // Only compiled into the unit-test harness. The parent creates and starts
    // this synthetic child, waits for the exact committed transaction marker,
    // then kills only that Child handle. No live daemon or real process is touched.
    #[cfg(unix)]
    #[tokio::test]
    async fn graph_staging_crash_child() {
        let Some(dir) = std::env::var_os("PEERPACT_GRAPH_SYNTHETIC_CRASH_DIR") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let target = std::env::var("PEERPACT_GRAPH_SYNTHETIC_CRASH_TARGET").unwrap();
        let identity_file = dir.join("synthetic-crash-identity");
        let raw = std::fs::read(&identity_file).unwrap();
        assert_eq!(raw.len(), 64);
        // Ephemeral fixture generated specifically by the parent test.
        std::fs::remove_file(identity_file).unwrap();
        let own = Identity::from_secret_bytes(&raw[..32], &raw[32..]).unwrap();
        let a = Node::with_identity(
            Store::open_with_additive_migrations(&dir.join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            own,
            None,
            dir.join("blobs"),
        )
        .unwrap();
        a.restore_persisted_sessions().await.unwrap();
        a.ensure_project_and_channel(P, "general").await.unwrap();
        let channel = format!("{P}:general");
        let markers = vec![BoardMarker {
            kind: MARKER.into(),
            goal_id: None,
            task_id: None,
        }];
        let body = json!({"type":"board","text":"private crash simulation","markers":markers,"to_fp":target}).to_string();
        insert_local(
            &a,
            &NewMessage {
                msg_id: "synthetic-boundary-message",
                project_id: P,
                channel_id: &channel,
                seq: Some(100),
                author_fp: &a.device_fp,
                kind: "board",
                body_json: &body,
                ref_seq: None,
                created_at: peerpact_store::now_ms(),
            },
            Some(&target),
            &markers,
        )
        .await
        .unwrap();
        assert_eq!(pending_count(&a).await, 1);
        assert_eq!(a.store.pending_count().await.unwrap(), 0);
        std::fs::write(
            dir.join("synthetic-crash-ready.tmp"),
            b"board-and-stage-committed; outbox-empty",
        )
        .unwrap();
        std::fs::rename(
            dir.join("synthetic-crash-ready.tmp"),
            dir.join("synthetic-crash-ready"),
        )
        .unwrap();
        // Parent must terminate us; timeout protects an accidentally orphaned test.
        tokio::time::sleep(Duration::from_secs(60)).await;
        panic!("synthetic crash parent did not terminate child");
    }

    #[cfg(unix)]
    async fn stage_via_killed_child(a: &Node, path: &std::path::Path, target: &str) {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Child, Command, Stdio};
        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _kill = self.0.kill();
                let _wait = self.0.wait();
            }
        }
        let mut key_bytes = Vec::from(a.identity().signing_secret_bytes());
        key_bytes.extend_from_slice(&a.identity().static_secret_bytes());
        std::fs::write(path.join("synthetic-crash-identity"), key_bytes).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "graph_observation::tests::graph_staging_crash_child",
                "--nocapture",
            ])
            .env("PEERPACT_GRAPH_SYNTHETIC_CRASH_DIR", path)
            .env("PEERPACT_GRAPH_SYNTHETIC_CRASH_TARGET", target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut child = KillOnDrop(child);
        let marker = path.join("synthetic-crash-ready");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !marker.exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "synthetic crash child exited before commit seam"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "synthetic crash child did not reach commit seam"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            b"board-and-stage-committed; outbox-empty"
        );
        child.0.kill().unwrap();
        let status = child.0.wait().unwrap();
        assert_eq!(
            status.signal(),
            Some(9),
            "synthetic child must be SIGKILLed at commit seam"
        );
    }

    #[tokio::test]
    async fn reporter_restart_recovers_atomic_staging_and_semantic_dedup() {
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let cd = tempfile::tempdir().unwrap();
        let a = make(ad.path(), &relay).await;
        let b = make(bd.path(), &relay).await;
        let c = make(cd.path(), &relay).await;
        pair(&a, &b).await;
        pair(&a, &c).await;
        pair(&b, &c).await;
        for endpoint in [&a, &b] {
            install_policy(
                endpoint,
                Policy {
                    project_id: P.into(),
                    share_board_edges: true,
                    share_with: vec![c.public_identity()],
                    accept_from: vec![],
                },
            )
            .await
            .unwrap();
        }
        install_policy(
            &c,
            Policy {
                project_id: P.into(),
                share_board_edges: false,
                share_with: vec![],
                accept_from: vec![a.public_identity(), b.public_identity()],
            },
        )
        .await
        .unwrap();
        let before = c.events.head_seq();
        let markers = vec![BoardMarker {
            kind: MARKER.into(),
            goal_id: None,
            task_id: None,
        }];
        // Exercise the actual local Board transaction used by the posting API;
        // stop immediately after commit and before any telemetry enqueue or flush.
        a.ensure_project_and_channel(P, "general").await.unwrap();
        let channel = format!("{P}:general");
        let id = "synthetic-boundary-message";
        let body = json!({"type":"board","text":"private crash simulation","markers":markers,"to_fp":b.device_fp}).to_string();
        #[cfg(unix)]
        stage_via_killed_child(&a, ad.path(), &b.device_fp).await;
        #[cfg(not(unix))]
        {
            let message = NewMessage {
                msg_id: id,
                project_id: P,
                channel_id: &channel,
                seq: Some(100),
                author_fp: &a.device_fp,
                kind: "board",
                body_json: &body,
                ref_seq: None,
                created_at: peerpact_store::now_ms(),
            };
            insert_local(&a, &message, Some(&b.device_fp), &markers)
                .await
                .unwrap();
        }
        assert_eq!(pending_count(&a).await, 1);
        assert_eq!(a.store.pending_count().await.unwrap(), 0);
        assert!(relay.drain_in(P, &c.device_fp).unwrap().is_empty());
        let saved: (String, String, i64) = sqlx::query_as(
            "SELECT event_id,detail_json,created_at FROM telemetry_events WHERE kind=?",
        )
        .bind(PENDING)
        .fetch_one(a.store.pool())
        .await
        .unwrap();
        assert!(!saved.1.contains("private crash simulation"));
        assert!(!saved.1.contains(id));
        let a = reopen_node(a, ad.path()).await;
        // Database persisted Board and pending record; same identity resumed.
        assert_eq!(pending_count(&a).await, 1);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE msg_id=?")
            .bind(id)
            .fetch_one(a.store.pool())
            .await
            .unwrap();
        assert_eq!(count, 1);
        a.flush_outbox().await;
        assert_eq!(pending_count(&a).await, 0);
        deliver(&relay, &c, 1).await;
        assert_eq!(visible(&c, P).await.unwrap().len(), 1);
        assert!(!visible(&c, P).await.unwrap()[0].recipient_reported);
        let seen = c.ui_events.head_seq();
        // Model crash after enqueue but before stage deletion: restore identical
        // pending record, then restart. The observer rejects a fresh seal of the
        // same semantic event and the projection never advances twice.
        sqlx::query("INSERT INTO telemetry_events(event_id,project_id,kind,severity,peer_fp,detail_json,created_at) VALUES(?,?,?,'info',?,?,?)")
            .bind(saved.0).bind(P).bind(PENDING).bind(&c.device_fp).bind(saved.1).bind(saved.2)
            .execute(a.store.pool()).await.unwrap();
        let a = reopen_node(a, ad.path()).await;
        a.flush_outbox().await;
        deliver(&relay, &c, 1).await;
        assert_eq!(c.ui_events.head_seq(), seen);
        assert_eq!(pending_count(&a).await, 0);
        // Simulate the ordinary Board delivery to B via genuine sealed frame.
        let board = PeerFrame::Board {
            project_id: P.into(),
            channel: "general".into(),
            msg_id: id.into(),
            text: "private crash simulation".into(),
            seq: Some(100),
            mentions: vec![],
            tags: vec![],
            markers: markers.clone(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: vec![],
        };
        assert!(a.send_frame_to(P, &b.device_fp, &board).await.unwrap());
        deliver(&relay, &b, 1).await;
        // B's authenticated inbound Board commit atomically staged its receipt.
        assert_eq!(pending_count(&b).await, 1);
        assert_eq!(b.store.pending_count().await.unwrap(), 0);
        let b = reopen_node(b, bd.path()).await;
        b.flush_outbox().await;
        deliver(&relay, &c, 1).await;
        assert_eq!(pending_count(&b).await, 0);
        let edges = visible(&c, P).await.unwrap();
        assert_eq!(edges.len(), 1);
        assert!(edges[0].recipient_reported);
        assert_eq!(c.events.head_seq(), before);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE kind='board'")
            .fetch_one(c.store.pool())
            .await
            .unwrap();
        assert_eq!(rows, 0);
        // Revocation between stage and enqueue prevents future disclosure.
        let id2 = "synthetic-revocation-boundary";
        let message2 = NewMessage {
            msg_id: id2,
            project_id: P,
            channel_id: &channel,
            seq: Some(101),
            author_fp: &a.device_fp,
            kind: "board",
            body_json: &body,
            ref_seq: None,
            created_at: peerpact_store::now_ms(),
        };
        insert_local(&a, &message2, Some(&b.device_fp), &markers)
            .await
            .unwrap();
        assert_eq!(pending_count(&a).await, 1);
        install_policy(
            &a,
            Policy {
                project_id: P.into(),
                share_board_edges: false,
                share_with: vec![],
                accept_from: vec![],
            },
        )
        .await
        .unwrap();
        a.flush_outbox().await;
        assert_eq!(pending_count(&a).await, 0);
        assert!(relay.drain_in(P, &c.device_fp).unwrap().is_empty());
    }

    #[tokio::test]
    async fn actual_three_nodes_see_metadata_only_with_offline_catchup() {
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let cd = tempfile::tempdir().unwrap();
        let a = make(ad.path(), &relay).await;
        let b = make(bd.path(), &relay).await;
        let c = Arc::new(make(cd.path(), &relay).await);
        pair(&a, &b).await;
        pair(&a, &c).await;
        pair(&b, &c).await;
        install_policy(
            &a,
            Policy {
                project_id: P.into(),
                share_board_edges: false,
                share_with: vec![c.public_identity()],
                accept_from: vec![],
            },
        )
        .await
        .unwrap();
        install_policy(
            &b,
            Policy {
                project_id: P.into(),
                share_board_edges: false,
                share_with: vec![c.public_identity()],
                accept_from: vec![],
            },
        )
        .await
        .unwrap();
        install_policy(
            &c,
            Policy {
                project_id: P.into(),
                share_board_edges: false,
                share_with: vec![],
                accept_from: vec![a.public_identity(), b.public_identity()],
            },
        )
        .await
        .unwrap();
        let wrong = install_policy(
            &c,
            Policy {
                project_id: "other-project".into(),
                share_board_edges: false,
                share_with: vec![],
                accept_from: vec![a.public_identity()],
            },
        )
        .await;
        assert!(wrong.is_err());
        post(&a, &b, false, None).await;
        deliver(&relay, &b, 1).await;
        b.flush_outbox().await;
        assert!(relay.drain_in(P, &c.device_fp).unwrap().is_empty());
        let before = c.events.head_seq();
        // Project-level visibility is opt-in once; a private per-post override
        // suppresses both automatic and explicitly supplied markers.
        install_policy(
            &a,
            Policy {
                project_id: P.into(),
                share_board_edges: true,
                share_with: vec![c.public_identity()],
                accept_from: vec![],
            },
        )
        .await
        .unwrap();
        post(&a, &b, true, Some(false)).await;
        deliver(&relay, &b, 1).await;
        b.flush_outbox().await;
        assert!(relay.drain_in(P, &c.device_fp).unwrap().is_empty());

        // C online: its two independent project UI subscribers both receive
        // one committed receipt instantly via existing event-backed HTTP wait.
        let _id = post(&a, &b, false, None).await; // automatic project consent
        deliver(&relay, &c, 1).await; // only sender's attestation available
        let first = visible(&c, P).await.unwrap();
        assert_eq!(first.len(), 1);
        assert!(!first[0].recipient_reported);
        deliver(&relay, &b, 1).await;
        b.flush_outbox().await;
        let cursor = c.ui_events.head_seq();
        let epoch = c.ui_events.projection_epoch();
        let router = crate::server::control_router(crate::server::ApiState::with_control_token(
            c.clone(),
            Some("synthetic-control".into()),
        ));
        let request = |project: &str| {
            format!("/v1/events/next?audience=ui&project_id={project}&since={cursor}&projection_epoch={epoch}&timeout=2")
        };
        async fn wait_ui(router: axum::Router, uri: String) -> serde_json::Value {
            use axum::{body::Body, http::Request};
            use http_body_util::BodyExt;
            use tower::ServiceExt;
            let response = router
                .oneshot(
                    Request::builder()
                        .uri(&uri)
                        .header("host", "127.0.0.1:8787")
                        .header("authorization", "Bearer synthetic-control")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap()
        }
        let wait_a = tokio::spawn(wait_ui(router.clone(), request(P)));
        let wait_b = tokio::spawn(wait_ui(router.clone(), request(P)));
        let other = tokio::spawn(wait_ui(router.clone(), request("other-project")));
        tokio::task::yield_now().await;
        let start = tokio::time::Instant::now();
        deliver(&relay, &c, 1).await;
        let observed_a = wait_a.await.unwrap();
        let observed_b = wait_b.await.unwrap();
        let elapsed = start.elapsed();
        tracing::debug!("two authenticated project UI subscribers observed receipt in {} ms (local in-process, not WAN guarantee)",elapsed.as_millis());
        assert!(elapsed < Duration::from_secs(1));
        assert_eq!(observed_a["event"], observed_b["event"]);
        assert_eq!(observed_a["event"]["kind"], "graph.observation.committed");
        assert_eq!(observed_a["event"]["durable"], true);
        assert!(other.await.unwrap()["event"].is_null());
        assert!(visible(&c, P).await.unwrap()[0].recipient_reported);
        assert_eq!(c.events.head_seq(), before);
        drop(router);

        // C was not draining while A/B communicated. Restart C without changing
        // its identity, then use exactly the queued encrypted notices.
        post(&a, &b, false, None).await;
        deliver(&relay, &b, 1).await;
        b.flush_outbox().await;
        let own = Identity::from_secret_bytes(
            &c.identity().signing_secret_bytes(),
            &c.identity().static_secret_bytes(),
        )
        .unwrap();
        let sink = c.sink().unwrap();
        drop(c);
        let c = Node::with_identity(
            Store::open_with_additive_migrations(&cd.path().join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            own,
            None,
            cd.path().join("blobs"),
        )
        .unwrap();
        c.set_sink(sink);
        c.restore_persisted_sessions().await.unwrap();
        let cursor = c.ui_events.head_seq();
        let waiter = c.ui_events.clone();
        let waiting =
            tokio::spawn(async move { waiter.wait_for(cursor, Duration::from_secs(2)).await });
        tokio::task::yield_now().await;
        deliver(&relay, &c, 2).await;
        let event = waiting.await.unwrap().expect("graph invalidation");
        assert_eq!(event.kind, "graph.observation.committed");
        assert_eq!(event.panel, "graph");
        assert!(event.durable);
        assert_eq!(c.events.head_seq(), before);
        let visible_now = visible(&c, P).await.unwrap();
        assert_eq!(visible_now.len(), 2);
        assert!(visible_now.iter().all(|edge| edge.recipient_reported));
        assert_eq!(visible_now[0].from_fp, a.device_fp);
        assert_eq!(visible_now[0].to_fp, b.device_fp);
        assert!(visible(&c, "other-project").await.unwrap().is_empty());
        let snapshot = crate::graph::build_graph_snapshot(&c, Some(P), None, 200).await;
        let edges: Vec<_> = snapshot
            .edges
            .iter()
            .filter(|e| e.id.starts_with("observed:"))
            .collect();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].state, "recipient_reported");
        assert!(edges[0].ref_id.is_none());
        assert!(edges[0].channel.is_none());
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE project_id=? AND kind='board'")
                .bind(P)
                .fetch_one(c.store.pool())
                .await
                .unwrap();
        assert_eq!(count, 0);
        let wake_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM direct_wake_projections")
            .fetch_one(c.store.pool())
            .await
            .unwrap();
        assert_eq!(wake_count, 0);
        let details: Vec<String> =
            sqlx::query_scalar("SELECT detail_json FROM telemetry_events WHERE kind=?")
                .bind(KIND)
                .fetch_all(c.store.pool())
                .await
                .unwrap();
        assert_eq!(details.len(), 4);
        assert!(details.iter().all(|d| !d.contains("PRIVATE synthetic")
            && !d.contains("channel")
            && !d.contains("msg_id")
            && !d.contains("private-local-session-abc")));
        let receipt = details
            .into_iter()
            .find(|x| x.contains("recipient_persisted"))
            .unwrap();
        // Legitimate endpoint re-seals the same semantic observation. The
        // receiver suppresses it independently of transport sequence dedup.
        assert!(b
            .send_frame_to(
                P,
                &c.device_fp,
                &PeerFrame::Telemetry {
                    project_id: P.into(),
                    kind: KIND.into(),
                    severity: "info".into(),
                    detail_json: receipt
                }
            )
            .await
            .is_ok());
        let seq = c.ui_events.head_seq();
        deliver(&relay, &c, 1).await;
        assert_eq!(c.ui_events.head_seq(), seq);
        assert_eq!(visible(&c, P).await.unwrap().len(), 2);
        install_policy(
            &c,
            Policy {
                project_id: P.into(),
                share_board_edges: false,
                share_with: vec![],
                accept_from: vec![],
            },
        )
        .await
        .unwrap();
        assert!(visible(&c, P).await.unwrap().is_empty());
    }
}
