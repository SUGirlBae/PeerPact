//! Explicitly opted-in structural Board observations. Neither an observation nor
//! its receipt is a Board message or an agent event. The two endpoints attest
//! separately; a remote receipt is a recipient report, not local delivery proof.
use std::collections::BTreeMap;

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
fn db(_: impl std::fmt::Debug) -> ErrorCode {
    ErrorCode::HashMismatch
}
fn allowed_role(role: &str) -> bool {
    matches!(role, "collaborator" | "owner")
}

async fn current_pin(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    project: &str,
    identity: &PublicIdentity,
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
        .map_err(db)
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
    let mut tx = node.store.pool().begin().await.map_err(db)?;
    for id in p.share_with.iter().chain(&p.accept_from) {
        if !current_pin(&mut tx, node, &p.project_id, id).await? {
            return Err(ErrorCode::ConsentRequired);
        }
    }
    sqlx::query(
        "INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
    )
    .bind(policy_key(&p.project_id))
    .bind(serde_json::to_string(&p).map_err(db)?)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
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
) -> Result<Option<Policy>> {
    let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
        .bind(policy_key(project))
        .fetch_optional(&mut **tx)
        .await
        .map_err(db)?;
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
        let enabled = policy(&mut tx, node, project)
            .await
            .ok()
            .flatten()
            .is_some_and(|p| p.share_board_edges && !p.share_with.is_empty());
        let _ = tx.rollback().await;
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

fn edge_id(project: &str, msg: &str, from: &PublicIdentity, to: &PublicIdentity) -> String {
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

async fn publish(
    node: &Node,
    project: &str,
    msg: &str,
    from: PublicIdentity,
    to: PublicIdentity,
    phase: Phase,
) -> Result<()> {
    node.kill_switch.guard().map_err(|_| ErrorCode::Killed)?;
    // Read explicit local policy and verify current project/identity pins before
    // using the existing durable sealed outbox. Do not flush in an inbound path.
    let mut tx = node.store.pool().begin().await.map_err(db)?;
    let Some(p) = policy(&mut tx, node, project).await? else {
        return Ok(());
    };
    let own = node.public_identity();
    let other = if own == from { &to } else { &from };
    if !current_pin(&mut tx, node, project, other).await? {
        return Ok(());
    }
    let mut observers = Vec::new();
    for id in p.share_with {
        if id != from && id != to && current_pin(&mut tx, node, project, &id).await? {
            observers.push(id.fingerprint.to_hex());
        }
    }
    tx.commit().await.map_err(db)?;
    let obs = Observation {
        schema: 1,
        project_id: project.into(),
        edge_id: edge_id(project, msg, &from, &to),
        from,
        to,
        phase,
        created_at_ms: peerpact_store::now_ms(),
    };
    let frame = PeerFrame::Telemetry {
        project_id: project.into(),
        kind: KIND.into(),
        severity: "info".into(),
        detail_json: serde_json::to_string(&obs).map_err(db)?,
    };
    for peer in observers {
        // One failed observer cannot fail the underlying Board delivery.
        let _ = node.enqueue_frame_to(project, &peer, &frame).await;
    }
    Ok(())
}

pub(crate) async fn local_intent(
    node: &Node,
    project: &str,
    msg: &str,
    to: Option<&str>,
    markers: &[BoardMarker],
) {
    if !consent(markers) {
        return;
    }
    let Some(fp) = to else {
        return;
    };
    if let Ok((target, _, scope)) = node.pinned_peer_identity(fp) {
        if scope == project {
            let _ = publish(
                node,
                project,
                msg,
                node.public_identity(),
                target,
                Phase::LocalPersisted,
            )
            .await;
        }
    }
}

pub(crate) async fn recipient_receipt(
    node: &Node,
    project: &str,
    msg: &str,
    markers: &[BoardMarker],
    auth: Option<&AuthenticatedBoard>,
) {
    if !consent(markers) {
        return;
    }
    let Some(auth) = auth.filter(|a| a.project_id == project && allowed_role(&a.role)) else {
        return;
    };
    let _ = publish(
        node,
        project,
        msg,
        auth.identity.clone(),
        node.public_identity(),
        Phase::RecipientPersisted,
    )
    .await;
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
        return Err(ErrorCode::ConsentRequired);
    }
    let raw: serde_json::Value =
        serde_json::from_str(detail).map_err(|_| ErrorCode::ConsentRequired)?;
    for key in ["from", "to"] {
        let obj = raw
            .get(key)
            .and_then(serde_json::Value::as_object)
            .ok_or(ErrorCode::ConsentRequired)?;
        if obj.len() != 3
            || !["signing_key", "static_key", "fingerprint"]
                .iter()
                .all(|k| obj.get(*k).is_some_and(serde_json::Value::is_string))
        {
            return Err(ErrorCode::ConsentRequired);
        }
    }
    let o: Observation = serde_json::from_value(raw).map_err(|_| ErrorCode::ConsentRequired)?;
    let auth = auth.ok_or(ErrorCode::ConsentRequired)?;
    let reporter = match o.phase {
        Phase::LocalPersisted => &o.from,
        Phase::RecipientPersisted => &o.to,
    };
    if o.project_id != project
        || auth.project_id != project
        || &auth.identity != reporter
        || !allowed_role(&auth.role)
        || !observation_valid(node, &o, now)
    {
        return Err(ErrorCode::ConsentRequired);
    }
    let mut tx = node.store.pool().begin().await.map_err(db)?;
    let p = policy(&mut tx, node, project)
        .await?
        .ok_or(ErrorCode::ConsentRequired)?;
    if !p.accept_from.contains(reporter)
        || !p.accept_from.contains(&o.from)
        || !p.accept_from.contains(&o.to)
        || !current_pin(&mut tx, node, project, &o.from).await?
        || !current_pin(&mut tx, node, project, &o.to).await?
    {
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
        .map_err(db)?;
    let id = event_id(&o);
    let existing: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE event_id=?")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
    if existing != 0 {
        tx.commit().await.map_err(db)?;
        return Ok(InboundOutcome::ignored("graph observation duplicate"));
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE project_id=? AND kind=?")
            .bind(project)
            .bind(KIND)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
    if count >= MAX_ROWS {
        return Err(ErrorCode::RateLimited);
    }
    let row=sqlx::query("INSERT INTO telemetry_events(event_id,project_id,kind,severity,peer_fp,detail_json,created_at) VALUES(?,?,?,'info',?,?,?)")
        .bind(&id).bind(project).bind(KIND).bind(reporter.fingerprint.to_hex()).bind(serde_json::to_string(&o).map_err(db)?).bind(o.created_at_ms)
        .execute(&mut *tx).await.map_err(db)?;
    let _seq = row.last_insert_rowid();
    tx.commit().await.map_err(db)?;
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
    let mut tx = node.store.pool().begin().await.map_err(db)?;
    let Some(p) = policy(&mut tx, node, project).await? else {
        return Ok(Vec::new());
    };
    // At most 16 exact peer verifications per project snapshot, not two
    // Ed25519 transcript verifications per historical report.
    let mut approved = Vec::new();
    for identity in p.accept_from {
        if current_pin(&mut tx, node, project, &identity).await? {
            approved.push(identity);
        }
    }
    let rows=sqlx::query("SELECT rowid,detail_json FROM telemetry_events WHERE kind=? AND project_id=? AND created_at>? ORDER BY rowid LIMIT 512")
        .bind(KIND).bind(project).bind(now.saturating_sub(TTL_MS)).fetch_all(&mut *tx).await.map_err(db)?;
    let mut intents: BTreeMap<String, (Observation, i64)> = BTreeMap::new();
    let mut receipts: BTreeMap<String, Observation> = BTreeMap::new();
    for row in rows {
        let detail: String = row.try_get("detail_json").map_err(db)?;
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
                intents.insert(key, (o, row.try_get("rowid").map_err(db)?));
            }
            Phase::RecipientPersisted => {
                receipts.insert(key, o);
            }
        }
    }
    tx.commit().await.map_err(db)?;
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
        eprintln!("two authenticated project UI subscribers observed receipt in {} ms (local in-process, not WAN guarantee)",elapsed.as_millis());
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
