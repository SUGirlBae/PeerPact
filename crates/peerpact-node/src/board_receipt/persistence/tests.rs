#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::board_receipt::tests::{fixture_bound_pair, frame};
use serde_json::json;

struct Fixture {
    a: Identity,
    b: Identity,
    frame: PeerFrame,
    auth: AuthenticatedBoard,
    body: String,
    fp: String,
    marker: String,
    marker_key: String,
}
impl Fixture {
    async fn setup(store: &Store) -> Self {
        let a = Identity::generate();
        let b = Identity::generate();
        let mut frame = frame(&b.public());
        if let PeerFrame::Board {
            mentions,
            markers,
            attachments,
            wake_target,
            ref_seq,
            ref_msg_id,
            ..
        } = &mut frame
        {
            mentions.clear();
            markers.clear();
            attachments.clear();
            *wake_target = None;
            *ref_seq = None;
            *ref_msg_id = None;
        }
        let fp = a.public().fingerprint.to_hex();
        store
            .upsert_project("receipt-lab", "receipt-lab", None)
            .await
            .unwrap();
        store
            .ensure_channel("receipt-lab:general", "receipt-lab", "general")
            .await
            .unwrap();
        sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES('receipt-lab',?,'synthetic','test','collaborator',?,0,'pinned')")
            .bind(&fp).bind(hex::decode(a.public().signing_key).unwrap()).execute(store.pool()).await.unwrap();
        let marker_key = format!("bound_pair.v2.{fp}");
        let marker = serde_json::to_string(&BoundRecord {
            reply: fixture_bound_pair(&a, &b),
            local_role: "collaborator".into(),
        })
        .unwrap();
        store.set_local(&marker_key, &marker).await.unwrap();
        let auth = AuthenticatedBoard {
            identity: a.public(),
            project_id: "receipt-lab".into(),
            role: "collaborator".into(),
            frame_digest: "ab".repeat(32),
        };
        let body = json!({"type":"board","text":"SYNTHETIC_PRIVATE_BOARD_TEXT","author_seq":42,"board_seq":7,"peer":true,"mentions":[],"tags":["test"],"thread_id":"shared-thread"}).to_string();
        Self {
            a,
            b,
            frame,
            auth,
            body,
            fp,
            marker,
            marker_key,
        }
    }
    fn msg(&self) -> NewMessage<'_> {
        NewMessage {
            msg_id: "stable-board-id",
            project_id: "receipt-lab",
            channel_id: "receipt-lab:general",
            seq: Some(7),
            author_fp: &self.fp,
            kind: "board",
            body_json: &self.body,
            ref_seq: None,
            created_at: 123,
        }
    }
    async fn read(&self, store: &Store) -> Result<Option<SignedBoardReceipt>> {
        read_committed(store, &self.b, &self.auth, &self.frame).await
    }
}
async fn count(store: &Store) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn recipient_receipt_atomic_rollback_restart_and_duplicate_no_reissue() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let store = Store::open(&path).await.unwrap();
    let f = Fixture::setup(&store).await;
    assert!(f.read(&store).await.unwrap().is_none());
    let mut tx = store.pool().begin().await.unwrap();
    assert!(stage(&mut tx, &f.b, &f.auth, &f.frame, &f.msg())
        .await
        .unwrap());
    tx.rollback().await.unwrap();
    assert_eq!(count(&store).await, 0);
    assert!(f.read(&store).await.unwrap().is_none());
    assert!(persist_board(&store, &f.b, &f.auth, &f.frame, &f.msg())
        .await
        .unwrap());
    let first = f.read(&store).await.unwrap().unwrap();
    assert!(!serde_json::to_string(&first)
        .unwrap()
        .contains("SYNTHETIC_PRIVATE_BOARD_TEXT"));
    assert!(!persist_board(&store, &f.b, &f.auth, &f.frame, &f.msg())
        .await
        .unwrap());
    assert_eq!(count(&store).await, 1);
    assert_eq!(f.read(&store).await.unwrap(), Some(first.clone()));
    store.pool().close().await;
    drop(store);
    let reopened = Store::open(&path).await.unwrap();
    assert_eq!(f.read(&reopened).await.unwrap(), Some(first));
    assert_eq!(count(&reopened).await, 1);
}
#[tokio::test]
async fn recipient_receipt_rejects_legacy_collision_and_revoked_new_write() {
    let store = Store::open_in_memory().await.unwrap();
    let f = Fixture::setup(&store).await;
    sqlx::query("UPDATE peers SET trust_state='revoked' WHERE fingerprint=?")
        .bind(&f.fp)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(persist_board(&store, &f.b, &f.auth, &f.frame, &f.msg())
        .await
        .is_err());
    assert_eq!(count(&store).await, 0);
    sqlx::query("UPDATE peers SET trust_state='pinned' WHERE fingerprint=?")
        .bind(&f.fp)
        .execute(store.pool())
        .await
        .unwrap();
    store.insert_message(&f.msg()).await.unwrap();
    assert!(persist_board(&store, &f.b, &f.auth, &f.frame, &f.msg())
        .await
        .is_err());
    assert!(f.read(&store).await.unwrap().is_none());
    assert_eq!(count(&store).await, 1);
    assert!(store
        .get_local(&ledger_key("stable-board-id"))
        .await
        .unwrap()
        .is_none());
}
#[tokio::test]
async fn recipient_receipt_rejects_scope_transcript_identity_and_storage_tampering() {
    let store = Store::open_in_memory().await.unwrap();
    let mut f = Fixture::setup(&store).await;
    assert!(persist_board(&store, &f.b, &f.auth, &f.frame, &f.msg())
        .await
        .unwrap());
    let first = f.read(&store).await.unwrap().unwrap();
    let mut different = f.frame.clone();
    if let PeerFrame::Board { text, .. } = &mut different {
        *text = "different".into();
    }
    assert!(read_committed(&store, &f.b, &f.auth, &different)
        .await
        .is_err());
    let changed_body = f.body.replace("SYNTHETIC_PRIVATE_BOARD_TEXT", "different");
    let mut duplicate = f.msg();
    duplicate.body_json = &changed_body;
    assert!(persist_board(&store, &f.b, &f.auth, &different, &duplicate)
        .await
        .is_err());
    store
        .ensure_channel("receipt-lab:other", "receipt-lab", "other")
        .await
        .unwrap();
    let mut different = f.frame.clone();
    if let PeerFrame::Board { channel, .. } = &mut different {
        *channel = "other".into();
    }
    assert!(read_committed(&store, &f.b, &f.auth, &different)
        .await
        .is_err());
    let old_static = f.auth.identity.static_key.clone();
    f.auth.identity.static_key = Identity::generate().public().static_key;
    assert!(f.read(&store).await.is_err());
    f.auth.identity.static_key = old_static;
    let alternate = serde_json::to_string(&BoundRecord {
        reply: fixture_bound_pair(&f.b, &f.a),
        local_role: "collaborator".into(),
    })
    .unwrap();
    store.set_local(&f.marker_key, &alternate).await.unwrap();
    assert!(f.read(&store).await.is_err());
    store.set_local(&f.marker_key, &f.marker).await.unwrap();
    sqlx::query("UPDATE peers SET trust_state='revoked' WHERE fingerprint=?")
        .bind(&f.fp)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(f.read(&store).await.is_err());
    sqlx::query("UPDATE peers SET trust_state='pinned' WHERE fingerprint=?")
        .bind(&f.fp)
        .execute(store.pool())
        .await
        .unwrap();
    let key = ledger_key("stable-board-id");
    let good = store.get_local(&key).await.unwrap().unwrap();
    let mut rec: Record = serde_json::from_str(&good).unwrap();
    rec.receipt.signature = "00".repeat(64);
    store
        .set_local(&key, &serde_json::to_string(&rec).unwrap())
        .await
        .unwrap();
    assert!(f.read(&store).await.is_err());
    store.set_local(&key, &good).await.unwrap();
    assert_eq!(f.read(&store).await.unwrap(), Some(first));
    let changed = f.body.replace("SYNTHETIC_PRIVATE_BOARD_TEXT", "tampered");
    sqlx::query("UPDATE messages SET body_json=? WHERE msg_id='stable-board-id'")
        .bind(changed)
        .execute(store.pool())
        .await
        .unwrap();
    let mut tx = store.pool().begin().await.unwrap();
    let scope = checked_scope(
        &mut tx,
        &f.frame,
        &f.auth.identity,
        &f.b.public(),
        &f.auth.role,
    )
    .await
    .unwrap();
    let mut rec: Record = serde_json::from_str(&good).unwrap();
    rec.row_commitment = row_digest(&board_row(&mut tx, &scope).await.unwrap()).unwrap();
    tx.commit().await.unwrap();
    store
        .set_local(&key, &serde_json::to_string(&rec).unwrap())
        .await
        .unwrap();
    assert!(f.read(&store).await.is_err());
    assert_eq!(count(&store).await, 1);
}

// Synthetic test-only capability exercises the actual V2 frame-open and
// authenticated Board handler. No control endpoint or production negotiation.
use crate::{
    bound_auth::{import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions},
    peer::frame::{BoardMarker, DirectWakeTarget},
    InProcessRelaySink, Ports, SealedFrame,
};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use std::{path::Path, sync::Arc};

const PROJECT: &str = "receipt-lab";

async fn actual_node(path: &Path, relay: &Relay, wake: bool) -> Node {
    let mut node = Node::with_identity(
        Store::open_with_additive_migrations(&path.join("replica.db"))
            .await
            .unwrap(),
        Ports::default(),
        Identity::generate(),
        None,
        path.join("blobs"),
    )
    .unwrap();
    node.direct_wake_enabled = wake;
    relay.register_in(PROJECT, &node.device_fp).unwrap();
    node.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        node.device_fp.clone(),
    )));
    node
}

fn auth_options() -> BoundAuthOptions {
    BoundAuthOptions {
        project_id: PROJECT.into(),
        display_name: "synthetic receipt endpoint".into(),
        peer_endpoint: None,
        relay_url: None,
        ttl_secs: 600,
    }
}

async fn bound_pair(author: &Node, recipient: &Node, author_role: &str) {
    let opening = open_bound_auth(author, auth_options()).await.unwrap();
    let reply = reply_bound_auth(recipient, &opening, auth_options(), author_role)
        .await
        .unwrap();
    import_bound_reply(author, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
}

fn permit(author: &Node, recipient: &Node, author_role: &str) -> TestInboundCapability {
    TestInboundCapability {
        project_id: PROJECT.into(),
        channel: "general".into(),
        thread_id: None,
        author: author.public_identity(),
        recipient: recipient.public_identity(),
        author_role: author_role.into(),
    }
}

fn inbound_board(recipient: &Node, id: &str, use_graph: bool, wake_byte: Option<u8>) -> PeerFrame {
    let public = recipient.public_identity();
    PeerFrame::Board {
        project_id: PROJECT.into(),
        channel: "general".into(),
        msg_id: id.into(),
        text: "synthetic actual private Board".into(),
        seq: Some(42),
        mentions: vec![],
        tags: vec!["test".into()],
        markers: if use_graph {
            vec![BoardMarker {
                kind: crate::graph_observation::MARKER.into(),
                goal_id: None,
                task_id: None,
            }]
        } else {
            vec![]
        },
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: wake_byte.map(|byte| DirectWakeTarget {
            signing_key: public.signing_key,
            static_key: public.static_key,
            nonce: format!("{byte:02x}").repeat(16),
        }),
        attachments: vec![],
    }
}

async fn send_frame(
    relay: &Relay,
    author: &Node,
    recipient: &Node,
    board: &PeerFrame,
) -> SealedFrame {
    assert!(author
        .enqueue_frame_to(PROJECT, &recipient.device_fp, board)
        .await
        .unwrap());
    assert!(author.flush_outbox().await > 0);
    let frames = relay.drain_in(PROJECT, &recipient.device_fp).unwrap();
    assert_eq!(frames.len(), 1);
    let frame = serde_json::from_slice::<SealedFrame>(&frames[0].ciphertext).unwrap();
    // The synthetic fixture intentionally retires the relay item before
    // invoking the receiver. This is not receiver persistence evidence.
    relay
        .ack_in(PROJECT, &recipient.device_fp, frames[0].delivery_seq)
        .unwrap();
    frame
}

fn read_auth(author: &Node, emitted: &SealedFrame) -> AuthenticatedBoard {
    AuthenticatedBoard {
        identity: author.public_identity(),
        project_id: PROJECT.into(),
        role: "collaborator".into(),
        frame_digest: blake3::hash(emitted.signature.as_bytes())
            .to_hex()
            .to_string(),
    }
}

async fn receipt(
    recipient: &Node,
    author: &Node,
    board: &PeerFrame,
    emitted: &SealedFrame,
) -> Option<SignedBoardReceipt> {
    read_committed(
        &recipient.store,
        recipient.identity_ref(),
        &read_auth(author, emitted),
        board,
    )
    .await
    .unwrap()
}

async fn raw_ledger_count(node: &Node) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM local_device WHERE substr(k,1,19)='board_recipient.v1.'",
    )
    .fetch_one(node.store.pool())
    .await
    .unwrap()
}

async fn board_count(node: &Node, id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE msg_id=?")
        .bind(id)
        .fetch_one(node.store.pool())
        .await
        .unwrap()
}

async fn wake_count(node: &Node, id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM direct_wake_projections WHERE msg_id=?")
        .bind(id)
        .fetch_one(node.store.pool())
        .await
        .unwrap()
}

async fn graph_count(node: &Node) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE kind=?")
        .bind(crate::graph_observation::PENDING)
        .fetch_one(node.store.pool())
        .await
        .unwrap()
}

async fn authorize_wake(recipient: &Node, author: &Node) {
    let keys = |n: &Node| {
        let id = n.public_identity();
        json!({"signingKey":id.signing_key,"staticKey":id.static_key})
    };
    crate::direct_wake::install_grant(
        recipient,
        serde_json::from_value(json!({
            "schema":1, "enabled":true, "grantId":"synthetic-receipt-grant",
            "projectId":PROJECT, "sessionId":"synthetic-session",
            "local":keys(recipient), "senders":[keys(author)], "scope":"board-read-only",
            "expiresAtMs":peerpact_store::now_ms()+600_000
        }))
        .unwrap(),
    )
    .await
    .unwrap();
}

async fn restart_node(node: Node, dir: &Path, relay: &Relay, wake: bool) -> Node {
    // These secrets belong only to this test fixture.
    let own = Identity::from_secret_bytes(
        &node.identity().signing_secret_bytes(),
        &node.identity().static_secret_bytes(),
    )
    .unwrap();
    node.store.pool().close().await;
    drop(node);
    let mut reopened = Node::with_identity(
        Store::open_with_additive_migrations(&dir.join("replica.db"))
            .await
            .unwrap(),
        Ports::default(),
        own,
        None,
        dir.join("blobs"),
    )
    .unwrap();
    reopened.direct_wake_enabled = wake;
    reopened.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        reopened.device_fp.clone(),
    )));
    reopened.restore_persisted_sessions().await.unwrap();
    reopened
}

#[tokio::test]
async fn actual_authenticated_board_receipt_shares_wake_graph_commit_and_rolls_back() {
    let relay = Relay::new();
    let ad = tempfile::tempdir().unwrap();
    let bd = tempfile::tempdir().unwrap();
    let cd = tempfile::tempdir().unwrap();
    let a = actual_node(ad.path(), &relay, false).await;
    let mut b = actual_node(bd.path(), &relay, true).await;
    let c = actual_node(cd.path(), &relay, false).await;
    bound_pair(&a, &b, "collaborator").await;
    bound_pair(&b, &c, "collaborator").await;
    b.test_inbound_receipt_capability = Some(permit(&a, &b, "collaborator"));
    authorize_wake(&b, &a).await;
    crate::graph_observation::install_policy(
        &b,
        serde_json::from_value(json!({
            "project_id":PROJECT, "share_board_edges":true,
            "share_with":[c.public_identity()], "accept_from":[a.public_identity()]
        }))
        .unwrap(),
    )
    .await
    .unwrap();

    let board = inbound_board(&b, "actual-atomic-receipt", true, Some(1));
    let emitted = send_frame(&relay, &a, &b, &board).await;
    // Transport acceptance alone did not mint a receipt.
    assert!(b
        .store
        .get_local(&ledger_key("actual-atomic-receipt"))
        .await
        .unwrap()
        .is_none());
    assert_eq!(board_count(&b, "actual-atomic-receipt").await, 0);
    let out = b.handle_inbound_frame(&emitted).await.unwrap();
    assert_eq!(out.written, 1);
    assert!(out.event.is_some());
    let proof = receipt(&b, &a, &board, &emitted).await.unwrap();
    assert!(!serde_json::to_string(&proof)
        .unwrap()
        .contains("synthetic actual private Board"));
    assert_eq!(board_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(wake_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(graph_count(&b).await, 1);
    assert_eq!(raw_ledger_count(&b).await, 1);

    // No private evidence is published to the sender or observer.
    assert_eq!(raw_ledger_count(&a).await, 0);
    assert_eq!(raw_ledger_count(&c).await, 0);
    assert!(relay.drain_in(PROJECT, &a.device_fp).unwrap().is_empty());

    let duplicate = send_frame(&relay, &a, &b, &board).await;
    let out = b.handle_inbound_frame(&duplicate).await.unwrap();
    assert_eq!(out.written, 0);
    assert!(out.event.is_none());
    assert_eq!(
        receipt(&b, &a, &board, &duplicate).await,
        Some(proof.clone())
    );
    assert_eq!(wake_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(graph_count(&b).await, 1);

    // Restart the real receiving Node, not merely the standalone ledger.
    let mut b = restart_node(b, bd.path(), &relay, true).await;
    assert!(b.test_inbound_receipt_capability.is_none());
    assert_eq!(
        receipt(&b, &a, &board, &duplicate).await,
        Some(proof.clone())
    );
    b.test_inbound_receipt_capability = Some(permit(&a, &b, "collaborator"));
    let duplicate = send_frame(&relay, &a, &b, &board).await;
    let out = b.handle_inbound_frame(&duplicate).await.unwrap();
    assert_eq!(out.written, 0);
    assert!(out.event.is_none());
    assert_eq!(receipt(&b, &a, &board, &duplicate).await, Some(proof));
    assert_eq!(board_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(wake_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(graph_count(&b).await, 1);

    // Graph-only fallback also uses the exact shared receipt transaction.
    let graph_only = inbound_board(&b, "actual-graph-only-receipt", true, None);
    let emitted = send_frame(&relay, &a, &b, &graph_only).await;
    let out = b.handle_inbound_frame(&emitted).await.unwrap();
    assert_eq!(out.written, 1);
    assert!(receipt(&b, &a, &graph_only, &emitted).await.is_some());
    assert_eq!(graph_count(&b).await, 2);
    assert_eq!(wake_count(&b, "actual-graph-only-receipt").await, 0);
    assert_eq!(raw_ledger_count(&b).await, 2);
    let events_before_failure = b.events.len();

    let mut conflicting = board.clone();
    if let PeerFrame::Board { text, .. } = &mut conflicting {
        *text = "synthetic conflicting payload".into();
    }
    let bad = send_frame(&relay, &a, &b, &conflicting).await;
    assert!(b.handle_inbound_frame(&bad).await.is_err());
    assert_eq!(board_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(wake_count(&b, "actual-atomic-receipt").await, 1);
    assert_eq!(graph_count(&b).await, 2);

    // An invalid private proof slot for a new ID forces the whole Board +
    // graph + wake writer transaction to roll back after their stages ran.
    b.store
        .set_local(
            &ledger_key("invalid-receipt-slot"),
            "synthetic corrupt proof",
        )
        .await
        .unwrap();
    let bad_board = inbound_board(&b, "invalid-receipt-slot", true, Some(2));
    let bad = send_frame(&relay, &a, &b, &bad_board).await;
    assert!(b.handle_inbound_frame(&bad).await.is_err());
    assert_eq!(board_count(&b, "invalid-receipt-slot").await, 0);
    assert_eq!(wake_count(&b, "invalid-receipt-slot").await, 0);
    assert_eq!(graph_count(&b).await, 2);
    assert_eq!(b.events.len(), events_before_failure);
    assert_eq!(
        b.store
            .get_local(&ledger_key("invalid-receipt-slot"))
            .await
            .unwrap()
            .as_deref(),
        Some("synthetic corrupt proof")
    );
}

#[tokio::test]
async fn actual_inbound_receipt_default_off_and_no_legacy_backfill() {
    let relay = Relay::new();
    let ad = tempfile::tempdir().unwrap();
    let bd = tempfile::tempdir().unwrap();
    let a = actual_node(ad.path(), &relay, false).await;
    let mut b = actual_node(bd.path(), &relay, false).await;
    bound_pair(&a, &b, "collaborator").await;

    let legacy = inbound_board(&b, "legacy-before-capability", false, None);
    let emitted = send_frame(&relay, &a, &b, &legacy).await;
    assert_eq!(b.handle_inbound_frame(&emitted).await.unwrap().written, 1);
    assert!(receipt(&b, &a, &legacy, &emitted).await.is_none());
    assert_eq!(raw_ledger_count(&b).await, 0);

    b.test_inbound_receipt_capability = Some(permit(&a, &b, "collaborator"));
    let ordinary = inbound_board(&b, "ordinary-with-receipt", false, None);
    let emitted = send_frame(&relay, &a, &b, &ordinary).await;
    assert_eq!(b.handle_inbound_frame(&emitted).await.unwrap().written, 1);
    assert!(receipt(&b, &a, &ordinary, &emitted).await.is_some());
    assert_eq!(raw_ledger_count(&b).await, 1);
    assert_eq!(wake_count(&b, "ordinary-with-receipt").await, 0);
    assert_eq!(graph_count(&b).await, 0);

    let mut other_scope = inbound_board(&b, "outside-capability", false, None);
    if let PeerFrame::Board { channel, .. } = &mut other_scope {
        *channel = "other".into();
    }
    let emitted = send_frame(&relay, &a, &b, &other_scope).await;
    assert_eq!(b.handle_inbound_frame(&emitted).await.unwrap().written, 1);
    assert!(receipt(&b, &a, &other_scope, &emitted).await.is_none());
    assert_eq!(raw_ledger_count(&b).await, 1);

    let legacy_retry = send_frame(&relay, &a, &b, &legacy).await;
    assert!(b.handle_inbound_frame(&legacy_retry).await.is_err());
    assert_eq!(board_count(&b, "legacy-before-capability").await, 1);
    assert!(receipt(&b, &a, &legacy, &legacy_retry).await.is_none());
    assert_eq!(raw_ledger_count(&b).await, 1);
}

#[tokio::test]
async fn actual_observer_author_cannot_mint_receipt_or_wake() {
    let relay = Relay::new();
    let ad = tempfile::tempdir().unwrap();
    let bd = tempfile::tempdir().unwrap();
    let observer = actual_node(ad.path(), &relay, false).await;
    let mut b = actual_node(bd.path(), &relay, true).await;
    bound_pair(&observer, &b, "observer").await;
    // Deliberately wrong fixture role cannot override actual frame authorization.
    b.test_inbound_receipt_capability = Some(permit(&observer, &b, "observer"));
    let board = inbound_board(&b, "observer-board-not-authorized", true, Some(3));
    let emitted = send_frame(&relay, &observer, &b, &board).await;
    assert_eq!(
        b.handle_inbound_frame(&emitted).await.unwrap_err(),
        ErrorCode::ConsentRequired
    );
    assert_eq!(board_count(&b, "observer-board-not-authorized").await, 0);
    assert_eq!(raw_ledger_count(&b).await, 0);
    assert_eq!(wake_count(&b, "observer-board-not-authorized").await, 0);
    assert_eq!(graph_count(&b).await, 0);
    assert_eq!(b.events.len(), 0);
}
