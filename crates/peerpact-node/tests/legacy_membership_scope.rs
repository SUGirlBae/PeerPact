//! Regression fixtures for the legacy one-session-per-fingerprint boundary.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use peerpact_crypto::Identity;
use peerpact_node::manual_auth::{AuthFormat, ManualPeerAuthCard};
use peerpact_node::peer::frame::PeerFrame;
use peerpact_node::{mcp, Node, PairingRequest, Ports};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde_json::json;
use std::path::{Path, PathBuf};

const P1: &str = "scope-one";
const P2: &str = "scope-two";
const SALT: &str = "00112233445566778899aabbccddeeff";

struct Lab {
    node: Node,
    identity: Identity,
    db: PathBuf,
    temp: tempfile::TempDir,
}

fn clone_id(id: &Identity) -> Identity {
    Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes()).unwrap()
}

async fn create_node(db: &Path, identity: &Identity, root: &Path) -> Node {
    Node::with_identity(
        Store::open(db).await.unwrap(),
        Ports::default(),
        clone_id(identity),
        Some(root.to_owned()),
        root.join("blobs"),
    )
    .unwrap()
}

async fn lab() -> Lab {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("lab.db");
    let identity = Identity::generate();
    let node = create_node(&db, &identity, temp.path()).await;
    Lab {
        node,
        identity,
        db,
        temp,
    }
}

fn card(id: &Identity, project: &str, port: u16) -> ManualPeerAuthCard {
    ManualPeerAuthCard::create_signed(
        id,
        project,
        "lab-peer",
        None,
        "linux-x86_64",
        Some(format!("127.0.0.1:{port}")),
        Some(format!("http://127.0.0.1:{port}")),
        SALT,
        None,
        None,
    )
    .unwrap()
}

async fn import(node: &Node, card: &ManualPeerAuthCard, role: &str) -> serde_json::Value {
    node.call(
        "peerpact_auth_import",
        &json!({
            "content": card.render(AuthFormat::Json).unwrap(),
            "role": role,
        }),
    )
    .await
}

type ProjectRows = Vec<(String, String, i64, i64, Option<Vec<u8>>)>;
type PeerRows = Vec<(String, String, String, String, Vec<u8>, i64, Option<i64>)>;
type OutboxRows = Vec<(
    String,
    String,
    Option<String>,
    Vec<u8>,
    i64,
    i64,
    Option<i64>,
)>;

#[derive(Debug, PartialEq, Eq)]
struct DurableState {
    projects: ProjectRows,
    peers: PeerRows,
    kv: Vec<(String, String)>,
    outbox: OutboxRows,
    trusted_file: Option<Vec<u8>>,
}

async fn snapshot(lab: &Lab) -> DurableState {
    let pool = lab.node.store.pool();
    DurableState {
        projects: sqlx::query_as(
            "SELECT project_id,name,created_at,updated_at,content_key_wrapped FROM projects ORDER BY project_id",
        ).fetch_all(pool).await.unwrap(),
        peers: sqlx::query_as(
            "SELECT project_id,fingerprint,role,trust_state,pubkey,paired_at,last_seen_at FROM peers ORDER BY project_id,fingerprint",
        ).fetch_all(pool).await.unwrap(),
        kv: sqlx::query_as("SELECT k,v FROM local_device ORDER BY k")
            .fetch_all(pool).await.unwrap(),
        outbox: sqlx::query_as(
            "SELECT msg_id,project_id,peer_fp,frame_blob,attempts,next_attempt_at,acked_at FROM outbox ORDER BY msg_id",
        ).fetch_all(pool).await.unwrap(),
        trusted_file: std::fs::read(lab.temp.path().join(".peerpact/trusted-peers.toml")).ok(),
    }
}

#[tokio::test]
async fn legacy_second_project_and_different_static_key_cannot_replace_first() {
    let local = lab().await;
    let peer = Identity::generate();
    let first = card(&peer, P1, 19101);
    assert!(mcp::is_ok(&import(&local.node, &first, "observer").await));
    let fp = peer.fingerprint().to_hex();
    let expected = local.node.pinned_peer_identity(&fp).unwrap();
    let before = snapshot(&local).await;

    let attempted = import(&local.node, &card(&peer, P2, 19102), "owner").await;
    assert!(!mcp::is_ok(&attempted), "{attempted}");
    assert_eq!(snapshot(&local).await, before);
    assert_eq!(local.node.pinned_peer_identity(&fp).unwrap(), expected);

    let rotated = Identity::from_secret_bytes(
        &peer.signing_secret_bytes(),
        &Identity::generate().static_secret_bytes(),
    )
    .unwrap();
    let attempted = import(&local.node, &card(&rotated, P1, 19103), "owner").await;
    assert!(!mcp::is_ok(&attempted), "{attempted}");
    assert_eq!(snapshot(&local).await, before);
    assert_eq!(local.node.pinned_peer_identity(&fp).unwrap(), expected);

    // Ordinary explicit same-identity/same-project card reimport stays usable.
    assert!(mcp::is_ok(&import(&local.node, &first, "observer").await));
    assert_eq!(local.node.pinned_peer_identity(&fp).unwrap(), expected);
}

#[tokio::test]
async fn ambiguous_legacy_rows_do_not_allow_cross_project_approval_or_restore() {
    let local = lab().await;
    let peer = Identity::generate();
    assert!(mcp::is_ok(
        &import(&local.node, &card(&peer, P2, 19104), "observer").await
    ));
    let fp = peer.fingerprint().to_hex();
    let expected = local.node.pinned_peer_identity(&fp).unwrap();

    // Old runtime could produce this state by importing a card for P1 then
    // P2 of the same identity; only the P2 global session would survive.
    local.node.store.upsert_project(P1, P1, None).await.unwrap();
    sqlx::query(
        "INSERT INTO peers(project_id,fingerprint,display_name,github_username,os_arch,role,pubkey,paired_at,last_seen_at,trust_state)
         SELECT ?,fingerprint,display_name,github_username,os_arch,'observer',pubkey,paired_at,last_seen_at,trust_state
         FROM peers WHERE project_id=? AND fingerprint=?",
    )
    .bind(P1)
    .bind(P2)
    .bind(&fp)
    .execute(local.node.store.pool())
    .await
    .unwrap();
    let before = snapshot(&local).await;
    for project in [P1, P2] {
        let result = local
            .node
            .call(
                "peerpact_pair_approve",
                &json!({"fingerprint":fp,"project_id":project,"role":"owner"}),
            )
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::ConsentRequired),
            "{result}"
        );
        assert_eq!(snapshot(&local).await, before);
        assert_eq!(local.node.pinned_peer_identity(&fp).unwrap(), expected);
    }

    let reopened = create_node(&local.db, &local.identity, local.temp.path()).await;
    assert_eq!(reopened.restore_persisted_sessions().await.unwrap(), 0);
    assert_eq!(
        reopened.pinned_peer_identity(&fp).unwrap_err(),
        ErrorCode::PeerRevoked
    );
    // The quarantine does not erase or rewrite ambiguous DB rows, project
    // content keys, sessions, routes or trusted-peer configuration.
    assert_eq!(snapshot(&local).await, before);
}

#[tokio::test]
async fn authoritative_same_project_role_denies_stale_cached_collaborator_frame() {
    let receiver = lab().await;
    let sender = lab().await;
    assert!(mcp::is_ok(
        &import(
            &receiver.node,
            &card(&sender.identity, P2, 19105),
            "collaborator"
        )
        .await
    ));
    assert!(mcp::is_ok(
        &import(
            &sender.node,
            &card(&receiver.identity, P2, 19106),
            "collaborator"
        )
        .await
    ));

    let sender_fp = sender.node.device_fp.clone();
    // Model the historical crash/stale snapshot case: durable member demotion
    // happened, but the global session still holds the previous role.
    sqlx::query("UPDATE peers SET role='observer' WHERE project_id=? AND fingerprint=?")
        .bind(P2)
        .bind(&sender_fp)
        .execute(receiver.node.store.pool())
        .await
        .unwrap();
    assert_eq!(
        receiver.node.pinned_peer_identity(&sender_fp).unwrap().1,
        "collaborator"
    );

    let board = PeerFrame::Board {
        project_id: P2.to_owned(),
        channel: "general".to_owned(),
        msg_id: "stale-role-post".to_owned(),
        text: "must not enter Board".to_owned(),
        seq: Some(1),
        mentions: vec![],
        tags: vec![],
        markers: vec![],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: vec![],
    };
    let frame = sender
        .node
        .seal_for(P2, &receiver.node.device_fp, &board)
        .unwrap()
        .unwrap();
    assert_eq!(
        receiver
            .node
            .handle_inbound_frame(&frame)
            .await
            .unwrap_err(),
        ErrorCode::ConsentRequired
    );
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE msg_id='stale-role-post'")
            .fetch_one(receiver.node.store.pool())
            .await
            .unwrap();
    assert_eq!(count, 0);

    // The normal explicit same-project role approval persists its role, and
    // after daemon restart the durable role still wins over stale snapshots.
    let approved = receiver
        .node
        .call(
            "peerpact_pair_approve",
            &json!({"fingerprint":sender_fp,"project_id":P2,"role":"observer"}),
        )
        .await;
    assert!(mcp::is_ok(&approved), "{approved}");
    let raw = receiver
        .node
        .store
        .get_local(&format!("session.{sender_fp}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&raw).unwrap()["role"],
        "observer"
    );

    let reopened = create_node(&receiver.db, &receiver.identity, receiver.temp.path()).await;
    assert_eq!(reopened.restore_persisted_sessions().await.unwrap(), 1);
    assert_eq!(
        reopened.pinned_peer_identity(&sender_fp).unwrap().1,
        "observer"
    );
}

#[tokio::test]
async fn spake2_cross_project_answer_is_refused_before_membership_or_route_changes() {
    let host = lab().await;
    let joiner = lab().await;
    assert!(mcp::is_ok(
        &import(&host.node, &card(&joiner.identity, P1, 19107), "observer").await
    ));
    let created = host
        .node
        .call(
            "peerpact_pair_create",
            &json!({"project_id":P2,"role":"collaborator"}),
        )
        .await;
    assert!(mcp::is_ok(&created), "{created}");
    let started = joiner
        .node
        .call(
            "peerpact_pair_join",
            &json!({"project_id":P2,"code":created["data"]["code"]}),
        )
        .await;
    assert!(mcp::is_ok(&started), "{started}");
    let req: PairingRequest = serde_json::from_value(started["data"]["request"].clone()).unwrap();
    let before = snapshot(&host).await;
    let live = host
        .node
        .pinned_peer_identity(&joiner.node.device_fp)
        .unwrap();
    assert!(matches!(
        host.node.host_pair_answer(&req).await,
        Err(ErrorCode::ConsentRequired)
    ));
    assert_eq!(snapshot(&host).await, before);
    assert_eq!(
        host.node
            .pinned_peer_identity(&joiner.node.device_fp)
            .unwrap(),
        live
    );
}
