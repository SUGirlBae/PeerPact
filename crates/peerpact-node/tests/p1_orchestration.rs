//! PeerPact P1 Orchestration acceptance and regression tests (SPEC §4.1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake, Session};
use peerpact_crypto::Identity;
use peerpact_node::peer::frame::{open_frame, seal_frame, BoardMarker, FrameHeader};
use peerpact_node::peer::server::{CompositeSink, RelayHttpSink};
use peerpact_node::peer::sync;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::workflow::{
    handle_goal_frame, maintenance_tick, swarm_claim_subgoal, workflow_run, workflow_status,
    SubtaskPlan, WorkflowRunParams, STALL_IDLE_MS,
};
use peerpact_node::{
    mcp, DirectTcpSink, Event, FrameSink, InProcessRelaySink, Node, PeerFrame, Ports, SealedFrame,
    SessionState,
};
use peerpact_proto::{ErrorCode, FrameKind, PROTOCOL_VERSION};
use peerpact_relay::Relay;
use peerpact_store::{Store, StoreError};
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

fn drain_and_ack(relay: &Relay, project_id: &str, peer: &str) -> Vec<peerpact_relay::Forwarded> {
    let frames = relay.drain_in(project_id, peer).expect("drain relay");
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay.ack_in(project_id, peer, max_seq).expect("ack relay");
    }
    frames
}

async fn make_node_with_ws_and_id(
    ws_root: Option<std::path::PathBuf>,
    ports: Ports,
) -> (Arc<Node>, Identity, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let id_copy = Identity::from_secret_bytes(
        &identity.signing_secret_bytes(),
        &identity.static_secret_bytes(),
    )
    .expect("clone identity");
    let node = Arc::new(
        Node::with_identity(store, ports, identity, ws_root, dir.path().join("blobs"))
            .expect("node"),
    );
    (node, id_copy, dir)
}

async fn make_node_with_ws(
    ws_root: Option<std::path::PathBuf>,
    ports: Ports,
) -> (Arc<Node>, tempfile::TempDir) {
    let (node, _id, dir) = make_node_with_ws_and_id(ws_root, ports).await;
    (node, dir)
}

fn establish_session_pair(id_a: &Identity, id_b: &Identity) -> (Session, Session) {
    let init = InitiatorHandshake::start(id_a, &id_b.fingerprint());
    let resp = ResponderHandshake::answer(id_b, &id_a.fingerprint(), init.public_key())
        .expect("responder handshake");
    let sess_a = init.finish(resp.public_key()).expect("initiator finish");
    let sess_b = resp.finish().expect("responder finish");
    (sess_a, sess_b)
}

struct RawFrameMeta<'a> {
    version: u16,
    kind: FrameKind,
    project_id: &'a str,
    seq: u64,
}

fn seal_raw_payload(
    session: &mut Session,
    sender: &Identity,
    recipient: &Identity,
    meta: RawFrameMeta<'_>,
    plaintext: &[u8],
) -> SealedFrame {
    let header = FrameHeader {
        version: meta.version,
        sender: sender.fingerprint().to_hex(),
        recipient: recipient.fingerprint().to_hex(),
        kind: meta.kind,
        seq: meta.seq,
        sent_at_ms: 1_700_000_000_000 + i64::try_from(meta.seq).unwrap_or(0),
        project_id: meta.project_id.to_owned(),
    };
    let aad = header.aad().expect("header aad");
    let mut signed = aad.clone();
    signed.extend_from_slice(plaintext);
    let signature = hex::encode(sender.sign(&signed));
    let direction_tag = session.send_direction().tag();
    let counter = session.sent();
    let ciphertext = session.seal_frame(&aad, plaintext).expect("seal raw frame");
    SealedFrame {
        header,
        direction_tag,
        counter,
        signature,
        ciphertext,
    }
}

#[tokio::test]
async fn p1_1_structured_mentions_tags_markers_and_thread_ref_seq_roundtrip() {
    // 1. Legacy P0 PeerFrame::Board and Event JSON without P1 fields deserialize cleanly.
    let legacy_board_json = json!({
        "type": "board",
        "project_id": "p1",
        "channel": "general",
        "msg_id": "m-legacy",
        "text": "legacy hello",
        "seq": 1
    });
    let legacy_board: PeerFrame =
        serde_json::from_value(legacy_board_json).expect("deserialize legacy PeerFrame::Board");
    match legacy_board {
        PeerFrame::Board {
            mentions,
            tags,
            markers,
            ref_seq,
            thread_id,
            ..
        } => {
            assert!(mentions.is_empty());
            assert!(tags.is_empty());
            assert!(markers.is_empty());
            assert!(ref_seq.is_none());
            assert!(thread_id.is_none());
        }
        other => panic!("expected Board, got {other:?}"),
    }

    let legacy_event_json = json!({
        "seq": 1,
        "project_id": "p1",
        "channel_id": "p1:general",
        "kind": "board.post",
        "author_fp": "aabbccdd",
        "author_name": "peer",
        "body": "legacy",
        "received_at": 1000
    });
    let legacy_event: Event =
        serde_json::from_value(legacy_event_json).expect("deserialize legacy Event");
    assert!(legacy_event.mentions.is_empty());
    assert!(legacy_event.tags.is_empty());
    assert!(legacy_event.ref_seq.is_none());
    assert!(legacy_event.thread_id.is_none());

    // 2. Tag validation: >16 tags or uppercase/invalid characters fail with ConsentRequired.
    let (node, id_local, _dir) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_peer_node, id_peer, _peer_dir) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_manual_node, id_manual, _manual_dir) =
        make_node_with_ws_and_id(None, Ports::default()).await;
    let (_hex_node, id_hex, _hex_dir) = make_node_with_ws_and_id(None, Ports::default()).await;

    let too_many_tags: Vec<String> = (0..17).map(|i| format!("tag-{i}")).collect();
    let res_17 = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-m1",
                "channel": "general",
                "text": "too many tags",
                "tags": too_many_tags
            }),
        )
        .await;
    assert_eq!(
        mcp::error_code(&res_17),
        Some(ErrorCode::ConsentRequired),
        "17 tags must fail with ConsentRequired: {res_17}"
    );

    let too_long_tag = "a".repeat(33);
    for bad_tag in ["BadTag", "", "bad tag", "bad.tag", too_long_tag.as_str()] {
        let res_bad = node
            .call(
                "peerpact_board_post",
                &json!({
                    "project_id": "proj-m1",
                    "channel": "general",
                    "text": "bad tag",
                    "tags": [bad_tag]
                }),
            )
            .await;
        assert_eq!(
            mcp::error_code(&res_bad),
            Some(ErrorCode::ConsentRequired),
            "invalid tag '{bad_tag}' must fail with ConsentRequired: {res_bad}"
        );
    }

    let db_count_after_invalid: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE project_id = 'proj-m1'")
            .fetch_one(node.store.pool())
            .await
            .expect("count messages");
    assert_eq!(
        db_count_after_invalid, 0,
        "invalid tags must fail before DB write"
    );

    // 3. Server-side mention extraction & resolution parity between board_post and apply_board.
    node.store
        .upsert_project("proj-m1", "proj-m1", None)
        .await
        .expect("upsert project");
    node.store
        .set_local("alias", "kai")
        .await
        .expect("set local alias");
    node.store
        .set_local("local_role.proj-m1", "reviewer")
        .await
        .expect("set local role");
    let join_ops = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": "proj-m1", "channel": "ops", "action": "subscribe"}),
        )
        .await;
    assert!(mcp::is_ok(&join_ops), "channel_join failed: {join_ops}");

    // Online collaborator peer (display_name = hex fp, simulating normal SPAKE2 record_peer).
    let (sess_local, _sess_peer) = establish_session_pair(&id_local, &id_peer);
    node.install_persisted_session(&id_peer.public(), "proj-m1", "collaborator", sess_local)
        .await;
    let peer_fp = id_peer.fingerprint().to_hex();
    sqlx::query(
        "INSERT INTO peers
           (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state)
         VALUES ('proj-m1', ?, ?, NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
    )
    .bind(&peer_fp)
    .bind(&peer_fp)
    .execute(node.store.pool())
    .await
    .expect("insert collaborator peer");

    // Manual-auth peer with explicit display_name "maya".
    let manual_fp = id_manual.fingerprint().to_hex();
    sqlx::query(
        "INSERT INTO peers
           (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state)
         VALUES ('proj-m1', ?, 'maya', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
    )
    .bind(&manual_fp)
    .execute(node.store.pool())
    .await
    .expect("insert manual peer");

    // Paired peer whose display_name is hex (like record_peer), NOT "alice".
    let hex_fp = id_hex.fingerprint().to_hex();
    sqlx::query(
        "INSERT INTO peers
           (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state)
         VALUES ('proj-m1', ?, ?, NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
    )
    .bind(&hex_fp)
    .bind(&hex_fp)
    .execute(node.store.pool())
    .await
    .expect("insert hex peer");

    let valid_16_tags: Vec<String> = (0..16).map(|i| format!("ok_tag-{i}")).collect();
    let mention_text = format!(
        "hello @all @{peer_fp} @kai @maya @role:collaborator @role:reviewer @#ops @role:owner @role: @#nope @alice"
    );
    let post_res = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-m1",
                "channel": "general",
                "text": mention_text,
                "tags": valid_16_tags,
                "markers": [{"kind": "swarm_brief", "goal_id": "g-m1", "task_id": "t-m1"}]
            }),
        )
        .await;
    assert!(mcp::is_ok(&post_res), "board_post failed: {post_res}");
    let root_seq = post_res["data"]["seq"].as_i64().expect("root seq");
    let root_msg_id = post_res["data"]["msg_id"]
        .as_str()
        .expect("root msg_id")
        .to_owned();

    let bp_body_str: String = sqlx::query_scalar("SELECT body_json FROM messages WHERE msg_id = ?")
        .bind(&root_msg_id)
        .fetch_one(node.store.pool())
        .await
        .expect("fetch board_post body_json");
    let bp_body: Value = serde_json::from_str(&bp_body_str).expect("parse board_post body_json");
    let bp_mentions = bp_body["mentions"]
        .as_array()
        .expect("mentions array in board_post body_json")
        .clone();
    assert!(
        !bp_mentions.is_empty(),
        "board_post must extract resolvable mentions"
    );

    // Apply the exact same message text via inbound PeerFrame::Board with mentions: vec![]
    // and verify server-side extraction parity + Event population.
    let inbound_outcome = sync::apply(
        &node,
        &peer_fp,
        &PeerFrame::Board {
            project_id: "proj-m1".to_owned(),
            channel: "general".to_owned(),
            msg_id: "m-inbound-parity".to_owned(),
            text: mention_text.clone(),
            seq: Some(10),
            mentions: vec![],
            tags: valid_16_tags.clone(),
            markers: vec![BoardMarker {
                kind: "swarm_brief".to_owned(),
                goal_id: Some("g-m1".to_owned()),
                task_id: Some("t-m1".to_owned()),
            }],
            ref_seq: Some(root_seq),
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .await
    .expect("apply_board parity frame");
    let ab_event = inbound_outcome.event.expect("apply_board event");

    let ab_body_str: String =
        sqlx::query_scalar("SELECT body_json FROM messages WHERE msg_id = 'm-inbound-parity'")
            .fetch_one(node.store.pool())
            .await
            .expect("fetch apply_board body_json");
    let ab_body: Value = serde_json::from_str(&ab_body_str).expect("parse apply_board body_json");
    let ab_mentions = ab_body["mentions"]
        .as_array()
        .expect("mentions array in apply_board body_json")
        .clone();
    assert_eq!(
        ab_mentions, bp_mentions,
        "board_post and apply_board must extract identical mentions"
    );
    assert_eq!(
        ab_event.mentions.len(),
        ab_mentions.len(),
        "Event.mentions must match persisted body_json.mentions"
    );
    assert_eq!(ab_event.tags, valid_16_tags);
    assert_eq!(ab_event.ref_seq, Some(root_seq));
    assert_eq!(
        ab_event.thread_id.as_deref(),
        Some(root_seq.to_string().as_str())
    );

    let ab_ref_seq: Option<i64> =
        sqlx::query_scalar("SELECT ref_seq FROM messages WHERE msg_id = 'm-inbound-parity'")
            .fetch_one(node.store.pool())
            .await
            .expect("fetch apply_board ref_seq");
    assert_eq!(ab_ref_seq, Some(root_seq));

    // 4. Unresolvable mentions resolve to [] (match nothing in mentions_only inbox).
    let unresolvable_node = make_node_with_ws(None, Ports::default()).await;
    let u_node = unresolvable_node.0;
    u_node
        .store
        .upsert_project("proj-u", "proj-u", None)
        .await
        .expect("upsert proj-u");
    sqlx::query(
        "INSERT INTO peers
           (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state)
         VALUES ('proj-u', 'deadbeef', 'deadbeef', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
    )
    .execute(u_node.store.pool())
    .await
    .expect("insert deadbeef peer");
    sync::apply(
        &u_node,
        "deadbeef",
        &PeerFrame::Board {
            project_id: "proj-u".to_owned(),
            channel: "general".to_owned(),
            msg_id: "m-unresolvable".to_owned(),
            text: "ping @role:owner @role: @#nope @alice".to_owned(),
            seq: Some(1),
            mentions: vec![],
            tags: vec![],
            markers: vec![],
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .await
    .expect("apply unresolvable board");
    let u_inbox = u_node
        .call(
            "peerpact_inbox",
            &json!({"project_id": "proj-u", "mentions_only": true}),
        )
        .await;
    assert!(mcp::is_ok(&u_inbox), "inbox failed: {u_inbox}");
    assert_eq!(
        u_inbox["data"]["count"], 0,
        "unresolvable mentions must match nothing in mentions_only inbox: {u_inbox}"
    );

    // 5. Thread ref_seq chain persists messages.ref_seq and resolves thread_id to root seq.
    let reply1 = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-m1",
                "channel": "general",
                "text": "reply level 1",
                "ref_seq": root_seq
            }),
        )
        .await;
    assert!(mcp::is_ok(&reply1), "reply1 failed: {reply1}");
    let reply1_seq = reply1["data"]["seq"].as_i64().expect("reply1 seq");
    let reply1_msg_id = reply1["data"]["msg_id"].as_str().expect("reply1 msg_id");
    let reply1_db_ref: Option<i64> =
        sqlx::query_scalar("SELECT ref_seq FROM messages WHERE msg_id = ?")
            .bind(reply1_msg_id)
            .fetch_one(node.store.pool())
            .await
            .expect("fetch reply1 ref_seq");
    assert_eq!(reply1_db_ref, Some(root_seq));

    let reply2 = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-m1",
                "channel": "general",
                "text": "reply level 2",
                "ref_seq": reply1_seq
            }),
        )
        .await;
    assert!(mcp::is_ok(&reply2), "reply2 failed: {reply2}");
    let reply2_msg_id = reply2["data"]["msg_id"].as_str().expect("reply2 msg_id");
    let (reply2_db_ref, reply2_body_str): (Option<i64>, String) =
        sqlx::query_as("SELECT ref_seq, body_json FROM messages WHERE msg_id = ?")
            .bind(reply2_msg_id)
            .fetch_one(node.store.pool())
            .await
            .expect("fetch reply2 row");
    assert_eq!(reply2_db_ref, Some(reply1_seq));
    let reply2_body: Value = serde_json::from_str(&reply2_body_str).expect("parse reply2 body");
    assert_eq!(
        reply2_body["thread_id"].as_str(),
        Some(root_seq.to_string().as_str()),
        "reply2 thread_id must trace upward to root_seq: {reply2_body}"
    );
}

#[tokio::test]
async fn p1_2_board_read_by_seqs_thread_and_scoped_board_search() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;

    // A1 cross-project isolation + M1 structured posts.
    let post_a_root = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "text": "alpha-needle root in proj-a",
                "tags": ["alpha", "rust"],
                "markers": [{"kind": "swarm_brief", "goal_id": "g-a"}]
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&post_a_root),
        "post_a_root failed: {post_a_root}"
    );
    let root_seq = post_a_root["data"]["seq"].as_i64().expect("root_seq");

    let post_a_reply = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "text": "alpha-needle reply in proj-a",
                "tags": ["beta"],
                "markers": [{"kind": "done", "goal_id": "g-a", "task_id": "t-1"}],
                "ref_seq": root_seq
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&post_a_reply),
        "post_a_reply failed: {post_a_reply}"
    );
    let reply_seq = post_a_reply["data"]["seq"].as_i64().expect("reply_seq");

    let post_a_third = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "text": "100% done_now alpha-needle third",
                "tags": ["gamma"]
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&post_a_third),
        "post_a_third failed: {post_a_third}"
    );
    let third_seq = post_a_third["data"]["seq"].as_i64().expect("third_seq");

    let post_a_ops = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-a",
                "channel": "ops",
                "text": "alpha-needle in ops channel",
                "tags": ["beta"]
            }),
        )
        .await;
    assert!(mcp::is_ok(&post_a_ops), "post_a_ops failed: {post_a_ops}");

    let post_b = node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-b",
                "channel": "general",
                "text": "alpha-needle in proj-b"
            }),
        )
        .await;
    assert!(mcp::is_ok(&post_b), "post_b failed: {post_b}");

    // Insert non-board (`boost.round`), malformed non-JSON, and scalar-tags/markers rows
    // into proj-a to prove `AND kind = 'board'` and `json_valid`/`json_type` guards.
    node.store
        .ensure_channel("proj-a:boost", "proj-a", "boost")
        .await
        .expect("ensure boost channel");
    sqlx::query(
        "INSERT INTO messages (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
         VALUES
           ('m-boost-1', 'proj-a', 'proj-a:boost', 1, 'peer-z', 'boost.round', '{\"text\":\"alpha-needle boost\"}', NULL, 1000, 1000),
           ('m-raw-1', 'proj-a', 'proj-a:general', 90, 'peer-z', 'board', 'raw-non-json alpha-needle', NULL, 1001, 1001),
           ('m-scalar-1', 'proj-a', 'proj-a:general', 91, 'peer-z', 'board', '{\"type\":\"board\",\"text\":\"alpha-needle scalar\",\"tags\":\"not-an-array\",\"markers\":\"not-an-array\"}', NULL, 1002, 1002)",
    )
    .execute(node.store.pool())
    .await
    .expect("insert edge-case rows");

    // 1. Scoped board_search (project_id + omitted channel excludes boost.round & proj-b).
    let search = node
        .call(
            "peerpact_board_search",
            &json!({"project_id": "proj-a", "query": "alpha-needle"}),
        )
        .await;
    assert!(mcp::is_ok(&search), "board_search failed: {search}");
    let hits = search["data"]["hits"]
        .as_array()
        .expect("hits array in board_search response");
    assert!(
        hits.iter()
            .all(|h| !h["body"].as_str().unwrap_or_default().contains("proj-b")),
        "board_search scoped to proj-a must not leak proj-b: {hits:?}"
    );
    assert!(
        hits.iter()
            .all(|h| h["msg_id"].as_str() != Some("m-boost-1")),
        "board_search without channel must exclude boost.round: {hits:?}"
    );

    // 2. board_search with tag, marker, thread_id, channel, author_fp + json_valid/json_type guards.
    let search_tag = node
        .call(
            "peerpact_board_search",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "author_fp": node.device_fp,
                "tag": "beta",
                "marker": "done",
                "thread_id": root_seq.to_string(),
                "query": "alpha-needle"
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&search_tag),
        "filtered board_search failed: {search_tag}"
    );
    let tag_hits = search_tag["data"]["hits"].as_array().expect("tag_hits");
    assert_eq!(tag_hits.len(), 1, "expected 1 filtered hit: {tag_hits:?}");
    assert_eq!(tag_hits[0]["seq"], reply_seq);

    // LIKE wildcard escaping (`%`, `_`).
    let search_escaped = node
        .call(
            "peerpact_board_search",
            &json!({"project_id": "proj-a", "query": "100% done_now"}),
        )
        .await;
    assert!(
        mcp::is_ok(&search_escaped),
        "escaped search failed: {search_escaped}"
    );
    let esc_hits = search_escaped["data"]["hits"].as_array().expect("esc_hits");
    assert_eq!(esc_hits.len(), 1);
    assert_eq!(esc_hits[0]["seq"], third_seq);

    // 3. board_read by seqs, thread_id, ref_seq, tag, marker (must survive malformed/scalar rows).
    let read_seqs = node
        .call(
            "peerpact_board_read",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "seqs": [root_seq, third_seq]
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&read_seqs),
        "board_read(seqs) failed: {read_seqs}"
    );
    let seq_msgs = read_seqs["data"]["messages"].as_array().expect("seq_msgs");
    let got_seqs: Vec<i64> = seq_msgs.iter().filter_map(|m| m["seq"].as_i64()).collect();
    assert_eq!(got_seqs, vec![root_seq, third_seq]);

    let read_thread = node
        .call(
            "peerpact_board_read",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "thread_id": root_seq.to_string()
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&read_thread),
        "board_read(thread_id) failed: {read_thread}"
    );
    let thread_seqs: Vec<i64> = read_thread["data"]["messages"]
        .as_array()
        .expect("thread messages")
        .iter()
        .filter_map(|m| m["seq"].as_i64())
        .collect();
    assert_eq!(thread_seqs, vec![root_seq, reply_seq]);

    let read_ref = node
        .call(
            "peerpact_board_read",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "ref_seq": root_seq
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&read_ref),
        "board_read(ref_seq) failed: {read_ref}"
    );
    let ref_seqs: Vec<i64> = read_ref["data"]["messages"]
        .as_array()
        .expect("ref messages")
        .iter()
        .filter_map(|m| m["seq"].as_i64())
        .collect();
    assert_eq!(ref_seqs, vec![reply_seq]);

    let read_tag = node
        .call(
            "peerpact_board_read",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "tag": "beta"
            }),
        )
        .await;
    assert!(mcp::is_ok(&read_tag), "board_read(tag) failed: {read_tag}");
    assert_eq!(read_tag["data"]["messages"].as_array().unwrap().len(), 1);

    let read_marker = node
        .call(
            "peerpact_board_read",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "marker": "done"
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&read_marker),
        "board_read(marker) failed: {read_marker}"
    );
    assert_eq!(read_marker["data"]["messages"].as_array().unwrap().len(), 1);

    // 4. Probe malformed non-JSON and scalar JSON rows under standalone thread_id / ref_seq queries
    // and inbound resolve_inbound_ref_seq.
    sqlx::query(
        "INSERT INTO messages (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
         VALUES
           ('m-scalar-json-1', 'proj-a', 'proj-a:general', 92, 'peer-z', 'board', '\"scalar-string\"', NULL, 1003, 1003),
           ('m-scalar-tid-1', 'proj-a', 'proj-a:general', 93, 'peer-z', 'board', '{\"type\":\"board\",\"text\":\"scalar tid\",\"thread_id\":123}', NULL, 1004, 1004)",
    )
    .execute(node.store.pool())
    .await
    .expect("insert scalar json rows");

    let read_thread_standalone = node
        .call(
            "peerpact_board_read",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "thread_id": root_seq.to_string()
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&read_thread_standalone),
        "board_read(thread_id) must survive malformed/scalar body_json rows: {read_thread_standalone}"
    );

    let search_thread_raw = node
        .call(
            "peerpact_board_search",
            &json!({
                "project_id": "proj-a",
                "query": "raw-non-json",
                "thread_id": root_seq.to_string()
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&search_thread_raw),
        "board_search(thread_id) must survive malformed non-JSON rows: {search_thread_raw}"
    );
    assert_eq!(
        search_thread_raw["data"]["hits"].as_array().unwrap().len(),
        0
    );

    let inbound_ref_on_raw = sync::apply(
        &node,
        "peer-z",
        &PeerFrame::Board {
            project_id: "proj-a".to_owned(),
            channel: "general".to_owned(),
            msg_id: "m-ref-on-raw".to_owned(),
            text: "reply targeting seq 90".to_owned(),
            seq: Some(50),
            mentions: vec![],
            tags: vec![],
            markers: vec![],
            ref_seq: Some(90),
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .await
    .expect("resolve_inbound_ref_seq must survive malformed non-JSON rows");
    assert!(inbound_ref_on_raw.event.is_some());
}

#[tokio::test]
async fn p1_3_wait_mentions_only_ignores_chatter_and_wakes_on_direct_or_role_or_channel_mention() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;
    let project_id = "proj-m1-wait";
    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .expect("upsert project");
    node.store
        .set_local("alias", "kai")
        .await
        .expect("set alias");
    node.store
        .set_local(&format!("local_role.{project_id}"), "reviewer")
        .await
        .expect("set local role");

    // Channel subscriptions: ops = subscribed, noisy = muted, temp = subscribe -> unsubscribe.
    let sub_ops = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": project_id, "channel": "ops", "action": "subscribe"}),
        )
        .await;
    assert!(mcp::is_ok(&sub_ops), "subscribe ops failed: {sub_ops}");
    assert_eq!(
        node.store
            .get_local(&format!("channel_sub.{project_id}.ops"))
            .await
            .unwrap()
            .as_deref(),
        Some("subscribed")
    );

    let mute_noisy = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": project_id, "channel": "noisy", "action": "mute"}),
        )
        .await;
    assert!(mcp::is_ok(&mute_noisy), "mute noisy failed: {mute_noisy}");
    assert_eq!(
        node.store
            .get_local(&format!("channel_sub.{project_id}.noisy"))
            .await
            .unwrap()
            .as_deref(),
        Some("muted")
    );

    let unsub_temp = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": project_id, "channel": "temp", "action": "unsubscribe"}),
        )
        .await;
    assert!(mcp::is_ok(&unsub_temp), "unsub temp failed: {unsub_temp}");
    assert_eq!(
        node.store
            .get_local(&format!("channel_sub.{project_id}.temp"))
            .await
            .unwrap()
            .as_deref(),
        Some("unsubscribed")
    );

    // Push chatter, muted channel @all, unresolvable mentions, and each valid wake trigger.
    let push_board = |msg_id: &str, channel: &str, text: &str| {
        let n = Arc::clone(&node);
        let mid = msg_id.to_owned();
        let ch = channel.to_owned();
        let txt = text.to_owned();
        async move {
            sync::apply(
                &n,
                "peer-sender",
                &PeerFrame::Board {
                    project_id: project_id.to_owned(),
                    channel: ch,
                    msg_id: mid,
                    text: txt,
                    seq: Some(1),
                    mentions: vec![],
                    tags: vec![],
                    markers: vec![],
                    ref_seq: None,
                    ref_msg_id: None,
                    thread_id: None,
                    wake_target: None,
                    attachments: Vec::new(),
                },
            )
            .await
            .expect("apply board")
        }
    };

    push_board("m-chatter", "general", "ordinary chatter").await;
    push_board("m-muted", "noisy", "hey @all on muted channel").await;
    push_board("m-unres", "general", "hey @role:ghost @#temp @nobody").await;
    push_board("m-all", "general", "ping @all").await;
    push_board("m-alias", "general", "ping @kai").await;
    push_board("m-fp", "general", &format!("ping @{}", node.device_fp)).await;
    push_board("m-role", "general", "ping @role:reviewer").await;
    push_board("m-chan", "general", "ping @#ops").await;

    let priority_seq = node.events.allocate_seq();
    node.events.push(Event {
        seq: priority_seq,
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:tasks"),
        kind: "task.ready".to_owned(),
        author_fp: "peer-sender".to_owned(),
        author_name: "peer-sender".to_owned(),
        body: "task-1 ready".to_owned(),
        received_at: peerpact_store::now_ms(),
        mentions: vec![],
        tags: vec![],
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    });

    let inbox_mentions = node
        .call(
            "peerpact_inbox",
            &json!({
                "project_id": project_id,
                "mentions_only": true
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&inbox_mentions),
        "inbox failed: {inbox_mentions}"
    );
    let events = inbox_mentions["data"]["events"]
        .as_array()
        .expect("events array");
    let bodies: Vec<&str> = events.iter().filter_map(|e| e["body"].as_str()).collect();
    assert_eq!(
        bodies,
        vec![
            "ping @all",
            "ping @kai",
            &format!("ping @{}", node.device_fp),
            "ping @role:reviewer",
            "ping @#ops",
            "task-1 ready",
        ],
        "mentions_only inbox must skip chatter, muted channel, and unresolvable mentions: {bodies:?}"
    );

    let polled = node
        .call(
            "peerpact_wait",
            &json!({
                "project_id": project_id, "mentions_only": true, "timeout_s": 0
            }),
        )
        .await;
    assert_eq!(polled["data"]["event"]["body"], "ping @all");

    // Wait with pre-existing chatter in queue must advance scan_seq and wake on later @kai.
    let before_wait = push_board("m-pre-chatter", "general", "pre-wait chatter")
        .await
        .event
        .unwrap()
        .seq;
    let waiter = tokio::spawn({
        let n = Arc::clone(&node);
        async move {
            n.call(
                "peerpact_wait",
                &json!({
                    "project_id": project_id,
                    "since_seq": before_wait - 1,
                    "mentions_only": true,
                    "timeout_s": 2
                }),
            )
            .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    push_board("m-wake-alias", "general", "wake up @kai").await;
    let wait_res = waiter.await.expect("join waiter");
    assert!(mcp::is_ok(&wait_res), "wait failed: {wait_res}");
    assert_eq!(
        wait_res["data"]["event"]["body"], "wake up @kai",
        "peerpact_wait must skip chatter and wake on @kai: {wait_res}"
    );

    // Verify peerpact_peer_list surfaces activity_state: working / waiting / offline.
    let (_n1, id1, _d1) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n2, id2, _d2) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n3, id3, _d3) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n4, id4, _d4) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n_local, id_local_copy, _dl) = make_node_with_ws_and_id(None, Ports::default()).await;

    node.store
        .upsert_project("proj-peer", "proj-peer", None)
        .await
        .expect("upsert proj-peer");
    for (idx, peer_id) in [&id1, &id2, &id3, &id4].iter().enumerate() {
        let fp = peer_id.fingerprint().to_hex();
        sqlx::query(
            "INSERT INTO peers
               (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
                paired_at, last_seen_at, trust_state)
             VALUES ('proj-peer', ?, ?, NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
        )
        .bind(&fp)
        .bind(&fp)
        .execute(node.store.pool())
        .await
        .expect("insert peer");
        if idx < 3 {
            let (s, _) = establish_session_pair(&id_local_copy, peer_id);
            node.install_persisted_session(&peer_id.public(), "proj-peer", "collaborator", s)
                .await;
        }
    }
    let fp1 = id1.fingerprint().to_hex();
    let fp2 = id2.fingerprint().to_hex();
    let fp3 = id3.fingerprint().to_hex();
    let fp4 = id4.fingerprint().to_hex();

    // Peer 1 has an active task; Peer 2 has an unexpired lease; Peer 3 is idle online; Peer 4 offline.
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES ('t-active-1', 'proj-peer', 'active', 'author', ?, 'verifier', 'active', '{}', 1000, 1000)",
    )
    .bind(&fp1)
    .execute(node.store.pool())
    .await
    .expect("insert active task");
    node.store
        .lease_acquire("proj-peer", "src/active.rs", &fp2, 900)
        .await
        .expect("lease for peer 2");

    let peer_list = node
        .call("peerpact_peer_list", &json!({"project_id": "proj-peer"}))
        .await;
    assert!(mcp::is_ok(&peer_list), "peer_list failed: {peer_list}");
    let peers = peer_list["data"]["peers"].as_array().expect("peers array");
    let state_of = |fp: &str| -> String {
        peers
            .iter()
            .find(|p| p["fingerprint"].as_str() == Some(fp))
            .and_then(|p| p["activity_state"].as_str())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(state_of(&fp1), "working");
    assert_eq!(state_of(&fp2), "working");
    assert_eq!(state_of(&fp3), "waiting");
    assert_eq!(state_of(&fp4), "offline");
}

#[tokio::test]
async fn p1_4_hook_drain_cursor_prevents_duplicate_injection_and_preserves_since_zero() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;
    node.store
        .set_local("alias", "kai")
        .await
        .expect("set alias");

    for (seq, project_id, channel_id, body, mentions, tags, ref_seq, thread_id) in [
        (
            1_i64,
            "proj-a",
            "proj-a:general",
            "hello 1",
            vec![],
            vec!["t1".to_owned()],
            None,
            None,
        ),
        (
            2_i64,
            "proj-a",
            "proj-a:ops",
            "ping @kai",
            vec!["@kai".to_owned()],
            vec!["t2".to_owned()],
            Some(1),
            Some("1".to_owned()),
        ),
        (
            3_i64,
            "proj-b",
            "proj-b:general",
            "proj b",
            vec![],
            vec![],
            None,
            None,
        ),
    ] {
        let allocated = node.events.allocate_seq();
        assert_eq!(allocated, seq);
        node.events.push(Event {
            seq,
            project_id: project_id.to_owned(),
            channel_id: channel_id.to_owned(),
            kind: "board.post".to_owned(),
            author_fp: "peer-a".to_owned(),
            author_name: "peer-a".to_owned(),
            body: body.to_owned(),
            received_at: 1_000 + seq,
            mentions,
            tags,
            ref_seq,
            thread_id,
            channel_subscribed: None,
        });
    }

    let app = control_router(ApiState::new(Arc::clone(&node)));

    let get_json = |uri: String| {
        let app_ref = app.clone();
        async move {
            let resp = app_ref
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(&uri)
                        .header("host", "127.0.0.1:8787")
                        .body(Body::empty())
                        .expect("build get request"),
                )
                .await
                .expect("send get request");
            let status = resp.status();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .expect("collect body")
                .to_bytes();
            let body: Value = serde_json::from_slice(&bytes).expect("parse json response");
            (status, body)
        }
    };

    let post_ack = |payload: Value| {
        let app_ref = app.clone();
        async move {
            let resp = app_ref
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/events/ack")
                        .header("host", "127.0.0.1:8787")
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .expect("build ack request"),
                )
                .await
                .expect("send ack request");
            let status = resp.status();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .expect("collect ack body")
                .to_bytes();
            let body: Value = serde_json::from_slice(&bytes).expect("parse ack json");
            (status, body)
        }
    };

    // 1. Explicit since=0 is read-only and creates no cursor.
    let (st, pending_zero) = get_json("/v1/events/pending?since=0".to_owned()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pending_zero["count"], 3);
    assert_eq!(
        node.store.get_local("hook.cursor.hook").await.unwrap(),
        None
    );

    // 2. cursor=auto&consumer=hook starts at 0, then advances after POST /v1/events/ack.
    let (st, auto_initial) =
        get_json("/v1/events/pending?cursor=auto&consumer=hook".to_owned()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(auto_initial["count"], 3);

    let (ack_st, ack_body) = post_ack(json!({"seq": 2, "consumer": "hook"})).await;
    assert_eq!(ack_st, StatusCode::OK, "ack failed: {ack_body}");
    assert_eq!(
        node.store
            .get_local("hook.cursor.hook")
            .await
            .unwrap()
            .as_deref(),
        Some("2")
    );

    let (st, auto_after_ack) =
        get_json("/v1/events/pending?cursor=auto&consumer=hook".to_owned()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        auto_after_ack["count"], 1,
        "cursor=auto must exclude already-acked seq <= 2: {auto_after_ack}"
    );
    assert_eq!(auto_after_ack["events"][0]["seq"], 3);

    // Explicit since=0 STILL returns all 3 events after ack.
    let (st, pending_zero_after) = get_json("/v1/events/pending?since=0".to_owned()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pending_zero_after["count"], 3);

    // 3. Monotonic MAX under out-of-order and concurrent acks + separate consumer isolation.
    let (ack_st, _) = post_ack(json!({"seq": 1, "consumer": "hook"})).await;
    assert_eq!(ack_st, StatusCode::OK);
    assert_eq!(
        node.store
            .get_local("hook.cursor.hook")
            .await
            .unwrap()
            .as_deref(),
        Some("2"),
        "smaller seq must never overwrite larger hook.cursor.hook"
    );

    let ((st_hi, _), (st_lo, _)) = tokio::join!(
        post_ack(json!({"seq": 5, "consumer": "hook"})),
        post_ack(json!({"seq": 3, "consumer": "hook"})),
    );
    assert_eq!(st_hi, StatusCode::OK);
    assert_eq!(st_lo, StatusCode::OK);
    assert_eq!(
        node.store
            .get_local("hook.cursor.hook")
            .await
            .unwrap()
            .as_deref(),
        Some("5")
    );

    // Separate consumer "other" has an independent cursor.
    let (st, other_initial) =
        get_json("/v1/events/pending?cursor=auto&consumer=other".to_owned()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(other_initial["count"], 3);
    let (ack_st, _) = post_ack(json!({"seq": 1, "consumer": "other"})).await;
    assert_eq!(ack_st, StatusCode::OK);
    assert_eq!(
        node.store
            .get_local("hook.cursor.other")
            .await
            .unwrap()
            .as_deref(),
        Some("1")
    );
    assert_eq!(
        node.store
            .get_local("hook.cursor.hook")
            .await
            .unwrap()
            .as_deref(),
        Some("5")
    );

    // Omitted consumer uses coldstart.cursor.
    let (ack_st, _) = post_ack(json!({"seq": 4})).await;
    assert_eq!(ack_st, StatusCode::OK);
    assert_eq!(
        node.store
            .get_local("coldstart.cursor")
            .await
            .unwrap()
            .as_deref(),
        Some("4")
    );

    // 4. Optional query filters on /v1/events/pending.
    let (st, filtered) = get_json(
        "/v1/events/pending?since=0&project_id=proj-a&channel=ops&mentions_only=true&tag=t2&thread_id=1"
            .to_owned(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(filtered["count"], 1, "filtered pending: {filtered}");
    assert_eq!(filtered["events"][0]["seq"], 2);

    // 5. StoreError::Busy on POST /v1/events/ack returns 429 + ErrorCode::RateLimited.
    let busy_dir = tempfile::tempdir().expect("busy dir");
    let db_path = busy_dir.path().join("replica.db");
    let busy_store = Store::open(&db_path).await.expect("open busy store");
    sqlx::query("PRAGMA busy_timeout = 50")
        .execute(busy_store.pool())
        .await
        .expect("set short busy_timeout on pool");
    let busy_node = Arc::new(
        Node::new(
            busy_store,
            Ports::default(),
            "busy1234",
            None,
            busy_dir.path().join("blobs"),
        )
        .expect("busy node"),
    );
    let busy_app = control_router(ApiState::new(busy_node));

    let mut contender = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&db_path)
            .busy_timeout(Duration::from_millis(50)),
    )
    .await
    .expect("connect contender");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut contender)
        .await
        .expect("hold write lock");

    let busy_resp = busy_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/ack")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"seq":99,"consumer":"busy"}"#))
                .expect("build busy ack"),
        )
        .await
        .expect("send busy ack");
    assert_eq!(busy_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let busy_bytes = busy_resp
        .into_body()
        .collect()
        .await
        .expect("collect busy body")
        .to_bytes();
    let busy_json: Value = serde_json::from_slice(&busy_bytes).expect("parse busy json");
    assert_eq!(
        mcp::error_code(&busy_json),
        Some(ErrorCode::RateLimited),
        "StoreError::Busy on ack must map to RateLimited: {busy_json}"
    );
    sqlx::query("ROLLBACK")
        .execute(&mut contender)
        .await
        .expect("release write lock");

    // 6. Concurrent out-of-order POST /v1/events/ack stress (20 shuffled consumers/seqs).
    let mut ack_set = tokio::task::JoinSet::new();
    for seq in [
        14_i64, 3, 19, 7, 1, 20, 11, 5, 16, 9, 2, 18, 6, 12, 8, 15, 4, 17, 10, 13,
    ] {
        let app_ref = app.clone();
        ack_set.spawn(async move {
            let resp = app_ref
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/events/ack")
                        .header("host", "127.0.0.1:8787")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({"seq": seq, "consumer": "stress"}).to_string(),
                        ))
                        .expect("build stress ack"),
                )
                .await
                .expect("send stress ack");
            resp.status()
        });
    }
    while let Some(res) = ack_set.join_next().await {
        let status = res.expect("join stress ack");
        assert_eq!(status, StatusCode::OK, "concurrent ack must not 500");
    }
    assert_eq!(
        node.store
            .get_local("hook.cursor.stress")
            .await
            .unwrap()
            .as_deref(),
        Some("20"),
        "concurrent out-of-order acks must converge monotonically to 20"
    );
}

#[tokio::test]
async fn p1_5_send_frame_isolates_by_project_id_and_unicast_to_targets_single_peer() {
    let relay = Relay::new();
    let (node_a, id_a, _da) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n_a1, id_a1, _da1) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n_a2, id_a2, _da2) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_n_b1, id_b1, _db1) = make_node_with_ws_and_id(None, Ports::default()).await;

    let fp_a1 = id_a1.fingerprint().to_hex();
    let fp_a2 = id_a2.fingerprint().to_hex();
    let fp_b1 = id_b1.fingerprint().to_hex();

    relay
        .register_in("proj-a", &node_a.device_fp)
        .expect("register a");
    relay.register_in("proj-a", &fp_a1).expect("register a1");
    relay.register_in("proj-a", &fp_a2).expect("register a2");
    relay.register_in("proj-b", &fp_b1).expect("register b1");
    node_a.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        node_a.device_fp.clone(),
    )));

    let (sess_a1, _) = establish_session_pair(&id_a, &id_a1);
    let (sess_a2, _) = establish_session_pair(&id_a, &id_a2);
    let (sess_b1, _) = establish_session_pair(&id_a, &id_b1);
    node_a
        .install_persisted_session(&id_a1.public(), "proj-a", "collaborator", sess_a1)
        .await;
    node_a
        .install_persisted_session(&id_a2.public(), "proj-a", "collaborator", sess_a2)
        .await;
    node_a
        .install_persisted_session(&id_b1.public(), "proj-b", "collaborator", sess_b1)
        .await;

    let peers_a: HashSet<String> = node_a.established_peers_for("proj-a").into_iter().collect();
    assert_eq!(
        peers_a,
        HashSet::from([fp_a1.clone(), fp_a2.clone()]),
        "established_peers_for(proj-a) must return only proj-a peers"
    );
    let peers_b: HashSet<String> = node_a.established_peers_for("proj-b").into_iter().collect();
    assert_eq!(
        peers_b,
        HashSet::from([fp_b1.clone()]),
        "established_peers_for(proj-b) must return only proj-b peer"
    );

    // seal_for on a mismatched project must return Ok(None) (not Err(NotPaired)).
    let probe_frame = PeerFrame::Board {
        project_id: "proj-b".to_owned(),
        channel: "general".to_owned(),
        msg_id: "m-probe".to_owned(),
        text: "probe".to_owned(),
        seq: Some(1),
        mentions: vec![],
        tags: vec![],
        markers: vec![],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: Vec::new(),
    };
    let mismatch_seal = node_a
        .seal_for("proj-b", &fp_a1, &probe_frame)
        .expect("wrong-project seal_for must return Ok(None)");
    assert!(
        mismatch_seal.is_none(),
        "seal_for(proj-b, &peer_a1) must return Ok(None)"
    );

    // send_frame("proj-a", ...) sends only to proj-a peers (0 frames to proj-b).
    let broadcast_frame = PeerFrame::Board {
        project_id: "proj-a".to_owned(),
        channel: "general".to_owned(),
        msg_id: "m-bcast".to_owned(),
        text: "hello proj-a".to_owned(),
        seq: Some(1),
        mentions: vec![],
        tags: vec![],
        markers: vec![],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: Vec::new(),
    };
    let queued = node_a
        .send_frame("proj-a", &broadcast_frame)
        .await
        .expect("send_frame proj-a");
    assert_eq!(queued, 2);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a1).len(), 1);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a2).len(), 1);
    assert_eq!(
        drain_and_ack(&relay, "proj-b", &fp_b1).len(),
        0,
        "send_frame(proj-a) must deliver 0 frames to proj-b peer"
    );

    // Wrong-project unicast board_post returns NotPaired and sends 0 frames.
    let bad_unicast = node_a
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "text": "wrong project unicast",
                "to": fp_b1
            }),
        )
        .await;
    assert_eq!(
        mcp::error_code(&bad_unicast),
        Some(ErrorCode::NotPaired),
        "wrong-project unicast must fail with NotPaired: {bad_unicast}"
    );
    assert_eq!(drain_and_ack(&relay, "proj-b", &fp_b1).len(), 0);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a1).len(), 0);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a2).len(), 0);

    // Explicit but invalid addressing must never be interpreted as a broadcast.
    for target in [
        json!(null),
        json!("  "),
        json!([]),
        json!(true),
        json!(19),
        json!({}),
    ] {
        for args in [
            json!({"project_id":"proj-a","text":"private","to":target}),
            json!({"args":{"project_id":"proj-a","text":"private","to":target}}),
        ] {
            let rejected = node_a.call("peerpact_board_post", &args).await;
            assert_eq!(mcp::error_code(&rejected), Some(ErrorCode::NotPaired));
        }
    }
    assert!(drain_and_ack(&relay, "proj-a", &fp_a1).is_empty());
    assert!(drain_and_ack(&relay, "proj-a", &fp_a2).is_empty());
    let history = node_a
        .call("peerpact_board_read", &json!({"project_id":"proj-a"}))
        .await;
    assert_eq!(history["data"]["messages"], json!([]));

    // Unicast board_post(to=fp_a1) delivers ONLY to fp_a1.
    let ok_board_unicast = node_a
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": "proj-a",
                "channel": "general",
                "text": "dm to a1",
                "to": fp_a1
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&ok_board_unicast),
        "unicast board_post failed: {ok_board_unicast}"
    );
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a1).len(), 1);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a2).len(), 0);
    assert_eq!(drain_and_ack(&relay, "proj-b", &fp_b1).len(), 0);

    let nested = node_a
        .call(
            "peerpact_board_post",
            &json!({
                "args": {"project_id":"proj-a","text":"scoped","to":fp_a2.to_ascii_uppercase()}
            }),
        )
        .await;
    assert!(mcp::is_ok(&nested));
    assert!(drain_and_ack(&relay, "proj-a", &fp_a1).is_empty());
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a2).len(), 1);

    // Unicast task_propose(unicast=true) requires assigned_to and targets ONLY assignee.
    let bad_task_unicast = node_a
        .call(
            "peerpact_task_propose",
            &json!({"project_id": "proj-a", "title": "missing assignee", "unicast": true}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&bad_task_unicast),
        Some(ErrorCode::ConsentRequired),
        "task_propose(unicast=true) without assigned_to must fail with ConsentRequired: {bad_task_unicast}"
    );

    let ok_task_unicast = node_a
        .call(
            "peerpact_task_propose",
            &json!({
                "project_id": "proj-a",
                "title": "unicast task",
                "assigned_to": fp_a1,
                "unicast": true
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&ok_task_unicast),
        "unicast task_propose failed: {ok_task_unicast}"
    );
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a1).len(), 1);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a2).len(), 0);

    // Unicast boost_request(unicast=true) requires responder_fp and targets ONLY responder.
    let bad_boost_unicast = node_a
        .call(
            "peerpact_boost_request",
            &json!({"project_id": "proj-a", "question": "missing responder", "unicast": true}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&bad_boost_unicast),
        Some(ErrorCode::ConsentRequired),
        "boost_request(unicast=true) without responder_fp must fail with ConsentRequired: {bad_boost_unicast}"
    );

    let ok_boost_unicast = node_a
        .call(
            "peerpact_boost_request",
            &json!({
                "project_id": "proj-a",
                "question": "unicast boost",
                "responder_fp": fp_a1,
                "unicast": true
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&ok_boost_unicast),
        "unicast boost_request failed: {ok_boost_unicast}"
    );
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a1).len(), 1);
    assert_eq!(drain_and_ack(&relay, "proj-a", &fp_a2).len(), 0);

    // workflow_run(project_id="proj-a", peers=[]) must scope default peers to proj-a only (never leak fp_b1).
    let wf_scoped = workflow_run(
        &node_a,
        WorkflowRunParams {
            mode: "teamwork".to_owned(),
            goal: "Scoped default peers".to_owned(),
            project_id: "proj-a".to_owned(),
            peers: vec![],
            owned_paths: vec![],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect("workflow_run scoped default peers");
    let wf_peers: HashSet<String> = wf_scoped.peers.iter().cloned().collect();
    assert_eq!(
        wf_peers,
        HashSet::from([fp_a1.clone(), fp_a2.clone()]),
        "workflow_run with empty peers must only include established_peers_for(proj-a), never proj-b peer {fp_b1}: {:?}",
        wf_scoped.peers
    );
    assert!(relay.drain_in("proj-a", &fp_a1).is_ok());
    assert!(relay.drain_in("proj-a", &fp_a2).is_ok());
}

#[tokio::test]
async fn p1_6_composite_sink_negative_caches_failed_direct_endpoint_during_cooldown() {
    let relay = Relay::new();
    relay.register_in("p1", "peer-1").expect("register peer-1");
    relay
        .register_in("p1", "peer-killed")
        .expect("register peer-killed");

    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind relay listener");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let relay_clone = relay.clone();
    let relay_server = tokio::spawn(async move {
        axum::serve(relay_listener, peerpact_relay::relay_router(relay_clone)).await
    });

    // Mock direct TCP endpoint:
    // mode 0 = close immediately (triggers direct failure + fallback to relay),
    // mode 1 = reply {"ok":false,"code":"killed"} (must NOT fall back to relay),
    // mode 2 = reply {"ok":true,"written":1,"by":"peer"} (direct succeeds).
    let tcp_attempts = Arc::new(AtomicUsize::new(0));
    let tcp_mode = Arc::new(AtomicU8::new(0));
    let direct_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind direct listener");
    let direct_addr = direct_listener.local_addr().expect("direct addr");
    let attempts_srv = Arc::clone(&tcp_attempts);
    let mode_srv = Arc::clone(&tcp_mode);
    let direct_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = direct_listener.accept().await else {
                break;
            };
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            let mode = mode_srv.load(Ordering::SeqCst);
            if mode == 0 {
                drop(stream);
                continue;
            }
            let mut len = [0u8; 4];
            if stream.read_exact(&mut len).await.is_err() {
                continue;
            }
            let n = u32::from_be_bytes(len) as usize;
            let mut buf = vec![0u8; n];
            if stream.read_exact(&mut buf).await.is_err() {
                continue;
            }
            let ack = if mode == 1 {
                r#"{"ok":false,"code":"killed"}"#
            } else {
                r#"{"ok":true,"written":1,"by":"peer-1"}"#
            };
            let ack_bytes = ack.as_bytes();
            let ack_len = u32::try_from(ack_bytes.len()).unwrap_or(u32::MAX);
            if stream.write_all(&ack_len.to_be_bytes()).await.is_err()
                || stream.write_all(ack_bytes).await.is_err()
                || stream.flush().await.is_err()
            {
                continue;
            }
        }
    });

    let direct_sink = Arc::new(DirectTcpSink::new());
    direct_sink
        .register_endpoint("peer-1", &direct_addr.to_string())
        .expect("register peer-1 direct");
    direct_sink
        .register_endpoint("peer-killed", &direct_addr.to_string())
        .expect("register peer-killed direct");

    let relay_sink = RelayHttpSink::new(format!("http://{relay_addr}"), "p1", "aabbccdd")
        .expect("build RelayHttpSink");
    let composite = CompositeSink::with_cooldown(
        Arc::clone(&direct_sink),
        relay_sink,
        Duration::from_millis(1200),
    );

    // 1. First submit fails direct (mode=0) -> falls back to relay and records cooldown.
    composite
        .submit("p1", "peer-1", b"frame-1")
        .await
        .expect("first submit falls back to relay");
    let after_first_attempts = tcp_attempts.load(Ordering::SeqCst);
    assert!(
        after_first_attempts >= 1,
        "first submit must attempt direct TCP"
    );
    let relayed_1 = drain_and_ack(&relay, "p1", "peer-1");
    assert_eq!(relayed_1.len(), 1);
    assert_eq!(relayed_1[0].ciphertext, b"frame-1");

    // 2. Second submit during cooldown MUST skip direct TCP completely and go straight to relay.
    composite
        .submit("p1", "peer-1", b"frame-2")
        .await
        .expect("cooldown submit routes straight to relay");
    assert_eq!(
        tcp_attempts.load(Ordering::SeqCst),
        after_first_attempts,
        "submit during cooldown must NOT attempt direct TCP"
    );
    let relayed_2 = drain_and_ack(&relay, "p1", "peer-1");
    assert_eq!(relayed_2.len(), 1);
    assert_eq!(relayed_2[0].ciphertext, b"frame-2");

    // 2.5. Rapid concurrent submits during cooldown must all route to relay without deadlocking or touching direct TCP.
    relay
        .register_in("p1-burst", "peer-burst")
        .expect("register peer-burst");
    direct_sink
        .register_endpoint("peer-burst", &direct_addr.to_string())
        .expect("register peer-burst direct");
    let burst_relay = RelayHttpSink::new(format!("http://{relay_addr}"), "p1-burst", "aabbccdd")
        .expect("burst relay");
    let burst_composite = Arc::new(CompositeSink::with_cooldown(
        Arc::clone(&direct_sink),
        burst_relay,
        Duration::from_secs(5),
    ));
    tcp_mode.store(0, Ordering::SeqCst);
    burst_composite
        .submit("p1-burst", "peer-burst", b"burst-seed")
        .await
        .expect("seed burst cooldown");
    assert_eq!(drain_and_ack(&relay, "p1-burst", "peer-burst").len(), 1);
    let attempts_before_burst = tcp_attempts.load(Ordering::SeqCst);
    let mut burst_tasks = tokio::task::JoinSet::new();
    for i in 0..20_usize {
        let sink_arc = Arc::clone(&burst_composite);
        burst_tasks.spawn(async move {
            let payload = format!("burst-{i}").into_bytes();
            sink_arc.submit("p1-burst", "peer-burst", &payload).await
        });
    }
    while let Some(res) = burst_tasks.join_next().await {
        res.expect("join burst submit")
            .expect("concurrent cooldown submit must fall back to relay");
    }
    assert_eq!(
        tcp_attempts.load(Ordering::SeqCst),
        attempts_before_burst,
        "20 concurrent submits during cooldown must NOT attempt direct TCP"
    );
    assert_eq!(drain_and_ack(&relay, "p1-burst", "peer-burst").len(), 20);

    // 3. After cooldown expires, direct TCP is retried and succeeds without hitting relay.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    tcp_mode.store(2, Ordering::SeqCst);
    composite
        .submit("p1", "peer-1", b"frame-3")
        .await
        .expect("post-cooldown submit succeeds directly");
    assert!(
        tcp_attempts.load(Ordering::SeqCst) > after_first_attempts,
        "post-cooldown submit must retry direct TCP"
    );
    assert!(
        relay.drain_in("p1", "peer-1").expect("drain 3").is_empty(),
        "successful post-cooldown direct submit must not hit relay"
    );

    // 4. ErrorCode::Killed from direct must return Err(ErrorCode::Killed) without relay fallback.
    tcp_mode.store(1, Ordering::SeqCst);
    let killed_err = composite
        .submit("p1", "peer-killed", b"frame-killed")
        .await
        .expect_err("Killed must propagate");
    assert_eq!(killed_err, ErrorCode::Killed);
    assert!(
        relay
            .drain_in("p1", "peer-killed")
            .expect("drain killed")
            .is_empty(),
        "Killed must NEVER fall back to relay"
    );

    direct_server.abort();
    relay_server.abort();
}

#[tokio::test]
async fn p1_7_swarm_two_node_task_sync_claim_tiebreak_and_distributed_lease() {
    let ws_dir = tempfile::tempdir().expect("ws tempdir");
    let (node, _node_dir) =
        make_node_with_ws(Some(ws_dir.path().to_path_buf()), Ports::default()).await;

    for forbidden in [".git/config", ".peerpact/identity.key"] {
        let res = node
            .call(
                "peerpact_lease_acquire",
                &json!({"project_id": "proj-lease", "rel_path": forbidden}),
            )
            .await;
        assert_eq!(
            mcp::error_code(&res),
            Some(ErrorCode::ConsentRequired),
            "expected ConsentRequired for {forbidden}, got {res}"
        );
    }

    for invalid in ["../etc/passwd", "/etc/passwd", "C:/x"] {
        let res = node
            .call(
                "peerpact_lease_acquire",
                &json!({"project_id": "proj-lease", "rel_path": invalid}),
            )
            .await;
        assert!(
            !mcp::is_ok(&res),
            "expected refusal for {invalid}, got {res}"
        );
    }

    for alias in ["./src/foo.rs", "src/foo.rs", "src/foo.rs.", "src/foo.rs "] {
        let res = node
            .call(
                "peerpact_lease_acquire",
                &json!({"project_id": "proj-lease", "rel_path": alias}),
            )
            .await;
        assert!(mcp::is_ok(&res), "lease_acquire({alias}) failed: {res}");
        assert_eq!(
            res["data"]["rel_path"], "src/foo.rs",
            "expected canonical rel_path for {alias}, got {res}"
        );
    }

    let lease_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_leases WHERE project_id = 'proj-lease'")
            .fetch_one(node.store.pool())
            .await
            .expect("count file_leases");
    assert_eq!(
        lease_rows, 1,
        "canonicalized path variants must collapse into 1 row in file_leases"
    );

    // Second distinct holder requesting the canonicalized path gets LeaseHeld.
    let second_holder_err = node
        .store
        .lease_acquire("proj-lease", "src/foo.rs.", "other-peer-fp", 900)
        .await
        .expect_err("second distinct holder must get LeaseHeld");
    assert!(
        matches!(second_holder_err, StoreError::LeaseHeld { ref rel_path, .. } if rel_path == "src/foo.rs"),
        "expected LeaseHeld on canonical src/foo.rs, got {second_holder_err:?}"
    );

    // Peer Goal carrying owned_paths: [".git/config"] causes swarm_claim_subgoal to fail with 0 lease rows.
    let bad_goal = PeerFrame::Goal {
        project_id: "proj-goal-bad".to_owned(),
        goal_id: "g-bad-path".to_owned(),
        parent_goal_id: None,
        workflow_mode: "swarm".to_owned(),
        title: "bad owned path".to_owned(),
        description: "must refuse .git/config".to_owned(),
        subtasks_json: json!([{
            "title": "sub-bad",
            "owned_paths": [".git/config"]
        }])
        .to_string(),
        state: "open".to_owned(),
        assigned_to: None,
    };
    handle_goal_frame(&node, "peer-a", &bad_goal)
        .await
        .expect("persist inbound goal");
    let claim_err = swarm_claim_subgoal(&node, "proj-goal-bad", "g-bad-path", 0)
        .await
        .expect_err("swarm_claim_subgoal must reject .git/config owned_paths");
    assert_eq!(
        claim_err.code,
        ErrorCode::ConsentRequired,
        "expected ConsentRequired for goal owned_paths .git/config, got {claim_err:?}"
    );
    let bad_goal_leases: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_leases WHERE project_id = 'proj-goal-bad'")
            .fetch_one(node.store.pool())
            .await
            .expect("count bad goal file_leases");
    assert_eq!(bad_goal_leases, 0);

    // Unbound node (no workspace_root) must also enforce Layer 1 canonicalization + denylist.
    let (unbound, _unbound_dir) = make_node_with_ws(None, Ports::default()).await;
    for forbidden in [".git/config", ".peerpact/identity.key", "../etc/passwd"] {
        let res = unbound
            .call(
                "peerpact_lease_acquire",
                &json!({"project_id": "proj-unbound", "rel_path": forbidden}),
            )
            .await;
        assert!(
            !mcp::is_ok(&res),
            "unbound lease_acquire must reject {forbidden}, got {res}"
        );
    }
    for alias in ["./src/bar.rs", "src/bar.rs."] {
        let res = unbound
            .call(
                "peerpact_lease_acquire",
                &json!({"project_id": "proj-unbound", "rel_path": alias}),
            )
            .await;
        assert!(
            mcp::is_ok(&res),
            "unbound lease_acquire({alias}) failed: {res}"
        );
    }
    let unbound_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_leases WHERE project_id = 'proj-unbound'")
            .fetch_one(unbound.store.pool())
            .await
            .expect("count unbound file_leases");
    assert_eq!(unbound_rows, 1);

    // --- M4 Part 1: Local advisory lease TTL + reason & swarm peer setup ---
    let relay = Relay::new();
    let (node_a, id_a, _da) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (node_b, id_b, _db) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (node_c, id_c, _dc) = make_node_with_ws_and_id(None, Ports::default()).await;
    let fp_a = id_a.fingerprint().to_hex();
    let fp_b = id_b.fingerprint().to_hex();
    let fp_c = id_c.fingerprint().to_hex();
    relay.register_in("proj-swarm", &fp_a).expect("reg a");
    relay.register_in("proj-swarm", &fp_b).expect("reg b");
    relay.register_in("proj-swarm", &fp_c).expect("reg c");
    node_a.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_a.clone(),
    )));
    node_b.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_b.clone(),
    )));

    let (sa_b, sb_a) = establish_session_pair(&id_a, &id_b);
    let (sa_c, sc_a) = establish_session_pair(&id_a, &id_c);
    node_a
        .install_persisted_session(&id_b.public(), "proj-swarm", "collaborator", sa_b)
        .await;
    node_b
        .install_persisted_session(&id_a.public(), "proj-swarm", "collaborator", sb_a)
        .await;
    node_a
        .install_persisted_session(&id_c.public(), "proj-swarm", "collaborator", sa_c)
        .await;
    node_c
        .install_persisted_session(&id_a.public(), "proj-swarm", "collaborator", sc_a)
        .await;

    node_a
        .store
        .upsert_project("proj-swarm", "proj-swarm", None)
        .await
        .expect("upsert proj-swarm on a");
    // Give node_b display_name "zoe" on node_a, leave node_c with hex fp_c.
    sqlx::query(
        "INSERT INTO peers
           (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state)
         VALUES
           ('proj-swarm', ?, 'zoe', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned'),
           ('proj-swarm', ?, ?, NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
    )
    .bind(&fp_b)
    .bind(&fp_c)
    .bind(&fp_c)
    .execute(node_a.store.pool())
    .await
    .expect("seed peer display_names on a");

    let now_before = peerpact_store::now_ms();
    let lease_acq = node_a
        .call(
            "peerpact_lease_acquire",
            &json!({
                "project_id": "proj-swarm",
                "rel_path": "./src/local_ttl.rs",
                "ttl_s": 120,
                "reason": "local advisory edit"
            }),
        )
        .await;
    assert!(mcp::is_ok(&lease_acq), "lease_acquire failed: {lease_acq}");
    let exp = lease_acq["data"]["expires_at"]
        .as_i64()
        .expect("expires_at");
    assert!(
        exp >= now_before + 115_000 && exp <= peerpact_store::now_ms() + 125_000,
        "local lease TTL must match ~120s, got {exp}"
    );
    let stored_reason: Option<String> = sqlx::query_scalar(
        "SELECT reason FROM file_leases WHERE project_id = 'proj-swarm' AND rel_path = 'src/local_ttl.rs'",
    )
    .fetch_one(node_a.store.pool())
    .await
    .expect("fetch lease reason");
    assert_eq!(stored_reason.as_deref(), Some("local advisory edit"));
    let lease_rel = node_a
        .call(
            "peerpact_lease_release",
            &json!({"project_id": "proj-swarm", "rel_path": "src/local_ttl.rs"}),
        )
        .await;
    assert!(mcp::is_ok(&lease_rel), "lease_release failed: {lease_rel}");

    // --- M4 Part 2: Swarm subtask broadcast, brief formatting & swarm_claim_subgoal ---
    let wf = workflow_run(
        &node_a,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Partitioned swarm audit".to_owned(),
            project_id: "proj-swarm".to_owned(),
            peers: vec![fp_b.clone(), fp_c.clone()],
            owned_paths: vec!["src/part1.rs".to_owned(), "src/part2.rs".to_owned()],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: Some("swarm-ch".to_owned()),
        },
    )
    .await
    .expect("workflow_run swarm");

    let swarm_frames = drain_and_ack(&relay, "proj-swarm", &fp_b);
    for f in swarm_frames {
        let sealed: SealedFrame =
            serde_json::from_slice(&f.ciphertext).expect("decode swarm frame");
        node_b
            .handle_inbound_frame(&sealed)
            .await
            .expect("apply swarm frame on b");
    }
    assert!(relay.drain_in("proj-swarm", &fp_c).is_ok());

    // Node B must now have both proposed tasks in SQLite before claiming.
    let b_task_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tasks WHERE project_id = 'proj-swarm' AND state = 'proposed'",
    )
    .fetch_one(node_b.store.pool())
    .await
    .expect("count tasks on b");
    assert_eq!(
        b_task_count, 2,
        "workflow_run(swarm) must broadcast PeerFrame::Task for every subtask"
    );

    // Brief on Node B must format @zoe (display_name) + @<fp_c> and attach swarm_brief marker.
    let brief_body_str: String = sqlx::query_scalar(
        "SELECT body_json FROM messages WHERE project_id = 'proj-swarm' AND channel_id = 'proj-swarm:swarm-ch' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(node_b.store.pool())
    .await
    .expect("fetch brief body_json on b");
    let brief_body: Value = serde_json::from_str(&brief_body_str).expect("parse brief body_json");
    let brief_text = brief_body["text"].as_str().unwrap_or_default();
    assert!(
        brief_text.contains("@zoe") && brief_text.contains(&format!("@{fp_c}")),
        "swarm brief must format @display_name and fallback @fp: {brief_text}"
    );
    assert!(
        brief_body["markers"].as_array().is_some_and(|ms| ms
            .iter()
            .any(|m| m["kind"] == "swarm_brief" && m["goal_id"] == wf.goal_id)),
        "swarm brief must carry swarm_brief BoardMarker: {brief_body}"
    );

    let claimed = swarm_claim_subgoal(&node_b, "proj-swarm", &wf.goal_id, 0)
        .await
        .expect("node_b claims subtask 0");
    assert_eq!(
        claimed.subtasks[0].assigned_to.as_deref(),
        Some(fp_b.as_str())
    );
    assert_eq!(claimed.subtasks[0].state, "active");
    let claimed_task_id = claimed.subtasks[0].task_id.as_deref().expect("task_id");
    let claimed_contract_str: String =
        sqlx::query_scalar("SELECT contract_json FROM tasks WHERE task_id = ?")
            .bind(claimed_task_id)
            .fetch_one(node_b.store.pool())
            .await
            .expect("fetch claimed contract_json");
    let claimed_contract: Value =
        serde_json::from_str(&claimed_contract_str).expect("parse claimed contract_json");
    assert_eq!(
        claimed_contract["claim"]["fp"].as_str(),
        Some(fp_b.as_str()),
        "swarm_claim_subgoal must write contract_json.claim: {claimed_contract}"
    );

    // --- M4 Part 3: Concurrent claim tie-break in apply_task ---
    let (node_tie, _dtie) = make_node_with_ws(None, Ports::default()).await;
    node_tie
        .store
        .upsert_project("proj-tie", "proj-tie", None)
        .await
        .expect("upsert proj-tie");
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES
           ('task-tie-1', 'proj-tie', 'tie 1', 'lead', NULL, 'lead', 'proposed', '{}', 1000, 1000),
           ('task-tie-2', 'proj-tie', 'tie 2', 'lead', NULL, 'lead', 'proposed', '{}', 1000, 1000),
           ('task-tie-3', 'proj-tie', 'tie 3', 'lead', NULL, 'lead', 'proposed', '{}', 1000, 1000)",
    )
    .execute(node_tie.store.pool())
    .await
    .expect("seed tie-break tasks");

    // Case 1: Loser arrives first (ts_ms=2000), Winner arrives second (ts_ms=1000) -> winner takes assignee_fp.
    sync::apply(
        &node_tie,
        "bbbbbbbb",
        &PeerFrame::Task {
            project_id: "proj-tie".to_owned(),
            task_id: "task-tie-1".to_owned(),
            title: "tie 1".to_owned(),
            state: "active".to_owned(),
            contract_json: json!({"claim": {"ts_ms": 2000_i64, "fp": "bbbbbbbb"}}).to_string(),
        },
    )
    .await
    .expect("apply loser claim first");
    let winner_outcome = sync::apply(
        &node_tie,
        "aaaaaaaa",
        &PeerFrame::Task {
            project_id: "proj-tie".to_owned(),
            task_id: "task-tie-1".to_owned(),
            title: "tie 1".to_owned(),
            state: "active".to_owned(),
            contract_json: json!({"claim": {"ts_ms": 1000_i64, "fp": "aaaaaaaa"}}).to_string(),
        },
    )
    .await
    .expect("apply winner claim second");
    let conflict_ev = winner_outcome
        .event
        .expect("task.claim_conflict event must be emitted");
    assert_eq!(conflict_ev.kind, "task.claim_conflict");
    assert!(
        conflict_ev.body.contains("task-tie-1") && conflict_ev.body.contains("aaaaaaaa"),
        "conflict event must name task_id and winner_fp: {}",
        conflict_ev.body
    );
    let (tie1_assignee, tie1_contract_str): (Option<String>, String) =
        sqlx::query_as("SELECT assignee_fp, contract_json FROM tasks WHERE task_id = 'task-tie-1'")
            .fetch_one(node_tie.store.pool())
            .await
            .expect("fetch tie1 row");
    assert_eq!(
        tie1_assignee.as_deref(),
        Some("aaaaaaaa"),
        "smaller ts_ms must overwrite loser assignee_fp"
    );
    let tie1_contract: Value = serde_json::from_str(&tie1_contract_str).unwrap();
    assert_eq!(tie1_contract["claim"]["fp"], "aaaaaaaa");
    assert_eq!(tie1_contract["claim"]["ts_ms"], 1000);

    // Case 2: Winner arrives first, Loser arrives second -> winner retained + conflict emitted.
    sync::apply(
        &node_tie,
        "aaaaaaaa",
        &PeerFrame::Task {
            project_id: "proj-tie".to_owned(),
            task_id: "task-tie-2".to_owned(),
            title: "tie 2".to_owned(),
            state: "active".to_owned(),
            contract_json: json!({"claim": {"ts_ms": 1000_i64, "fp": "aaaaaaaa"}}).to_string(),
        },
    )
    .await
    .expect("apply winner first");
    let loser_second = sync::apply(
        &node_tie,
        "bbbbbbbb",
        &PeerFrame::Task {
            project_id: "proj-tie".to_owned(),
            task_id: "task-tie-2".to_owned(),
            title: "tie 2".to_owned(),
            state: "active".to_owned(),
            contract_json: json!({"claim": {"ts_ms": 2000_i64, "fp": "bbbbbbbb"}}).to_string(),
        },
    )
    .await
    .expect("apply loser second");
    assert_eq!(
        loser_second.event.expect("conflict event").kind,
        "task.claim_conflict"
    );
    let tie2_assignee: Option<String> =
        sqlx::query_scalar("SELECT assignee_fp FROM tasks WHERE task_id = 'task-tie-2'")
            .fetch_one(node_tie.store.pool())
            .await
            .unwrap();
    assert_eq!(tie2_assignee.as_deref(), Some("aaaaaaaa"));

    // Case 3: Equal ts_ms tie-broken by smaller fp lexicographically ("11111111" < "zzzzzzzz").
    sync::apply(
        &node_tie,
        "zzzzzzzz",
        &PeerFrame::Task {
            project_id: "proj-tie".to_owned(),
            task_id: "task-tie-3".to_owned(),
            title: "tie 3".to_owned(),
            state: "active".to_owned(),
            contract_json: json!({"claim": {"ts_ms": 1500_i64, "fp": "zzzzzzzz"}}).to_string(),
        },
    )
    .await
    .expect("apply zzz");
    sync::apply(
        &node_tie,
        "11111111",
        &PeerFrame::Task {
            project_id: "proj-tie".to_owned(),
            task_id: "task-tie-3".to_owned(),
            title: "tie 3".to_owned(),
            state: "active".to_owned(),
            contract_json: json!({"claim": {"ts_ms": 1500_i64, "fp": "11111111"}}).to_string(),
        },
    )
    .await
    .expect("apply 111");
    let tie3_assignee: Option<String> =
        sqlx::query_scalar("SELECT assignee_fp FROM tasks WHERE task_id = 'task-tie-3'")
            .fetch_one(node_tie.store.pool())
            .await
            .unwrap();
    assert_eq!(tie3_assignee.as_deref(), Some("11111111"));

    // --- M4 Part 4: swarm_claim_subgoal must NOT overwrite terminal ('verified') or another peer's 'active' task ---
    let wf_race = workflow_run(
        &node_a,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Race guard swarm".to_owned(),
            project_id: "proj-swarm".to_owned(),
            peers: vec![fp_b.clone(), fp_c.clone()],
            owned_paths: vec![],
            subtasks: vec![
                SubtaskPlan {
                    task_id: None,
                    title: "already verified sub".to_owned(),
                    description: String::new(),
                    owned_paths: vec![],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".to_owned(),
                    evidence: None,
                    depends_on: vec![],
                },
                SubtaskPlan {
                    task_id: None,
                    title: "already active by peer c".to_owned(),
                    description: String::new(),
                    owned_paths: vec![],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".to_owned(),
                    evidence: None,
                    depends_on: vec![],
                },
            ],
            max_rounds: None,
            turn_budget: None,
            channel: Some("swarm-race".to_owned()),
        },
    )
    .await
    .expect("workflow_run race");

    for f in drain_and_ack(&relay, "proj-swarm", &fp_b) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).expect("decode race frame");
        node_b
            .handle_inbound_frame(&sealed)
            .await
            .expect("apply race frame on b");
    }

    let verified_tid = wf_race.subtasks[0].task_id.as_deref().unwrap().to_owned();
    let active_tid = wf_race.subtasks[1].task_id.as_deref().unwrap().to_owned();
    // Simulate tasks table already reaching 'verified' (subtask 0) and 'active' by fp_c (subtask 1) on node_b.
    sqlx::query(
        "UPDATE tasks SET state = 'verified', assignee_fp = ?, verifier_fp = ? WHERE task_id = ?",
    )
    .bind(&fp_c)
    .bind(&fp_a)
    .bind(&verified_tid)
    .execute(node_b.store.pool())
    .await
    .unwrap();
    sqlx::query("UPDATE tasks SET state = 'active', assignee_fp = ? WHERE task_id = ?")
        .bind(&fp_c)
        .bind(&active_tid)
        .execute(node_b.store.pool())
        .await
        .unwrap();

    let mut race_failures = Vec::new();
    let claim_verified = swarm_claim_subgoal(&node_b, "proj-swarm", &wf_race.goal_id, 0).await;
    if claim_verified.is_ok() {
        race_failures.push(
            "swarm_claim_subgoal must reject claiming an already-verified terminal task".to_owned(),
        );
    }
    let post_verified_state: String =
        sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = ?")
            .bind(&verified_tid)
            .fetch_one(node_b.store.pool())
            .await
            .unwrap();
    if post_verified_state != "verified" {
        race_failures.push(format!(
            "swarm_claim_subgoal overwrote terminal 'verified' -> '{post_verified_state}'"
        ));
    }

    let claim_active = swarm_claim_subgoal(&node_b, "proj-swarm", &wf_race.goal_id, 1).await;
    if claim_active.is_ok() {
        race_failures.push(
            "swarm_claim_subgoal must reject claiming a task already active by another peer"
                .to_owned(),
        );
    }
    let post_active_assignee: Option<String> =
        sqlx::query_scalar("SELECT assignee_fp FROM tasks WHERE task_id = ?")
            .bind(&active_tid)
            .fetch_one(node_b.store.pool())
            .await
            .unwrap();
    if post_active_assignee.as_deref() != Some(fp_c.as_str()) {
        race_failures.push(format!(
            "swarm_claim_subgoal stole active task from {fp_c} -> {post_active_assignee:?}"
        ));
    }
    assert!(
        race_failures.is_empty(),
        "swarm_claim_subgoal race/terminal guard failures: {}",
        race_failures.join("; ")
    );
}

#[tokio::test]
async fn p1_8_swarm_markers_isolated_per_goal_id_and_ignore_negated_prose() {
    let (lead, _dir) = make_node_with_ws(None, Ports::default()).await;
    let project_id = "proj-markers";
    let channel = "swarm-shared";

    let wf_a = workflow_run(
        &lead,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Swarm Goal A".to_owned(),
            project_id: project_id.to_owned(),
            peers: vec![],
            owned_paths: vec!["src/a.rs".to_owned()],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: Some(channel.to_owned()),
        },
    )
    .await
    .expect("workflow_run A");

    let wf_b = workflow_run(
        &lead,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Swarm Goal B".to_owned(),
            project_id: project_id.to_owned(),
            peers: vec![],
            owned_paths: vec!["src/b.rs".to_owned()],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: Some(channel.to_owned()),
        },
    )
    .await
    .expect("workflow_run B");

    // 1. Structured BoardMarker done for goal_a.
    let p_a_done = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": project_id,
                "channel": channel,
                "text": "finished part a",
                "markers": [{"kind": "done", "goal_id": wf_a.goal_id, "task_id": "t-a"}]
            }),
        )
        .await;
    assert!(mcp::is_ok(&p_a_done), "p_a_done failed: {p_a_done}");

    // 2. Text-prefixed [done] [swarm:<goal_b>] for goal_b.
    let p_b_done = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": project_id,
                "channel": channel,
                "text": format!("[done] [swarm:{}] finished part b", wf_b.goal_id)
            }),
        )
        .await;
    assert!(mcp::is_ok(&p_b_done), "p_b_done failed: {p_b_done}");

    // 3. Negated prose targeting goal_a (must be ignored).
    for negated in [
        format!("chưa [done] [swarm:{}] still working", wf_a.goal_id),
        format!("not [done] [swarm:{}] pending tests", wf_a.goal_id),
        format!("not [stall] [swarm:{}] running fine", wf_a.goal_id),
    ] {
        let res = lead
            .call(
                "peerpact_board_post",
                &json!({"project_id": project_id, "channel": channel, "text": negated}),
            )
            .await;
        assert!(mcp::is_ok(&res));
    }

    // 4. Ambiguous untagged [done] while two concurrent swarm goals share the channel.
    let p_ambig = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": project_id,
                "channel": channel,
                "text": "[done] ambiguous without goal tag"
            }),
        )
        .await;
    assert!(mcp::is_ok(&p_ambig));

    // 5. Structured stall marker for goal_a.
    let p_a_stall = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": project_id,
                "channel": channel,
                "text": "blocked waiting on fixture",
                "markers": [{"kind": "stall", "goal_id": wf_a.goal_id}]
            }),
        )
        .await;
    assert!(mcp::is_ok(&p_a_stall));

    let status_a = workflow_status(&lead, &wf_a.workflow_id, Some(project_id))
        .await
        .expect("workflow_status A");
    assert_eq!(
        status_a.done_markers.len(),
        1,
        "goal_a must see only its own done marker: {:?}",
        status_a.done_markers
    );
    assert!(status_a.done_markers[0].contains("finished part a"));
    assert_eq!(
        status_a.stall_markers.len(),
        1,
        "goal_a must see only its own stall marker: {:?}",
        status_a.stall_markers
    );
    assert!(status_a.stall_markers[0].contains("blocked waiting on fixture"));

    let status_b = workflow_status(&lead, &wf_b.workflow_id, Some(project_id))
        .await
        .expect("workflow_status B");
    assert_eq!(
        status_b.done_markers.len(),
        1,
        "goal_b must see only its own done marker: {:?}",
        status_b.done_markers
    );
    assert!(status_b.done_markers[0].contains("finished part b"));
    assert!(
        status_b.stall_markers.is_empty(),
        "goal_b must have 0 stall markers: {:?}",
        status_b.stall_markers
    );
}

#[tokio::test]
async fn p1_9_boost_preserves_original_question_tracks_rounds_history_and_turn_budget() {
    // 1. Legacy P0 PeerFrame::Boost JSON without M5 optional fields deserializes cleanly.
    let legacy_boost: PeerFrame = serde_json::from_value(json!({
        "type": "boost",
        "project_id": "p1",
        "boost_id": "b-legacy",
        "text": "why did it stall?",
        "state": "open"
    }))
    .expect("deserialize legacy PeerFrame::Boost");
    match legacy_boost {
        PeerFrame::Boost {
            round_index,
            max_rounds,
            turn_budget,
            turns_used,
            conclusion,
            ..
        } => {
            assert!(round_index.is_none());
            assert!(max_rounds.is_none());
            assert!(turn_budget.is_none());
            assert!(turns_used.is_none());
            assert!(conclusion.is_none());
        }
        other => panic!("expected Boost, got {other:?}"),
    }

    // 2. Two-node boost session preserving original question, max_rounds, turn_budget, and history.
    let relay = Relay::new();
    let (node_a, id_a, _da) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (node_b, id_b, _db) = make_node_with_ws_and_id(None, Ports::default()).await;
    let fp_a = id_a.fingerprint().to_hex();
    let fp_b = id_b.fingerprint().to_hex();
    relay.register_in("proj-boost", &fp_a).expect("reg a");
    relay.register_in("proj-boost", &fp_b).expect("reg b");
    node_a.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_a.clone(),
    )));
    node_b.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_b.clone(),
    )));

    let (sa_b, sb_a) = establish_session_pair(&id_a, &id_b);
    node_a
        .install_persisted_session(&id_b.public(), "proj-boost", "collaborator", sa_b)
        .await;
    node_b
        .install_persisted_session(&id_a.public(), "proj-boost", "collaborator", sb_a)
        .await;

    let original_question = "Why did reconnect drop state?";
    let req = node_a
        .call(
            "peerpact_boost_request",
            &json!({
                "project_id": "proj-boost",
                "question": original_question,
                "responder_fp": fp_b,
                "max_rounds": 3,
                "turn_budget": 5
            }),
        )
        .await;
    assert!(mcp::is_ok(&req), "boost_request failed: {req}");
    let boost_id = req["data"]["boost_id"]
        .as_str()
        .expect("boost_id")
        .to_owned();

    for f in drain_and_ack(&relay, "proj-boost", &fp_b) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).expect("decode boost open");
        node_b
            .handle_inbound_frame(&sealed)
            .await
            .expect("apply boost open on b");
    }

    async fn check_boost(
        pool: &sqlx::SqlitePool,
        boost_id: &str,
        expected_question: &str,
        expected_state: &str,
        expected_rounds: i64,
    ) -> Option<String> {
        let (q, max_r, turn_b, used_r, st, concl): (String, i64, i64, i64, String, Option<String>) =
            sqlx::query_as(
                "SELECT question, max_rounds, turn_budget, rounds_used, state, conclusion
             FROM boost_sessions WHERE boost_id = ?",
            )
            .bind(boost_id)
            .fetch_one(pool)
            .await
            .expect("fetch boost_sessions row");
        assert_eq!(
            q, expected_question,
            "boost_sessions.question must never be overwritten"
        );
        assert_eq!(max_r, 3);
        assert_eq!(turn_b, 5);
        assert_eq!(used_r, expected_rounds);
        assert_eq!(st, expected_state);
        concl
    }

    check_boost(node_a.store.pool(), &boost_id, original_question, "open", 0).await;
    check_boost(node_b.store.pool(), &boost_id, original_question, "open", 0).await;

    // Round 1 on Node A (turns_delta = 2).
    let r1 = node_a
        .call(
            "peerpact_boost_round",
            &json!({
                "boost_id": boost_id,
                "text": "round 1 hypothesis",
                "turns_delta": 2
            }),
        )
        .await;
    assert!(mcp::is_ok(&r1), "round 1 failed: {r1}");
    assert_eq!(
        node_a
            .store
            .get_local(&format!("boost_turns.{boost_id}"))
            .await
            .unwrap()
            .as_deref(),
        Some("2")
    );
    for f in drain_and_ack(&relay, "proj-boost", &fp_b) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).expect("decode r1");
        node_b
            .handle_inbound_frame(&sealed)
            .await
            .expect("apply r1 on b");
    }

    check_boost(
        node_a.store.pool(),
        &boost_id,
        original_question,
        "active",
        1,
    )
    .await;
    check_boost(
        node_b.store.pool(),
        &boost_id,
        original_question,
        "active",
        1,
    )
    .await;

    // Verify kind = 'boost.round' written to <project_id>:boost, readable via board_read(channel="boost"),
    // and excluded from default board_search when channel is omitted.
    let read_boost_a = node_a
        .call(
            "peerpact_board_read",
            &json!({"project_id": "proj-boost", "channel": "boost"}),
        )
        .await;
    assert!(
        mcp::is_ok(&read_boost_a),
        "board_read(boost) failed: {read_boost_a}"
    );
    let boost_msgs_a = read_boost_a["data"]["messages"]
        .as_array()
        .expect("boost messages on a");
    assert_eq!(boost_msgs_a.len(), 1);
    assert_eq!(boost_msgs_a[0]["kind"], "boost.round");
    assert!(boost_msgs_a[0]["body"]
        .as_str()
        .unwrap_or_default()
        .contains("round 1 hypothesis"));

    let read_boost_b = node_b
        .call(
            "peerpact_board_read",
            &json!({"project_id": "proj-boost", "channel": "boost"}),
        )
        .await;
    assert!(
        mcp::is_ok(&read_boost_b),
        "board_read(boost) on b failed: {read_boost_b}"
    );
    assert_eq!(
        read_boost_b["data"]["messages"].as_array().unwrap().len(),
        1
    );
    assert_eq!(read_boost_b["data"]["messages"][0]["kind"], "boost.round");

    let default_search = node_a
        .call(
            "peerpact_board_search",
            &json!({"project_id": "proj-boost", "query": "hypothesis"}),
        )
        .await;
    assert!(mcp::is_ok(&default_search));
    assert_eq!(
        default_search["data"]["hits"].as_array().unwrap().len(),
        0,
        "default board_search without channel must exclude boost.round"
    );

    // Round 2 on Node B (turns_delta = 1) -> deliver to Node A.
    let r2 = node_b
        .call(
            "peerpact_boost_round",
            &json!({
                "boost_id": boost_id,
                "text": "round 2 verification",
                "turns_delta": 1
            }),
        )
        .await;
    assert!(mcp::is_ok(&r2), "round 2 failed: {r2}");
    for f in drain_and_ack(&relay, "proj-boost", &fp_a) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).expect("decode r2");
        node_a
            .handle_inbound_frame(&sealed)
            .await
            .expect("apply r2 on a");
    }
    check_boost(
        node_a.store.pool(),
        &boost_id,
        original_question,
        "active",
        2,
    )
    .await;
    check_boost(
        node_b.store.pool(),
        &boost_id,
        original_question,
        "active",
        2,
    )
    .await;

    // Stale lower round_index does not regress rounds_used on Node A.
    sync::apply(
        &node_a,
        &fp_b,
        &PeerFrame::Boost {
            project_id: "proj-boost".to_owned(),
            boost_id: boost_id.clone(),
            text: "stale round 1".to_owned(),
            state: "active".to_owned(),
            round_index: Some(1),
            max_rounds: Some(3),
            turn_budget: Some(5),
            turns_used: Some(2),
            conclusion: None,
        },
    )
    .await
    .expect("stale boost frame should not fail");
    check_boost(
        node_a.store.pool(),
        &boost_id,
        original_question,
        "active",
        2,
    )
    .await;

    // Final Round 3 (round 3/3) on Node A broadcasts state == "concluded" + conclusion.
    let r3 = node_a
        .call(
            "peerpact_boost_round",
            &json!({
                "boost_id": boost_id,
                "text": "round 3 final",
                "conclusion": "Fixed reconnect state sync"
            }),
        )
        .await;
    assert!(mcp::is_ok(&r3), "round 3 failed: {r3}");
    let r3_frames = drain_and_ack(&relay, "proj-boost", &fp_b);
    assert_eq!(r3_frames.len(), 1);
    let r3_sealed: SealedFrame =
        serde_json::from_slice(&r3_frames[0].ciphertext).expect("decode r3");
    // Deliver to Node B and verify concluded state + preserved question + conclusion.
    node_b
        .handle_inbound_frame(&r3_sealed)
        .await
        .expect("apply r3 on b");

    let concl_a = check_boost(
        node_a.store.pool(),
        &boost_id,
        original_question,
        "concluded",
        3,
    )
    .await;
    let concl_b = check_boost(
        node_b.store.pool(),
        &boost_id,
        original_question,
        "concluded",
        3,
    )
    .await;
    assert_eq!(concl_a.as_deref(), Some("Fixed reconnect state sync"));
    assert_eq!(concl_b.as_deref(), Some("Fixed reconnect state sync"));

    // Out-of-order active frame cannot reopen a concluded boost session.
    sync::apply(
        &node_b,
        &fp_a,
        &PeerFrame::Boost {
            project_id: "proj-boost".to_owned(),
            boost_id: boost_id.clone(),
            text: "late active".to_owned(),
            state: "active".to_owned(),
            round_index: Some(2),
            max_rounds: Some(3),
            turn_budget: Some(5),
            turns_used: Some(3),
            conclusion: None,
        },
    )
    .await
    .expect("late active on concluded should not reopen");
    let concl_after = check_boost(
        node_b.store.pool(),
        &boost_id,
        original_question,
        "concluded",
        3,
    )
    .await;
    assert_eq!(concl_after.as_deref(), Some("Fixed reconnect state sync"));

    // 3. turn_budget enforcement: turns_delta < 1 -> ConsentRequired; over budget -> BudgetExhausted.
    let req2 = node_a
        .call(
            "peerpact_boost_request",
            &json!({
                "project_id": "proj-boost",
                "question": "Budget limit check",
                "responder_fp": fp_b,
                "max_rounds": 8,
                "turn_budget": 3
            }),
        )
        .await;
    assert!(mcp::is_ok(&req2));
    let boost_id2 = req2["data"]["boost_id"]
        .as_str()
        .expect("boost_id2")
        .to_owned();
    for f in drain_and_ack(&relay, "proj-boost", &fp_b) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_b.handle_inbound_frame(&sealed).await.unwrap();
    }

    let zero_delta = node_a
        .call(
            "peerpact_boost_round",
            &json!({"boost_id": boost_id2, "text": "invalid delta", "turns_delta": 0}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&zero_delta),
        Some(ErrorCode::ConsentRequired),
        "turns_delta < 1 must return ConsentRequired: {zero_delta}"
    );

    let ok_delta = node_a
        .call(
            "peerpact_boost_round",
            &json!({"boost_id": boost_id2, "text": "uses 2 turns", "turns_delta": 2}),
        )
        .await;
    assert!(mcp::is_ok(&ok_delta), "turns_delta=2 failed: {ok_delta}");
    assert_eq!(
        node_a
            .store
            .get_local(&format!("boost_turns.{boost_id2}"))
            .await
            .unwrap()
            .as_deref(),
        Some("2")
    );
    for f in drain_and_ack(&relay, "proj-boost", &fp_b) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_b.handle_inbound_frame(&sealed).await.unwrap();
    }

    let over_budget = node_a
        .call(
            "peerpact_boost_round",
            &json!({"boost_id": boost_id2, "text": "exceeds budget", "turns_delta": 2}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&over_budget),
        Some(ErrorCode::BudgetExhausted),
        "2 + 2 > 3 must return BudgetExhausted: {over_budget}"
    );
    let state_a2: String =
        sqlx::query_scalar("SELECT state FROM boost_sessions WHERE boost_id = ?")
            .bind(&boost_id2)
            .fetch_one(node_a.store.pool())
            .await
            .unwrap();
    assert_eq!(state_a2, "budget_exhausted");

    // Broadcasted budget_exhausted frame updates Node B and cannot be reopened by late active.
    let exh_frames = drain_and_ack(&relay, "proj-boost", &fp_b);
    assert!(!exh_frames.is_empty());
    for f in exh_frames {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_b.handle_inbound_frame(&sealed).await.unwrap();
    }
    sync::apply(
        &node_b,
        &fp_a,
        &PeerFrame::Boost {
            project_id: "proj-boost".to_owned(),
            boost_id: boost_id2.clone(),
            text: "late active".to_owned(),
            state: "active".to_owned(),
            round_index: Some(2),
            max_rounds: Some(8),
            turn_budget: Some(3),
            turns_used: Some(2),
            conclusion: None,
        },
    )
    .await
    .expect("late active on budget_exhausted should not reopen");
    let state_b2: String =
        sqlx::query_scalar("SELECT state FROM boost_sessions WHERE boost_id = ?")
            .bind(&boost_id2)
            .fetch_one(node_b.store.pool())
            .await
            .unwrap();
    assert_eq!(state_b2, "budget_exhausted");
}

#[tokio::test]
async fn p1_10_task_dag_depends_on_cycle_rejection_blocking_and_auto_ready_wakeup() {
    let relay = Relay::new();
    let (lead, id_lead, _dl) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (worker, id_worker, _dw) = make_node_with_ws_and_id(None, Ports::default()).await;
    let fp_lead = id_lead.fingerprint().to_hex();
    let fp_worker = id_worker.fingerprint().to_hex();
    relay.register_in("proj-dag", &fp_lead).expect("reg lead");
    relay
        .register_in("proj-dag", &fp_worker)
        .expect("reg worker");
    lead.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_lead.clone(),
    )));
    worker.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_worker.clone(),
    )));
    let (s_lw, s_wl) = establish_session_pair(&id_lead, &id_worker);
    lead.install_persisted_session(&id_worker.public(), "proj-dag", "collaborator", s_lw)
        .await;
    worker
        .install_persisted_session(&id_lead.public(), "proj-dag", "collaborator", s_wl)
        .await;

    // 1. Cycle (A <-> B) and missing dep in workflow_run fail BEFORE any DB write with PathConflict.
    let cycle_err = workflow_run(
        &lead,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Cyclic DAG".to_owned(),
            project_id: "proj-dag-bad".to_owned(),
            peers: vec![],
            owned_paths: vec![],
            subtasks: vec![
                SubtaskPlan {
                    task_id: None,
                    title: "A".to_owned(),
                    description: String::new(),
                    owned_paths: vec!["src/a.rs".to_owned()],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".to_owned(),
                    evidence: None,
                    depends_on: vec!["B".to_owned()],
                },
                SubtaskPlan {
                    task_id: None,
                    title: "B".to_owned(),
                    description: String::new(),
                    owned_paths: vec!["src/b.rs".to_owned()],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".to_owned(),
                    evidence: None,
                    depends_on: vec!["A".to_owned()],
                },
            ],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect_err("cyclic DAG must fail");
    assert_eq!(cycle_err.code, ErrorCode::PathConflict);

    let missing_err = workflow_run(
        &lead,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Missing dep DAG".to_owned(),
            project_id: "proj-dag-bad".to_owned(),
            peers: vec![],
            owned_paths: vec![],
            subtasks: vec![SubtaskPlan {
                task_id: None,
                title: "A".to_owned(),
                description: String::new(),
                owned_paths: vec!["src/a.rs".to_owned()],
                acceptance: vec![],
                assigned_to: None,
                state: "proposed".to_owned(),
                evidence: None,
                depends_on: vec!["nonexistent".to_owned()],
            }],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect_err("missing dep DAG must fail");
    assert_eq!(missing_err.code, ErrorCode::PathConflict);

    let bad_tasks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE project_id = 'proj-dag-bad'")
            .fetch_one(lead.store.pool())
            .await
            .unwrap();
    assert_eq!(bad_tasks, 0, "failed DAG validation must write 0 task rows");

    // 2. task_propose rejects missing dep with PathConflict and persists valid depends_on.
    let bad_propose = lead
        .call(
            "peerpact_task_propose",
            &json!({
                "project_id": "proj-dag",
                "title": "orphan dep",
                "depends_on": ["does-not-exist"]
            }),
        )
        .await;
    assert_eq!(mcp::error_code(&bad_propose), Some(ErrorCode::PathConflict));

    let p1 = lead
        .call(
            "peerpact_task_propose",
            &json!({
                "project_id": "proj-dag",
                "title": "step 1",
                "assigned_to": fp_worker
            }),
        )
        .await;
    assert!(mcp::is_ok(&p1), "step 1 propose failed: {p1}");
    let step1_id = p1["data"]["task_id"].as_str().unwrap().to_owned();

    let p2 = lead
        .call(
            "peerpact_task_propose",
            &json!({
                "project_id": "proj-dag",
                "title": "step 2",
                "assigned_to": fp_worker,
                "depends_on": [step1_id]
            }),
        )
        .await;
    assert!(mcp::is_ok(&p2), "step 2 propose failed: {p2}");
    let step2_id = p2["data"]["task_id"].as_str().unwrap().to_owned();

    // Sync proposed tasks to worker.
    for f in drain_and_ack(&relay, "proj-dag", &fp_worker) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        worker.handle_inbound_frame(&sealed).await.unwrap();
    }

    // 3. While step 1 != "verified", step 2 accept/active/submit fail with ConsentRequired + blocking_deps.
    let blocked_accept = worker
        .call(
            "peerpact_task_accept",
            &json!({"project_id": "proj-dag", "task_id": step2_id}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&blocked_accept),
        Some(ErrorCode::ConsentRequired),
        "task_accept on unverified dep must return ConsentRequired: {blocked_accept}"
    );
    assert!(
        blocked_accept.to_string().contains(&step1_id)
            || blocked_accept.to_string().contains("blocking_deps"),
        "expected blocking dep detail: {blocked_accept}"
    );

    // Valid swarm DAG: swarm_claim_subgoal on step 2 while step 1 != verified fails with ConsentRequired.
    let wf_dag = workflow_run(
        &lead,
        WorkflowRunParams {
            mode: "swarm".to_owned(),
            goal: "Valid DAG".to_owned(),
            project_id: "proj-dag".to_owned(),
            peers: vec![fp_worker.clone()],
            owned_paths: vec![],
            subtasks: vec![
                SubtaskPlan {
                    task_id: None,
                    title: "wf-step-1".to_owned(),
                    description: String::new(),
                    owned_paths: vec!["src/s1.rs".to_owned()],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".to_owned(),
                    evidence: None,
                    depends_on: vec![],
                },
                SubtaskPlan {
                    task_id: None,
                    title: "wf-step-2".to_owned(),
                    description: String::new(),
                    owned_paths: vec!["src/s2.rs".to_owned()],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".to_owned(),
                    evidence: None,
                    depends_on: vec!["wf-step-1".to_owned()],
                },
            ],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect("valid DAG workflow_run");
    for f in drain_and_ack(&relay, "proj-dag", &fp_worker) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        worker.handle_inbound_frame(&sealed).await.unwrap();
    }
    let claim_blocked = swarm_claim_subgoal(&worker, "proj-dag", &wf_dag.goal_id, 1)
        .await
        .expect_err("swarm_claim_subgoal must block on unverified dep");
    assert_eq!(claim_blocked.code, ErrorCode::ConsentRequired);

    // 4. Complete & verify step 1 -> emits task.ready for step 2 on lead & on inbound verify on worker.
    assert!(mcp::is_ok(
        &worker
            .call(
                "peerpact_task_accept",
                &json!({"project_id": "proj-dag", "task_id": step1_id})
            )
            .await
    ));
    assert!(mcp::is_ok(
        &worker
            .call(
                "peerpact_task_submit",
                &json!({"project_id": "proj-dag", "task_id": step1_id, "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}})
            )
            .await
    ));
    for f in drain_and_ack(&relay, "proj-dag", &fp_lead) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        lead.handle_inbound_frame(&sealed).await.unwrap();
    }

    let before_verify_seq = lead.events.pending(0).last().map_or(0, |e| e.seq);
    let verify_res = lead
        .call(
            "peerpact_task_verify",
            &json!({"project_id": "proj-dag", "task_id": step1_id}),
        )
        .await;
    assert!(mcp::is_ok(&verify_res), "verify step1 failed: {verify_res}");

    let lead_ready: Vec<Event> = lead
        .events
        .pending(before_verify_seq)
        .into_iter()
        .filter(|e| e.kind == "task.ready")
        .collect();
    assert_eq!(
        lead_ready.len(),
        1,
        "verifying step1 must emit task.ready once on lead: {lead_ready:?}"
    );
    assert!(lead_ready[0].body.contains(&step2_id));
    assert!(lead_ready[0]
        .mentions
        .iter()
        .any(|m| m.contains(&fp_worker)));

    // Sync verified frame to worker -> worker also emits task.ready and unblocks step 2.
    let before_worker_seq = worker.events.pending(0).last().map_or(0, |e| e.seq);
    for f in drain_and_ack(&relay, "proj-dag", &fp_worker) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        worker.handle_inbound_frame(&sealed).await.unwrap();
    }
    let worker_ready: Vec<Event> = worker
        .events
        .pending(before_worker_seq)
        .into_iter()
        .filter(|e| e.kind == "task.ready")
        .collect();
    assert_eq!(
        worker_ready.len(),
        1,
        "inbound verified step1 must emit task.ready on worker: {worker_ready:?}"
    );

    let unblocked_accept = worker
        .call(
            "peerpact_task_accept",
            &json!({"project_id": "proj-dag", "task_id": step2_id}),
        )
        .await;
    assert!(
        mcp::is_ok(&unblocked_accept),
        "step2 must be unblocked after step1 verified: {unblocked_accept}"
    );
    let active_ok = worker
        .call(
            "peerpact_task_update",
            &json!({"project_id": "proj-dag", "task_id": step2_id, "state": "active"}),
        )
        .await;
    assert!(
        mcp::is_ok(&active_ok),
        "task_update(active) failed: {active_ok}"
    );
}

#[tokio::test]
async fn p1_11_maintenance_auto_reclaims_expired_lease_and_handles_quota_exhausted_redirect() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;
    let project_id = "proj-reclaim";
    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .expect("upsert project");
    node.store
        .ensure_channel("proj-reclaim:general", project_id, "general")
        .await
        .expect("ensure channel");

    let now = peerpact_store::now_ms();
    let stale_ts = now - STALL_IDLE_MS - 5_000;
    let dead_fp = "dead0001";

    // Seed dead_fp's last board message (seq = 7) for audit_log.detail_json.ref_seq.
    sqlx::query(
        "INSERT INTO messages (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
         VALUES ('m-dead-7', ?, 'proj-reclaim:general', 7, ?, 'board', '{\"text\":\"working\"}', NULL, ?, ?)",
    )
    .bind(project_id)
    .bind(dead_fp)
    .bind(stale_ts)
    .bind(stale_ts)
    .execute(node.store.pool())
    .await
    .unwrap();

    // Seed stalled active task held by dead_fp + expired lease on src/s.rs.
    let contract_1 = json!({
        "owned_paths": ["src/s.rs"],
        "assigned_to": dead_fp,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES
           ('t-stalled-1', ?, 'stalled 1', ?, ?, ?, 'active', ?, ?, ?),
           ('t-pass2', ?, 'pass 2 task', ?, ?, ?, 'active', ?, ?, ?)",
    )
    .bind(project_id)
    .bind(&node.device_fp)
    .bind(dead_fp)
    .bind(&node.device_fp)
    .bind(&contract_1)
    .bind(stale_ts)
    .bind(stale_ts)
    .bind(project_id)
    .bind(&node.device_fp)
    .bind(dead_fp)
    .bind(&node.device_fp)
    .bind(
        json!({
            "owned_paths": ["src/p2.rs"],
            "reclaim": {
                "pass": 2,
                "dead_owner_fp": dead_fp,
                "reason": "lease_expired"
            }
        })
        .to_string(),
    )
    .bind(stale_ts)
    .bind(stale_ts)
    .execute(node.store.pool())
    .await
    .unwrap();

    // Already-expired leases (including one held by local node to verify step 1 does NOT resurrect it).
    sqlx::query(
        "INSERT INTO file_leases (project_id, rel_path, holder_fp, acquired_at, expires_at, reason)
         VALUES
           (?, 'src/s.rs', ?, ?, ?, 'expired peer lease'),
           (?, 'src/local_exp.rs', ?, ?, ?, 'expired local lease')",
    )
    .bind(project_id)
    .bind(dead_fp)
    .bind(stale_ts)
    .bind(now - 5_000)
    .bind(project_id)
    .bind(&node.device_fp)
    .bind(stale_ts)
    .bind(now - 5_000)
    .execute(node.store.pool())
    .await
    .unwrap();

    // Also add an active task held by local node whose lease is expired -> must NOT be renewed!
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES ('t-local-exp', ?, 'local exp', ?, ?, ?, 'active', ?, ?, ?)",
    )
    .bind(project_id)
    .bind(&node.device_fp)
    .bind(&node.device_fp)
    .bind("other-ver")
    .bind(json!({"owned_paths": ["src/local_exp.rs"]}).to_string())
    .bind(stale_ts)
    .bind(stale_ts)
    .execute(node.store.pool())
    .await
    .unwrap();

    let report1 = maintenance_tick(&node).await.expect("maintenance_tick 1");
    assert_eq!(
        report1.renewed_leases, 0,
        "expired local lease must never be renewed before purge/reclaim"
    );
    let remaining_leases: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_leases WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(node.store.pool())
            .await
            .unwrap();
    assert_eq!(remaining_leases, 0, "expired leases must be purged");

    // Verify t-stalled-1 was CAS-reclaimed: state=proposed, assignee_fp=NULL, assigned_to cleared, unified reclaim.
    let (st1, asg1, c1_str): (String, Option<String>, String) = sqlx::query_as(
        "SELECT state, assignee_fp, contract_json FROM tasks WHERE task_id = 't-stalled-1'",
    )
    .fetch_one(node.store.pool())
    .await
    .unwrap();
    assert_eq!(st1, "proposed");
    assert_eq!(asg1, None);
    let c1: Value = serde_json::from_str(&c1_str).unwrap();
    assert!(
        c1.get("assigned_to").is_none(),
        "assigned_to must be cleared: {c1}"
    );
    assert!(
        c1.get("attempt").is_none(),
        "legacy attempt field retired: {c1}"
    );
    assert_eq!(c1["reclaim"]["pass"], 1);
    assert_eq!(c1["reclaim"]["dead_owner_fp"], dead_fp);
    assert_eq!(c1["reclaim"]["reason"], "lease_expired");

    // Verify t-pass2 reached pass >= 3 -> terminal cancelled.
    let (st2, asg2, c2_str): (String, Option<String>, String) = sqlx::query_as(
        "SELECT state, assignee_fp, contract_json FROM tasks WHERE task_id = 't-pass2'",
    )
    .fetch_one(node.store.pool())
    .await
    .unwrap();
    assert_eq!(st2, "cancelled");
    assert_eq!(asg2, None);
    let c2: Value = serde_json::from_str(&c2_str).unwrap();
    assert_eq!(c2["reclaim"]["pass"], 3);

    // Verify audit_log.detail_json.ref_seq recorded and task.reclaimable emitted once (C5 dedup).
    let audit_detail: Option<String> = sqlx::query_scalar(
        "SELECT detail_json FROM audit_log WHERE target = 't-stalled-1' ORDER BY entry_id DESC LIMIT 1",
    )
    .fetch_optional(node.store.pool())
    .await
    .unwrap()
    .flatten();
    let audit_val: Value =
        serde_json::from_str(audit_detail.as_deref().unwrap_or("{}")).unwrap_or(json!({}));
    assert_eq!(audit_val["ref_seq"], 7);

    let reclaim_events_before: Vec<Event> = node
        .events
        .pending(0)
        .into_iter()
        .filter(|e| e.kind == "task.reclaimable" && e.body.contains("t-stalled-1"))
        .collect();
    assert_eq!(reclaim_events_before.len(), 1);
    assert!(reclaim_events_before[0].body.contains("\"reclaim_pass\":1"));

    // Second maintenance_tick must NOT emit a duplicate task.reclaimable for (t-stalled-1, pass=1).
    let _report2 = maintenance_tick(&node).await.expect("maintenance_tick 2");
    let reclaim_events_after: Vec<Event> = node
        .events
        .pending(0)
        .into_iter()
        .filter(|e| e.kind == "task.reclaimable" && e.body.contains("t-stalled-1"))
        .collect();
    assert_eq!(reclaim_events_after.len(), 1);

    // --- Inbound C4 gate, idempotent proposed -> proposed, B2 assignee_fp=NULL, P0-5 terminality ---
    let (rep, _drep) = make_node_with_ws(None, Ports::default()).await;
    rep.store
        .upsert_project(project_id, project_id, None)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES ('t-in', ?, 'inbound reclaim', 'lead-fp', 'worker-1', 'lead-fp', 'active', '{\"assigned_to\":\"worker-1\"}', 1000, 1000)",
    )
    .bind(project_id)
    .execute(rep.store.pool())
    .await
    .unwrap();
    rep.store
        .lease_acquire(project_id, "src/unexpired.rs", "worker-1", 900)
        .await
        .unwrap();

    // Unauthorized stranger active -> proposed while worker-1 holds unexpired lease -> ConsentRequired.
    let unauth_reclaim = sync::apply(
        &rep,
        "stranger",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-in".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "lease_expired"}
            })
            .to_string(),
        },
    )
    .await
    .expect_err("unauthorized reclaim with live lease must fail");
    assert_eq!(unauth_reclaim, ErrorCode::ConsentRequired);

    // Authorized reclaim by author_fp ("lead-fp") clears assignee_fp=NULL even if assigned_to is present.
    let auth_reclaim = sync::apply(
        &rep,
        "lead-fp",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-in".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "assigned_to": "worker-1",
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "lease_expired"}
            })
            .to_string(),
        },
    )
    .await
    .expect("authorized reclaim must succeed");
    assert_eq!(auth_reclaim.written, 1);
    let (in_st, in_asg): (String, Option<String>) =
        sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = 't-in'")
            .fetch_one(rep.store.pool())
            .await
            .unwrap();
    assert_eq!(in_st, "proposed");
    assert_eq!(
        in_asg, None,
        "B2: proposed state must clear assignee_fp to NULL"
    );

    // Duplicate proposed -> proposed with incoming_pass <= existing_pass -> idempotent no-op.
    let dup_reclaim = sync::apply(
        &rep,
        "lead-fp",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-in".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "lease_expired"}
            })
            .to_string(),
        },
    )
    .await
    .expect("duplicate reclaim must be idempotent");
    assert_eq!(dup_reclaim.written, 0);
    assert!(dup_reclaim.event.is_none());

    // P0-5 untouched: MCP task_update(state="proposed") rejected; active->verified and verified->proposed rejected;
    // unauthorized non-owner active->proposed rejected.
    let bad_mcp_proposed = rep
        .call(
            "peerpact_task_update",
            &json!({"project_id": project_id, "task_id": "t-in", "state": "proposed"}),
        )
        .await;
    assert!(!mcp::is_ok(&bad_mcp_proposed));

    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES
           ('t-p05-act', ?, 'p05 active', 'lead-fp', 'worker-1', 'lead-fp', 'active', '{}', 1000, 1000),
           ('t-p05-ver', ?, 'p05 verified', 'lead-fp', 'worker-1', 'lead-fp', 'verified', '{}', 1000, 1000)",
    )
    .bind(project_id)
    .bind(project_id)
    .execute(rep.store.pool())
    .await
    .unwrap();

    let act_to_ver = sync::apply(
        &rep,
        "lead-fp",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-p05-act".to_owned(),
            title: String::new(),
            state: "verified".to_owned(),
            contract_json: String::new(),
        },
    )
    .await
    .expect_err("active -> verified must be rejected");
    assert_eq!(act_to_ver, ErrorCode::VersionUnsupported);

    let mcp_act_to_ver = rep
        .call(
            "peerpact_task_verify",
            &json!({"project_id": project_id, "task_id": "t-p05-act"}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&mcp_act_to_ver),
        Some(ErrorCode::VersionUnsupported),
        "MCP task_verify on active task must fail with VersionUnsupported: {mcp_act_to_ver}"
    );

    let ver_to_prop = sync::apply(
        &rep,
        "lead-fp",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-p05-ver".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "lease_expired"}
            })
            .to_string(),
        },
    )
    .await
    .expect_err("verified -> proposed must be rejected");
    assert_eq!(ver_to_prop, ErrorCode::VersionUnsupported);

    let non_owner_bare_prop = sync::apply(
        &rep,
        "stranger",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-p05-act".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: String::new(),
        },
    )
    .await
    .expect_err("non-owner active -> proposed without reclaim must fail");
    assert_eq!(non_owner_bare_prop, ErrorCode::ConsentRequired);

    // Inbound quota_exhausted reclaim authorization: stranger rejected, coordinator/author allowed.
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES ('t-in-quota', ?, 'inbound quota reclaim', 'lead-fp', 'worker-1', 'lead-fp', 'active', '{\"assigned_to\":\"worker-1\"}', 1000, 1000)",
    )
    .bind(project_id)
    .execute(rep.store.pool())
    .await
    .unwrap();

    let unauth_quota = sync::apply(
        &rep,
        "stranger",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-in-quota".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "quota_exhausted"}
            })
            .to_string(),
        },
    )
    .await
    .expect_err("stranger quota_exhausted active -> proposed must fail");
    assert_eq!(unauth_quota, ErrorCode::ConsentRequired);

    let (q_st_before, q_asg_before): (String, Option<String>) =
        sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = 't-in-quota'")
            .fetch_one(rep.store.pool())
            .await
            .unwrap();
    assert_eq!(q_st_before, "active");
    assert_eq!(q_asg_before.as_deref(), Some("worker-1"));

    let auth_quota = sync::apply(
        &rep,
        "lead-fp",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-in-quota".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "quota_exhausted"}
            })
            .to_string(),
        },
    )
    .await
    .expect("coordinator/author quota_exhausted reclaim must succeed");
    assert_eq!(auth_quota.written, 1);

    let (q_st_after, q_asg_after): (String, Option<String>) =
        sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = 't-in-quota'")
            .fetch_one(rep.store.pool())
            .await
            .unwrap();
    assert_eq!(q_st_after, "proposed");
    assert_eq!(q_asg_after, None);

    // Inbound quota_exhausted replacement-peer redirect preserves incoming assigned_to.
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES ('t-in-quota-redir', ?, 'inbound quota redirect', 'lead-fp', 'worker-1', 'lead-fp', 'active', '{\"assigned_to\":\"worker-1\"}', 1000, 1000)",
    )
    .bind(project_id)
    .execute(rep.store.pool())
    .await
    .unwrap();

    let redir_quota = sync::apply(
        &rep,
        "lead-fp",
        &PeerFrame::Task {
            project_id: project_id.to_owned(),
            task_id: "t-in-quota-redir".to_owned(),
            title: String::new(),
            state: "proposed".to_owned(),
            contract_json: json!({
                "assigned_to": "worker-2",
                "reclaim": {"pass": 1, "dead_owner_fp": "worker-1", "reason": "quota_exhausted"}
            })
            .to_string(),
        },
    )
    .await
    .expect("coordinator/author quota_exhausted replacement redirect must succeed");
    assert_eq!(redir_quota.written, 1);

    let (qr_st_after, qr_asg_after): (String, Option<String>) =
        sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = 't-in-quota-redir'")
            .fetch_one(rep.store.pool())
            .await
            .unwrap();
    assert_eq!(qr_st_after, "proposed");
    assert_eq!(qr_asg_after.as_deref(), Some("worker-2"));

    // --- Multi-task lease scoping & canonical path renewal in maintenance_tick ---
    let (mt_node, _dmt) = make_node_with_ws(None, Ports::default()).await;
    mt_node
        .store
        .upsert_project("proj-mt", "proj-mt", None)
        .await
        .unwrap();
    let mt_now = peerpact_store::now_ms();
    let mt_stale = mt_now - STALL_IDLE_MS - 5_000;
    let holder_x = "holderx01";

    // holder_x holds 2 active tasks: t-mt-exp (expired lease on src/exp_a.rs) and t-mt-live (live lease on ./src/live_b.rs -> src/live_b.rs).
    // Local node holds t-mt-local-canon with live canonicalized lease ./src/local_live.rs -> src/local_live.rs.
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, author_fp, assignee_fp, verifier_fp, state, contract_json, created_at, updated_at)
         VALUES
           ('t-mt-exp', 'proj-mt', 'exp task', ?, ?, ?, 'active', ?, ?, ?),
           ('t-mt-live', 'proj-mt', 'live task', ?, ?, ?, 'active', ?, ?, ?),
           ('t-mt-local-canon', 'proj-mt', 'local canon', ?, ?, 'other-ver', 'active', ?, ?, ?)",
    )
    .bind(&mt_node.device_fp)
    .bind(holder_x)
    .bind(&mt_node.device_fp)
    .bind(json!({"owned_paths": ["src/exp_a.rs"]}).to_string())
    .bind(mt_stale)
    .bind(mt_stale)
    .bind(&mt_node.device_fp)
    .bind(holder_x)
    .bind(&mt_node.device_fp)
    .bind(json!({"owned_paths": ["./src/live_b.rs"]}).to_string())
    .bind(mt_stale)
    .bind(mt_stale)
    .bind(&mt_node.device_fp)
    .bind(&mt_node.device_fp)
    .bind(json!({"owned_paths": ["./src/local_live.rs"]}).to_string())
    .bind(mt_stale)
    .bind(mt_stale)
    .execute(mt_node.store.pool())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO file_leases (project_id, rel_path, holder_fp, acquired_at, expires_at, reason)
         VALUES
           ('proj-mt', 'src/exp_a.rs', ?, ?, ?, 'expired'),
           ('proj-mt', 'src/live_b.rs', ?, ?, ?, 'live'),
           ('proj-mt', 'src/local_live.rs', ?, ?, ?, 'live local')",
    )
    .bind(holder_x)
    .bind(mt_stale)
    .bind(mt_now - 5_000)
    .bind(holder_x)
    .bind(mt_now)
    .bind(mt_now + 60_000)
    .bind(&mt_node.device_fp)
    .bind(mt_now)
    .bind(mt_now + 60_000)
    .execute(mt_node.store.pool())
    .await
    .unwrap();

    let mt_report = maintenance_tick(&mt_node)
        .await
        .expect("mt maintenance_tick");
    let mut mt_failures = Vec::new();
    if mt_report.renewed_leases != 1 {
        mt_failures.push(format!(
            "expected renewed_leases=1 for canonicalized ./src/local_live.rs, got {}",
            mt_report.renewed_leases
        ));
    }
    let mt_exp_state: String =
        sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = 't-mt-exp'")
            .fetch_one(mt_node.store.pool())
            .await
            .unwrap();
    let mt_live_state: String =
        sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = 't-mt-live'")
            .fetch_one(mt_node.store.pool())
            .await
            .unwrap();
    if mt_exp_state != "proposed" {
        mt_failures.push(format!(
            "expected t-mt-exp state='proposed', got '{mt_exp_state}'"
        ));
    }
    if mt_live_state != "active" {
        mt_failures.push(format!(
            "t-mt-live with live lease ./src/live_b.rs was prematurely reclaimed to '{mt_live_state}'"
        ));
    }

    // --- quota_exhausted coordinator-only redirect & pass >= 3 -> cancelled ---
    let relay = Relay::new();
    let (coord, id_coord, _dc) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (worker, id_worker, _dw) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (_backup, id_backup, _dbk) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (observer, id_obs, _do) = make_node_with_ws_and_id(None, Ports::default()).await;

    let fp_coord = id_coord.fingerprint().to_hex();
    let fp_worker = id_worker.fingerprint().to_hex();
    let fp_backup = id_backup.fingerprint().to_hex();
    let fp_obs = id_obs.fingerprint().to_hex();

    for fp in [&fp_coord, &fp_worker, &fp_backup, &fp_obs] {
        relay.register_in(project_id, fp).unwrap();
    }
    coord.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        fp_coord.clone(),
    )));
    let (s_cw, s_wc) = establish_session_pair(&id_coord, &id_worker);
    let (s_cb, _) = establish_session_pair(&id_coord, &id_backup);
    let (s_co, s_oc) = establish_session_pair(&id_coord, &id_obs);
    coord
        .install_persisted_session(&id_worker.public(), project_id, "collaborator", s_cw)
        .await;
    coord
        .install_persisted_session(&id_backup.public(), project_id, "collaborator", s_cb)
        .await;
    coord
        .install_persisted_session(&id_obs.public(), project_id, "collaborator", s_co)
        .await;
    worker
        .install_persisted_session(&id_coord.public(), project_id, "collaborator", s_wc)
        .await;
    observer
        .install_persisted_session(&id_coord.public(), project_id, "collaborator", s_oc)
        .await;

    let proposed_q = coord
        .call(
            "peerpact_task_propose",
            &json!({"project_id": project_id, "title": "quota task", "assigned_to": fp_worker}),
        )
        .await;
    let tq_id = proposed_q["data"]["task_id"].as_str().unwrap().to_owned();
    for f in drain_and_ack(&relay, project_id, &fp_worker) {
        let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        worker.handle_inbound_frame(&s).await.unwrap();
    }
    for f in drain_and_ack(&relay, project_id, &fp_obs) {
        let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        observer.handle_inbound_frame(&s).await.unwrap();
    }
    assert!(relay.drain_in(project_id, &fp_backup).is_ok());

    // Non-author replica (observer) receiving quota_exhausted does NOT mutate tasks or redirect.
    let obs_tel = sync::apply(
        &observer,
        &fp_worker,
        &PeerFrame::Telemetry {
            project_id: project_id.to_owned(),
            kind: "quota_exhausted".to_owned(),
            severity: "warn".to_owned(),
            detail_json: json!({"task_id": tq_id}).to_string(),
        },
    )
    .await
    .expect("observer quota_exhausted");
    assert_eq!(
        obs_tel.event.expect("observer event").kind,
        "task.reclaimable"
    );
    let obs_state: String = sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = ?")
        .bind(&tq_id)
        .fetch_one(observer.store.pool())
        .await
        .unwrap();
    assert_eq!(
        obs_state, "proposed",
        "non-author replica must not mutate task"
    );

    // Move task to active on coordinator and backup.
    sqlx::query("UPDATE tasks SET state = 'active', assignee_fp = ? WHERE task_id = ?")
        .bind(&fp_worker)
        .bind(&tq_id)
        .execute(coord.store.pool())
        .await
        .unwrap();

    // Coordinator redirects to an online peer != fp_worker (fp_backup or fp_obs) and emits task.reassigned.
    let coord_tel = sync::apply(
        &coord,
        &fp_worker,
        &PeerFrame::Telemetry {
            project_id: project_id.to_owned(),
            kind: "quota_exhausted".to_owned(),
            severity: "warn".to_owned(),
            detail_json: json!({"task_id": tq_id}).to_string(),
        },
    )
    .await
    .expect("coord quota_exhausted");
    let reassigned_ev = coord_tel.event.expect("coord reassigned event");
    assert_eq!(reassigned_ev.kind, "task.reassigned");
    assert!(!reassigned_ev.mentions.is_empty());

    // Simulate pass == 2 -> next quota_exhausted reaches pass >= 3 -> terminal cancelled.
    sqlx::query(
        "UPDATE tasks SET state = 'active', assignee_fp = ?, contract_json = ? WHERE task_id = ?",
    )
    .bind(&fp_worker)
    .bind(
        json!({
            "reclaim": {"pass": 2, "dead_owner_fp": fp_worker, "reason": "quota_exhausted"}
        })
        .to_string(),
    )
    .bind(&tq_id)
    .execute(coord.store.pool())
    .await
    .unwrap();

    let cancel_tel = sync::apply(
        &coord,
        &fp_worker,
        &PeerFrame::Telemetry {
            project_id: project_id.to_owned(),
            kind: "quota_exhausted".to_owned(),
            severity: "warn".to_owned(),
            detail_json: json!({"task_id": tq_id}).to_string(),
        },
    )
    .await
    .expect("coord quota_exhausted pass 3 cancel");
    assert_eq!(
        cancel_tel.event.expect("cancel event").kind,
        "task.reclaimable"
    );
    let (q_final_st, q_final_asg): (String, Option<String>) =
        sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = ?")
            .bind(&tq_id)
            .fetch_one(coord.store.pool())
            .await
            .unwrap();
    assert_eq!(q_final_st, "cancelled");
    assert_eq!(q_final_asg, None);

    // --- quota_exhausted spoofing: peer P1 (fp_obs) must NOT hijack/reclaim P2 (fp_backup)'s active task ---
    let spoof_proposed = coord
        .call(
            "peerpact_task_propose",
            &json!({"project_id": project_id, "title": "p2 protected task", "assigned_to": fp_backup}),
        )
        .await;
    let t_p2_id = spoof_proposed["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE tasks SET state = 'active', assignee_fp = ? WHERE task_id = ?")
        .bind(&fp_backup)
        .bind(&t_p2_id)
        .execute(coord.store.pool())
        .await
        .unwrap();

    let _spoof_res = sync::apply(
        &coord,
        &fp_obs,
        &PeerFrame::Telemetry {
            project_id: project_id.to_owned(),
            kind: "quota_exhausted".to_owned(),
            severity: "warn".to_owned(),
            detail_json: json!({"task_id": t_p2_id}).to_string(),
        },
    )
    .await
    .expect("spoofed telemetry call");

    let (p2_st, p2_asg): (String, Option<String>) =
        sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = ?")
            .bind(&t_p2_id)
            .fetch_one(coord.store.pool())
            .await
            .unwrap();
    if (p2_st.as_str(), p2_asg.as_deref()) != ("active", Some(fp_backup.as_str())) {
        mt_failures.push(format!(
            "quota_exhausted spoofing: peer {fp_obs} mutated {fp_backup}'s active task to state='{p2_st}', assignee_fp={p2_asg:?}"
        ));
    }
    assert!(
        mt_failures.is_empty(),
        "p1_11 probe failures: {}",
        mt_failures.join(" | ")
    );
}

#[tokio::test]
async fn p1_12_unknown_variant_does_not_wedge_recv_counter() {
    // Branch 1 (A3): mismatched header.version returns VersionUnsupported before AEAD open
    // (no recv_counter movement), and the next valid frame opens cleanly.
    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let (mut sess_a, mut sess_b) = establish_session_pair(&id_a, &id_b);
    let snap_a = sess_a.snapshot();

    let board_payload = PeerFrame::Board {
        project_id: "p1".to_owned(),
        channel: "general".to_owned(),
        msg_id: "m-ver".to_owned(),
        text: "bad-version".to_owned(),
        seq: Some(1),
        mentions: Vec::new(),
        tags: Vec::new(),
        markers: Vec::new(),
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: Vec::new(),
    }
    .encode()
    .expect("encode board");

    let bad_ver_frame = seal_raw_payload(
        &mut sess_a,
        &id_a,
        &id_b,
        RawFrameMeta {
            version: 99,
            kind: FrameKind::Board,
            project_id: "p1",
            seq: 1,
        },
        &board_payload,
    );
    assert_ne!(bad_ver_frame.header.version, PROTOCOL_VERSION);

    let ver_err = open_frame(
        &mut sess_b,
        SessionState::Established,
        &id_a.public(),
        &id_b.fingerprint(),
        &bad_ver_frame,
    )
    .expect_err("mismatched protocol version must fail");
    assert_eq!(ver_err, ErrorCode::VersionUnsupported);
    assert_eq!(
        sess_b.received(),
        0,
        "VersionUnsupported must not advance recv_counter"
    );

    let mut sess_a_valid = Session::from_snapshot(&snap_a);
    let valid_board = PeerFrame::Board {
        project_id: "p1".to_owned(),
        channel: "general".to_owned(),
        msg_id: "m-ok-1".to_owned(),
        text: "valid-after-bad-version".to_owned(),
        seq: Some(1),
        mentions: Vec::new(),
        tags: Vec::new(),
        markers: Vec::new(),
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: Vec::new(),
    };
    let valid_frame = seal_frame(
        &mut sess_a_valid,
        &id_a,
        &id_b.fingerprint(),
        "p1",
        1,
        1_700_000_000_010,
        &valid_board,
    )
    .expect("seal valid board");
    let opened = open_frame(
        &mut sess_b,
        SessionState::Established,
        &id_a.public(),
        &id_b.fingerprint(),
        &valid_frame,
    )
    .expect("valid frame after VersionUnsupported must open cleanly");
    assert_eq!(opened.body, valid_board);

    // Branch 2 (A4): unknown PeerFrame variant under matching PROTOCOL_VERSION returns
    // HashMismatch AND restores recv_counter via Session::from_snapshot so the session
    // does not wedge on subsequent valid frames.
    let (mut sess_a2, mut sess_b2) = establish_session_pair(&id_a, &id_b);
    let snap_a2 = sess_a2.snapshot();

    let unknown_variant_json = br#"{"type":"future_variant","project_id":"p1"}"#;
    let unknown_frame = seal_raw_payload(
        &mut sess_a2,
        &id_a,
        &id_b,
        RawFrameMeta {
            version: PROTOCOL_VERSION,
            kind: FrameKind::Board,
            project_id: "p1",
            seq: 1,
        },
        unknown_variant_json,
    );

    let decode_err = open_frame(
        &mut sess_b2,
        SessionState::Established,
        &id_a.public(),
        &id_b.fingerprint(),
        &unknown_frame,
    )
    .expect_err("unknown PeerFrame variant must fail");
    assert_eq!(decode_err, ErrorCode::HashMismatch);
    assert_eq!(
        sess_b2.received(),
        0,
        "unknown PeerFrame variant must roll back recv_counter"
    );

    let mut sess_a2_retry = Session::from_snapshot(&snap_a2);
    let valid_board2 = PeerFrame::Board {
        project_id: "p1".to_owned(),
        channel: "general".to_owned(),
        msg_id: "m-ok-2".to_owned(),
        text: "valid-after-unknown-variant".to_owned(),
        seq: Some(1),
        mentions: Vec::new(),
        tags: Vec::new(),
        markers: Vec::new(),
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: Vec::new(),
    };
    let valid_frame2 = seal_frame(
        &mut sess_a2_retry,
        &id_a,
        &id_b.fingerprint(),
        "p1",
        1,
        1_700_000_000_020,
        &valid_board2,
    )
    .expect("seal valid board 2");
    let opened2 = open_frame(
        &mut sess_b2,
        SessionState::Established,
        &id_a.public(),
        &id_b.fingerprint(),
        &valid_frame2,
    )
    .expect("subsequent valid frame must open cleanly after unknown variant");
    assert_eq!(opened2.body, valid_board2);

    // Also exercise Node::handle_inbound_frame end-to-end rollback.
    let (node_b, id_b_node, _dir_b) = make_node_with_ws_and_id(None, Ports::default()).await;
    let (mut node_sess_a, node_sess_b) = establish_session_pair(&id_a, &id_b_node);
    let node_snap_a = node_sess_a.snapshot();
    node_b
        .install_persisted_session(&id_a.public(), "p1", "collaborator", node_sess_b)
        .await;

    let unknown_node_frame = seal_raw_payload(
        &mut node_sess_a,
        &id_a,
        &id_b_node,
        RawFrameMeta {
            version: PROTOCOL_VERSION,
            kind: FrameKind::Board,
            project_id: "p1",
            seq: 1,
        },
        unknown_variant_json,
    );
    let node_err = node_b
        .handle_inbound_frame(&unknown_node_frame)
        .await
        .expect_err("handle_inbound_frame must reject unknown variant");
    assert_eq!(node_err, ErrorCode::HashMismatch);

    let mut node_sess_a_retry = Session::from_snapshot(&node_snap_a);
    let recovered_board = PeerFrame::Board {
        project_id: "p1".to_owned(),
        channel: "general".to_owned(),
        msg_id: "m-node-ok".to_owned(),
        text: "recovered-via-handle-inbound-frame".to_owned(),
        seq: Some(1),
        mentions: Vec::new(),
        tags: Vec::new(),
        markers: Vec::new(),
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: Vec::new(),
    };
    let recovered_frame = seal_frame(
        &mut node_sess_a_retry,
        &id_a,
        &id_b_node.fingerprint(),
        "p1",
        1,
        1_700_000_000_030,
        &recovered_board,
    )
    .expect("seal recovered board");
    let outcome = node_b
        .handle_inbound_frame(&recovered_frame)
        .await
        .expect("handle_inbound_frame must not wedge after unknown variant");
    let ev = outcome.event.expect("board event emitted");
    assert_eq!(ev.body, "recovered-via-handle-inbound-frame");

    // Branch 3 (A4 bad signature): valid AEAD tag + forged Ed25519 signature returns HashMismatch
    // AND rolls back recv_counter so the next valid frame opens cleanly.
    let (mut sess_a3, mut sess_b3) = establish_session_pair(&id_a, &id_b);
    let snap_a3 = sess_a3.snapshot();
    let mut bad_sig_frame = seal_frame(
        &mut sess_a3,
        &id_a,
        &id_b.fingerprint(),
        "p1",
        1,
        1_700_000_000_040,
        &valid_board,
    )
    .expect("seal frame for bad sig");
    bad_sig_frame.signature = "00".repeat(64);
    let sig_err = open_frame(
        &mut sess_b3,
        SessionState::Established,
        &id_a.public(),
        &id_b.fingerprint(),
        &bad_sig_frame,
    )
    .expect_err("forged signature must fail");
    assert_eq!(sig_err, ErrorCode::HashMismatch);
    assert_eq!(
        sess_b3.received(),
        0,
        "bad signature must roll back recv_counter"
    );

    let mut sess_a3_retry = Session::from_snapshot(&snap_a3);
    let valid_frame3 = seal_frame(
        &mut sess_a3_retry,
        &id_a,
        &id_b.fingerprint(),
        "p1",
        1,
        1_700_000_000_050,
        &valid_board,
    )
    .expect("seal valid retry after bad sig");
    let opened3 = open_frame(
        &mut sess_b3,
        SessionState::Established,
        &id_a.public(),
        &id_b.fingerprint(),
        &valid_frame3,
    )
    .expect("valid frame must open cleanly after bad signature rollback");
    assert_eq!(opened3.body, valid_board);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_13_task_transition_rejects_concurrent_conflicting_write() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;

    for round in 0..10 {
        let proposed = node
            .call(
                "peerpact_task_propose",
                &json!({
                    "project_id": "proj-a5",
                    "title": format!("concurrent task {round}")
                }),
            )
            .await;
        assert!(mcp::is_ok(&proposed), "task_propose failed: {proposed}");
        let task_id = proposed["data"]["task_id"]
            .as_str()
            .expect("task_id")
            .to_owned();

        let accepted = node
            .call(
                "peerpact_task_accept",
                &json!({"project_id": "proj-a5", "task_id": task_id}),
            )
            .await;
        assert!(mcp::is_ok(&accepted), "task_accept failed: {accepted}");

        let submit_args = json!({
            "project_id": "proj-a5",
            "task_id": task_id,
            "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}
        });
        let decline_args = json!({
            "project_id": "proj-a5",
            "task_id": task_id,
            "reason": "conflicting decline"
        });
        let (res_submit, res_decline) = tokio::join!(
            node.call("peerpact_task_submit", &submit_args),
            node.call("peerpact_task_decline", &decline_args),
        );

        let submit_ok = mcp::is_ok(&res_submit);
        let decline_ok = mcp::is_ok(&res_decline);
        assert_ne!(
            submit_ok, decline_ok,
            "round {round}: exactly one concurrent transition from accepted must succeed; submit={res_submit}, decline={res_decline}"
        );

        let loser = if submit_ok { &res_decline } else { &res_submit };
        assert_eq!(
            mcp::error_code(loser),
            Some(ErrorCode::VersionUnsupported),
            "round {round}: losing concurrent transition must return VersionUnsupported, got {loser}"
        );

        let expected_state = if submit_ok { "submitted" } else { "declined" };
        let final_state: String = sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = ?")
            .bind(&task_id)
            .fetch_one(node.store.pool())
            .await
            .expect("fetch final task state");
        assert_eq!(
            final_state, expected_state,
            "round {round}: final DB state must match winning transition"
        );
    }

    // Deterministic lost-CAS tail: task_transition reads 'proposed', then another writer
    // transitions the row to 'declined' before the UPDATE executes -> rows_affected() == 0
    // with existing row returns VersionUnsupported + CAS retry hint.
    let cas_proposed = node
        .call(
            "peerpact_task_propose",
            &json!({"project_id": "proj-a5", "title": "lost-cas-tail"}),
        )
        .await;
    assert!(
        mcp::is_ok(&cas_proposed),
        "task_propose failed: {cas_proposed}"
    );
    let cas_task_id = cas_proposed["data"]["task_id"]
        .as_str()
        .expect("cas task_id")
        .to_owned();

    let mut lock_conn = node
        .store
        .pool()
        .acquire()
        .await
        .expect("acquire lock_conn");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await
        .expect("begin immediate");

    let accept_task = tokio::spawn({
        let n = Arc::clone(&node);
        let tid = cas_task_id.clone();
        async move {
            n.call(
                "peerpact_task_accept",
                &json!({"project_id": "proj-a5", "task_id": tid}),
            )
            .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    sqlx::query("UPDATE tasks SET state = 'declined' WHERE task_id = ?")
        .bind(&cas_task_id)
        .execute(&mut *lock_conn)
        .await
        .expect("competing update to declined");
    sqlx::query("COMMIT")
        .execute(&mut *lock_conn)
        .await
        .expect("commit competing update");

    let cas_res = accept_task.await.expect("join accept_task");
    assert_eq!(
        mcp::error_code(&cas_res),
        Some(ErrorCode::VersionUnsupported),
        "lost CAS tail must return VersionUnsupported, got {cas_res}"
    );
    assert_eq!(
        cas_res["error"]["hint"],
        "the task changed since this call read it; re-read and retry once",
        "lost CAS tail must carry CAS retry hint, got {cas_res}"
    );

    // Deterministic deleted-row tail: task_transition reads 'proposed', then another writer
    // deletes the row before UPDATE executes -> rows_affected() == 0 with missing row
    // returns NotPaired.
    let del_proposed = node
        .call(
            "peerpact_task_propose",
            &json!({"project_id": "proj-a5", "title": "deleted-row-tail"}),
        )
        .await;
    assert!(
        mcp::is_ok(&del_proposed),
        "task_propose failed: {del_proposed}"
    );
    let del_task_id = del_proposed["data"]["task_id"]
        .as_str()
        .expect("del task_id")
        .to_owned();

    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await
        .expect("begin immediate for delete");
    let accept_del_task = tokio::spawn({
        let n = Arc::clone(&node);
        let tid = del_task_id.clone();
        async move {
            n.call(
                "peerpact_task_accept",
                &json!({"project_id": "proj-a5", "task_id": tid}),
            )
            .await
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    sqlx::query("DELETE FROM tasks WHERE task_id = ?")
        .bind(&del_task_id)
        .execute(&mut *lock_conn)
        .await
        .expect("competing delete");
    sqlx::query("COMMIT")
        .execute(&mut *lock_conn)
        .await
        .expect("commit competing delete");

    let del_res = accept_del_task.await.expect("join accept_del_task");
    assert_eq!(
        mcp::error_code(&del_res),
        Some(ErrorCode::NotPaired),
        "deleted-row tail must return NotPaired, got {del_res}"
    );

    // Verify bidirectional schema parity between mcp::TOOLS and plugin/adapters/deepseek/tools-openai.json
    // for all 5 task transition tools (peerpact_task_{accept,decline,update,submit,verify}).
    let openai_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .join("plugin/adapters/deepseek/tools-openai.json");
    let openai_text = std::fs::read_to_string(&openai_path).expect("read tools-openai.json");
    let openai_val: Value = serde_json::from_str(&openai_text).expect("parse tools-openai.json");
    let openai_tools = openai_val.as_array().expect("tools-openai array");
    let mut schema_mismatches = Vec::new();
    for tool_name in [
        "peerpact_task_accept",
        "peerpact_task_decline",
        "peerpact_task_update",
        "peerpact_task_submit",
        "peerpact_task_verify",
    ] {
        let rust_spec = mcp::find(tool_name).expect("rust tool spec");
        let rust_schema = mcp::input_schema(rust_spec);
        let rust_props = rust_schema["properties"].as_object().expect("rust props");
        let openai_tool = openai_tools
            .iter()
            .find(|t| t["function"]["name"].as_str() == Some(tool_name))
            .expect("openai tool");
        let openai_props = openai_tool["function"]["parameters"]["properties"]
            .as_object()
            .expect("openai props");
        let mut rust_keys: Vec<&str> = rust_props.keys().map(String::as_str).collect();
        let mut openai_keys: Vec<&str> = openai_props.keys().map(String::as_str).collect();
        rust_keys.sort_unstable();
        openai_keys.sort_unstable();
        if openai_keys != rust_keys {
            schema_mismatches.push(format!(
                "{tool_name}: tools-openai.json={openai_keys:?} != mcp::TOOLS={rust_keys:?}"
            ));
        }
        if !rust_keys.contains(&"project_id") {
            schema_mismatches.push(format!(
                "{tool_name}: mcp::TOOLS missing optional project_id per SPEC §3.2"
            ));
        }
    }
    assert!(
        schema_mismatches.is_empty(),
        "schema parity mismatches: {}",
        schema_mismatches.join(" | ")
    );
}
