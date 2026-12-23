//! P0 Pre-Public-MIT Hardening acceptance and regression tests (SPEC §4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake, Session};
use peerpact_crypto::{Identity, PAIR_MAX_ATTEMPTS};
use peerpact_node::peer::frame::seal_frame;
use peerpact_node::peer::server::serve_peer;
use peerpact_node::peer::sync;
use peerpact_node::rate_limit::MSG_PER_MIN_PER_PEER;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::workflow::{handle_goal_frame, workflow_run, WorkflowRunParams};
use peerpact_node::{
    mcp, DirectTcpSink, Event, FrameSink, InProcessRelaySink, Node, PairingProof, PairingRequest,
    PeerFrame, Ports, SealedFrame, EVENT_QUEUE_CAPACITY,
};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::{Store, StoreError};
use peerpact_sync::{build_manifest_with_config, SyncConfig};
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, Row};
use tower::ServiceExt;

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

fn make_hello_v1(sender: &Identity, project_id: &str) -> PeerFrame {
    let sender_fp = sender.fingerprint().to_hex();
    let eph = hex::encode([0x42u8; 32]);
    let msg = format!("peerpact-hello-v1:{project_id}:{sender_fp}:{eph}");
    let sig = hex::encode(sender.sign(msg.as_bytes()));
    PeerFrame::Hello {
        project_id: project_id.to_owned(),
        ephemeral_key: eph,
        signature: sig,
    }
}

#[tokio::test]
async fn p0_1_blob_and_fetch_reject_git_and_secret_paths() {
    let ws_temp = tempfile::tempdir().expect("tempdir");
    let root = ws_temp.path().join("target").join("ws");
    std::fs::create_dir_all(&root).expect("create target/ws");

    let (node, _node_dir) = make_node_with_ws(Some(root.clone()), Ports::default()).await;

    let ok_bytes = b"fn main() { println!(\"ok\"); }\n";
    let ok_hash = blake3::hash(ok_bytes).to_hex().to_string();
    let ok_hex = hex::encode(ok_bytes);

    // Legitimate source path succeeds on apply_blob even under target/ws.
    let applied = sync::apply(
        &node,
        "peer-a",
        &PeerFrame::Blob {
            project_id: "p1".into(),
            hash: ok_hash.clone(),
            rel_path: "src/main.rs".into(),
            size_bytes: ok_bytes.len() as u64,
            bytes_hex: ok_hex.clone(),
        },
    )
    .await
    .expect("apply_blob should allow src/main.rs under target/ws");
    assert_eq!(applied.written, 2);
    assert_eq!(std::fs::read(root.join("src/main.rs")).unwrap(), ok_bytes);

    // Legitimate source path succeeds on peerpact_file_fetch as well.
    std::fs::remove_file(root.join("src/main.rs")).expect("remove before fetch");
    let fetch_ok = node
        .call(
            "peerpact_file_fetch",
            &json!({"hash": ok_hash, "rel_path": "src/main.rs"}),
        )
        .await;
    assert!(mcp::is_ok(&fetch_ok), "file_fetch failed: {fetch_ok}");
    assert_eq!(std::fs::read(root.join("src/main.rs")).unwrap(), ok_bytes);

    let baseline_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(baseline_blobs, 1);

    let mal_bytes = b"[core]\n\trepositoryformatversion = 0\n";
    let mal_hash = blake3::hash(mal_bytes).to_hex().to_string();
    let mal_hex = hex::encode(mal_bytes);

    for blocked in [".git./config", ".git../config", ".peerpact./identity.key"] {
        let apply_err = sync::apply(
            &node,
            "peer-a",
            &PeerFrame::Blob {
                project_id: "p1".into(),
                hash: mal_hash.clone(),
                rel_path: blocked.into(),
                size_bytes: mal_bytes.len() as u64,
                bytes_hex: mal_hex.clone(),
            },
        )
        .await
        .expect_err("apply_blob must reject blocked path");
        assert_eq!(
            apply_err,
            ErrorCode::ConsentRequired,
            "apply_blob {blocked}"
        );

        let fetch_res = node
            .call(
                "peerpact_file_fetch",
                &json!({"hash": ok_hash, "rel_path": blocked}),
            )
            .await;
        assert_eq!(
            mcp::error_code(&fetch_res),
            Some(ErrorCode::ConsentRequired),
            "file_fetch {blocked}: {fetch_res}"
        );
    }

    assert!(!root.join(".git/config").exists());
    assert!(!root.join(".peerpact/identity.key").exists());
    let after_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(after_blobs, baseline_blobs);

    let audits = node.store.audit_tail(10).await.unwrap();
    assert_eq!(audits.last().map(|a| a.result.as_str()), Some("denied"));

    // Unbound node (workspace_root = None) must still reject before blobs/DB writes.
    let (unbound, _unbound_dir) = make_node_with_ws(None, Ports::default()).await;
    for blocked in [".git./config", ".git../config", ".peerpact./identity.key"] {
        let err = sync::apply(
            &unbound,
            "peer-a",
            &PeerFrame::Blob {
                project_id: "p1".into(),
                hash: mal_hash.clone(),
                rel_path: blocked.into(),
                size_bytes: mal_bytes.len() as u64,
                bytes_hex: mal_hex.clone(),
            },
        )
        .await
        .expect_err("unbound apply_blob must reject blocked path");
        assert_eq!(err, ErrorCode::ConsentRequired, "unbound {blocked}");
    }
    let unbound_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
        .fetch_one(unbound.store.pool())
        .await
        .unwrap();
    assert_eq!(unbound_blobs, 0);
    assert!(unbound.blobs.list().unwrap().is_empty());
    let unbound_audits = unbound.store.audit_tail(10).await.unwrap();
    assert_eq!(
        unbound_audits.last().map(|a| a.result.as_str()),
        Some("denied")
    );

    // .peerpact/identity.key must never enter build_manifest_with_config, and
    // peerpact_file_send must reject git/secret/trailing-dot-or-space paths.
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/config"), b"[core]\n").unwrap();
    std::fs::create_dir_all(root.join(".peerpact")).unwrap();
    std::fs::write(root.join(".peerpact/identity.key"), b"secret-key").unwrap();
    std::fs::write(root.join(".env"), b"SECRET=1\n").unwrap();

    let send_ok = node
        .call("peerpact_file_send", &json!({"rel_path": "src/main.rs"}))
        .await;
    assert!(
        mcp::is_ok(&send_ok),
        "file_send src/main.rs failed: {send_ok}"
    );

    for blocked in [
        ".git/config",
        ".git./config",
        ".peerpact./identity.key",
        ".env ",
    ] {
        let send_res = node
            .call("peerpact_file_send", &json!({"rel_path": blocked}))
            .await;
        assert_eq!(
            mcp::error_code(&send_res),
            Some(ErrorCode::ConsentRequired),
            "file_send {blocked}: {send_res}"
        );
    }

    let mut manifest_cfg = SyncConfig::default();
    manifest_cfg.sync.debounce_ms = 0;
    let manifest = build_manifest_with_config(&root, &manifest_cfg).unwrap();
    assert!(manifest
        .entries
        .iter()
        .any(|entry| entry.rel_path == "src/main.rs"));
    assert!(!manifest
        .entries
        .iter()
        .any(|entry| entry.rel_path.contains(".peerpact")));
}

#[tokio::test]
async fn p0_2_control_api_rejects_cors_simple_and_bad_origin_host() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;
    let app = control_router(ApiState::new(node));

    let post_routes = [
        ("/v1/tools/peerpact_status", "{}"),
        ("/mcp", r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
        ("/v1/events/arm", "{}"),
        ("/v1/events/ack", r#"{"seq":1}"#),
    ];

    // 1. CORS-simple Content-Type: text/plain and missing Content-Type -> 415 on all POST routes.
    for (uri, body) in post_routes {
        let resp_plain = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("host", "127.0.0.1:8787")
                    .header("content-type", "text/plain")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp_plain.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "text/plain on {uri}"
        );

        let resp_missing_ct = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("host", "127.0.0.1:8787")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp_missing_ct.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "missing Content-Type on {uri}"
        );
    }

    // 2. Bad Origin, bad Host, and missing Host -> 403.
    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tools/peerpact_status")
                .header("host", "127.0.0.1:8787")
                .header("origin", "https://evil")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/tools")
                .header("host", "evil.example:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    let missing_host = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/tools")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_host.status(), StatusCode::FORBIDDEN);

    // 3. Valid Host + Content-Type: application/json succeeds -> 200 on all 4 POST routes.
    for (uri, body) in post_routes {
        let resp_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("host", "127.0.0.1:8787")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::OK, "valid POST {uri}");
    }
}

#[tokio::test]
async fn p0_3_kill_switch_blocks_inbound_frame_and_tcp_accept() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    let peer_port = probe.local_addr().unwrap().port();
    drop(probe);

    let ws_temp = tempfile::tempdir().expect("ws tempdir");
    let ws = ws_temp.path().to_path_buf();
    let (receiver, recv_id, _recv_dir) = make_node_with_ws_and_id(
        Some(ws.clone()),
        Ports {
            mcp: 0,
            peer: peer_port,
            metrics: 0,
        },
    )
    .await;

    let sender_id = Identity::generate();
    let (mut sess_sender, sess_recv) = establish_session_pair(&sender_id, &recv_id);
    let snap_sender = sess_sender.snapshot();

    receiver
        .install_persisted_session(&sender_id.public(), "p1", "collaborator", sess_recv)
        .await;

    let peer_task = serve_peer(Arc::clone(&receiver))
        .await
        .expect("start serve_peer");

    // Engage kill switch.
    receiver.kill_switch.engage();

    let blocked_payload = b"must not hit disk";
    let blocked_hash = blake3::hash(blocked_payload).to_hex().to_string();
    let blocked_frame = PeerFrame::Blob {
        project_id: "p1".into(),
        hash: blocked_hash,
        rel_path: "src/killed_direct.txt".into(),
        size_bytes: blocked_payload.len() as u64,
        bytes_hex: hex::encode(blocked_payload),
    };
    let sealed_direct = seal_frame(
        &mut sess_sender,
        &sender_id,
        &recv_id.fingerprint(),
        "p1",
        1,
        1000,
        &blocked_frame,
    )
    .unwrap();

    // 1. Direct handle_inbound_frame returns Killed with zero fs::write.
    assert_eq!(
        receiver
            .handle_inbound_frame(&sealed_direct)
            .await
            .unwrap_err(),
        ErrorCode::Killed
    );
    assert!(!ws.join("src/killed_direct.txt").exists());

    // 2. Real TCP serve_peer rejects inbound frame with Killed and zero fs::write.
    let tcp_payload = b"tcp blocked payload";
    let tcp_hash = blake3::hash(tcp_payload).to_hex().to_string();
    let tcp_frame = PeerFrame::Blob {
        project_id: "p1".into(),
        hash: tcp_hash,
        rel_path: "src/killed_tcp.txt".into(),
        size_bytes: tcp_payload.len() as u64,
        bytes_hex: hex::encode(tcp_payload),
    };
    let sealed_tcp = seal_frame(
        &mut sess_sender,
        &sender_id,
        &recv_id.fingerprint(),
        "p1",
        2,
        1001,
        &tcp_frame,
    )
    .unwrap();
    let tcp_bytes = serde_json::to_vec(&sealed_tcp).unwrap();

    let sink = DirectTcpSink::new();
    sink.register_endpoint(&receiver.device_fp, &format!("127.0.0.1:{peer_port}"))
        .unwrap();
    let tcp_err = sink
        .submit("p1", &receiver.device_fp, &tcp_bytes)
        .await
        .expect_err("TCP submit must return Killed when kill switch engaged");
    assert_eq!(tcp_err, ErrorCode::Killed);
    assert!(!ws.join("src/killed_tcp.txt").exists());

    // 3. Disarming kill switch resumes TCP accept & allows file write.
    receiver.kill_switch.release();
    let mut sess_sender_resumed = Session::from_snapshot(&snap_sender);
    let resumed_payload = b"resumed after kill switch release";
    let resumed_hash = blake3::hash(resumed_payload).to_hex().to_string();
    let resumed_frame = PeerFrame::Blob {
        project_id: "p1".into(),
        hash: resumed_hash,
        rel_path: "src/resumed_tcp.txt".into(),
        size_bytes: resumed_payload.len() as u64,
        bytes_hex: hex::encode(resumed_payload),
    };
    let sealed_resumed = seal_frame(
        &mut sess_sender_resumed,
        &sender_id,
        &recv_id.fingerprint(),
        "p1",
        3,
        1002,
        &resumed_frame,
    )
    .unwrap();
    let resumed_bytes = serde_json::to_vec(&sealed_resumed).unwrap();
    sink.submit("p1", &receiver.device_fp, &resumed_bytes)
        .await
        .expect("TCP submit succeeds after kill switch disarmed");
    assert_eq!(
        std::fs::read(ws.join("src/resumed_tcp.txt")).unwrap(),
        resumed_payload
    );

    peer_task.abort();
}

#[tokio::test]
async fn p0_4_observer_denied_and_project_mismatch_rejected() {
    let (receiver, recv_id, _recv_dir) = make_node_with_ws_and_id(None, Ports::default()).await;

    // 1. PeerRole::Observer on proj-a: non-Hello frames -> ConsentRequired, Hello -> Ok.
    let obs_id = Identity::generate();
    let (mut sess_obs, sess_recv_obs) = establish_session_pair(&obs_id, &recv_id);
    receiver
        .install_persisted_session(&obs_id.public(), "proj-a", "observer", sess_recv_obs)
        .await;

    let obs_denied_frames = [
        PeerFrame::Board {
            project_id: "proj-a".into(),
            channel: "general".into(),
            msg_id: "obs-m1".into(),
            text: "observer post".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
        PeerFrame::Boost {
            project_id: "proj-a".into(),
            boost_id: "obs-b1".into(),
            text: "observer boost".into(),
            state: "open".into(),
            round_index: None,
            max_rounds: None,
            turn_budget: None,
            turns_used: None,
            conclusion: None,
        },
        PeerFrame::Task {
            project_id: "proj-a".into(),
            task_id: "obs-t1".into(),
            title: "propose".into(),
            state: "proposed".into(),
            contract_json: "{}".into(),
        },
        PeerFrame::Task {
            project_id: "proj-a".into(),
            task_id: "obs-t2".into(),
            title: String::new(),
            state: "submitted".into(),
            contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
        },
        PeerFrame::Task {
            project_id: "proj-a".into(),
            task_id: "obs-t3".into(),
            title: String::new(),
            state: "verified".into(),
            contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
        },
        PeerFrame::Goal {
            project_id: "proj-a".into(),
            goal_id: "obs-g1".into(),
            parent_goal_id: None,
            workflow_mode: "teamwork".into(),
            title: "observer goal".into(),
            description: String::new(),
            subtasks_json: "[]".into(),
            state: "open".into(),
            assigned_to: None,
        },
        PeerFrame::Blob {
            project_id: "proj-a".into(),
            hash: blake3::hash(b"obs").to_hex().to_string(),
            rel_path: "src/obs.rs".into(),
            size_bytes: 3,
            bytes_hex: hex::encode(b"obs"),
        },
        PeerFrame::GitSync {
            project_id: "proj-a".into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "0000".into(),
            base_commit: None,
            bundle_hash: blake3::hash(b"patch").to_hex().to_string(),
            patch_summary: "summary".into(),
            inline_patch: None,
        },
    ];

    for (idx, body) in obs_denied_frames.iter().enumerate() {
        let sealed = seal_frame(
            &mut sess_obs,
            &obs_id,
            &recv_id.fingerprint(),
            "proj-a",
            u64::try_from(idx + 1).unwrap(),
            1000,
            body,
        )
        .unwrap();
        let err = receiver.handle_inbound_frame(&sealed).await.unwrap_err();
        assert_eq!(err, ErrorCode::ConsentRequired, "observer frame {body:?}");
    }

    let obs_hello = make_hello_v1(&obs_id, "proj-a");
    let sealed_hello = seal_frame(
        &mut sess_obs,
        &obs_id,
        &recv_id.fingerprint(),
        "proj-a",
        20,
        1020,
        &obs_hello,
    )
    .unwrap();
    receiver
        .handle_inbound_frame(&sealed_hello)
        .await
        .expect("observer Hello must succeed");

    // 2. Collaborator bound to proj-a attempting cross-project hijacks -> NotPaired, no proj-b row.
    let col_a_id = Identity::generate();
    let (mut sess_a, sess_recv_a) = establish_session_pair(&col_a_id, &recv_id);
    receiver
        .install_persisted_session(&col_a_id.public(), "proj-a", "collaborator", sess_recv_a)
        .await;

    let hijack_header_body = seal_frame(
        &mut sess_a,
        &col_a_id,
        &recv_id.fingerprint(),
        "proj-a",
        1,
        2000,
        &PeerFrame::Board {
            project_id: "proj-b".into(),
            channel: "general".into(),
            msg_id: "hijack-1".into(),
            text: "hijack".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        receiver
            .handle_inbound_frame(&hijack_header_body)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );

    let hijack_both_b = seal_frame(
        &mut sess_a,
        &col_a_id,
        &recv_id.fingerprint(),
        "proj-b",
        2,
        2001,
        &PeerFrame::Board {
            project_id: "proj-b".into(),
            channel: "general".into(),
            msg_id: "hijack-2".into(),
            text: "hijack".into(),
            seq: Some(2),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        receiver
            .handle_inbound_frame(&hijack_both_b)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );

    let proj_b_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = 'proj-b'")
            .fetch_one(receiver.store.pool())
            .await
            .unwrap();
    assert_eq!(proj_b_count, 0, "proj-b must not be created");

    // Hello with mismatched project_id -> NotPaired.
    let bad_hello = make_hello_v1(&col_a_id, "proj-b");
    let sealed_bad_hello = seal_frame(
        &mut sess_a,
        &col_a_id,
        &recv_id.fingerprint(),
        "proj-b",
        3,
        2002,
        &bad_hello,
    )
    .unwrap();
    assert_eq!(
        receiver
            .handle_inbound_frame(&sealed_bad_hello)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );
    assert_eq!(
        sync::apply(&receiver, &col_a_id.fingerprint().to_hex(), &bad_hello)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );

    // 3. Duplicate task_id / boost_id collision across proj-a and proj-b -> NotPaired, original intact.
    let col_b_id = Identity::generate();
    let (mut sess_b, sess_recv_b) = establish_session_pair(&col_b_id, &recv_id);
    receiver
        .install_persisted_session(&col_b_id.public(), "proj-b", "collaborator", sess_recv_b)
        .await;

    let task_a = seal_frame(
        &mut sess_a,
        &col_a_id,
        &recv_id.fingerprint(),
        "proj-a",
        4,
        2003,
        &PeerFrame::Task {
            project_id: "proj-a".into(),
            task_id: "shared-task-id".into(),
            title: "Original Task A".into(),
            state: "proposed".into(),
            contract_json: "{}".into(),
        },
    )
    .unwrap();
    receiver.handle_inbound_frame(&task_a).await.unwrap();

    let boost_a = seal_frame(
        &mut sess_a,
        &col_a_id,
        &recv_id.fingerprint(),
        "proj-a",
        5,
        2004,
        &PeerFrame::Boost {
            project_id: "proj-a".into(),
            boost_id: "shared-boost-id".into(),
            text: "Original Boost A".into(),
            state: "open".into(),
            round_index: None,
            max_rounds: None,
            turn_budget: None,
            turns_used: None,
            conclusion: None,
        },
    )
    .unwrap();
    receiver.handle_inbound_frame(&boost_a).await.unwrap();

    let task_b_dup = seal_frame(
        &mut sess_b,
        &col_b_id,
        &recv_id.fingerprint(),
        "proj-b",
        1,
        2005,
        &PeerFrame::Task {
            project_id: "proj-b".into(),
            task_id: "shared-task-id".into(),
            title: "Hijack Task B".into(),
            state: "proposed".into(),
            contract_json: "{}".into(),
        },
    )
    .unwrap();
    assert_eq!(
        receiver
            .handle_inbound_frame(&task_b_dup)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );

    let boost_b_dup = seal_frame(
        &mut sess_b,
        &col_b_id,
        &recv_id.fingerprint(),
        "proj-b",
        2,
        2006,
        &PeerFrame::Boost {
            project_id: "proj-b".into(),
            boost_id: "shared-boost-id".into(),
            text: "Hijack Boost B".into(),
            state: "open".into(),
            round_index: None,
            max_rounds: None,
            turn_budget: None,
            turns_used: None,
            conclusion: None,
        },
    )
    .unwrap();
    assert_eq!(
        receiver
            .handle_inbound_frame(&boost_b_dup)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );

    let task_row =
        sqlx::query("SELECT project_id, title FROM tasks WHERE task_id = 'shared-task-id'")
            .fetch_one(receiver.store.pool())
            .await
            .unwrap();
    assert_eq!(task_row.get::<String, _>("project_id"), "proj-a");
    assert_eq!(task_row.get::<String, _>("title"), "Original Task A");

    let boost_row = sqlx::query(
        "SELECT project_id, question FROM boost_sessions WHERE boost_id = 'shared-boost-id'",
    )
    .fetch_one(receiver.store.pool())
    .await
    .unwrap();
    assert_eq!(boost_row.get::<String, _>("project_id"), "proj-a");
    assert_eq!(boost_row.get::<String, _>("question"), "Original Boost A");
}

#[tokio::test]
async fn p0_5_task_transitions_verifier_and_goal_spoof_guards() {
    let (node, _dir) = make_node_with_ws(None, Ports::default()).await;

    // 1. apply_task rejects new task in "verified" and proposed -> verified (VersionUnsupported).
    let err_new_verified = sync::apply(
        &node,
        "author-fp",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-skip-new".into(),
            title: "Skip".into(),
            state: "verified".into(),
            contract_json: "{}".into(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err_new_verified, ErrorCode::VersionUnsupported);

    sync::apply(
        &node,
        "author-fp",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-flow".into(),
            title: "Flow".into(),
            state: "proposed".into(),
            contract_json: r#"{"assigned_to":"worker-fp"}"#.into(),
        },
    )
    .await
    .unwrap();

    // Distinct-assigned INSERT populates verifier_fp.
    let v_after_apply: Option<String> =
        sqlx::query_scalar("SELECT verifier_fp FROM tasks WHERE task_id = 't-flow'")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
    assert_eq!(v_after_apply.as_deref(), Some("author-fp"));

    // proposed -> verified rejected on both apply_task and peerpact_task_verify.
    assert_eq!(
        sync::apply(
            &node,
            "author-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-flow".into(),
                title: String::new(),
                state: "verified".into(),
                contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
            },
        )
        .await
        .unwrap_err(),
        ErrorCode::VersionUnsupported
    );
    let local_skip = node
        .call("peerpact_task_verify", &json!({"task_id": "t-flow"}))
        .await;
    assert_eq!(
        mcp::error_code(&local_skip),
        Some(ErrorCode::VersionUnsupported)
    );

    // Advance t-flow to submitted by worker-fp.
    sync::apply(
        &node,
        "worker-fp",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-flow".into(),
            title: String::new(),
            state: "accepted".into(),
            contract_json: String::new(),
        },
    )
    .await
    .unwrap();
    sync::apply(
        &node,
        "worker-fp",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-flow".into(),
            title: String::new(),
            state: "submitted".into(),
            contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
        },
    )
    .await
    .unwrap();

    // Self-verification by worker-fp rejected with ConsentRequired.
    assert_eq!(
        sync::apply(
            &node,
            "worker-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-flow".into(),
                title: String::new(),
                state: "verified".into(),
                contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
            },
        )
        .await
        .unwrap_err(),
        ErrorCode::ConsentRequired
    );

    // Local self-verification rejected with ConsentRequired.
    let p_self = node
        .call(
            "peerpact_task_propose",
            &json!({"project_id": "p1", "title": "self-task"}),
        )
        .await;
    let t_self = p_self["data"]["task_id"].as_str().unwrap().to_owned();
    assert!(mcp::is_ok(
        &node
            .call("peerpact_task_accept", &json!({"task_id": t_self}))
            .await
    ));
    assert!(mcp::is_ok(
        &node
            .call(
                "peerpact_task_submit",
                &json!({"task_id": t_self, "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}})
            )
            .await
    ));
    let self_verify = node
        .call("peerpact_task_verify", &json!({"task_id": t_self}))
        .await;
    assert_eq!(
        mcp::error_code(&self_verify),
        Some(ErrorCode::ConsentRequired)
    );

    // Unassigned verification rejected with ConsentRequired on both apply_task and peerpact_task_verify.
    sync::apply(
        &node,
        "",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-unassigned".into(),
            title: "Unassigned".into(),
            state: "proposed".into(),
            contract_json: "{}".into(),
        },
    )
    .await
    .unwrap();
    sync::apply(
        &node,
        "",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-unassigned".into(),
            title: String::new(),
            state: "accepted".into(),
            contract_json: String::new(),
        },
    )
    .await
    .unwrap();
    sync::apply(
        &node,
        "",
        &PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "t-unassigned".into(),
            title: String::new(),
            state: "submitted".into(),
            contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        sync::apply(
            &node,
            "verifier-a",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-unassigned".into(),
                title: String::new(),
                state: "verified".into(),
                contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
            },
        )
        .await
        .unwrap_err(),
        ErrorCode::ConsentRequired
    );
    let local_unassigned = node
        .call("peerpact_task_verify", &json!({"task_id": "t-unassigned"}))
        .await;
    assert_eq!(
        mcp::error_code(&local_unassigned),
        Some(ErrorCode::ConsentRequired)
    );

    // Distinct-assigned peerpact_task_propose and workflow_run populate verifier_fp.
    let p_assigned = node
        .call(
            "peerpact_task_propose",
            &json!({"project_id": "p1", "title": "assigned", "assigned_to": "peer-b"}),
        )
        .await;
    let t_assigned = p_assigned["data"]["task_id"].as_str().unwrap().to_owned();
    let v_propose: Option<String> =
        sqlx::query_scalar("SELECT verifier_fp FROM tasks WHERE task_id = ?")
            .bind(&t_assigned)
            .fetch_one(node.store.pool())
            .await
            .unwrap();
    assert_eq!(v_propose.as_deref(), Some(node.device_fp.as_str()));

    let wf = workflow_run(
        &node,
        WorkflowRunParams {
            mode: "teamwork".into(),
            goal: "Distinct workflow".into(),
            project_id: "p1".into(),
            peers: vec!["peer-b".into()],
            owned_paths: vec!["src/lib.rs".into()],
            subtasks: Vec::new(),
            channel: None,
            max_rounds: None,
            turn_budget: None,
        },
    )
    .await
    .unwrap();
    let wf_task_id = wf.subtasks[0].task_id.clone().unwrap();
    let v_wf: Option<String> =
        sqlx::query_scalar("SELECT verifier_fp FROM tasks WHERE task_id = ?")
            .bind(&wf_task_id)
            .fetch_one(node.store.pool())
            .await
            .unwrap();
    assert_eq!(v_wf.as_deref(), Some(node.device_fp.as_str()));

    // Spoofed completed Goal frame rejected until subtasks are locally verified (or boost concluded).
    let subtasks_claiming_verified = json!([{
        "task_id": "t-flow",
        "title": "Flow",
        "description": "Flow",
        "owned_paths": [],
        "acceptance": [],
        "assigned_to": "worker-fp",
        "state": "verified",
        "evidence": null
    }])
    .to_string();

    let spoofed_teamwork = PeerFrame::Goal {
        project_id: "p1".into(),
        goal_id: "g-spoof".into(),
        parent_goal_id: None,
        workflow_mode: "teamwork".into(),
        title: "Spoof".into(),
        description: String::new(),
        subtasks_json: subtasks_claiming_verified.clone(),
        state: "completed".into(),
        assigned_to: None,
    };
    assert_eq!(
        handle_goal_frame(&node, "author-fp", &spoofed_teamwork)
            .await
            .unwrap_err(),
        ErrorCode::VersionUnsupported
    );

    // Non-completed Goal frame must not trust sender-claimed "verified" in subtasks_json.
    let open_spoof = PeerFrame::Goal {
        project_id: "p1".into(),
        goal_id: "g-open".into(),
        parent_goal_id: None,
        workflow_mode: "teamwork".into(),
        title: "Open".into(),
        description: String::new(),
        subtasks_json: subtasks_claiming_verified.clone(),
        state: "active".into(),
        assigned_to: None,
    };
    let rec_open = handle_goal_frame(&node, "author-fp", &open_spoof)
        .await
        .unwrap();
    assert_eq!(rec_open.subtasks[0].state, "submitted");

    // Spoofed completed boost Goal without concluded boost_sessions row -> VersionUnsupported.
    let spoofed_boost = PeerFrame::Goal {
        project_id: "p1".into(),
        goal_id: "g-boost-spoof".into(),
        parent_goal_id: None,
        workflow_mode: "boost".into(),
        title: "Boost Spoof".into(),
        description: String::new(),
        subtasks_json: "[]".into(),
        state: "completed".into(),
        assigned_to: None,
    };
    assert_eq!(
        handle_goal_frame(&node, "author-fp", &spoofed_boost)
            .await
            .unwrap_err(),
        ErrorCode::VersionUnsupported
    );

    // Verify t-flow locally (distinct verifier: node.device_fp != worker-fp), then completed succeeds.
    assert!(mcp::is_ok(
        &node
            .call("peerpact_task_verify", &json!({"task_id": "t-flow"}))
            .await
    ));
    let legit_teamwork = handle_goal_frame(&node, "author-fp", &spoofed_teamwork)
        .await
        .unwrap();
    assert_eq!(legit_teamwork.state, "completed");

    // Conclude a boost session, then completed boost Goal succeeds.
    sync::apply(
        &node,
        "author-fp",
        &PeerFrame::Boost {
            project_id: "p1".into(),
            boost_id: "b-ok".into(),
            text: "Done".into(),
            state: "concluded".into(),
            round_index: None,
            max_rounds: None,
            turn_budget: None,
            turns_used: None,
            conclusion: None,
        },
    )
    .await
    .unwrap();
    let legit_boost = handle_goal_frame(&node, "author-fp", &spoofed_boost)
        .await
        .unwrap();
    assert_eq!(legit_boost.state, "completed");
}

#[tokio::test]
async fn p0_7_per_peer_rate_limit_and_dropped_events_counter() {
    let (receiver, recv_id, recv_dir) = make_node_with_ws_and_id(None, Ports::default()).await;

    let peer_a = Identity::generate();
    let peer_b = Identity::generate();
    let (mut sess_a, sess_ra) = establish_session_pair(&peer_a, &recv_id);
    let (mut sess_b, sess_rb) = establish_session_pair(&peer_b, &recv_id);

    receiver
        .install_persisted_session(&peer_a.public(), "p1", "collaborator", sess_ra)
        .await;
    receiver
        .install_persisted_session(&peer_b.public(), "p1", "collaborator", sess_rb)
        .await;

    // 1. 30 inbound Board posts from peer A succeed; 31st returns RateLimited; peer B succeeds.
    let bucket_start = peerpact_store::now_ms().div_euclid(60_000);
    for i in 0..MSG_PER_MIN_PER_PEER {
        let frame = seal_frame(
            &mut sess_a,
            &peer_a,
            &recv_id.fingerprint(),
            "p1",
            u64::from(i) + 1,
            1000 + i64::from(i),
            &PeerFrame::Board {
                project_id: "p1".into(),
                channel: "general".into(),
                msg_id: format!("a-{i}"),
                text: format!("msg {i}"),
                seq: Some(i64::from(i) + 1),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            },
        )
        .unwrap();
        receiver.handle_inbound_frame(&frame).await.unwrap();
    }

    let frame_31 = seal_frame(
        &mut sess_a,
        &peer_a,
        &recv_id.fingerprint(),
        "p1",
        31,
        2000,
        &PeerFrame::Board {
            project_id: "p1".into(),
            channel: "general".into(),
            msg_id: "a-31".into(),
            text: "rate limited".into(),
            seq: Some(31),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .unwrap();
    match receiver.handle_inbound_frame(&frame_31).await {
        Err(err) => assert_eq!(err, ErrorCode::RateLimited),
        Ok(_) => {
            let bucket_after = peerpact_store::now_ms().div_euclid(60_000);
            assert_ne!(
                bucket_after, bucket_start,
                "frame_31 succeeded within the same minute bucket"
            );
            let retry_peer = Identity::generate();
            let (mut sess_retry, sess_r_retry) = establish_session_pair(&retry_peer, &recv_id);
            receiver
                .install_persisted_session(&retry_peer.public(), "p1", "collaborator", sess_r_retry)
                .await;
            for i in 0..MSG_PER_MIN_PER_PEER {
                let frame = seal_frame(
                    &mut sess_retry,
                    &retry_peer,
                    &recv_id.fingerprint(),
                    "p1",
                    u64::from(i) + 1,
                    1000 + i64::from(i),
                    &PeerFrame::Board {
                        project_id: "p1".into(),
                        channel: "general".into(),
                        msg_id: format!("a-retry-{i}"),
                        text: format!("retry msg {i}"),
                        seq: Some(i64::from(i) + 1),
                        mentions: Vec::new(),
                        tags: Vec::new(),
                        markers: Vec::new(),
                        ref_seq: None,
                        ref_msg_id: None,
                        thread_id: None,
                        wake_target: None,
                        attachments: Vec::new(),
                    },
                )
                .unwrap();
                receiver.handle_inbound_frame(&frame).await.unwrap();
            }
            let retry_31 = seal_frame(
                &mut sess_retry,
                &retry_peer,
                &recv_id.fingerprint(),
                "p1",
                31,
                2000,
                &PeerFrame::Board {
                    project_id: "p1".into(),
                    channel: "general".into(),
                    msg_id: "a-retry-31".into(),
                    text: "rate limited".into(),
                    seq: Some(31),
                    mentions: Vec::new(),
                    tags: Vec::new(),
                    markers: Vec::new(),
                    ref_seq: None,
                    ref_msg_id: None,
                    thread_id: None,
                    wake_target: None,
                    attachments: Vec::new(),
                },
            )
            .unwrap();
            assert_eq!(
                receiver.handle_inbound_frame(&retry_31).await.unwrap_err(),
                ErrorCode::RateLimited
            );
        }
    }

    let frame_b = seal_frame(
        &mut sess_b,
        &peer_b,
        &recv_id.fingerprint(),
        "p1",
        1,
        2001,
        &PeerFrame::Board {
            project_id: "p1".into(),
            channel: "general".into(),
            msg_id: "b-1".into(),
            text: "peer b unaffected".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .unwrap();
    receiver.handle_inbound_frame(&frame_b).await.unwrap();

    // 2. Pushing >512 events increments dropped_events across all surfaces.
    let already_queued = receiver.events.len();
    let to_push = (EVENT_QUEUE_CAPACITY - already_queued) + 5;
    for idx in 0..to_push {
        let seq = receiver.events.allocate_seq();
        receiver.events.push(Event {
            seq,
            project_id: "p1".into(),
            channel_id: "p1:general".into(),
            kind: "board.post".into(),
            author_fp: "peer-a".into(),
            author_name: "peer-a".into(),
            body: format!("ev {idx}"),
            received_at: 3000,
            mentions: Vec::new(),
            tags: Vec::new(),
            ref_seq: None,
            thread_id: None,
            channel_subscribed: None,
        });
    }

    let status = receiver.call("peerpact_status", &json!({})).await;
    assert_eq!(status["data"]["dropped_events"], 5);

    let diag = receiver.call("peerpact_diagnostics", &json!({})).await;
    assert_eq!(diag["data"]["dropped_events"], 5);

    let app = control_router(ApiState::new(Arc::clone(&receiver)));
    let pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/events/pending?since=0")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pending_resp.status(), StatusCode::OK);
    let pending_json: Value =
        serde_json::from_slice(&pending_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(pending_json["dropped_events"], 5);

    let next_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/events/next?since=0&timeout=0")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(next_resp.status(), StatusCode::OK);
    let next_json: Value =
        serde_json::from_slice(&next_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(next_json["dropped_events"], 5);

    // 5th surface: CLI `peerpact-node status --json` exposes `data.dropped_events`.
    let bin = env!("CARGO_BIN_EXE_peerpact-node");
    let out = Command::new(bin)
        .arg("--data-dir")
        .arg(recv_dir.path())
        .arg("status")
        .arg("--json")
        .output()
        .expect("run status --json");
    assert!(out.status.success());
    let cli_json: Value = serde_json::from_slice(&out.stdout).expect("valid status JSON");
    assert_eq!(cli_json["ok"], true);
    assert!(cli_json["data"]["dropped_events"].is_u64());
}

#[tokio::test]
async fn p0_8_apply_blob_write_failure_audits_denied() {
    let ws_temp = tempfile::tempdir().expect("ws tempdir");
    let ws = ws_temp.path().to_path_buf();
    std::fs::create_dir_all(ws.join("blocked_dir")).unwrap();

    let (node, _dir) = make_node_with_ws(Some(ws.clone()), Ports::default()).await;

    let bytes = b"cannot overwrite directory";
    let hash = blake3::hash(bytes).to_hex().to_string();
    let err = sync::apply(
        &node,
        "peer-a",
        &PeerFrame::Blob {
            project_id: "p1".into(),
            hash: hash.clone(),
            rel_path: "blocked_dir".into(),
            size_bytes: bytes.len() as u64,
            bytes_hex: hex::encode(bytes),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err, ErrorCode::HashMismatch);

    let row = sqlx::query(
        "SELECT result FROM audit_log
         WHERE action = 'blob.receive' AND target = ?
         ORDER BY entry_id DESC LIMIT 1",
    )
    .bind(&hash)
    .fetch_one(node.store.pool())
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("result"), "denied");

    // Offer-only bytes_hex: "" succeeds without fs::write and records ok audit.
    let offer_bytes = b"offer-only-payload";
    let offer_hash = blake3::hash(offer_bytes).to_hex().to_string();
    let offer_outcome = sync::apply(
        &node,
        "peer-a",
        &PeerFrame::Blob {
            project_id: "p1".into(),
            hash: offer_hash.clone(),
            rel_path: "docs/offer.txt".into(),
            size_bytes: offer_bytes.len() as u64,
            bytes_hex: String::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(offer_outcome.written, 1);
    assert!(offer_outcome.event.is_none());
    assert!(!ws.join("docs/offer.txt").exists());

    let offer_row = sqlx::query(
        "SELECT result FROM audit_log
         WHERE action = 'blob.receive' AND target = ?
         ORDER BY entry_id DESC LIMIT 1",
    )
    .bind(&offer_hash)
    .fetch_one(node.store.pool())
    .await
    .unwrap();
    assert_eq!(offer_row.get::<String, _>("result"), "ok");
}

#[tokio::test]
async fn p0_9_cli_and_serve_share_data_dir_and_busy_not_hash_mismatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_peerpact-node");

    // 1. CLI --data-dir and PEERPACT_DATA_DIR share identical replica.db and identity.key.
    let init_out = Command::new(bin)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("init")
        .arg("--name")
        .arg("shared-node")
        .arg("--json")
        .output()
        .expect("run init");
    assert!(init_out.status.success(), "init failed");
    let init_json: Value = serde_json::from_slice(&init_out.stdout).expect("init JSON");
    let fp = init_json["device_fp"].as_str().expect("device_fp");

    let status_out = Command::new(bin)
        .env("PEERPACT_DATA_DIR", dir.path())
        .arg("status")
        .arg("--json")
        .output()
        .expect("run status with PEERPACT_DATA_DIR");
    assert!(status_out.status.success(), "status failed");
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status JSON");
    assert_eq!(status_json["data"]["device_fp"].as_str(), Some(fp));

    // Verify Store::open on the exact replica.db sees the CLI-written state and schema_version == "1".
    let db_path = dir.path().join("replica.db");
    let store = Store::open(&db_path).await.expect("open shared replica.db");
    assert_eq!(
        store.get_local("alias").await.unwrap().as_deref(),
        Some("shared-node")
    );
    assert_eq!(
        store.get_local("schema_version").await.unwrap().as_deref(),
        Some("1")
    );

    // 2. Concurrent Store::open + read succeeds under a write lock without returning HashMismatch.
    let mut lock_conn = store.pool().acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await
        .unwrap();

    let db_path_clone = db_path.clone();
    let concurrent_read = tokio::spawn(async move {
        let cli_store = Store::open(&db_path_clone).await?;
        cli_store.get_local("alias").await
    });

    // 3. Real SQLITE_BUSY contention maps to StoreError::Busy -> RateLimited (never HashMismatch).
    let opts = SqliteConnectOptions::new()
        .filename(&db_path)
        .busy_timeout(Duration::from_millis(50));
    let mut contended = SqliteConnection::connect_with(&opts).await.unwrap();
    let raw_busy = sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut contended)
        .await
        .expect_err("expected SQLITE_BUSY");
    let busy_err = StoreError::from(raw_busy);
    assert!(matches!(busy_err, StoreError::Busy(_)));
    assert!(busy_err.is_busy());
    assert_eq!(busy_err.code(), None, "Busy must not map to HashMismatch");
    assert_eq!(
        ErrorCode::from(peerpact_node::WorkflowError::from(StoreError::Busy(
            "locked".into()
        ))),
        ErrorCode::RateLimited
    );

    sqlx::query("ROLLBACK")
        .execute(&mut *lock_conn)
        .await
        .unwrap();
    drop(contended);
    drop(lock_conn);

    assert_eq!(
        concurrent_read.await.unwrap().unwrap().as_deref(),
        Some("shared-node")
    );
}

#[test]
fn p0_10_cli_json_flag_emits_valid_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_peerpact-node");

    // 1. status --json emits clean valid JSON with zero non-JSON banner lines.
    let out = Command::new(bin)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("status")
        .arg("--json")
        .output()
        .expect("run status --json");
    assert!(
        out.status.success(),
        "status --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8(out.stdout).expect("utf8 stdout");
    let parsed: Value = serde_json::from_str(&stdout_str)
        .unwrap_or_else(|e| panic!("non-JSON in status --json stdout: {e}\n{stdout_str}"));
    assert_eq!(parsed["ok"], true);
    assert!(parsed["data"]["dropped_events"].is_u64());

    // 2. mcp-stdio --json preserves single-line NDJSON (not multi-line pretty JSON).
    let mut child = Command::new(bin)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("mcp-stdio")
        .arg("--json")
        .env("PEERPACT_LOG_LEVEL", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-stdio --json");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    let stdout = child.stdout.take().expect("stdout");
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.expect("stdout line"))
        .collect();
    let status = child.wait().expect("wait mcp-stdio");
    assert!(status.success());
    assert_eq!(
        lines.len(),
        1,
        "mcp-stdio --json must emit single-line NDJSON, got: {lines:?}"
    );
    let rpc: Value = serde_json::from_str(&lines[0]).expect("valid single-line JSON-RPC");
    assert_eq!(rpc["id"], 1);
    assert_eq!(rpc["result"]["serverInfo"]["name"], "peerpact");
}

#[tokio::test]
async fn p0_10_pairing_five_wrong_attempts_burn_and_audit() {
    let (host, _host_dir) = make_node_with_ws(None, Ports::default()).await;
    let (joiner, _joiner_dir) = make_node_with_ws(None, Ports::default()).await;

    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": "proj-pair", "role": "collaborator"}),
        )
        .await;
    assert!(mcp::is_ok(&created), "pair_create failed: {created}");
    let real_code = created["data"]["code"].as_str().unwrap().to_owned();

    // Drive 5 failed pairing attempts against host_pair_answer.
    let bad_req = PairingRequest {
        project_id: "proj-pair".into(),
        spake2_share: "deadbeef".into(),
        identity: joiner.public_identity(),
        github_username: None,
        repo: None,
        display_name: None,
    };
    for attempt in 0..u32::from(PAIR_MAX_ATTEMPTS) {
        let err = host
            .host_pair_answer(&bad_req)
            .await
            .expect_err("bad pairing request must fail");
        assert!(
            matches!(err, ErrorCode::HashMismatch | ErrorCode::NotPaired),
            "attempt {} unexpected error: {err:?}",
            attempt + 1
        );
    }

    // §11.2 §2: exactly 5 `denied` audit_log rows recorded for the 5 failed attempts.
    let denied_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE result = 'denied'")
            .fetch_one(host.store.pool())
            .await
            .unwrap();
    assert_eq!(
        denied_count, 5,
        "5 failed pairing attempts must record 5 denied audit_log entries"
    );

    // 6th attempt even with the REAL pairing code must be rejected (code burned).
    let join_r1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": real_code, "project_id": "proj-pair"}),
        )
        .await;
    assert!(mcp::is_ok(&join_r1));
    let real_req: PairingRequest =
        serde_json::from_value(join_r1["data"]["request"].clone()).unwrap();
    assert_eq!(
        host.host_pair_answer(&real_req).await.unwrap_err(),
        ErrorCode::NotPaired,
        "code must be burned after 5 failed attempts"
    );

    let denied_count_after_6th: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE result = 'denied'")
            .fetch_one(host.store.pool())
            .await
            .unwrap();
    assert_eq!(
        denied_count_after_6th, 6,
        "6th rejected attempt on burned code must record a 6th denied audit_log entry"
    );
}

#[tokio::test]
async fn p0_10_offline_50_messages_flush_without_duplicates() {
    let relay = Relay::new();
    let (node_a, _dir_a) = make_node_with_ws(None, Ports::default()).await;
    let (node_b, _dir_b) = make_node_with_ws(None, Ports::default()).await;
    let project_id = "proj-offline-50";
    relay.register_in(project_id, &node_a.device_fp).unwrap();
    relay.register_in(project_id, &node_b.device_fp).unwrap();

    // Pair node_a and node_b without installing a sink on node_a yet (simulating node_b offline).
    let created = node_a
        .call(
            "peerpact_pair_create",
            &json!({"project_id": project_id, "role": "collaborator"}),
        )
        .await;
    assert!(mcp::is_ok(&created));
    let code = created["data"]["code"].as_str().unwrap().to_owned();

    let join_r1 = node_b
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id}),
        )
        .await;
    let req: PairingRequest = serde_json::from_value(join_r1["data"]["request"].clone()).unwrap();
    let resp = node_a.host_pair_answer(&req).await.unwrap();
    let join_r2 = node_b
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code,
                "project_id": project_id,
                "response": serde_json::to_string(&resp).unwrap(),
            }),
        )
        .await;
    let proof: PairingProof = serde_json::from_value(join_r2["data"]["proof"].clone()).unwrap();
    node_a.host_pair_complete(&proof).await.unwrap();

    // Queue 50 board posts on node_a while node_b is offline (no sink installed).
    // Split 25 + 25 across two simulated rate-limit windows (30/min/peer limit).
    let mut sent_texts = Vec::with_capacity(50);
    for i in 0..50 {
        if i == 25 {
            node_a.rate_limiter.reset();
        }
        let text = format!("offline-msg-{i:02}");
        let res = node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": project_id, "channel": "general", "text": text}),
            )
            .await;
        assert!(mcp::is_ok(&res), "post {i} failed: {res}");
        sent_texts.push(text);
    }

    assert_eq!(node_a.store.pending_count().await.unwrap(), 50);

    // Node B reconnects: install sink on node_a and flush outbox.
    let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(
        relay.clone(),
        node_a.device_fp.clone(),
    ));
    node_a.set_sink(sink);
    let flushed = node_a.flush_outbox().await;
    assert_eq!(flushed, 50);
    assert_eq!(node_a.store.pending_count().await.unwrap(), 0);

    // Drain and deliver all 50 frames to node_b (25 + 25 across simulated minute window).
    let frames = relay.drain_in(project_id, &node_b.device_fp).unwrap();
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay
            .ack_in(project_id, &node_b.device_fp, max_seq)
            .unwrap();
    }
    assert_eq!(frames.len(), 50);
    for (idx, forwarded) in frames.iter().enumerate() {
        if idx == 25 {
            node_b.rate_limiter.reset();
        }
        let sealed: SealedFrame = serde_json::from_slice(&forwarded.ciphertext).unwrap();
        node_b
            .handle_inbound_frame(&sealed)
            .await
            .unwrap_or_else(|e| panic!("frame {idx} failed: {e:?}"));
    }

    // Verify all 50 arrived, zero duplicates, and contiguous monotonic local-replica seq.
    // Note: `seq` is assigned by the local replica's `Store::next_seq` upon arrival.
    let channel_id = format!("{project_id}:general");
    let msgs = node_b
        .store
        .messages_since(project_id, &channel_id, 0, 100)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 50, "all 50 offline messages must arrive");

    let unique_ids: HashSet<&str> = msgs.iter().map(|m| m.msg_id.as_str()).collect();
    assert_eq!(unique_ids.len(), 50, "must have zero duplicate msg_ids");

    let seqs: Vec<Option<i64>> = msgs.iter().map(|m| m.seq).collect();
    let expected_seqs: Vec<Option<i64>> = (1..=50).map(Some).collect();
    assert_eq!(seqs, expected_seqs, "local-replica seq must be 1..=50");

    for (msg, expected_text) in msgs.iter().zip(sent_texts.iter()) {
        assert!(msg.body_json.contains(expected_text));
    }

    // Re-applying an existing msg_id is deduplicated without creating a 51st row.
    sync::apply(
        &node_b,
        &node_a.device_fp,
        &PeerFrame::Board {
            project_id: project_id.into(),
            channel: "general".into(),
            msg_id: msgs[0].msg_id.clone(),
            text: "duplicate delivery".into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        },
    )
    .await
    .unwrap();
    let msgs_after_dup = node_b
        .store
        .messages_since(project_id, &channel_id, 0, 100)
        .await
        .unwrap();
    assert_eq!(msgs_after_dup.len(), 50);
}
