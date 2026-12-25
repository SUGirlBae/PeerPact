//! End-to-end and contract verification for M1: Member Tags & Swarm Graph Observability.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::manual_auth::{
    export_peer_auth, import_peer_auth, AuthExportOptions, AuthFormat, AuthImportOptions,
};
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::{
    mcp, FrameSink, InProcessRelaySink, Node, PairingRequest, PeerFrame, Ports, SealedFrame,
};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::{json, Value};
use tower::ServiceExt;

fn drain_and_ack(relay: &Relay, project_id: &str, peer: &str) -> Vec<peerpact_relay::Forwarded> {
    let frames = relay
        .drain_in(project_id, peer)
        .expect("drain relay mailbox");
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay
            .ack_in(project_id, peer, max_seq)
            .expect("ack relay mailbox");
    }
    frames
}

async fn make_node(
    relay: Option<&Relay>,
    project_id: &str,
    alias: Option<&str>,
) -> (Arc<Node>, Identity, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let id_clone = Identity::from_secret_bytes(
        &identity.signing_secret_bytes(),
        &identity.static_secret_bytes(),
    )
    .expect("clone identity");
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            identity,
            None,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    if let Some(name) = alias {
        node.store.set_local("alias", name).await.expect("alias");
    }
    if let Some(r) = relay {
        let fp = node.device_fp.clone();
        r.register_in(project_id, &fp)
            .expect("register relay mailbox");
        let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(r.clone(), fp));
        node.set_sink(sink);
    }
    (node, id_clone, dir)
}

async fn pair_nodes_spake2(host: &Node, joiner: &Node, relay: &Relay, project_id: &str) {
    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": project_id, "role": "collaborator"}),
        )
        .await;
    assert!(mcp::is_ok(&created), "pair_create failed: {created}");
    let code = created["data"]["code"].as_str().unwrap().to_owned();

    let join_r1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id}),
        )
        .await;
    assert!(mcp::is_ok(&join_r1), "pair_join r1 failed: {join_r1}");
    let req: PairingRequest = serde_json::from_value(join_r1["data"]["request"].clone()).unwrap();

    let resp = host.host_pair_answer(&req).await.expect("host_pair_answer");
    let join_r2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code,
                "project_id": project_id,
                "response": serde_json::to_string(&resp).unwrap(),
            }),
        )
        .await;
    assert!(mcp::is_ok(&join_r2), "pair_join r2 failed: {join_r2}");

    let host_frames = drain_and_ack(relay, project_id, &host.device_fp);
    assert!(!host_frames.is_empty(), "expected pairing proof for host");
    for f in &host_frames {
        if let Ok(sealed) = serde_json::from_slice::<SealedFrame>(&f.ciphertext) {
            host.handle_inbound_frame(&sealed)
                .await
                .expect("host applies deferred joiner frame");
        } else {
            host.observe_relay_bytes(&f.ciphertext)
                .await
                .expect("host observe pairing proof");
        }
    }
    // Deliver any MemberTags queued for joiner during host_pair_complete.
    let joiner_frames = drain_and_ack(relay, project_id, &joiner.device_fp);
    for f in &joiner_frames {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        joiner
            .handle_inbound_frame(&sealed)
            .await
            .expect("joiner applies deferred host frame");
    }

    assert!(mcp::is_ok(
        &host
            .call(
                "peerpact_pair_approve",
                &json!({"fingerprint": joiner.device_fp, "role": "collaborator", "project_id": project_id}),
            )
            .await
    ));
    assert!(mcp::is_ok(
        &joiner
            .call(
                "peerpact_pair_approve",
                &json!({"fingerprint": host.device_fp, "role": "collaborator", "project_id": project_id}),
            )
            .await
    ));
}

async fn db_snapshot(node: &Node) -> (Vec<(String, String)>, i64, i64) {
    let kv: Vec<(String, String)> = sqlx::query_as("SELECT k, v FROM local_device ORDER BY k")
        .fetch_all(node.store.pool())
        .await
        .unwrap();
    let outbox_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let audit_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    (kv, outbox_cnt, audit_cnt)
}

async fn http_json(
    app: axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:8787");
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header("content-type", ct);
    }
    let resp = app
        .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn auth_guards_and_zero_mutation_on_graph_and_members_tags() {
    let (node, _id, _dir) = make_node(None, "p-auth", Some("Alice")).await;
    let token = "test-control-token-xyz";
    let state = ApiState::with_control_token(Arc::clone(&node), Some(token.to_owned()));
    let app = control_router(state);

    let before = db_snapshot(&node).await;

    // 1. Missing Authorization (401 beats 415 on POST without Content-Type).
    let (st, val) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        None,
        r#"{"tags":["rust"]}"#,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(val["ok"], false);
    assert_eq!(db_snapshot(&node).await, before);

    let (st, _) = http_json(app.clone(), "GET", "/v1/graph", None, None, "").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(db_snapshot(&node).await, before);

    // 2. Wrong Bearer token -> 401.
    let (st, val) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        Some("wrong"),
        Some("application/json"),
        r#"{"tags":["rust"]}"#,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"], "invalid_control_token");
    assert_eq!(db_snapshot(&node).await, before);

    let (st, _) = http_json(app.clone(), "GET", "/v1/graph", Some("wrong"), None, "").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(db_snapshot(&node).await, before);

    // 3. Unsupported Content-Type -> 415.
    let (st, _) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        Some(token),
        Some("text/plain"),
        r#"{"tags":["rust"]}"#,
    )
    .await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(db_snapshot(&node).await, before);

    // 4. Forbidden Host / Origin -> 403.
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/graph")
                .header("host", "evil.example:8787")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    let bad_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/graph")
                .header("host", "127.0.0.1:8787")
                .header("origin", "https://evil.example")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // 5. Malformed JSON -> 400 BAD_REQUEST with zero DB mutation.
    let (st, val) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        Some(token),
        Some("application/json"),
        "{not-json",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(mcp::error_code(&val), Some(ErrorCode::ConsentRequired));
    assert_eq!(db_snapshot(&node).await, before);
}

#[tokio::test]
async fn kill_switch_validation_and_revocation_persistence_enforced() {
    let relay = Relay::new();
    let (host, _id_a, _dir_a) = make_node(Some(&relay), "p-sec", Some("Alice")).await;
    let (joiner, _id_b, _dir_b) = make_node(Some(&relay), "p-sec", Some("Bob")).await;
    pair_nodes_spake2(&host, &joiner, &relay, "p-sec").await;

    let app = control_router(ApiState::new(Arc::clone(&host)));

    // 1. Kill switch engaged: self sync=true (default) fails closed with zero DB writes.
    host.kill_switch.engage();
    let snap_killed = db_snapshot(&host).await;

    let (st, val) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        r#"{"project_id":"p-sec","tags":["rust"]}"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp::error_code(&val), Some(ErrorCode::Killed));
    assert_eq!(db_snapshot(&host).await, snap_killed);

    let list_mut_killed = host
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "p-sec", "set_tags": ["rust"]}),
        )
        .await;
    assert_eq!(mcp::error_code(&list_mut_killed), Some(ErrorCode::Killed));
    assert_eq!(db_snapshot(&host).await, snap_killed);

    // Read-only status and peer_list remain operational while killed.
    assert!(mcp::is_ok(&host.call("peerpact_status", &json!({})).await));
    assert!(mcp::is_ok(
        &host
            .call("peerpact_peer_list", &json!({"project_id": "p-sec"}))
            .await
    ));

    // Local-only sync=false works when killed without writing to outbox.
    let (st, val) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        r#"{"project_id":"p-sec","tags":["offline-tag"],"sync":false}"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mcp::is_ok(&val));
    assert_eq!(val["data"]["synced_peers"], 0);
    assert_eq!(
        host.store.pending_count().await.unwrap(),
        0,
        "sync:false must never enqueue outbox frames"
    );

    // 2. Release kill switch; invalid tags fail before DB write.
    host.kill_switch.release();
    let snap_before_invalid = db_snapshot(&host).await;
    for bad in ["bad.tag", ":lead", "-dash", "", &"x".repeat(33)] {
        let (st, val) = http_json(
            app.clone(),
            "POST",
            "/v1/members/tags",
            None,
            Some("application/json"),
            &json!({"project_id": "p-sec", "tags": [bad]}).to_string(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            mcp::error_code(&val),
            Some(ErrorCode::ConsentRequired),
            "tag '{bad}' must be rejected"
        );
    }
    let too_many: Vec<String> = (0..17).map(|i| format!("t-{i:02}")).collect();
    let (_, val_17) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        &json!({"project_id": "p-sec", "tags": too_many}).to_string(),
    )
    .await;
    assert_eq!(mcp::error_code(&val_17), Some(ErrorCode::ConsentRequired));
    assert_eq!(db_snapshot(&host).await, snap_before_invalid);

    // Unknown peer -> NotPaired.
    let (_, val_unknown) = http_json(
        app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        r#"{"project_id":"p-sec","fingerprint":"00000000","tags":["rust"]}"#,
    )
    .await;
    assert_eq!(mcp::error_code(&val_unknown), Some(ErrorCode::NotPaired));

    // 3. Revoke joiner and verify revocation persists in `session.<fp>` across restarts.
    let revoke = host
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint": joiner.device_fp}),
        )
        .await;
    assert!(mcp::is_ok(&revoke));
    let (_, val_revoked) = http_json(
        app,
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        &json!({"project_id": "p-sec", "fingerprint": joiner.device_fp, "tags": ["rust"]})
            .to_string(),
    )
    .await;
    assert_eq!(mcp::error_code(&val_revoked), Some(ErrorCode::PeerRevoked));

    let restarted = Node::new(
        host.store.clone(),
        Ports::default(),
        host.device_fp.clone(),
        None,
        std::env::temp_dir(),
    )
    .unwrap();
    restarted.restore_persisted_sessions().await.unwrap();
    assert_eq!(
        restarted
            .pinned_peer_identity(&joiner.device_fp)
            .unwrap_err(),
        ErrorCode::PeerRevoked
    );
    let sess_raw = host
        .store
        .get_local(&format!("session.{}", joiner.device_fp))
        .await
        .unwrap()
        .unwrap();
    let sess_val: Value = serde_json::from_str(&sess_raw).unwrap();
    assert_eq!(sess_val["revoked"], true);
    assert_ne!(
        restarted.peer_transport_path("p-sec", &joiner.device_fp),
        "relay_ws_http"
    );
}

#[tokio::test]
async fn two_node_e2e_member_tag_sync_live_deferred_and_manual_auth() {
    let relay = Relay::new();
    let project_id = "proj-sync";
    let (host, _id_a, _dir_a) = make_node(Some(&relay), project_id, Some("Alice")).await;
    let (joiner, _id_b, _dir_b) = make_node(Some(&relay), project_id, Some("Bob")).await;

    // Pre-configure tags BEFORE pairing (deferred sync on handshake completion).
    let host_app = control_router(ApiState::new(Arc::clone(&host)));
    let joiner_app = control_router(ApiState::new(Arc::clone(&joiner)));

    let (st_a, pre_a) = http_json(
        host_app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        &json!({"project_id": project_id, "tags": ["Architect", "team:core"]}).to_string(),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(pre_a["data"]["tags"], json!(["architect", "team:core"]));
    assert_eq!(pre_a["data"]["synced_peers"], 0);

    let (st_b, pre_b) = http_json(
        joiner_app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        &json!({"project_id": project_id, "tags": ["Rust", "cap:backend"]}).to_string(),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(pre_b["data"]["tags"], json!(["cap:backend", "rust"]));

    // Pair nodes: SPAKE2 completion automatically syncs pre-configured tags.
    pair_nodes_spake2(&host, &joiner, &relay, project_id).await;

    // Verify Host received Joiner's MemberTags and pushed `member.tags` Event with author_name = "Bob".
    let host_events = host.events.pending(0);
    let tag_ev_on_host = host_events
        .iter()
        .find(|e| e.kind == "member.tags" && e.author_fp == joiner.device_fp)
        .expect("host must receive member.tags event from joiner");
    assert_eq!(tag_ev_on_host.author_name, "Bob");
    assert_eq!(tag_ev_on_host.tags, vec!["cap:backend", "rust"]);

    // Verify Joiner received Host's MemberTags and pushed `member.tags` Event with author_name = "Alice".
    let joiner_events = joiner.events.pending(0);
    let tag_ev_on_joiner = joiner_events
        .iter()
        .find(|e| e.kind == "member.tags" && e.author_fp == host.device_fp)
        .expect("joiner must receive member.tags event from host");
    assert_eq!(tag_ev_on_joiner.author_name, "Alice");
    assert_eq!(tag_ev_on_joiner.tags, vec!["architect", "team:core"]);

    // Coordinator adds local annotation on Joiner; self_tags + local_tags merge cleanly.
    let (_, ann) = http_json(
        host_app.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        &json!({"project_id": project_id, "fingerprint": joiner.device_fp, "add": ["lead"]})
            .to_string(),
    )
    .await;
    assert_eq!(ann["data"]["is_self"], false);
    assert_eq!(ann["data"]["self_tags"], json!(["cap:backend", "rust"]));
    assert_eq!(ann["data"]["local_tags"], json!(["lead"]));
    assert_eq!(ann["data"]["tags"], json!(["cap:backend", "lead", "rust"]));

    // Joiner updates its own tags live via peerpact_peer_list(set_tags).
    let mut_res = joiner
        .call(
            "peerpact_peer_list",
            &json!({"project_id": project_id, "set_tags": ["qa"], "include_self": true}),
        )
        .await;
    assert!(mcp::is_ok(&mut_res), "{mut_res}");
    assert_eq!(mut_res["data"]["self_node"]["tags"], json!(["qa"]));

    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }

    // Host preserved coordinator local_tags=["lead"] while replacing self_tags=["qa"].
    let peers_on_host = host
        .call(
            "peerpact_peer_list",
            &json!({"project_id": project_id, "include_self": true}),
        )
        .await;
    let joiner_entry = peers_on_host["data"]["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["fingerprint"] == joiner.device_fp)
        .unwrap();
    assert_eq!(joiner_entry["self_tags"], json!(["qa"]));
    assert_eq!(joiner_entry["local_tags"], json!(["lead"]));
    assert_eq!(joiner_entry["tags"], json!(["lead", "qa"]));
    assert_eq!(joiner_entry["transport_path"], "relay_ws_http");
    assert!(joiner_entry["paired_at"].as_i64().unwrap() > 0);
    assert!(joiner_entry["last_seen_at"].as_i64().unwrap() > 0);
    assert_eq!(
        peers_on_host["data"]["self_node"]["tags"],
        json!(["architect", "team:core"])
    );

    // Joiner explicitly clears its own tags via POST /v1/members/tags { tags: [] }.
    let (_, cleared) = http_json(
        joiner_app,
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        &json!({"project_id": project_id, "tags": []}).to_string(),
    )
    .await;
    assert_eq!(cleared["data"]["tags"], json!([]));
    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }
    let after_clear = host
        .call("peerpact_peer_list", &json!({"project_id": project_id}))
        .await;
    let joiner_after = &after_clear["data"]["peers"][0];
    assert_eq!(joiner_after["self_tags"], json!([]));
    assert_eq!(joiner_after["local_tags"], json!(["lead"]));
    assert_eq!(joiner_after["tags"], json!(["lead"]));

    // Part C: Hello v2 manual-auth establishment syncs pre-configured tags under ephemeral keys.
    let proj_rekey = "proj-rekey-tags";
    let (node_c, id_c, _dir_c) = make_node(Some(&relay), proj_rekey, Some("Carol")).await;
    let (node_d, id_d, _dir_d) = make_node(Some(&relay), proj_rekey, Some("Dave")).await;
    node_c
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj_rekey.into()),
            tags: Some(vec!["security".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    node_d
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj_rekey.into()),
            tags: Some(vec!["infra".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();

    let card_c = export_peer_auth(
        &node_c,
        &id_c,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_rekey.into()),
            display_name: Some("Carol".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let card_d = export_peer_auth(
        &node_d,
        &id_d,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_rekey.into()),
            display_name: Some("Dave".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    import_peer_auth(
        &node_c,
        &id_c,
        AuthImportOptions {
            content: Some(card_d.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_d,
        &id_d,
        AuthImportOptions {
            content: Some(card_c.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Deliver v2:init -> D enqueues reply + MemberTags -> flush; C handles v2:reply -> enqueues MemberTags -> flush.
    for f in drain_and_ack(&relay, proj_rekey, &node_d.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_d.handle_inbound_frame(&sealed).await.unwrap();
    }
    node_d.flush_outbox().await;
    for f in drain_and_ack(&relay, proj_rekey, &node_c.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_c.handle_inbound_frame(&sealed).await.unwrap();
    }
    node_c.flush_outbox().await;
    for f in drain_and_ack(&relay, proj_rekey, &node_d.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_d.handle_inbound_frame(&sealed).await.unwrap();
    }
    node_d.flush_outbox().await;

    let c_peers = node_c
        .call("peerpact_peer_list", &json!({"project_id": proj_rekey}))
        .await;
    assert_eq!(c_peers["data"]["peers"][0]["tags"], json!(["infra"]));
    let d_peers = node_d
        .call("peerpact_peer_list", &json!({"project_id": proj_rekey}))
        .await;
    assert_eq!(d_peers["data"]["peers"][0]["tags"], json!(["security"]));
}

#[tokio::test]
async fn tag_mentions_and_workflow_goal_targeting() {
    let relay = Relay::new();
    let project_id = "proj-mentions";
    let (host, _id_a, _dir_a) = make_node(Some(&relay), project_id, Some("Alice")).await;
    let (joiner, _id_b, _dir_b) = make_node(Some(&relay), project_id, Some("Bob")).await;
    pair_nodes_spake2(&host, &joiner, &relay, project_id).await;

    host.update_member_tags(peerpact_node::MemberTagsUpdateParams {
        project_id: Some(project_id.into()),
        tags: Some(vec!["rust".into()]),
        ..Default::default()
    })
    .await
    .unwrap();
    joiner
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(project_id.into()),
            tags: Some(vec!["rust".into(), "team:backend".into()]),
            ..Default::default()
        })
        .await
        .unwrap();

    for f in drain_and_ack(&relay, project_id, &joiner.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        joiner.handle_inbound_frame(&sealed).await.unwrap();
    }
    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }

    // 1. peerpact_status surfaces local_tags for requested project_id.
    let status = host
        .call("peerpact_status", &json!({"project_id": project_id}))
        .await;
    assert!(mcp::is_ok(&status));
    assert_eq!(status["data"]["local_tags"], json!(["rust"]));

    // 2. peerpact_peer_list tag filter.
    let filtered = host
        .call(
            "peerpact_peer_list",
            &json!({"project_id": project_id, "tag": "TEAM:BACKEND"}),
        )
        .await;
    assert_eq!(filtered["data"]["peers"].as_array().unwrap().len(), 1);
    assert_eq!(
        filtered["data"]["peers"][0]["fingerprint"],
        joiner.device_fp
    );

    // 3. @tag:<tag> mention resolution and inbox/wait wake on mentions_only.
    let post = host
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": project_id,
                "text": "Attention @tag:TEAM:BACKEND and @tag:rust",
            }),
        )
        .await;
    assert!(mcp::is_ok(&post), "{post}");
    let mentions: Vec<String> = post["data"]["mentions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let expected_set: BTreeSet<String> = [
        format!("@{}", host.device_fp),
        format!("@{}", joiner.device_fp),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        mentions.iter().cloned().collect::<BTreeSet<_>>(),
        expected_set
    );

    for f in drain_and_ack(&relay, project_id, &joiner.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        joiner.handle_inbound_frame(&sealed).await.unwrap();
    }
    let inbox = joiner
        .call(
            "peerpact_inbox",
            &json!({"project_id": project_id, "mentions_only": true, "since": 0}),
        )
        .await;
    assert!(mcp::is_ok(&inbox));
    let has_board_wake = inbox["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "board.post" && e["author_name"] == "Alice");
    assert!(has_board_wake, "joiner inbox must wake on @tag mention");

    // 4. workflow_run & goal_create resolve @tag:<tag>, fail cleanly on 0 matches, and preserve literal fallback.
    let wf_ok = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": project_id,
                "goal": "Implement API",
                "peers": ["@tag:team:backend"],
                "owned_paths": ["src/api.rs"],
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf_ok), "{wf_ok}");
    assert_eq!(wf_ok["data"]["peers"], json!([joiner.device_fp]));
    assert_eq!(
        wf_ok["data"]["subtasks"][0]["assigned_to"],
        json!(joiner.device_fp)
    );

    let wf_miss = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": project_id,
                "goal": "Impossible target",
                "peers": ["@tag:does-not-exist"],
            }),
        )
        .await;
    assert_eq!(mcp::error_code(&wf_miss), Some(ErrorCode::NotPaired));

    let goal_ok = host
        .call(
            "peerpact_goal_create",
            &json!({
                "project_id": project_id,
                "title": "Tagged Goal",
                "assigned_to": "@tag:team:backend",
                "subtasks": [{"title": "S1", "assigned_to": "@tag:team:backend"}],
            }),
        )
        .await;
    assert!(mcp::is_ok(&goal_ok), "{goal_ok}");
    assert_eq!(goal_ok["data"]["assigned_to"], json!(joiner.device_fp));
    assert_eq!(
        goal_ok["data"]["subtasks"][0]["assigned_to"],
        json!(joiner.device_fp)
    );

    let goal_miss = host
        .call(
            "peerpact_goal_create",
            &json!({
                "project_id": project_id,
                "title": "Unmatched Goal",
                "assigned_to": "@tag:does-not-exist",
            }),
        )
        .await;
    assert_eq!(mcp::error_code(&goal_miss), Some(ErrorCode::NotPaired));

    let wf_literal = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": project_id,
                "goal": "Literal fallback",
                "peers": ["peer-b"],
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf_literal), "{wf_literal}");
    assert_eq!(wf_literal["data"]["peers"], json!(["peer-b"]));

    // 5. Observer role cannot send PeerFrame::MemberTags (authorize fails with ConsentRequired).
    let obs_proj = "proj-obs";
    let (obs_host, id_oh, _dir_oh) = make_node(Some(&relay), obs_proj, Some("HostObs")).await;
    let (obs_joiner, id_oj, _dir_oj) = make_node(Some(&relay), obs_proj, Some("JoinObs")).await;
    let (sess_oh, sess_oj) = {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        let init = InitiatorHandshake::start(&id_oh, &id_oj.fingerprint());
        let resp =
            ResponderHandshake::answer(&id_oj, &id_oh.fingerprint(), init.public_key()).unwrap();
        (
            init.finish(resp.public_key()).unwrap(),
            resp.finish().unwrap(),
        )
    };
    obs_host
        .install_persisted_session(&id_oj.public(), obs_proj, "observer", sess_oh)
        .await;
    obs_joiner
        .install_persisted_session(&id_oh.public(), obs_proj, "observer", sess_oj)
        .await;
    obs_joiner
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(obs_proj.into()),
            tags: Some(vec!["obs-tag".into()]),
            sync: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    let obs_frames = drain_and_ack(&relay, obs_proj, &obs_host.device_fp);
    assert_eq!(obs_frames.len(), 1);
    let sealed_obs: SealedFrame = serde_json::from_slice(&obs_frames[0].ciphertext).unwrap();
    assert_eq!(
        obs_host
            .handle_inbound_frame(&sealed_obs)
            .await
            .unwrap_err(),
        ErrorCode::ConsentRequired
    );
    assert!(obs_host
        .store
        .get_local(&format!("member_tags.{obs_proj}.{}", obs_joiner.device_fp))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn swarm_graph_and_deck_surface_all_12_edge_kinds_groups_flows_stats() {
    let relay = Relay::new();
    let project_id = "proj-graph";
    let (host, _id_a, _dir_a) = make_node(Some(&relay), project_id, Some("Alice")).await;
    let (joiner, _id_b, _dir_b) = make_node(Some(&relay), project_id, Some("Bob")).await;
    pair_nodes_spake2(&host, &joiner, &relay, project_id).await;

    host.update_member_tags(peerpact_node::MemberTagsUpdateParams {
        project_id: Some(project_id.into()),
        tags: Some(vec!["coord".into()]),
        ..Default::default()
    })
    .await
    .unwrap();
    joiner
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(project_id.into()),
            tags: Some(vec!["rust".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }

    // 1. Broadcast (@all) -> "broadcast"
    let m_all = host
        .call(
            "peerpact_board_post",
            &json!({"project_id": project_id, "channel": "swarm", "text": "SECRET_TEXT_DO_NOT_LEAK @all", "tags": ["plan"]}),
        )
        .await;
    assert!(mcp::is_ok(&m_all));
    let seq_all = m_all["data"]["seq"].as_i64().unwrap();

    // 2. Mention (@fp) -> "mention"
    let m_mention = host
        .call(
            "peerpact_board_post",
            &json!({"project_id": project_id, "channel": "swarm", "text": format!("ping @{}", joiner.device_fp)}),
        )
        .await;
    assert!(mcp::is_ok(&m_mention));

    // 3. Unicast (to) -> "unicast"
    let m_dm = host
        .call(
            "peerpact_board_post",
            &json!({"project_id": project_id, "channel": "swarm", "text": "direct note", "to": joiner.device_fp}),
        )
        .await;
    assert!(mcp::is_ok(&m_dm));

    // 4. Reply (ref_seq) -> "reply"
    for f in drain_and_ack(&relay, project_id, &joiner.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        joiner.handle_inbound_frame(&sealed).await.unwrap();
    }
    let m_reply = joiner
        .call(
            "peerpact_board_post",
            &json!({"project_id": project_id, "channel": "swarm", "text": "ack reply", "ref_seq": seq_all}),
        )
        .await;
    assert!(mcp::is_ok(&m_reply));
    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }

    // 5. Teamwork workflow with depends_on -> "task_assign", "task_dep", and later "task_verify"
    let wf = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": project_id,
                "goal": "Graph DAG",
                "peers": [joiner.device_fp],
                "subtasks": [
                    {"task_id": "t-up", "title": "Upstream", "assigned_to": joiner.device_fp},
                    {"task_id": "t-down", "title": "Downstream", "assigned_to": joiner.device_fp, "depends_on": ["t-up"]},
                ],
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf), "{wf}");

    for f in drain_and_ack(&relay, project_id, &joiner.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        joiner.handle_inbound_frame(&sealed).await.unwrap();
    }
    assert!(mcp::is_ok(
        &joiner
            .call(
                "peerpact_task_accept",
                &json!({"project_id": project_id, "task_id": "t-up"})
            )
            .await
    ));
    assert!(mcp::is_ok(
        &joiner
            .call(
                "peerpact_task_submit",
                &json!({"project_id": project_id, "task_id": "t-up", "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}})
            )
            .await
    ));
    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }
    assert!(mcp::is_ok(
        &host
            .call(
                "peerpact_task_verify",
                &json!({"project_id": project_id, "task_id": "t-up"})
            )
            .await
    ));

    // 6. Reclaim -> "reclaim"
    let t_reclaim = host
        .call(
            "peerpact_task_propose",
            &json!({"project_id": project_id, "title": "Reclaimable", "assigned_to": joiner.device_fp}),
        )
        .await;
    let reclaim_id = t_reclaim["data"]["task_id"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE tasks SET contract_json = ? WHERE task_id = ?")
        .bind(
            json!({
                "reclaim": {
                    "dead_owner_fp": joiner.device_fp,
                    "reason": "lease_expired",
                }
            })
            .to_string(),
        )
        .bind(&reclaim_id)
        .execute(host.store.pool())
        .await
        .unwrap();

    // 7. Boost -> "boost"
    let boost = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "boost",
                "project_id": project_id,
                "goal": "Architecture review",
                "peers": [joiner.device_fp],
                "max_rounds": 4,
                "turn_budget": 12,
            }),
        )
        .await;
    assert!(mcp::is_ok(&boost), "{boost}");

    // 8. Lease -> "lease"
    let lease = host
        .call(
            "peerpact_lease_acquire",
            &json!({"project_id": project_id, "rel_path": "src/graph.rs", "ttl_s": 600}),
        )
        .await;
    assert!(mcp::is_ok(&lease));

    // 9. Git sync -> "git_sync" (inbound frame on host from joiner)
    peerpact_node::peer::sync::apply(
        &host,
        &joiner.device_fp,
        &PeerFrame::GitSync {
            project_id: project_id.into(),
            repo_name: "peerpact".into(),
            branch: "feat/graph".into(),
            head_commit: "abc123".into(),
            base_commit: None,
            bundle_hash: "deadbeef01".into(),
            patch_summary: "add graph".into(),
            inline_patch: None,
        },
    )
    .await
    .unwrap();

    // Fetch GET /v1/graph and GET /v1/deck.
    let app = control_router(ApiState::new(Arc::clone(&host)));
    let (st_graph, graph_resp) = http_json(
        app.clone(),
        "GET",
        &format!("/v1/graph?project_id={project_id}&window_ms=60000&limit=500"),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st_graph, StatusCode::OK);
    assert_eq!(graph_resp["ok"], true);
    let g = &graph_resp["data"];

    // Verify all 12 edge kinds exist!
    let edge_kinds: HashSet<&str> = g["edges"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    for required in [
        "transport",
        "broadcast",
        "mention",
        "unicast",
        "reply",
        "task_assign",
        "task_verify",
        "task_dep",
        "reclaim",
        "boost",
        "lease",
        "git_sync",
    ] {
        assert!(
            edge_kinds.contains(required),
            "missing edge kind '{required}'; found: {edge_kinds:?}"
        );
    }

    // Verify groups (`channels`, `tags`, `roles`, `goals`).
    assert!(g["groups"]["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "swarm"));
    assert!(g["groups"]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["tag"] == "rust"));
    assert!(g["groups"]["roles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["role"] == "collaborator"));
    assert!(!g["groups"]["goals"].as_array().unwrap().is_empty());

    // Verify chronological flows and zero plaintext secret leak.
    let flows = g["flows"].as_array().unwrap();
    assert!(!flows.is_empty());
    let mut prev_ts = i64::MIN;
    for fl in flows {
        let ts = fl["ts_ms"].as_i64().unwrap();
        assert!(ts >= prev_ts, "flows must be ordered chronologically");
        prev_ts = ts;
        assert!(
            !fl["summary"]
                .as_str()
                .unwrap_or_default()
                .contains("SECRET_TEXT_DO_NOT_LEAK"),
            "Flow summary must stay structural and never leak message plaintext"
        );
    }

    // Verify stats consistency.
    assert_eq!(g["stats"]["total_nodes"], 2);
    assert_eq!(g["stats"]["online_nodes"], 2);
    assert_eq!(
        g["stats"]["total_edges"],
        g["edges"].as_array().unwrap().len()
    );
    assert!(g["stats"]["active_workflows"].as_u64().unwrap() >= 2);

    // Verify GET /v1/deck (filtered and All-projects omitted mode).
    let (st_deck, deck_resp) = http_json(
        app.clone(),
        "GET",
        &format!("/v1/deck?project_id={project_id}"),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st_deck, StatusCode::OK);
    let d = &deck_resp["data"];
    assert_eq!(d["project_id"], project_id);
    assert_eq!(d["local_node"]["display_name"], "Alice");
    assert_eq!(d["local_node"]["tags"], json!(["coord"]));
    assert!(!d["projects"].as_array().unwrap().is_empty());
    assert!(d["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "swarm"));
    assert!(!d["boost_sessions"].as_array().unwrap().is_empty());
    assert!(d["graph"]["edges"].as_array().unwrap().len() >= 12);

    let dm_msg = d["board_messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["to_fp"] == joiner.device_fp)
        .expect("enriched board_messages must carry to_fp");
    assert_eq!(dm_msg["author_name"], "Alice");
    assert_eq!(dm_msg["channel"], "swarm");

    let (st_all, deck_all) = http_json(app, "GET", "/v1/deck", None, None, "").await;
    assert_eq!(st_all, StatusCode::OK);
    assert!(deck_all["data"]["project_filter"].is_null());
    assert!(!deck_all["data"]["peers"].as_array().unwrap().is_empty());
}

async fn make_tcp_node(
    alias: &str,
) -> (
    Arc<Node>,
    Identity,
    u16,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
) {
    let probe = std::net::TcpListener::bind("0.0.0.0:0").expect("bind ephemeral tcp port");
    let peer_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let id_clone = Identity::from_secret_bytes(
        &identity.signing_secret_bytes(),
        &identity.static_secret_bytes(),
    )
    .expect("clone identity");
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports {
                mcp: 0,
                peer: peer_port,
                metrics: 0,
            },
            identity,
            None,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    node.store.set_local("alias", alias).await.expect("alias");
    node.set_sink(node.direct_sink());
    let peer_task = peerpact_node::peer::server::serve_peer(Arc::clone(&node))
        .await
        .expect("start serve_peer");
    (node, id_clone, peer_port, peer_task, dir)
}

#[tokio::test]
async fn live_direct_tcp_hello_v2_and_spake2_with_preconfigured_tags_never_deadlock() {
    use std::time::Duration;

    // 1. Hello v2 (peerpact_auth_import(accept_pair: true)) over live Direct-TCP sockets
    //    when BOTH Node A and Node B have pre-configured local member tags (`sync: false`).
    let proj_hello = "proj-tcp-hello";
    let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_node("AliceTCP").await;
    let (node_b, id_b, port_b, task_b, _dir_b) = make_tcp_node("BobTCP").await;

    node_a
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj_hello.into()),
            tags: Some(vec!["lead".into(), "rust".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    node_b
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj_hello.into()),
            tags: Some(vec!["gpu:cuda".into(), "worker".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();

    let card_a = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_hello.into()),
            display_name: Some("AliceTCP".into()),
            endpoint: Some(format!("127.0.0.1:{port_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let card_b = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_hello.into()),
            display_name: Some("BobTCP".into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Node B imports A locally first, then Node A runs peerpact_auth_import(accept_pair: true)
    // triggering Hello v2:init -> v2:reply -> bilateral MemberTags over live Direct TCP.
    let imp_b = node_b
        .call(
            "peerpact_auth_import",
            &json!({
                "content": card_a.content,
                "role": "collaborator",
                "accept_pair": false,
            }),
        )
        .await;
    assert!(mcp::is_ok(&imp_b), "node_b import failed: {imp_b}");

    let imp_a = tokio::time::timeout(
        Duration::from_secs(3),
        node_a.call(
            "peerpact_auth_import",
            &json!({
                "content": card_b.content,
                "role": "collaborator",
                "accept_pair": true,
            }),
        ),
    )
    .await
    .expect("peerpact_auth_import(accept_pair: true) over Direct TCP must not deadlock");
    assert!(mcp::is_ok(&imp_a), "node_a import failed: {imp_a}");
    assert_eq!(imp_a["data"]["pair_hello_queued"], true);

    let mut both_synced = false;
    for _ in 0..100 {
        let a_list = node_a
            .call("peerpact_peer_list", &json!({"project_id": proj_hello}))
            .await;
        let b_list = node_b
            .call("peerpact_peer_list", &json!({"project_id": proj_hello}))
            .await;
        let a_saw_b = a_list["data"]["peers"]
            .as_array()
            .and_then(|arr| arr.first())
            .is_some_and(|p| p["tags"] == json!(["gpu:cuda", "worker"]));
        let b_saw_a = b_list["data"]["peers"]
            .as_array()
            .and_then(|arr| arr.first())
            .is_some_and(|p| p["tags"] == json!(["lead", "rust"]));
        if a_saw_b && b_saw_a {
            both_synced = true;
            assert_eq!(a_list["data"]["peers"][0]["transport_path"], "direct_tcp");
            assert_eq!(b_list["data"]["peers"][0]["transport_path"], "direct_tcp");
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        both_synced,
        "both nodes must exchange pre-configured MemberTags over Direct TCP after Hello v2"
    );

    // Post-rekey board frame succeeds over upgraded Direct-TCP ephemeral session.
    let post = tokio::time::timeout(
        Duration::from_secs(3),
        node_a.call(
            "peerpact_board_post",
            &json!({"project_id": proj_hello, "text": "direct-tcp post-rekey ok"}),
        ),
    )
    .await
    .expect("board_post over Direct TCP must not hang");
    assert!(mcp::is_ok(&post), "{post}");
    assert!(
        node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "direct-tcp post-rekey ok"),
        "node_b must receive post-rekey Direct-TCP board message"
    );

    // Simultaneous bidirectional Hello v2 rekey over Direct TCP with tags must also finish cleanly.
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            node_a.initiate_hello_rekey(proj_hello, &node_b.device_fp),
            node_b.initiate_hello_rekey(proj_hello, &node_a.device_fp),
        )
    })
    .await
    .expect("simultaneous Direct-TCP initiate_hello_rekey must not deadlock");
    assert!(r1.expect("node_a rekey"));
    assert!(r2.expect("node_b rekey"));

    let mut converged = false;
    for _ in 0..80 {
        if node_a.store.pending_count().await.unwrap_or(1) == 0
            && node_b.store.pending_count().await.unwrap_or(1) == 0
        {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        converged,
        "simultaneous rekey must drain outbox cleanly (a={}, b={})",
        node_a.store.pending_count().await.unwrap_or(-1),
        node_b.store.pending_count().await.unwrap_or(-1)
    );

    let post_ab = tokio::time::timeout(
        Duration::from_secs(3),
        node_a.call(
            "peerpact_board_post",
            &json!({"project_id": proj_hello, "text": "sim-rekey-a-to-b"}),
        ),
    )
    .await
    .expect("post-sim-rekey A->B must not hang");
    assert!(mcp::is_ok(&post_ab), "{post_ab}");
    let post_ba = tokio::time::timeout(
        Duration::from_secs(3),
        node_b.call(
            "peerpact_board_post",
            &json!({"project_id": proj_hello, "text": "sim-rekey-b-to-a"}),
        ),
    )
    .await
    .expect("post-sim-rekey B->A must not hang");
    assert!(mcp::is_ok(&post_ba), "{post_ba}");
    assert!(
        node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "sim-rekey-a-to-b"),
        "node_b must receive post-sim-rekey board message"
    );
    assert!(
        node_a
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "sim-rekey-b-to-a"),
        "node_a must receive post-sim-rekey board message"
    );
    assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
    assert_eq!(node_b.store.pending_count().await.unwrap(), 0);

    task_a.abort();
    task_b.abort();

    // 2. SPAKE2 pairing over Direct TCP with pre-configured local tags on BOTH nodes.
    let proj_spake = "proj-tcp-spake2";
    let (host, _id_h, port_h, task_h, _dir_h) = make_tcp_node("HostSpake").await;
    let (joiner, _id_j, port_j, task_j, _dir_j) = make_tcp_node("JoinerSpake").await;

    host.update_member_tags(peerpact_node::MemberTagsUpdateParams {
        project_id: Some(proj_spake.into()),
        tags: Some(vec!["coord".into()]),
        sync: Some(false),
        ..Default::default()
    })
    .await
    .unwrap();
    joiner
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj_spake.into()),
            tags: Some(vec!["builder".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();

    host.save_peer_endpoint(&joiner.device_fp, &format!("127.0.0.1:{port_j}"))
        .await
        .unwrap();
    joiner
        .save_peer_endpoint(&host.device_fp, &format!("127.0.0.1:{port_h}"))
        .await
        .unwrap();

    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": proj_spake, "role": "collaborator"}),
        )
        .await;
    let code = created["data"]["code"].as_str().unwrap().to_owned();
    let j1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": proj_spake}),
        )
        .await;
    let req: PairingRequest = serde_json::from_value(j1["data"]["request"].clone()).unwrap();
    let resp = host.host_pair_answer(&req).await.unwrap();
    let j2 = tokio::time::timeout(
        Duration::from_secs(3),
        joiner.call(
            "peerpact_pair_join",
            &json!({
                "code": code,
                "project_id": proj_spake,
                "response": serde_json::to_string(&resp).unwrap(),
            }),
        ),
    )
    .await
    .expect("SPAKE2 pair_join r2 over Direct TCP must not hang");
    assert!(mcp::is_ok(&j2), "{j2}");

    let proof: peerpact_node::PairingProof =
        serde_json::from_value(j2["data"]["proof"].clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        host.host_pair_complete(&proof).await.unwrap();
        let _flushed = host.flush_outbox().await;
    })
    .await
    .expect("host_pair_complete + Direct-TCP flush must not hang");

    // Allow joiner's queued MemberTags cooldown (if it beat host_pair_complete) to clear and flush.
    if joiner.store.pending_count().await.unwrap_or(0) > 0 {
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let _flushed = joiner.flush_outbox().await;
    }

    let h_peers = host
        .call("peerpact_peer_list", &json!({"project_id": proj_spake}))
        .await;
    let j_peers = joiner
        .call("peerpact_peer_list", &json!({"project_id": proj_spake}))
        .await;
    assert_eq!(h_peers["data"]["peers"][0]["tags"], json!(["builder"]));
    assert_eq!(j_peers["data"]["peers"][0]["tags"], json!(["coord"]));

    task_h.abort();
    task_j.abort();
}

#[tokio::test]
async fn pair_revoke_case_insensitive_trimmed_and_hygiene_invariants() {
    let relay = Relay::new();
    let project_id = "proj-revoke-case";
    let (host, _id_a, _dir_a) = make_node(Some(&relay), project_id, Some("Alice")).await;
    let (joiner, _id_b, _dir_b) = make_node(Some(&relay), project_id, Some("Bob")).await;
    pair_nodes_spake2(&host, &joiner, &relay, project_id).await;

    joiner
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(project_id.into()),
            tags: Some(vec!["worker".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    for f in drain_and_ack(&relay, project_id, &host.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        host.handle_inbound_frame(&sealed).await.unwrap();
    }

    // Before revoke: @tag:worker resolves joiner.
    let before_post = host
        .call(
            "peerpact_board_post",
            &json!({"project_id": project_id, "text": "ping @tag:worker"}),
        )
        .await;
    assert_eq!(
        before_post["data"]["mentions"],
        json!([format!("@{}", joiner.device_fp)])
    );

    // Revoke using uppercase + leading/trailing whitespace fingerprint.
    let padded_upper = format!("  {}  ", joiner.device_fp.to_ascii_uppercase());
    let revoke = host
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint": padded_upper}),
        )
        .await;
    assert!(mcp::is_ok(&revoke), "{revoke}");
    assert_eq!(revoke["data"]["fingerprint"], joiner.device_fp);
    assert!(
        revoke["data"]["revoked_rows"].as_u64().unwrap_or(0) >= 1,
        "uppercase/padded revoke must update peers rows: {revoke}"
    );

    // peer_list shows revoked, and @tag:worker mentions/workflows/goals/member_tags all exclude revoked peer.
    let list_after = host
        .call("peerpact_peer_list", &json!({"project_id": project_id}))
        .await;
    assert_eq!(list_after["data"]["peers"][0]["trust_state"], "revoked");

    let after_post = host
        .call(
            "peerpact_board_post",
            &json!({"project_id": project_id, "text": "ping @tag:worker"}),
        )
        .await;
    assert_eq!(after_post["data"]["mentions"], json!([]));

    let wf_revoked = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": project_id,
                "goal": "Blocked target",
                "peers": ["@tag:worker"],
            }),
        )
        .await;
    assert_eq!(mcp::error_code(&wf_revoked), Some(ErrorCode::NotPaired));

    let goal_revoked = host
        .call(
            "peerpact_goal_create",
            &json!({
                "project_id": project_id,
                "title": "Blocked goal",
                "assigned_to": "@tag:worker",
            }),
        )
        .await;
    assert_eq!(mcp::error_code(&goal_revoked), Some(ErrorCode::NotPaired));

    let tag_err = host
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(project_id.into()),
            fingerprint: Some(joiner.device_fp.clone()),
            tags: Some(vec!["x".into()]),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(tag_err.code, ErrorCode::PeerRevoked);

    // Revocation survives restart and lookup works regardless of fingerprint case.
    let restarted = Node::new(
        host.store.clone(),
        Ports::default(),
        host.device_fp.clone(),
        None,
        std::env::temp_dir(),
    )
    .unwrap();
    restarted.restore_persisted_sessions().await.unwrap();
    assert_eq!(
        restarted
            .pinned_peer_identity(&joiner.device_fp)
            .unwrap_err(),
        ErrorCode::PeerRevoked
    );
    assert_eq!(
        restarted
            .pinned_peer_identity(&joiner.device_fp.to_ascii_uppercase())
            .unwrap_err(),
        ErrorCode::PeerRevoked
    );

    // Hygiene Check 1: Both upfront and in-transaction overflow add on unseen project_ids leave ZERO projects row behind.
    let unseen_proj = "proj-unseen-overflow";
    let too_many: Vec<String> = (0..17).map(|i| format!("x-{i:02}")).collect();
    let overflow_err = host
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(unseen_proj.into()),
            add: Some(too_many),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(overflow_err.code, ErrorCode::ConsentRequired);
    let unseen_proj_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = ?")
            .bind(unseen_proj)
            .fetch_one(host.store.pool())
            .await
            .unwrap();
    assert_eq!(
        unseen_proj_count, 0,
        "upfront overflow member tag error must not leak a new projects row"
    );

    let unseen_tx_proj = "proj-unseen-tx-overflow";
    host.store
        .set_local(
            &format!("local_member_tags.{unseen_tx_proj}"),
            r#"{"tags":["pre-00"],"updated_at_ms":1}"#,
        )
        .await
        .unwrap();
    let add_16: Vec<String> = (0..16).map(|i| format!("t-{i:02}")).collect();
    let tx_overflow_err = host
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(unseen_tx_proj.into()),
            add: Some(add_16),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(tx_overflow_err.code, ErrorCode::ConsentRequired);
    let unseen_tx_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = ?")
            .bind(unseen_tx_proj)
            .fetch_one(host.store.pool())
            .await
            .unwrap();
    assert_eq!(
        unseen_tx_count, 0,
        "in-transaction overflow member tag error must not leak a new projects row"
    );

    // Hygiene Check 2: Dotted project_id parses channel_sub.<pid>.<ch> cleanly in graph/deck.
    let dotted_proj = "acme.v2";
    host.store
        .upsert_project(dotted_proj, dotted_proj, None)
        .await
        .unwrap();
    host.store
        .set_local("channel_sub.acme.v2.eng.alerts", "subscribed")
        .await
        .unwrap();
    let app = control_router(ApiState::new(Arc::clone(&host)));
    let (st_scoped, deck_dotted) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st_scoped, StatusCode::OK);
    assert!(
        deck_dotted["data"]["channels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "eng.alerts"),
        "scoped dotted project_id must preserve full channel name 'eng.alerts': {deck_dotted}"
    );
    let (st_all, graph_all) = http_json(app, "GET", "/v1/graph", None, None, "").await;
    assert_eq!(st_all, StatusCode::OK);
    assert!(
        graph_all["data"]["groups"]["channels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "eng.alerts"),
        "all-projects graph must preserve full channel name 'eng.alerts': {graph_all}"
    );
}

#[tokio::test]
async fn immediate_0ms_post_auth_import_direct_tcp_board_and_tags_converge_across_5_runs() {
    use std::time::Duration;

    for iter in 0..5 {
        let proj = format!("proj-0ms-{iter}");
        let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_node("Alice0ms").await;
        let (node_b, id_b, port_b, task_b, _dir_b) = make_tcp_node("Bob0ms").await;

        node_a
            .update_member_tags(peerpact_node::MemberTagsUpdateParams {
                project_id: Some(proj.clone()),
                tags: Some(vec!["lead".into(), "rust".into()]),
                sync: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        node_b
            .update_member_tags(peerpact_node::MemberTagsUpdateParams {
                project_id: Some(proj.clone()),
                tags: Some(vec!["gpu:cuda".into(), "worker".into()]),
                sync: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();

        let card_a = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                display_name: Some("Alice0ms".into()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let card_b = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                display_name: Some("Bob0ms".into()),
                endpoint: Some(format!("127.0.0.1:{port_b}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let imp_b = node_b
            .call(
                "peerpact_auth_import",
                &json!({
                    "content": card_a.content,
                    "role": "collaborator",
                    "accept_pair": false,
                }),
            )
            .await;
        assert!(mcp::is_ok(&imp_b), "iter {iter} node_b import: {imp_b}");

        let imp_a = tokio::time::timeout(
            Duration::from_secs(3),
            node_a.call(
                "peerpact_auth_import",
                &json!({
                    "content": card_b.content,
                    "role": "collaborator",
                    "accept_pair": true,
                }),
            ),
        )
        .await
        .expect("iter accept_pair must not hang");
        assert!(mcp::is_ok(&imp_a), "iter {iter} node_a import: {imp_a}");

        // Zero-millisecond immediate post & tag update without any sleep!
        let immediate_msg = format!("instant-a-{iter}");
        let post_a = node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": immediate_msg}),
            )
            .await;
        assert!(mcp::is_ok(&post_a), "iter {iter} post_a: {post_a}");

        let app_a = control_router(ApiState::new(Arc::clone(&node_a)));
        let (st_tag, tag_resp) = http_json(
            app_a,
            "POST",
            "/v1/members/tags",
            None,
            Some("application/json"),
            &json!({"project_id": proj, "add": ["instant"]}).to_string(),
        )
        .await;
        assert_eq!(st_tag, StatusCode::OK);
        assert!(mcp::is_ok(&tag_resp), "iter {iter} tag_resp: {tag_resp}");

        let mut ready = false;
        for _ in 0..100 {
            let b_saw_msg = node_b
                .events
                .pending(0)
                .iter()
                .any(|e| e.kind == "board.post" && e.body == immediate_msg);
            let a_list = node_a
                .call("peerpact_peer_list", &json!({"project_id": proj}))
                .await;
            let b_list = node_b
                .call("peerpact_peer_list", &json!({"project_id": proj}))
                .await;
            let a_saw_b = a_list["data"]["peers"]
                .as_array()
                .and_then(|arr| arr.first())
                .is_some_and(|p| p["tags"] == json!(["gpu:cuda", "worker"]));
            let b_saw_a = b_list["data"]["peers"]
                .as_array()
                .and_then(|arr| arr.first())
                .is_some_and(|p| p["tags"] == json!(["instant", "lead", "rust"]));
            if b_saw_msg && a_saw_b && b_saw_a {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            ready,
            "iter {iter}: 0ms post-auth_import board+tags must converge"
        );

        let reply_msg = format!("instant-b-{iter}");
        let post_b = node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": reply_msg}),
            )
            .await;
        assert!(mcp::is_ok(&post_b), "iter {iter} post_b: {post_b}");
        assert!(
            node_a
                .events
                .pending(0)
                .iter()
                .any(|e| e.kind == "board.post" && e.body == reply_msg),
            "iter {iter}: node_a must receive reply from node_b"
        );
        assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
        assert_eq!(node_b.store.pending_count().await.unwrap(), 0);

        task_a.abort();
        task_b.abort();
    }
}

#[tokio::test]
async fn simultaneous_bidirectional_accept_pair_cold_and_preimported_converge() {
    use std::time::Duration;

    for cold_start in [false, true] {
        for stagger_winner_first in [false, true] {
            if !cold_start && stagger_winner_first {
                continue;
            }
            let proj = format!("proj-bidir-{cold_start}-{stagger_winner_first}");
            let (n1, id1, p1, t1, _d1) = make_tcp_node("NodeOne").await;
            let (n2, id2, p2, t2, _d2) = make_tcp_node("NodeTwo").await;

            // Assign deterministic winner/yielder roles by fingerprint order so BOTH orders are exercised.
            let (winner, id_w, port_w, yielder, id_y, port_y) =
                if n1.fingerprint() < n2.fingerprint() {
                    (n1, id1, p1, n2, id2, p2)
                } else {
                    (n2, id2, p2, n1, id1, p1)
                };

            winner
                .update_member_tags(peerpact_node::MemberTagsUpdateParams {
                    project_id: Some(proj.clone()),
                    tags: Some(vec!["alpha".into()]),
                    sync: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();
            yielder
                .update_member_tags(peerpact_node::MemberTagsUpdateParams {
                    project_id: Some(proj.clone()),
                    tags: Some(vec!["beta".into()]),
                    sync: Some(false),
                    ..Default::default()
                })
                .await
                .unwrap();

            let card_w = export_peer_auth(
                &winner,
                &id_w,
                AuthExportOptions {
                    format: AuthFormat::Json,
                    project_id: Some(proj.clone()),
                    display_name: Some("Winner".into()),
                    endpoint: Some(format!("127.0.0.1:{port_w}")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let card_y = export_peer_auth(
                &yielder,
                &id_y,
                AuthExportOptions {
                    format: AuthFormat::Json,
                    project_id: Some(proj.clone()),
                    display_name: Some("Yielder".into()),
                    endpoint: Some(format!("127.0.0.1:{port_y}")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

            if !cold_start {
                assert!(mcp::is_ok(
                    &winner
                        .call(
                            "peerpact_auth_import",
                            &json!({"content": card_y.content, "role": "collaborator", "accept_pair": false}),
                        )
                        .await
                ));
                assert!(mcp::is_ok(
                    &yielder
                        .call(
                            "peerpact_auth_import",
                            &json!({"content": card_w.content, "role": "collaborator", "accept_pair": false}),
                        )
                        .await
                ));
            }

            let arg_w =
                json!({"content": card_y.content, "role": "collaborator", "accept_pair": true});
            let arg_y =
                json!({"content": card_w.content, "role": "collaborator", "accept_pair": true});
            let (res_w, res_y) = tokio::time::timeout(Duration::from_secs(4), async {
                if cold_start && stagger_winner_first {
                    let fw = winner.call("peerpact_auth_import", &arg_w);
                    let fy = async {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        yielder.call("peerpact_auth_import", &arg_y).await
                    };
                    tokio::join!(fw, fy)
                } else if cold_start {
                    let fw = async {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        winner.call("peerpact_auth_import", &arg_w).await
                    };
                    let fy = yielder.call("peerpact_auth_import", &arg_y);
                    tokio::join!(fw, fy)
                } else {
                    tokio::join!(
                        winner.call("peerpact_auth_import", &arg_w),
                        yielder.call("peerpact_auth_import", &arg_y),
                    )
                }
            })
            .await
            .expect("simultaneous bidirectional auth_import must not deadlock");
            assert!(mcp::is_ok(&res_w), "winner import failed: {res_w}");
            assert!(mcp::is_ok(&res_y), "yielder import failed: {res_y}");

            let mut both_synced = false;
            for _ in 0..120 {
                let w_list = winner
                    .call("peerpact_peer_list", &json!({"project_id": proj}))
                    .await;
                let y_list = yielder
                    .call("peerpact_peer_list", &json!({"project_id": proj}))
                    .await;
                let w_ok = w_list["data"]["peers"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .is_some_and(|p| p["tags"] == json!(["beta"]));
                let y_ok = y_list["data"]["peers"]
                    .as_array()
                    .and_then(|arr| arr.first())
                    .is_some_and(|p| p["tags"] == json!(["alpha"]));
                let outbox_clear = winner.store.pending_count().await.unwrap_or(1) == 0
                    && yielder.store.pending_count().await.unwrap_or(1) == 0;
                if w_ok && y_ok && outbox_clear {
                    both_synced = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                both_synced,
                "case cold={cold_start} stagger={stagger_winner_first}: mutual tags & outbox must converge (w_pend={}, y_pend={})",
                winner.store.pending_count().await.unwrap_or(-1),
                yielder.store.pending_count().await.unwrap_or(-1)
            );

            // Bidirectional post-rekey board posts succeed cleanly with zero pending outbox rows.
            let p_wy = winner
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "bidir-w-to-y"}),
                )
                .await;
            let p_yw = yielder
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "bidir-y-to-w"}),
                )
                .await;
            assert!(mcp::is_ok(&p_wy), "{p_wy}");
            assert!(mcp::is_ok(&p_yw), "{p_yw}");
            assert!(yielder
                .events
                .pending(0)
                .iter()
                .any(|e| e.kind == "board.post" && e.body == "bidir-w-to-y"));
            assert!(winner
                .events
                .pending(0)
                .iter()
                .any(|e| e.kind == "board.post" && e.body == "bidir-y-to-w"));
            assert_eq!(winner.store.pending_count().await.unwrap(), 0);
            assert_eq!(yielder.store.pending_count().await.unwrap(), 0);

            t1.abort();
            t2.abort();
        }
    }
}

#[tokio::test]
async fn dotted_and_wildcard_project_ids_isolate_channel_sub_across_deck_graph_and_peer_list() {
    let (node, _id, _dir) = make_node(None, "acme", Some("Alice")).await;

    for (pid, ch) in [
        ("acme", "ops"),
        ("acme.v2", "eng.alerts"),
        ("acme_1", "underscored"),
        ("acmeX1", "wildcarded"),
    ] {
        let joined = node
            .call(
                "peerpact_channel_join",
                &json!({"project_id": pid, "channel": ch, "action": "subscribe"}),
            )
            .await;
        assert!(mcp::is_ok(&joined), "join {pid}:{ch}: {joined}");
    }

    let app = control_router(ApiState::new(Arc::clone(&node)));

    // 1. Scoped "acme" must contain "ops" and NEVER "v2.eng.alerts" or "eng.alerts".
    let (st_d1, deck_acme) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st_d1, StatusCode::OK);
    let ch_d1 = deck_acme["data"]["channels"].as_array().unwrap();
    assert!(ch_d1.iter().any(|c| c == "ops"), "{deck_acme}");
    assert!(
        !ch_d1
            .iter()
            .any(|c| c == "v2.eng.alerts" || c == "eng.alerts"),
        "dotted acme.v2 leaked into scoped acme deck: {deck_acme}"
    );
    let self_ch_d1 = deck_acme["data"]["local_node"]["channels"]
        .as_array()
        .unwrap();
    assert!(self_ch_d1.iter().any(|c| c == "ops"));
    assert!(!self_ch_d1
        .iter()
        .any(|c| c == "v2.eng.alerts" || c == "eng.alerts"));

    let (st_g1, graph_acme) = http_json(
        app.clone(),
        "GET",
        "/v1/graph?project_id=acme",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st_g1, StatusCode::OK);
    assert!(!graph_acme["data"]["groups"]["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "v2.eng.alerts" || c["name"] == "eng.alerts"));

    let pl_acme = node
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "acme", "include_self": true}),
        )
        .await;
    assert!(mcp::is_ok(&pl_acme), "{pl_acme}");
    let pl_ch_acme = pl_acme["data"]["self_node"]["channels"].as_array().unwrap();
    assert!(pl_ch_acme.iter().any(|c| c == "ops"), "{pl_acme}");
    assert!(
        !pl_ch_acme
            .iter()
            .any(|c| c == "v2.eng.alerts" || c == "eng.alerts"),
        "dotted acme.v2 leaked into peer_list(include_self) for acme: {pl_acme}"
    );

    // 2. Scoped "acme.v2" contains "eng.alerts" and NOT "ops".
    let pl_v2 = node
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "acme.v2", "include_self": true}),
        )
        .await;
    let pl_ch_v2 = pl_v2["data"]["self_node"]["channels"].as_array().unwrap();
    assert!(pl_ch_v2.iter().any(|c| c == "eng.alerts"), "{pl_v2}");
    assert!(!pl_ch_v2.iter().any(|c| c == "ops"), "{pl_v2}");

    // 3. Underscore wildcard safety: "acme_1" must NOT pick up "acmeX1.wildcarded".
    let pl_under = node
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "acme_1", "include_self": true}),
        )
        .await;
    let pl_ch_under = pl_under["data"]["self_node"]["channels"]
        .as_array()
        .unwrap();
    assert!(pl_ch_under.iter().any(|c| c == "underscored"), "{pl_under}");
    assert!(
        !pl_ch_under.iter().any(|c| c == "wildcarded"),
        "SQL wildcard '_' matched acmeX1: {pl_under}"
    );
    let (st_du, deck_under) =
        http_json(app, "GET", "/v1/deck?project_id=acme_1", None, None, "").await;
    assert_eq!(st_du, StatusCode::OK);
    let ch_du = deck_under["data"]["channels"].as_array().unwrap();
    assert!(ch_du.iter().any(|c| c == "underscored"));
    assert!(!ch_du.iter().any(|c| c == "wildcarded"));
}

#[tokio::test]
async fn outbox_fifo_previous_sessions_inbound_deadlock_and_graph_hygiene() {
    use std::sync::Mutex;

    // 1. Outbox strict per-peer FIFO under head-of-line backoff.
    #[derive(Debug)]
    struct OrderSink {
        fail_peer: std::sync::atomic::AtomicBool,
        submitted: Mutex<Vec<(String, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl FrameSink for OrderSink {
        async fn submit(&self, _project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
            self.submitted
                .lock()
                .unwrap()
                .push((to.to_owned(), frame.to_vec()));
            if to.eq_ignore_ascii_case("peer-a")
                && self.fail_peer.load(std::sync::atomic::Ordering::SeqCst)
            {
                Err(ErrorCode::NotPaired)
            } else {
                Ok(())
            }
        }
    }

    let (fifo_node, _id_f, _dir_f) = make_node(None, "p-fifo", Some("Fifo")).await;
    let sink = Arc::new(OrderSink {
        fail_peer: std::sync::atomic::AtomicBool::new(true),
        submitted: Mutex::new(Vec::new()),
    });
    fifo_node.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);

    fifo_node
        .store
        .enqueue_to("f-1", "p-fifo", Some("peer-a"), b"one")
        .await
        .unwrap();
    fifo_node
        .store
        .enqueue_to("f-2", "p-fifo", Some("peer-a"), b"two")
        .await
        .unwrap();
    fifo_node
        .store
        .enqueue_to("f-b1", "p-fifo", Some("peer-b"), b"b1")
        .await
        .unwrap();

    assert_eq!(fifo_node.flush_outbox().await, 1);
    // Enqueue f-3 for peer-a AFTER f-1 backed off; flushing immediately must NOT jump f-2 or f-3 ahead!
    fifo_node
        .store
        .enqueue_to("f-3", "p-fifo", Some("peer-a"), b"three")
        .await
        .unwrap();
    sink.submitted.lock().unwrap().clear();
    assert_eq!(fifo_node.flush_outbox().await, 0);
    assert!(
        sink.submitted.lock().unwrap().is_empty(),
        "f-2/f-3 must NOT jump ahead of backed-off head row f-1"
    );

    // Clear backoff via installing healthy sink -> delivers f-1, f-2, f-3 in strict FIFO order.
    let healthy_sink = Arc::new(OrderSink {
        fail_peer: std::sync::atomic::AtomicBool::new(false),
        submitted: Mutex::new(Vec::new()),
    });
    fifo_node.set_sink(Arc::clone(&healthy_sink) as Arc<dyn FrameSink>);
    assert_eq!(fifo_node.flush_outbox().await, 3);
    let delivered: Vec<Vec<u8>> = healthy_sink
        .submitted
        .lock()
        .unwrap()
        .iter()
        .map(|(_, b)| b.clone())
        .collect();
    assert_eq!(
        delivered,
        vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );

    // 2. previous_sessions fallback across restart, replay rejection, grace expiry, and pair_revoke wipe.
    let relay = Relay::new();
    let proj_prev = "proj-prev";
    let (node_a, id_a, _dir_a) = make_node(Some(&relay), proj_prev, Some("Alice")).await;
    let dir_b = tempfile::tempdir().unwrap();
    let db_b = dir_b.path().join("b.db");
    let id_b = Identity::generate();
    let id_b_reopen =
        Identity::from_secret_bytes(&id_b.signing_secret_bytes(), &id_b.static_secret_bytes())
            .unwrap();
    let node_b = {
        let store_b = Store::open(&db_b).await.unwrap();
        let nb = Arc::new(
            Node::with_identity(
                store_b,
                Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        relay.register_in(proj_prev, &nb.device_fp).unwrap();
        nb.set_sink(Arc::new(InProcessRelaySink::new(
            relay.clone(),
            nb.device_fp.clone(),
        )));
        nb
    };

    let card_a = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_prev.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let card_b = export_peer_auth(
        &node_b,
        &id_b_reopen,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_prev.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_b,
        &id_b_reopen,
        AuthImportOptions {
            content: Some(card_a.content),
            role: Some("collaborator".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(card_b.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Seal an S0 board frame on node_a BEFORE node_a switches to S_AB (simulating 0ms race).
    let s0_inflight = node_a
        .seal_for(
            proj_prev,
            &node_b.device_fp,
            &PeerFrame::Board {
                project_id: proj_prev.into(),
                channel: "general".into(),
                msg_id: "m-inflight-s0".into(),
                text: "in-flight under s0".into(),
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
        .unwrap()
        .unwrap();

    // Deliver v2:init to node_b -> node_b rotates to S_AB keeping S0 in previous_sessions.
    for f in drain_and_ack(&relay, proj_prev, &node_b.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_b.handle_inbound_frame(&sealed).await.unwrap();
    }
    node_b.flush_outbox().await;

    // Restart node_b from disk and verify previous_snapshots survived & restore_persisted_sessions == 1!
    drop(node_b);
    let node_b2 = Arc::new(
        Node::with_identity(
            Store::open(&db_b).await.unwrap(),
            Ports::default(),
            id_b_reopen,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );
    assert_eq!(node_b2.restore_persisted_sessions().await.unwrap(), 1);
    node_b2.set_sink(Arc::new(InProcessRelaySink::new(
        relay.clone(),
        node_b2.device_fp.clone(),
    )));

    // Late S0 frame opens cleanly on restarted node_b2. Exact committed-frame
    // retransmit returns an idempotent zero-write ACK; tampered replay fails with HashMismatch.
    let out_s0 = node_b2.handle_inbound_frame(&s0_inflight).await.unwrap();
    assert_eq!(out_s0.event.unwrap().body, "in-flight under s0");
    let replay_s0 = node_b2.handle_inbound_frame(&s0_inflight).await.unwrap();
    assert_eq!(replay_s0.written, 0);
    assert!(replay_s0.event.is_none());
    let s0_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM messages WHERE project_id = ? AND msg_id = 'm-inflight-s0'",
    )
    .bind(proj_prev)
    .fetch_one(node_b2.store.pool())
    .await
    .unwrap();
    assert_eq!(s0_count, 1);
    let mut tampered_s0 = s0_inflight.clone();
    tampered_s0.ciphertext[0] ^= 0x01;
    assert_eq!(
        node_b2
            .handle_inbound_frame(&tampered_s0)
            .await
            .unwrap_err(),
        ErrorCode::HashMismatch
    );

    // Complete v2:reply on node_a, send S_AB frame to node_b2 -> arms grace_until_ms on S0.
    for f in drain_and_ack(&relay, proj_prev, &node_a.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_a.handle_inbound_frame(&sealed).await.unwrap();
    }
    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj_prev, "text": "primary S_AB"}),
            )
            .await
    ));
    for f in drain_and_ack(&relay, proj_prev, &node_b2.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node_b2.handle_inbound_frame(&sealed).await.unwrap();
    }
    let sess_raw = node_b2
        .store
        .get_local(&format!("session.{}", node_a.device_fp))
        .await
        .unwrap()
        .unwrap();
    let sess_json: Value = serde_json::from_str(&sess_raw).unwrap();
    assert!(
        sess_json["previous_snapshots"][0]["grace_until_ms"]
            .as_i64()
            .is_some(),
        "primary frame must arm grace_until_ms on previous_snapshots: {sess_json}"
    );

    // Expired grace_until_ms <= now is dropped on restore_persisted_sessions while keeping return count == 1.
    let mut expired_json = sess_json.clone();
    expired_json["previous_snapshots"][0]["grace_until_ms"] = json!(1);
    node_b2
        .store
        .set_local(
            &format!("session.{}", node_a.device_fp),
            &expired_json.to_string(),
        )
        .await
        .unwrap();
    let node_b3 = Arc::new(
        Node::new(
            node_b2.store.clone(),
            Ports::default(),
            node_b2.device_fp.clone(),
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );
    assert_eq!(node_b3.restore_persisted_sessions().await.unwrap(), 1);
    node_b3.save_peer_session(&node_a.device_fp).await.unwrap();
    let reloaded_raw = node_b3
        .store
        .get_local(&format!("session.{}", node_a.device_fp))
        .await
        .unwrap()
        .unwrap();
    let reloaded_json: Value = serde_json::from_str(&reloaded_raw).unwrap();
    assert!(
        reloaded_json.get("previous_snapshots").is_none()
            || reloaded_json["previous_snapshots"]
                .as_array()
                .is_some_and(|a| a.is_empty()),
        "expired previous_snapshots must be dropped on restore: {reloaded_json}"
    );

    // Revoke node_a on node_b2 -> clears session & previous_snapshots -> PeerRevoked.
    assert!(mcp::is_ok(
        &node_b2
            .call(
                "peerpact_pair_revoke",
                &json!({"fingerprint": node_a.device_fp}),
            )
            .await
    ));
    assert_eq!(
        node_b2
            .handle_inbound_frame(&s0_inflight)
            .await
            .unwrap_err(),
        ErrorCode::PeerRevoked
    );

    // Late S0-sealed Hello arriving after primary moved to S_AB must be ignored without rotating S_AB.
    let relay_lh = Relay::new();
    let (lh_a, id_lha, _dir_lha) = make_node(Some(&relay_lh), "proj-lh", Some("LHA")).await;
    let (lh_b, id_lhb, _dir_lhb) = make_node(Some(&relay_lh), "proj-lh", Some("LHB")).await;
    let ca = export_peer_auth(
        &lh_a,
        &id_lha,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-lh".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let cb = export_peer_auth(
        &lh_b,
        &id_lhb,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-lh".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &lh_b,
        &id_lhb,
        AuthImportOptions {
            content: Some(ca.content),
            role: Some("collaborator".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &lh_a,
        &id_lha,
        AuthImportOptions {
            content: Some(cb.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Seal a second v2:init Hello under S0 BEFORE lh_a switches to S_AB.
    let eph_lh = hex::encode([0x42u8; 32]);
    let sig_msg_lh = format!(
        "peerpact-hello-v2:init:deadbeef:proj-lh:{}:{eph_lh}",
        lh_a.device_fp
    );
    let late_hello_s0 = lh_a
        .seal_for(
            "proj-lh",
            &lh_b.device_fp,
            &PeerFrame::Hello {
                project_id: "proj-lh".into(),
                ephemeral_key: eph_lh,
                signature: format!(
                    "v2:init:deadbeef:{}",
                    hex::encode(id_lha.sign(sig_msg_lh.as_bytes()))
                ),
            },
        )
        .unwrap()
        .unwrap();
    // Complete genuine Hello v2 between lh_a and lh_b.
    for f in drain_and_ack(&relay_lh, "proj-lh", &lh_b.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        lh_b.handle_inbound_frame(&sealed).await.unwrap();
    }
    lh_b.flush_outbox().await;
    for f in drain_and_ack(&relay_lh, "proj-lh", &lh_a.device_fp) {
        let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        lh_a.handle_inbound_frame(&sealed).await.unwrap();
    }
    // Deliver late_hello_s0 to lh_b: must be ignored cleanly without breaking S_AB!
    let ignored_lh = lh_b.handle_inbound_frame(&late_hello_s0).await.unwrap();
    assert!(ignored_lh.event.is_none());
    assert!(ignored_lh.summary.contains("ignored"));
    assert_eq!(lh_b.store.pending_count().await.unwrap(), 0);
    // Confirm S_AB still works between lh_a and lh_b!
    assert!(mcp::is_ok(
        &lh_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": "proj-lh", "text": "post-after-late-hello"}),
            )
            .await
    ));
    let lh_msgs = drain_and_ack(&relay_lh, "proj-lh", &lh_b.device_fp);
    assert_eq!(lh_msgs.len(), 1);
    let sealed_lh_post: SealedFrame = serde_json::from_slice(&lh_msgs[0].ciphertext).unwrap();
    let out_lh = lh_b.handle_inbound_frame(&sealed_lh_post).await.unwrap();
    assert_eq!(out_lh.event.unwrap().body, "post-after-late-hello");

    // 3. Inbound PeerFrame::Task (goal completion) & Telemetry (quota_exhausted reclaim) enqueue without flushing outbox.
    #[derive(Debug, Default)]
    struct CountingSink {
        submits: std::sync::atomic::AtomicUsize,
    }
    #[async_trait::async_trait]
    impl FrameSink for CountingSink {
        async fn submit(
            &self,
            _project_id: &str,
            _to: &str,
            _frame: &[u8],
        ) -> Result<(), ErrorCode> {
            self.submits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }
    let counting_sink = Arc::new(CountingSink::default());
    let (host_in, id_hin, _dir_hin) = make_node(None, "proj-in", Some("HostIn")).await;
    let id_peer_in = Identity::generate();
    let (sess_h, mut sess_p) = {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        let init = InitiatorHandshake::start(&id_peer_in, &id_hin.fingerprint());
        let resp =
            ResponderHandshake::answer(&id_hin, &id_peer_in.fingerprint(), init.public_key())
                .unwrap();
        let resp_pub = *resp.public_key();
        (resp.finish().unwrap(), init.finish(&resp_pub).unwrap())
    };
    host_in
        .install_persisted_session(&id_peer_in.public(), "proj-in", "collaborator", sess_h)
        .await;
    host_in.set_sink(Arc::clone(&counting_sink) as Arc<dyn FrameSink>);

    let wf = host_in
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": "proj-in",
                "goal": "Inbound flush safety",
                "peers": [id_peer_in.fingerprint().to_hex()],
                "subtasks": [{"task_id": "t-in-1", "title": "Sub 1", "assigned_to": id_peer_in.fingerprint().to_hex()}],
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf), "{wf}");
    // Second workflow whose task is assigned to host_in so remote peer's verified frame completes goal.
    let wf_complete = host_in
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": "proj-in",
                "goal": "Goal completion enqueue",
                "peers": [id_peer_in.fingerprint().to_hex()],
                "subtasks": [{"task_id": "t-in-2", "title": "Sub 2", "assigned_to": host_in.device_fp}],
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf_complete), "{wf_complete}");
    assert!(mcp::is_ok(
        &host_in
            .call("peerpact_task_accept", &json!({"task_id": "t-in-2"}))
            .await
    ));
    assert!(mcp::is_ok(
        &host_in
            .call(
                "peerpact_task_submit",
                &json!({"task_id": "t-in-2", "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}})
            )
            .await
    ));

    // Reset sink counter and pending outbox from setup.
    host_in.flush_outbox().await;
    counting_sink
        .submits
        .store(0, std::sync::atomic::Ordering::SeqCst);

    // Peer verifies t-in-2 -> host_in marks goal completed & enqueues Goal frame WITHOUT flush_outbox().
    let f_verify = peerpact_node::peer::frame::seal_frame(
        &mut sess_p,
        &id_peer_in,
        &id_hin.fingerprint(),
        "proj-in",
        1,
        999,
        &PeerFrame::Task {
            project_id: "proj-in".into(),
            task_id: "t-in-2".into(),
            title: String::new(),
            state: "verified".into(),
            contract_json: json!({"evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}}).to_string(),
        },
    )
    .unwrap();
    host_in.handle_inbound_frame(&f_verify).await.unwrap();
    assert_eq!(
        counting_sink
            .submits
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "inbound task verification completing a goal must NOT invoke flush_outbox inside handle_inbound_frame"
    );
    assert_eq!(host_in.store.pending_count().await.unwrap(), 1);

    // Peer accepts t-in-1 and marks it active, then sends quota_exhausted telemetry -> host reclaims & enqueues PeerFrame::Task WITHOUT flush_outbox().
    let f_acc = peerpact_node::peer::frame::seal_frame(
        &mut sess_p,
        &id_peer_in,
        &id_hin.fingerprint(),
        "proj-in",
        2,
        1000,
        &PeerFrame::Task {
            project_id: "proj-in".into(),
            task_id: "t-in-1".into(),
            title: String::new(),
            state: "accepted".into(),
            contract_json: String::new(),
        },
    )
    .unwrap();
    host_in.handle_inbound_frame(&f_acc).await.unwrap();

    let f_act = peerpact_node::peer::frame::seal_frame(
        &mut sess_p,
        &id_peer_in,
        &id_hin.fingerprint(),
        "proj-in",
        3,
        1001,
        &PeerFrame::Task {
            project_id: "proj-in".into(),
            task_id: "t-in-1".into(),
            title: String::new(),
            state: "active".into(),
            contract_json: String::new(),
        },
    )
    .unwrap();
    host_in.handle_inbound_frame(&f_act).await.unwrap();

    let f_tel = peerpact_node::peer::frame::seal_frame(
        &mut sess_p,
        &id_peer_in,
        &id_hin.fingerprint(),
        "proj-in",
        4,
        1002,
        &PeerFrame::Telemetry {
            project_id: "proj-in".into(),
            kind: "quota_exhausted".into(),
            severity: "warn".into(),
            detail_json: json!({"task_id": "t-in-1"}).to_string(),
        },
    )
    .unwrap();
    host_in.handle_inbound_frame(&f_tel).await.unwrap();
    assert_eq!(
        counting_sink
            .submits
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "inbound quota_exhausted reclaim must NOT invoke flush_outbox inside handle_inbound_frame"
    );
    assert!(host_in.store.pending_count().await.unwrap() >= 2);
    assert!(host_in.flush_outbox().await >= 2);

    // 4. Graph hygiene: git_sync "sent" supersedes "queued", and live member_tags is not duplicated by audit_tail.
    let (g_node, _id_g, dir_g) = make_node(None, "proj-gh", Some("GraphHygiene")).await;
    let app_g = control_router(ApiState::new(Arc::clone(&g_node)));
    let (st_mt, mt_res) = http_json(
        app_g.clone(),
        "POST",
        "/v1/members/tags",
        None,
        Some("application/json"),
        r#"{"project_id":"proj-gh","tags":["rust"],"sync":false}"#,
    )
    .await;
    assert_eq!(st_mt, StatusCode::OK);
    assert!(mcp::is_ok(&mt_res));

    let (_st_g, graph_live) = http_json(
        app_g.clone(),
        "GET",
        "/v1/graph?project_id=proj-gh",
        None,
        None,
        "",
    )
    .await;
    let live_tag_flows: Vec<&Value> = graph_live["data"]["flows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            let k = f["kind"].as_str().unwrap_or("");
            k == "member_tags" || k == "member.tags_update"
        })
        .collect();
    assert_eq!(
        live_tag_flows.len(),
        1,
        "live member_tags flow must not be duplicated by audit_tail: {live_tag_flows:?}"
    );
    assert_eq!(live_tag_flows[0]["kind"], "member_tags");

    // Simulate restart (empty ring buffer) -> audit_tail provides fallback flow item.
    let restarted_g = Arc::new(
        Node::new(
            g_node.store.clone(),
            Ports::default(),
            g_node.device_fp.clone(),
            None,
            dir_g.path().join("blobs"),
        )
        .unwrap(),
    );
    let app_rg = control_router(ApiState::new(restarted_g));
    let (_st_rg, graph_restarted) = http_json(
        app_rg,
        "GET",
        "/v1/graph?project_id=proj-gh",
        None,
        None,
        "",
    )
    .await;
    let restarted_tag_flows: Vec<&Value> = graph_restarted["data"]["flows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "member.tags_update")
        .collect();
    assert_eq!(
        restarted_tag_flows.len(),
        1,
        "audit fallback must surface member.tags_update after restart: {graph_restarted}"
    );

    // git_sync edge status: queued -> sent when frame_sent follows frame_queued in ring buffer.
    let fake_peer = Identity::generate();
    let (s_g1, _s_g2) = {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        let init = InitiatorHandshake::start(&fake_peer, &g_node.fingerprint());
        let resp = ResponderHandshake::answer(
            &Identity::generate(),
            &fake_peer.fingerprint(),
            init.public_key(),
        )
        .unwrap();
        let s = init.finish(resp.public_key()).unwrap();
        (s, ())
    };
    g_node
        .install_persisted_session(&fake_peer.public(), "proj-gh", "collaborator", s_g1)
        .await;
    g_node
        .enqueue_frame_to(
            "proj-gh",
            &fake_peer.fingerprint().to_hex(),
            &PeerFrame::GitSync {
                project_id: "proj-gh".into(),
                repo_name: "repo".into(),
                branch: "main".into(),
                head_commit: "abc123".into(),
                base_commit: None,
                bundle_hash: "hash-git-1".into(),
                patch_summary: "test".into(),
                inline_patch: None,
            },
        )
        .await
        .unwrap();
    let (_st_q, graph_queued) = http_json(
        app_g.clone(),
        "GET",
        "/v1/graph?project_id=proj-gh",
        None,
        None,
        "",
    )
    .await;
    let q_edge = graph_queued["data"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "git_sync" && e["ref_id"] == "hash-git-1")
        .expect("queued git_sync edge");
    assert_eq!(q_edge["state"], "queued");

    g_node.set_sink(Arc::new(CountingSink::default()));
    assert_eq!(g_node.flush_outbox().await, 1);
    let (_st_s, graph_sent) =
        http_json(app_g, "GET", "/v1/graph?project_id=proj-gh", None, None, "").await;
    let s_edge = graph_sent["data"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "git_sync" && e["ref_id"] == "hash-git-1")
        .expect("sent git_sync edge");
    assert_eq!(s_edge["state"], "sent");
}

#[tokio::test]
async fn offline_import_peer_auth_returns_promptly_without_300ms_stall() {
    use std::time::{Duration, Instant};

    let proj = "proj-offline-fast";
    let (node_a, id_a, _port_a, task_a, _dir_a) = make_tcp_node("AliceOffline").await;

    // Bind a listener that accepts and immediately drops connections, so the
    // probe sees a fast EOF on every OS instead of a Windows SYN retransmit
    // stall (~2s per attempt when the port is closed with nothing listening).
    let dead_probe = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let dead_port = dead_probe.local_addr().unwrap().port();
    let drop_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = dead_probe.accept().await {
            // Dropping the socket at once ends the probe: the client sees an
            // immediate close, and the outbox row stays unacked as before.
        }
    });

    let dir_b = tempfile::tempdir().unwrap();
    let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
    let id_b = Identity::generate();
    let id_b_clone =
        Identity::from_secret_bytes(&id_b.signing_secret_bytes(), &id_b.static_secret_bytes())
            .unwrap();
    let node_b = Arc::new(
        Node::with_identity(
            store_b,
            Ports {
                mcp: 0,
                peer: dead_port,
                metrics: 0,
            },
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );
    let card_b = export_peer_auth(
        &node_b,
        &id_b_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            display_name: Some("OfflineBob".into()),
            endpoint: Some(format!("127.0.0.1:{dead_port}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let started = Instant::now();
    let outcome = import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(card_b.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .expect("offline accept_pair import must succeed with queued outbox");
    let elapsed = started.elapsed();

    assert!(
        outcome.pair_hello_queued,
        "accept_pair=true should report queued hello initiation"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "offline accept_pair import stalled for {:?} (expected < 200ms without 300ms NULL timeout)",
        elapsed
    );
    assert_eq!(node_a.store.pending_count().await.unwrap(), 1);
    let acked_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE acked_at IS NOT NULL")
            .fetch_one(node_a.store.pool())
            .await
            .unwrap();
    assert_eq!(acked_count, 0);

    drop_task.abort();
    task_a.abort();
}

#[tokio::test]
async fn direct_tcp_open_circuit_breaker_resets_on_inbound_hello_and_delivers_queued_outbox() {
    use std::time::Duration;

    // Part A: Open 60s DirectTcpTransport breaker -> peer recovers and sends PeerFrame::Hello (v2:init).
    let proj = "proj-breaker-hello";
    let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_node("AliceBreaker").await;

    let probe_b = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port_b = probe_b.local_addr().unwrap().port();
    drop(probe_b);

    let dir_b = tempfile::tempdir().unwrap();
    let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
    let id_b = Identity::generate();
    let id_b_clone =
        Identity::from_secret_bytes(&id_b.signing_secret_bytes(), &id_b.static_secret_bytes())
            .unwrap();
    let node_b = Arc::new(
        Node::with_identity(
            store_b,
            Ports {
                mcp: 0,
                peer: port_b,
                metrics: 0,
            },
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );
    node_b
        .store
        .set_local("alias", "BobRecovered")
        .await
        .unwrap();

    node_a
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj.into()),
            tags: Some(vec!["lead".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    node_b
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj.into()),
            tags: Some(vec!["worker".into()]),
            sync: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();

    let card_a = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            display_name: Some("AliceBreaker".into()),
            endpoint: Some(format!("127.0.0.1:{port_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let card_b = export_peer_auth(
        &node_b,
        &id_b_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            display_name: Some("BobRecovered".into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Import card_b with accept_pair=true while node_b is down, then queue tags + board post.
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(card_b.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "queued-during-outage"}),
            )
            .await
    ));
    node_a
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj.into()),
            add: Some(vec!["recovered".into()]),
            sync: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(node_a.store.pending_count().await.unwrap(), 3);

    // Trip DirectTcpTransport's 5-failure 60s CircuitBreaker.
    for _ in 0..4 {
        let _err = node_a
            .direct_sink()
            .submit(proj, &node_b.device_fp, b"{}")
            .await;
    }
    assert_eq!(
        node_a
            .direct_sink()
            .submit(proj, &node_b.device_fp, b"{}")
            .await
            .unwrap_err(),
        ErrorCode::VersionUnsupported
    );
    assert_eq!(
        node_a.peer_transport_path(proj, &node_b.device_fp),
        "offline_outbox"
    );

    // Start node_b and deliver inbound PeerFrame::Hello (v2:init) to node_a.
    node_b.set_sink(node_b.direct_sink());
    let task_b = peerpact_node::peer::server::serve_peer(Arc::clone(&node_b))
        .await
        .expect("bind recovered node_b listener");
    import_peer_auth(
        &node_b,
        &id_b_clone,
        AuthImportOptions {
            content: Some(card_a.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Without waiting 60s (and without calling flush_outbox manually on node_a),
    // node_a resets its breaker on inbound Hello and drains all queued rows.
    let mut converged = false;
    for _ in 0..80 {
        let a_pend = node_a.store.pending_count().await.unwrap_or(1);
        let b_pend = node_b.store.pending_count().await.unwrap_or(1);
        let a_tp = node_a.peer_transport_path(proj, &node_b.device_fp);
        let b_saw_msg = node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "queued-during-outage");
        let a_list = node_a
            .call("peerpact_peer_list", &json!({"project_id": proj}))
            .await;
        let b_list = node_b
            .call("peerpact_peer_list", &json!({"project_id": proj}))
            .await;
        let a_saw_b = a_list["data"]["peers"]
            .as_array()
            .and_then(|arr| arr.first())
            .is_some_and(|p| p["tags"] == json!(["worker"]));
        let b_saw_a = b_list["data"]["peers"]
            .as_array()
            .and_then(|arr| arr.first())
            .is_some_and(|p| p["tags"] == json!(["lead", "recovered"]));
        if a_pend == 0 && b_pend == 0 && a_tp == "direct_tcp" && b_saw_msg && a_saw_b && b_saw_a {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        converged,
        "inbound Hello must reset DirectTcpTransport 60s breaker and deliver queued outbox promptly (a_pend={}, b_pend={}, a_tp={})",
        node_a.store.pending_count().await.unwrap_or(-1),
        node_b.store.pending_count().await.unwrap_or(-1),
        node_a.peer_transport_path(proj, &node_b.device_fp),
    );

    // Post-recovery bidirectional traffic works immediately with zero pending outbox rows.
    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "post-recovery-a-to-b"}),
            )
            .await
    ));
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "post-recovery-b-to-a"}),
            )
            .await
    ));
    assert!(node_b
        .events
        .pending(0)
        .iter()
        .any(|e| e.kind == "board.post" && e.body == "post-recovery-a-to-b"));
    assert!(node_a
        .events
        .pending(0)
        .iter()
        .any(|e| e.kind == "board.post" && e.body == "post-recovery-b-to-a"));
    assert_eq!(node_a.store.pending_count().await.unwrap(), 0);
    assert_eq!(node_b.store.pending_count().await.unwrap(), 0);

    task_a.abort();
    task_b.abort();

    // Part B: Open 60s DirectTcpTransport breaker also resets on any authentic non-Hello inbound frame.
    let proj_b = "proj-breaker-board";
    let (n2_a, id2_a, p2_a, t2_a, _d2_a) = make_tcp_node("AliceNonHello").await;
    let probe2 = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let p2_b = probe2.local_addr().unwrap().port();
    drop(probe2);
    let d2_b = tempfile::tempdir().unwrap();
    let s2_b = Store::open(&d2_b.path().join("b.db")).await.unwrap();
    let id2_b = Identity::generate();
    let id2_b_clone =
        Identity::from_secret_bytes(&id2_b.signing_secret_bytes(), &id2_b.static_secret_bytes())
            .unwrap();
    let n2_b = Arc::new(
        Node::with_identity(
            s2_b,
            Ports {
                mcp: 0,
                peer: p2_b,
                metrics: 0,
            },
            id2_b,
            None,
            d2_b.path().join("blobs"),
        )
        .unwrap(),
    );

    let c2_a = export_peer_auth(
        &n2_a,
        &id2_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_b.into()),
            endpoint: Some(format!("127.0.0.1:{p2_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let c2_b = export_peer_auth(
        &n2_b,
        &id2_b_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_b.into()),
            endpoint: Some(format!("127.0.0.1:{p2_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    import_peer_auth(
        &n2_a,
        &id2_a,
        AuthImportOptions {
            content: Some(c2_b.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &n2_b,
        &id2_b_clone,
        AuthImportOptions {
            content: Some(c2_a.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert!(mcp::is_ok(
        &n2_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj_b, "text": "waiting-on-breaker"}),
            )
            .await
    ));
    for _ in 0..4 {
        let _err = n2_a
            .direct_sink()
            .submit(proj_b, &n2_b.device_fp, b"{}")
            .await;
    }
    assert_eq!(
        n2_a.peer_transport_path(proj_b, &n2_b.device_fp),
        "offline_outbox"
    );

    // n2_b starts listening and sends a regular PeerFrame::Board (not Hello) to n2_a.
    n2_b.set_sink(n2_b.direct_sink());
    let t2_b = peerpact_node::peer::server::serve_peer(Arc::clone(&n2_b))
        .await
        .expect("bind n2_b listener");
    assert!(mcp::is_ok(
        &n2_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj_b, "text": "peer-back-online"}),
            )
            .await
    ));

    let mut non_hello_recovered = false;
    for _ in 0..80 {
        let a_pend = n2_a.store.pending_count().await.unwrap_or(1);
        let b_saw = n2_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "waiting-on-breaker");
        if a_pend == 0 && b_saw && n2_a.peer_transport_path(proj_b, &n2_b.device_fp) == "direct_tcp"
        {
            non_hello_recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        non_hello_recovered,
        "authentic non-Hello inbound frame from offline_outbox peer must reset 60s breaker and flush queued outbox"
    );

    t2_a.abort();
    t2_b.abort();
}

#[tokio::test]
async fn dotted_and_wildcard_project_ids_isolate_goals_and_ambiguous_channel_subs() {
    let (node, id_node, _dir) = make_node(None, "acme", Some("Alice")).await;

    // 1. Coexisting dotted and SQL-wildcard project IDs with goals in each.
    let projects = ["acme", "acme.v2", "acme.v2.rc1", "acme_1", "acmeX1"];
    for pid in projects {
        let created = node
            .call(
                "peerpact_goal_create",
                &json!({
                    "project_id": pid,
                    "title": format!("Goal for {pid}"),
                }),
            )
            .await;
        assert!(mcp::is_ok(&created), "goal_create {pid}: {created}");
    }

    let app = control_router(ApiState::new(Arc::clone(&node)));

    for pid in projects {
        let listed = node
            .call("peerpact_goal_list", &json!({"project_id": pid}))
            .await;
        assert!(mcp::is_ok(&listed), "goal_list {pid}: {listed}");
        let goals = listed["data"]["goals"].as_array().unwrap();
        assert_eq!(
            goals.len(),
            1,
            "goal_list({pid}) leaked goals from sibling projects: {listed}"
        );
        assert_eq!(goals[0]["project_id"], pid);

        let (st_d, deck) = http_json(
            app.clone(),
            "GET",
            &format!("/v1/deck?project_id={pid}"),
            None,
            None,
            "",
        )
        .await;
        assert_eq!(st_d, StatusCode::OK);
        let deck_goals = deck["data"]["goals"].as_array().unwrap();
        assert_eq!(
            deck_goals.len(),
            1,
            "/v1/deck?project_id={pid} leaked goals: {deck}"
        );
        assert_eq!(deck_goals[0]["project_id"], pid);
        let deck_graph_goals = deck["data"]["graph"]["groups"]["goals"].as_array().unwrap();
        assert_eq!(deck_graph_goals.len(), 1);
        assert_eq!(deck_graph_goals[0]["project_id"], pid);

        let (st_g, graph) = http_json(
            app.clone(),
            "GET",
            &format!("/v1/graph?project_id={pid}"),
            None,
            None,
            "",
        )
        .await;
        assert_eq!(st_g, StatusCode::OK);
        let graph_goals = graph["data"]["groups"]["goals"].as_array().unwrap();
        assert_eq!(
            graph_goals.len(),
            1,
            "/v1/graph?project_id={pid} leaked goals: {graph}"
        );
        assert_eq!(graph_goals[0]["project_id"], pid);
    }

    // Verify task event completion in "acme" does not mutate or confuse sibling goals.
    let id_worker = Identity::generate();
    let (sess_node, mut sess_worker) = {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        let init = InitiatorHandshake::start(&id_worker, &node.fingerprint());
        let resp =
            ResponderHandshake::answer(&id_node, &id_worker.fingerprint(), init.public_key())
                .unwrap();
        let resp_pub = *resp.public_key();
        (resp.finish().unwrap(), init.finish(&resp_pub).unwrap())
    };
    node.install_persisted_session(&id_worker.public(), "acme", "collaborator", sess_node)
        .await;
    let wf = node
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "project_id": "acme",
                "goal": "Acme workflow goal",
                "peers": [id_worker.fingerprint().to_hex()],
                "subtasks": [{"task_id": "t-acme-only", "title": "Sub", "assigned_to": id_worker.fingerprint().to_hex()}],
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf), "{wf}");
    let f_acc = peerpact_node::peer::frame::seal_frame(
        &mut sess_worker,
        &id_worker,
        &node.fingerprint(),
        "acme",
        1,
        100,
        &PeerFrame::Task {
            project_id: "acme".into(),
            task_id: "t-acme-only".into(),
            title: String::new(),
            state: "accepted".into(),
            contract_json: String::new(),
        },
    )
    .unwrap();
    node.handle_inbound_frame(&f_acc).await.unwrap();
    let f_sub = peerpact_node::peer::frame::seal_frame(
        &mut sess_worker,
        &id_worker,
        &node.fingerprint(),
        "acme",
        2,
        101,
        &PeerFrame::Task {
            project_id: "acme".into(),
            task_id: "t-acme-only".into(),
            title: String::new(),
            state: "submitted".into(),
            contract_json: json!({"evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}}).to_string(),
        },
    )
    .unwrap();
    node.handle_inbound_frame(&f_sub).await.unwrap();
    assert!(mcp::is_ok(
        &node
            .call(
                "peerpact_task_verify",
                &json!({"task_id": "t-acme-only", "approved": true})
            )
            .await
    ));
    let acme_goals = node
        .call("peerpact_goal_list", &json!({"project_id": "acme"}))
        .await;
    assert_eq!(acme_goals["data"]["goals"].as_array().unwrap().len(), 2);
    assert!(acme_goals["data"]["goals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|g| g["project_id"] == "acme"));
    let acme_v2_goals = node
        .call("peerpact_goal_list", &json!({"project_id": "acme.v2"}))
        .await;
    assert_eq!(acme_v2_goals["data"]["goals"].as_array().unwrap().len(), 1);
    assert_eq!(acme_v2_goals["data"]["goals"][0]["state"], "open");
    let acme_x1_goals = node
        .call("peerpact_goal_list", &json!({"project_id": "acmeX1"}))
        .await;
    assert_eq!(acme_x1_goals["data"]["goals"].as_array().unwrap().len(), 1);
    assert_eq!(acme_x1_goals["data"]["goals"][0]["state"], "open");

    // 2. Ambiguous channel_sub disambiguation: "acme" joins "v2.ops" alongside existing "acme.v2".
    let j1 = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
        )
        .await;
    assert!(mcp::is_ok(&j1), "{j1}");

    let (_st, deck_acme) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(deck_acme["data"]["channels"], json!(["general", "v2.ops"]));
    assert_eq!(
        deck_acme["data"]["local_node"]["channels"],
        json!(["v2.ops"])
    );
    let (_st, graph_acme) = http_json(
        app.clone(),
        "GET",
        "/v1/graph?project_id=acme",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(
        graph_acme["data"]["groups"]["channels"],
        json!([
            {"name": "general", "members": []},
            {"name": "v2.ops", "members": [node.device_fp]}
        ])
    );
    let pl_acme = node
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "acme", "include_self": true}),
        )
        .await;
    assert_eq!(pl_acme["data"]["self_node"]["channels"], json!(["v2.ops"]));

    // "acme.v2" must remain empty before subscribing to "ops".
    let pl_v2_before = node
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "acme.v2", "include_self": true}),
        )
        .await;
    assert_eq!(pl_v2_before["data"]["self_node"]["channels"], json!([]));

    // Now simultaneously subscribe "acme.v2" to "ops" (exact legacy collision: "acme.v2.ops").
    let j2 = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": "acme.v2", "channel": "ops", "action": "subscribe"}),
        )
        .await;
    assert!(mcp::is_ok(&j2), "{j2}");

    let (_st, deck_acme_both) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(
        deck_acme_both["data"]["local_node"]["channels"],
        json!(["v2.ops"])
    );
    let (_st, deck_v2_both) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(
        deck_v2_both["data"]["local_node"]["channels"],
        json!(["ops"])
    );
    assert_eq!(
        node.call(
            "peerpact_peer_list",
            &json!({"project_id": "acme", "include_self": true}),
        )
        .await["data"]["self_node"]["channels"],
        json!(["v2.ops"])
    );
    assert_eq!(
        node.call(
            "peerpact_peer_list",
            &json!({"project_id": "acme.v2", "include_self": true}),
        )
        .await["data"]["self_node"]["channels"],
        json!(["ops"])
    );

    // Independent unsubscribe of "acme" from "v2.ops" must NOT unsubscribe "acme.v2" from "ops"!
    let u1 = node
        .call(
            "peerpact_channel_join",
            &json!({"project_id": "acme", "channel": "v2.ops", "action": "unsubscribe"}),
        )
        .await;
    assert!(mcp::is_ok(&u1), "{u1}");

    let (_st, deck_acme_after) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(deck_acme_after["data"]["local_node"]["channels"], json!([]));
    let (_st, deck_v2_after) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(
        deck_v2_after["data"]["local_node"]["channels"],
        json!(["ops"])
    );
    let (_st, graph_v2_after) = http_json(
        app.clone(),
        "GET",
        "/v1/graph?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(
        graph_v2_after["data"]["groups"]["channels"],
        json!([{"name": "ops", "members": [node.device_fp]}])
    );
    assert_eq!(
        node.call(
            "peerpact_peer_list",
            &json!({"project_id": "acme", "include_self": true}),
        )
        .await["data"]["self_node"]["channels"],
        json!([])
    );
    assert_eq!(
        node.call(
            "peerpact_peer_list",
            &json!({"project_id": "acme.v2", "include_self": true}),
        )
        .await["data"]["self_node"]["channels"],
        json!(["ops"])
    );

    // 3. Legacy-only channel_sub row (without channel_sub_v2) resolves via SQL `channels` table.
    node.store
        .ensure_channel("acme:v2.legacy", "acme", "v2.legacy")
        .await
        .unwrap();
    node.store
        .set_local("channel_sub.acme.v2.legacy", "subscribed")
        .await
        .unwrap();
    let (_st, deck_legacy) =
        http_json(app, "GET", "/v1/deck?project_id=acme", None, None, "").await;
    assert_eq!(
        deck_legacy["data"]["local_node"]["channels"],
        json!(["v2.legacy"])
    );
    assert_eq!(
        node.call(
            "peerpact_peer_list",
            &json!({"project_id": "acme", "include_self": true}),
        )
        .await["data"]["self_node"]["channels"],
        json!(["v2.legacy"])
    );
}

#[tokio::test]
async fn single_sided_channel_join_and_legacy_collision_isolate_deck_graph_and_pending_events() {
    let (node, _id, _dir) = make_node(None, "acme", Some("AliceHTTP")).await;
    let app = control_router(ApiState::new(Arc::clone(&node)));

    peerpact_node::peer::sync::apply(
        &node,
        "11223344",
        &PeerFrame::Board {
            project_id: "acme.v2".to_owned(),
            channel: "ops".to_owned(),
            msg_id: "m-seed-ops".to_owned(),
            text: "seed".to_owned(),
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
    .unwrap();
    assert!(mcp::is_ok(
        &node
            .call(
                "peerpact_channel_join",
                &json!({"project_id": "acme", "channel": "v2.ops", "action": "subscribe"}),
            )
            .await
    ));
    assert!(mcp::is_ok(
        &node
            .call(
                "peerpact_channel_join",
                &json!({"project_id": "acme", "channel": "v2.ops", "action": "mute"}),
            )
            .await
    ));

    let (_st, deck_v2) = http_json(
        app.clone(),
        "GET",
        "/v1/deck?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(deck_v2["data"]["local_node"]["channels"], json!([]));

    let (_st, graph_v2) = http_json(
        app.clone(),
        "GET",
        "/v1/graph?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(
        graph_v2["data"]["groups"]["channels"],
        json!([{"name": "ops", "members": []}])
    );

    let pl_v2 = node
        .call(
            "peerpact_peer_list",
            &json!({"project_id": "acme.v2", "include_self": true}),
        )
        .await;
    assert_eq!(pl_v2["data"]["self_node"]["channels"], json!([]));

    peerpact_node::peer::sync::apply(
        &node,
        "11223344",
        &PeerFrame::Board {
            project_id: "acme.v2".to_owned(),
            channel: "ops".to_owned(),
            msg_id: "m-http-ops".to_owned(),
            text: "ping @#ops".to_owned(),
            seq: Some(2),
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
    .unwrap();

    // Unsubscribed + unmuted on acme.v2:ops => mentions_only returns 0, full pending returns 2.
    let (_st, pending_mentions) = http_json(
        app.clone(),
        "GET",
        "/v1/events/pending?project_id=acme.v2&mentions_only=true",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(pending_mentions["events"], json!([]));

    let (_st, pending_all) = http_json(
        app,
        "GET",
        "/v1/events/pending?project_id=acme.v2",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(pending_all["events"].as_array().unwrap().len(), 2);
    assert_eq!(pending_all["events"][1]["channel_subscribed"], Value::Null);
}

#[tokio::test]
async fn offline_peer_graph_state_initial_offline_import_and_recovery_transitions() {
    use peerpact_node::peer::server::RelayHttpSink;
    use std::time::Duration;

    let proj = "proj-offline-graph";
    let dir_a = tempfile::tempdir().unwrap();
    let db_a = dir_a.path().join("a.db");
    let id_a = Identity::generate();
    let id_a_clone =
        Identity::from_secret_bytes(&id_a.signing_secret_bytes(), &id_a.static_secret_bytes())
            .unwrap();
    let probe_a = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port_a = probe_a.local_addr().unwrap().port();
    drop(probe_a);
    let node_a = Arc::new(
        Node::with_identity(
            Store::open(&db_a).await.unwrap(),
            Ports {
                mcp: 0,
                peer: port_a,
                metrics: 0,
            },
            id_a,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap(),
    );
    node_a.set_sink(node_a.direct_sink());
    let mut task_a = peerpact_node::peer::server::serve_peer(Arc::clone(&node_a))
        .await
        .unwrap();

    // Reserve an unused port for B while B is offline.
    let probe_b = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port_b = probe_b.local_addr().unwrap().port();
    drop(probe_b);
    let dir_b = tempfile::tempdir().unwrap();
    let id_b = Identity::generate();
    let id_b_clone =
        Identity::from_secret_bytes(&id_b.signing_secret_bytes(), &id_b.static_secret_bytes())
            .unwrap();
    let node_b_tmp = Node::with_identity(
        Store::open(&dir_b.path().join("b.db")).await.unwrap(),
        Ports {
            mcp: 0,
            peer: port_b,
            metrics: 0,
        },
        id_b,
        None,
        dir_b.path().join("blobs"),
    )
    .unwrap();
    let card_a = export_peer_auth(
        &node_a,
        &id_a_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            display_name: Some("AliceGraph".into()),
            endpoint: Some(format!("127.0.0.1:{port_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let card_b = export_peer_auth(
        &node_b_tmp,
        &id_b_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            display_name: Some("BobOffline".into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let fp_b = node_b_tmp.device_fp.clone();
    drop(node_b_tmp);

    // Sub-check A0: Initial offline `accept_pair: true` import also reports peer offline.
    {
        let dir_off = tempfile::tempdir().unwrap();
        let id_off = Identity::generate();
        let id_off_clone = Identity::from_secret_bytes(
            &id_off.signing_secret_bytes(),
            &id_off.static_secret_bytes(),
        )
        .unwrap();
        let node_off = Arc::new(
            Node::with_identity(
                Store::open(&dir_off.path().join("off.db")).await.unwrap(),
                Ports::default(),
                id_off,
                None,
                dir_off.path().join("blobs"),
            )
            .unwrap(),
        );
        node_off.set_sink(node_off.direct_sink());
        import_peer_auth(
            &node_off,
            &id_off_clone,
            AuthImportOptions {
                content: Some(card_b.content.clone()),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_peer_offline(
            &node_off,
            proj,
            &fp_b,
            "Part A0 initial offline accept_pair",
        )
        .await;
    }

    // Part A: Initial offline import (`accept_pair: false`) + outbound board_post fails delivery -> peer must appear offline.
    import_peer_auth(
        &node_a,
        &id_a_clone,
        AuthImportOptions {
            content: Some(card_b.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "queued-while-offline"}),
            )
            .await
    ));

    assert_peer_offline(&node_a, proj, &fp_b, "Part A initial offline").await;

    // Part B: Restart node_a from disk -> unacked failed outbox row seeds delivery_failed_peers -> stays offline!
    task_a.abort();
    let _aborted_a = task_a.await;
    drop(node_a);
    let node_a2 = Arc::new(
        Node::with_identity(
            Store::open(&db_a).await.unwrap(),
            Ports {
                mcp: 0,
                peer: port_a,
                metrics: 0,
            },
            Identity::from_secret_bytes(
                &id_a_clone.signing_secret_bytes(),
                &id_a_clone.static_secret_bytes(),
            )
            .unwrap(),
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap(),
    );
    assert_eq!(node_a2.restore_persisted_sessions().await.unwrap(), 1);
    node_a2
        .register_persisted_endpoints(&node_a2.direct_sink())
        .await
        .unwrap();
    node_a2.set_sink(node_a2.direct_sink());
    task_a = peerpact_node::peer::server::serve_peer(Arc::clone(&node_a2))
        .await
        .unwrap();

    assert_peer_offline(&node_a2, proj, &fp_b, "Part B after restart").await;

    // Part C1: B starts listening -> outbox flushes -> peer flips back to online/waiting/direct_tcp.
    let node_b = Arc::new(
        Node::with_identity(
            Store::open(&dir_b.path().join("b.db")).await.unwrap(),
            Ports {
                mcp: 0,
                peer: port_b,
                metrics: 0,
            },
            id_b_clone,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );
    node_b.set_sink(node_b.direct_sink());
    let task_b = peerpact_node::peer::server::serve_peer(Arc::clone(&node_b))
        .await
        .unwrap();
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_auth_import",
                &json!({"content": card_a.content, "role": "collaborator", "accept_pair": false}),
            )
            .await
    ));

    tokio::time::sleep(Duration::from_millis(1_050)).await;
    node_a2.flush_outbox().await;
    let mut recovered_c1 = false;
    for _ in 0..60 {
        let pl = node_a2
            .call("peerpact_peer_list", &json!({"project_id": proj}))
            .await;
        if pl["data"]["peers_online"] == 1
            && pl["data"]["peers"][0]["online"] == true
            && pl["data"]["peers"][0]["transport_path"] == "direct_tcp"
            && node_a2.store.pending_count().await.unwrap_or(1) == 0
            && node_b.store.pending_count().await.unwrap_or(1) == 0
        {
            recovered_c1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered_c1,
        "Part C1: flush_outbox recovery must mark peer online"
    );

    // Part C2: Replace endpoint on node_a2 with dead port -> A posts (marked offline) -> restore port_b & B sends inbound frame -> A marks B online!
    task_b.abort();
    let _aborted_b = task_b.await;
    let dead_probe_c2 = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let dead_port_c2 = dead_probe_c2.local_addr().unwrap().port();
    drop(dead_probe_c2);
    node_a2
        .save_peer_endpoint(&node_b.device_fp, &format!("127.0.0.1:{dead_port_c2}"))
        .await
        .unwrap();
    assert!(mcp::is_ok(
        &node_a2
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "fail-while-b-stopped"}),
            )
            .await
    ));
    assert_peer_offline(&node_a2, proj, &fp_b, "Part C2 before inbound recovery").await;

    node_a2
        .save_peer_endpoint(&node_b.device_fp, &format!("127.0.0.1:{port_b}"))
        .await
        .unwrap();
    let task_b2 = peerpact_node::peer::server::serve_peer(Arc::clone(&node_b))
        .await
        .unwrap();
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "b-back-online-inbound"}),
            )
            .await
    ));
    let mut recovered_c2 = false;
    for _ in 0..60 {
        let pl = node_a2
            .call("peerpact_peer_list", &json!({"project_id": proj}))
            .await;
        if pl["data"]["peers_online"] == 1
            && pl["data"]["peers"][0]["online"] == true
            && pl["data"]["peers"][0]["transport_path"] == "direct_tcp"
        {
            recovered_c2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered_c2,
        "Part C2: authentic inbound frame must mark peer online: a2_pl={}, a2_pend={:?}, b_pend={:?}, a2_flows={:?}, b_flows={:?}",
        node_a2.call("peerpact_peer_list", &json!({"project_id": proj})).await,
        node_a2.store.pending_count().await,
        node_b.store.pending_count().await,
        node_a2.recent_flow_events(Some(proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
        node_b.recent_flow_events(Some(proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
    );

    // Part D: RelayHttpSink open circuit breaker -> offline_outbox / online=false -> clear_peer_backoff recovers.
    let dead_relay_probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let dead_relay_port = dead_relay_probe.local_addr().unwrap().port();
    drop(dead_relay_probe);
    let relay_sink = Arc::new(
        RelayHttpSink::new(
            format!("http://127.0.0.1:{dead_relay_port}"),
            proj,
            node_a2.device_fp.clone(),
        )
        .unwrap(),
    );
    node_a2.set_sink(Arc::clone(&relay_sink) as Arc<dyn FrameSink>);
    for _ in 0..5 {
        let _err = relay_sink.submit(proj, &node_b.device_fp, b"{}").await;
    }
    assert!(relay_sink.is_peer_circuit_open(&node_b.device_fp));
    assert_eq!(
        node_a2.peer_transport_path(proj, &node_b.device_fp),
        "offline_outbox"
    );
    let pl_breaker = node_a2
        .call("peerpact_peer_list", &json!({"project_id": proj}))
        .await;
    assert_eq!(pl_breaker["data"]["peers_online"], 0);
    assert_eq!(pl_breaker["data"]["peers"][0]["online"], false);

    // Clear relay cooldown/breaker -> returns online & relay_ws_http!
    relay_sink.clear_peer_cooldown(&node_b.device_fp).await;
    assert!(!relay_sink.is_peer_circuit_open(&node_b.device_fp));
    assert_eq!(
        node_a2.peer_transport_path(proj, &node_b.device_fp),
        "relay_ws_http"
    );
    let pl_cleared = node_a2
        .call("peerpact_peer_list", &json!({"project_id": proj}))
        .await;
    assert_eq!(pl_cleared["data"]["peers_online"], 1);
    assert_eq!(pl_cleared["data"]["peers"][0]["online"], true);

    task_a.abort();
    task_b2.abort();
}

async fn assert_peer_offline(n: &Arc<Node>, proj: &str, fp_b: &str, label: &str) {
    let pl = n
        .call("peerpact_peer_list", &json!({"project_id": proj}))
        .await;
    assert_eq!(pl["data"]["peers_online"], 0, "{label}: {pl}");
    assert_eq!(pl["data"]["peers"][0]["online"], false, "{label}: {pl}");
    assert_eq!(
        pl["data"]["peers"][0]["activity_state"], "offline",
        "{label}: {pl}"
    );
    assert_eq!(
        pl["data"]["peers"][0]["transport_path"], "offline_outbox",
        "{label}: {pl}"
    );

    let st = n.call("peerpact_status", &json!({})).await;
    assert_eq!(st["data"]["peers_online"], 0, "{label}: {st}");

    let app = control_router(ApiState::new(Arc::clone(n)));
    let (sc_g, graph) = http_json(
        app.clone(),
        "GET",
        &format!("/v1/graph?project_id={proj}"),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(sc_g, StatusCode::OK);
    assert_eq!(
        graph["data"]["stats"]["online_nodes"], 1,
        "{label}: {graph}"
    );
    let peer_gn = graph["data"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node_v| node_v["id"] == fp_b)
        .expect("peer node in graph");
    assert_eq!(peer_gn["online"], false, "{label}: {peer_gn}");
    assert_eq!(peer_gn["activity_state"], "offline", "{label}: {peer_gn}");
    assert_eq!(
        peer_gn["transport_path"], "offline_outbox",
        "{label}: {peer_gn}"
    );
    let t_edge = graph["data"]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "transport" && e["to"] == fp_b)
        .expect("transport edge in graph");
    assert_eq!(t_edge["state"], "offline", "{label}: {t_edge}");
    assert_eq!(t_edge["label"], "offline_outbox", "{label}: {t_edge}");

    let (sc_d, deck) = http_json(
        app,
        "GET",
        &format!("/v1/deck?project_id={proj}"),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(sc_d, StatusCode::OK);
    assert_eq!(deck["data"]["peers"][0]["online"], false, "{label}: {deck}");
    assert_eq!(
        deck["data"]["peers"][0]["transport_path"], "offline_outbox",
        "{label}: {deck}"
    );
}

#[tokio::test]
async fn direct_tcp_four_node_graph_observer_concurrent_catchup_and_revoke() {
    use peerpact_node::bound_auth::{
        import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions,
    };
    use peerpact_node::roster::{
        apply_node_membership_record_at, pin_project_authority, MembershipApplyOutcome,
        MembershipRole, MembershipTerm, SignedMembershipRecord,
    };
    use std::time::Duration;

    const PROJ: &str = "graph-m53-direct-tcp";
    const OBS_KIND: &str = "graph.board.observe.v1";
    const OBS_MARKER: &str = "graph.observe.alpha.v1";
    const CTRL_TOKEN: &str = "synthetic-graph-m53-token";

    async fn spawn_tcp_node(
        alias: &str,
    ) -> (
        Arc<Node>,
        Identity,
        u16,
        tokio::task::JoinHandle<()>,
        tempfile::TempDir,
    ) {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback port");
        let peer_port = probe.local_addr().unwrap().port();
        drop(probe);
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open_with_additive_migrations(&dir.path().join("replica.db"))
            .await
            .expect("store");
        let identity = Identity::generate();
        let id_clone = Identity::from_secret_bytes(
            &identity.signing_secret_bytes(),
            &identity.static_secret_bytes(),
        )
        .expect("clone identity");
        let node = Arc::new(
            Node::with_identity(
                store,
                Ports {
                    mcp: 0,
                    peer: peer_port,
                    metrics: 0,
                },
                identity,
                None,
                dir.path().join("blobs"),
            )
            .expect("node"),
        );
        node.store.set_local("alias", alias).await.expect("alias");
        node.set_sink(node.direct_sink());
        let peer_task = peerpact_node::peer::server::serve_peer(Arc::clone(&node))
            .await
            .expect("start serve_peer");
        (node, id_clone, peer_port, peer_task, dir)
    }

    async fn reopen_tcp_node(
        old: Option<Arc<Node>>,
        id: &Identity,
        port: u16,
        dir: &std::path::Path,
        peer_task: Option<tokio::task::JoinHandle<()>>,
    ) -> (Arc<Node>, tokio::task::JoinHandle<()>) {
        if let Some(task) = peer_task {
            task.abort();
            let _aborted = task.await;
        }
        drop(old);
        let store = Store::open_with_additive_migrations(&dir.join("replica.db"))
            .await
            .expect("reopen store");
        let own =
            Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes())
                .expect("clone id");
        let node = Arc::new(
            Node::with_identity(
                store,
                Ports {
                    mcp: 0,
                    peer: port,
                    metrics: 0,
                },
                own,
                None,
                dir.join("blobs"),
            )
            .expect("reopen node"),
        );
        node.set_sink(node.direct_sink());
        node.restore_persisted_sessions().await.unwrap();
        let task = peerpact_node::peer::server::serve_peer(Arc::clone(&node))
            .await
            .expect("restart serve_peer");
        (node, task)
    }

    fn bound_opts(project: &str, name: &str, port: u16) -> BoundAuthOptions {
        BoundAuthOptions {
            project_id: project.to_owned(),
            display_name: name.to_owned(),
            peer_endpoint: Some(format!("127.0.0.1:{port}")),
            relay_url: None,
            ttl_secs: 600,
        }
    }

    async fn pair_v2(
        opener: &Node,
        opener_name: &str,
        opener_port: u16,
        responder: &Node,
        responder_name: &str,
        responder_port: u16,
    ) {
        let open = open_bound_auth(opener, bound_opts(PROJ, opener_name, opener_port))
            .await
            .unwrap();
        let reply = reply_bound_auth(
            responder,
            &open,
            bound_opts(PROJ, responder_name, responder_port),
            "collaborator",
        )
        .await
        .unwrap();
        import_bound_reply(opener, &reply, PROJ, "collaborator")
            .await
            .unwrap();
        assert!(opener.direct_sink().has_endpoint(&responder.device_fp));
        assert!(responder.direct_sink().has_endpoint(&opener.device_fp));
    }

    async fn set_policy(node: &Arc<Node>, body: Value) -> StatusCode {
        let app = control_router(ApiState::with_control_token(
            Arc::clone(node),
            Some(CTRL_TOKEN.to_owned()),
        ));
        let (status, _) = http_json(
            app,
            "POST",
            "/v1/graph/observation-policy",
            Some(CTRL_TOKEN),
            Some("application/json"),
            &body.to_string(),
        )
        .await;
        status
    }

    async fn observed_edges(node: &Arc<Node>) -> Vec<Value> {
        let app = control_router(ApiState::with_control_token(
            Arc::clone(node),
            Some(CTRL_TOKEN.to_owned()),
        ));
        let (status, body) = http_json(
            app,
            "GET",
            &format!("/v1/graph?project_id={PROJ}"),
            Some(CTRL_TOKEN),
            None,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| {
                e["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("observed:"))
            })
            .cloned()
            .collect()
    }

    async fn obs_count(node: &Node) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events WHERE project_id=? AND kind=?")
            .bind(PROJ)
            .bind(OBS_KIND)
            .fetch_one(node.store.pool())
            .await
            .unwrap()
    }

    async fn wait_outbox_empty(nodes: &[&Arc<Node>], label: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let mut pending = 0i64;
            for n in nodes {
                let _flushed = n.flush_outbox().await;
                pending += n.store.pending_count().await.unwrap();
            }
            if pending == 0 {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{label}: outbox stayed non-empty (pending={pending})"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn assert_no_hash_mismatch(nodes: &[(&str, &Arc<Node>)], label: &str) {
        for (name, n) in nodes {
            let diag = n.call("peerpact_diagnostics", &json!({})).await;
            let text = diag.to_string();
            assert!(
                !text.contains("hash_mismatch"),
                "{label}: node {name} recorded hash_mismatch in diagnostics: {text}"
            );
        }
    }

    let (a, _id_a, port_a, task_a, _dir_a) = spawn_tcp_node("AliceObs").await;
    let (b, id_b, port_b, task_b, _dir_b) = spawn_tcp_node("BobObs").await;
    let (c, id_c, port_c, task_c, dir_c) = spawn_tcp_node("CarolObs").await;
    let (d, _id_d, _port_d, task_d, _dir_d) = spawn_tcp_node("DaveUnpaired").await;

    pair_v2(&a, "AliceObs", port_a, &b, "BobObs", port_b).await;
    pair_v2(&a, "AliceObs", port_a, &c, "CarolObs", port_c).await;
    pair_v2(&b, "BobObs", port_b, &c, "CarolObs", port_c).await;

    // Install observation policies; deny wrong project and unpaired peer D.
    assert_eq!(
        set_policy(
            &a,
            json!({
                "project_id": PROJ,
                "share_board_edges": true,
                "share_with": [c.public_identity()],
                "accept_from": [],
            }),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        set_policy(
            &b,
            json!({
                "project_id": PROJ,
                "share_board_edges": true,
                "share_with": [c.public_identity()],
                "accept_from": [],
            }),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        set_policy(
            &c,
            json!({
                "project_id": PROJ,
                "share_board_edges": false,
                "share_with": [],
                "accept_from": [a.public_identity(), b.public_identity()],
            }),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        set_policy(
            &c,
            json!({
                "project_id": "wrong-project",
                "share_board_edges": false,
                "share_with": [],
                "accept_from": [a.public_identity()],
            }),
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set_policy(
            &c,
            json!({
                "project_id": PROJ,
                "share_board_edges": false,
                "share_with": [],
                "accept_from": [d.public_identity()],
            }),
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set_policy(
            &a,
            json!({
                "project_id": PROJ,
                "share_board_edges": true,
                "share_with": [d.public_identity()],
                "accept_from": [],
            }),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // Concurrent burst of directed Board posts A->B and B->A, forcing simultaneous
    // local_persisted + recipient_persisted direct-TCP observation writes on C.
    let burst_per_dir = 8usize;
    let total_burst = burst_per_dir * 2;
    let mut joins = tokio::task::JoinSet::new();
    for i in 0..burst_per_dir {
        let a_c = Arc::clone(&a);
        let b_fp = b.device_fp.clone();
        joins.spawn(async move {
            let res = a_c
                .call(
                    "peerpact_board_post",
                    &json!({
                        "project_id": PROJ,
                        "to": b_fp,
                        "channel": "general",
                        "text": format!("PRIVATE_AB_BURST_{i}"),
                        "markers": [OBS_MARKER],
                        "thread_id": format!("priv-ab-{i}"),
                    }),
                )
                .await;
            assert_eq!(res["ok"], true, "{res}");
        });
        let b_c = Arc::clone(&b);
        let a_fp = a.device_fp.clone();
        joins.spawn(async move {
            let res = b_c
                .call(
                    "peerpact_board_post",
                    &json!({
                        "project_id": PROJ,
                        "to": a_fp,
                        "channel": "general",
                        "text": format!("PRIVATE_BA_BURST_{i}"),
                        "markers": [OBS_MARKER],
                        "thread_id": format!("priv-ba-{i}"),
                    }),
                )
                .await;
            assert_eq!(res["ok"], true, "{res}");
        });
    }
    while let Some(joined) = joins.join_next().await {
        joined.unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (_fa, _fb, _fc) = tokio::join!(a.flush_outbox(), b.flush_outbox(), c.flush_outbox());
        let rows = obs_count(&c).await;
        let pend = a.store.pending_count().await.unwrap()
            + b.store.pending_count().await.unwrap()
            + c.store.pending_count().await.unwrap();
        if rows == (total_burst * 2) as i64 && pend == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "concurrent burst did not converge on C: obs_rows={rows} expected={} pending={pend} diag_a={} diag_b={} diag_c={}",
            total_burst * 2,
            a.call("peerpact_diagnostics", &json!({})).await,
            b.call("peerpact_diagnostics", &json!({})).await,
            c.call("peerpact_diagnostics", &json!({})).await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_no_hash_mismatch(&[("a", &a), ("b", &b), ("c", &c)], "concurrent burst").await;

    let edges = observed_edges(&c).await;
    assert_eq!(edges.len(), total_burst, "{edges:?}");
    assert!(edges.iter().all(|e| e["state"] == "recipient_reported"));
    let c_boards: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE project_id=? AND kind='board'")
            .bind(PROJ)
            .fetch_one(c.store.pool())
            .await
            .unwrap();
    assert_eq!(c_boards, 0);
    let c_wakes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM direct_wake_projections")
        .fetch_one(c.store.pool())
        .await
        .unwrap();
    assert_eq!(c_wakes, 0);
    assert_eq!(c.events.head_seq(), 0);
    let details: Vec<String> =
        sqlx::query_scalar("SELECT detail_json FROM telemetry_events WHERE kind=?")
            .bind(OBS_KIND)
            .fetch_all(c.store.pool())
            .await
            .unwrap();
    assert!(details.iter().all(|d| !d.contains("PRIVATE_AB_BURST_")
        && !d.contains("PRIVATE_BA_BURST_")
        && !d.contains("priv-ab-")
        && !d.contains("priv-ba-")));

    // Stop C (offline observer) -> B->A reply -> restart C -> catch-up replay.
    let fp_c_orig = c.device_fp.clone();
    task_c.abort();
    let _aborted_c = task_c.await;
    drop(c);

    let reply_post = b
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJ,
                "to": a.device_fp,
                "channel": "general",
                "text": "PRIVATE_OFFLINE_REPLY",
                "markers": [OBS_MARKER],
            }),
        )
        .await;
    assert_eq!(reply_post["ok"], true, "{reply_post}");
    // Deliver B->A while C is down (direct TCP to C fails and stays in outbox).
    let off_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let (_fa, _fb) = tokio::join!(a.flush_outbox(), b.flush_outbox());
        let a_got: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE project_id=? AND msg_id=?")
                .bind(PROJ)
                .bind(reply_post["data"]["msg_id"].as_str().unwrap())
                .fetch_one(a.store.pool())
                .await
                .unwrap();
        if a_got == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < off_deadline,
            "B->A reply did not deliver while C offline"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (c, task_c) = reopen_tcp_node(None, &id_c, port_c, dir_c.path(), None).await;
    assert_eq!(c.device_fp, fp_c_orig);
    // Let the normal 1s peer retry backoff elapse without private helpers.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let catchup_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let (_fa, _fb) = tokio::join!(a.flush_outbox(), b.flush_outbox());
        if obs_count(&c).await == ((total_burst + 1) * 2) as i64 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < catchup_deadline,
            "C catch-up failed: obs_rows={}",
            obs_count(&c).await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_outbox_empty(&[&a, &b, &c], "after C catch-up").await;
    assert_no_hash_mismatch(&[("a", &a), ("b", &b), ("c", &c)], "after C catch-up").await;

    let mut ids_before: BTreeSet<String> = observed_edges(&c)
        .await
        .into_iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids_before.len(), total_burst + 1);
    let rows_before = obs_count(&c).await;

    // Second restart of C: identity, observed edge IDs, and telemetry row count stay identical.
    let (c, task_c) = reopen_tcp_node(Some(c), &id_c, port_c, dir_c.path(), Some(task_c)).await;
    assert_eq!(c.device_fp, fp_c_orig);
    let ids_after: BTreeSet<String> = observed_edges(&c)
        .await
        .into_iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids_after, ids_before);
    assert_eq!(obs_count(&c).await, rows_before);

    // Policy withdrawal hides edges; re-approval restores them with pins preserved.
    assert_eq!(
        set_policy(
            &c,
            json!({
                "project_id": PROJ,
                "share_board_edges": false,
                "share_with": [],
                "accept_from": [],
            }),
        )
        .await,
        StatusCode::OK
    );
    assert!(observed_edges(&c).await.is_empty());
    assert_eq!(
        set_policy(
            &c,
            json!({
                "project_id": PROJ,
                "share_board_edges": false,
                "share_with": [],
                "accept_from": [a.public_identity(), b.public_identity()],
            }),
        )
        .await,
        StatusCode::OK
    );
    ids_before = observed_edges(&c)
        .await
        .into_iter()
        .map(|e| e["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids_before.len(), total_burst + 1);

    // Timed membership revocation of A blocks subsequent A->C observations.
    let t_auth = peerpact_store::now_ms();
    pin_project_authority(&c.store, PROJ, &id_b.public(), t_auth)
        .await
        .unwrap();
    let grant_a = SignedMembershipRecord::create_grant(
        &id_b,
        PROJ,
        a.public_identity(),
        1,
        t_auth,
        MembershipTerm::Days15,
        MembershipRole::Collaborator,
    )
    .unwrap();
    assert_eq!(
        apply_node_membership_record_at(&c, &grant_a, t_auth)
            .await
            .unwrap(),
        MembershipApplyOutcome::Applied
    );
    let t_revoke = peerpact_store::now_ms().max(t_auth + 50);
    let revoke_a = SignedMembershipRecord::create_revoke(
        &id_b,
        PROJ,
        a.public_identity(),
        2,
        t_revoke,
        MembershipRole::Collaborator,
    )
    .unwrap();
    assert_eq!(
        apply_node_membership_record_at(&c, &revoke_a, t_revoke)
            .await
            .unwrap(),
        MembershipApplyOutcome::Applied
    );
    assert!(observed_edges(&c).await.is_empty());
    let rows_pre_revoked = obs_count(&c).await;
    let fake_edge = blake3::hash(b"post-revoke-edge").to_hex().to_string();
    let obs_after_revoke = json!({
        "schema": 1,
        "project_id": PROJ,
        "edge_id": fake_edge,
        "from": a.public_identity(),
        "to": b.public_identity(),
        "phase": "local_persisted",
        "created_at_ms": peerpact_store::now_ms(),
    });
    let frame = PeerFrame::Telemetry {
        project_id: PROJ.to_owned(),
        kind: OBS_KIND.to_owned(),
        severity: "info".to_owned(),
        detail_json: obs_after_revoke.to_string(),
    };
    let sealed = a.seal_for(PROJ, &c.device_fp, &frame).unwrap().unwrap();
    assert_eq!(
        c.handle_inbound_frame(&sealed).await.unwrap_err(),
        ErrorCode::PeerRevoked
    );
    assert_eq!(obs_count(&c).await, rows_pre_revoked);

    for t in [task_a, task_b, task_c, task_d] {
        t.abort();
        let _done = t.await;
    }
}
