//! Two-node end-to-end tests over an in-process opaque relay.
//!
//! Every test drives the public MCP tool surface (`Node::call`), real SPAKE2
//! pairing (`peerpact_pair_create`, `peerpact_pair_join`, `host_pair_answer`,
//! `observe_relay_bytes`), a real [`Relay`] via [`InProcessRelaySink`], sealed
//! frame delivery (`Node::handle_inbound_frame`), and the loopback HTTP
//! `/v1/events/pending` router (`control_router`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::mcp;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::{FrameSink, InProcessRelaySink, Node, PairingRequest, Ports, SealedFrame};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::{json, Value};
use tower::ServiceExt;

const PROJECT_ID: &str = "proj-e2e";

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

/// Build a node with a fresh identity, its own SQLite store, and an in-process relay sink.
async fn make_node(relay: &Relay, project_id: &str) -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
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
    let fp = node.device_fp.clone();
    relay
        .register_in(project_id, &fp)
        .expect("register relay mailbox");
    let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(relay.clone(), fp));
    node.set_sink(sink);
    (node, dir)
}

/// Run the full three-message SPAKE2 handshake between `host` and `joiner`.
async fn pair_nodes(host: &Node, joiner: &Node, relay: &Relay, project_id: &str) -> String {
    let prior_host = host.peers_online();
    let prior_joiner = joiner.peers_online();
    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": project_id, "role": "collaborator"}),
        )
        .await;
    assert!(mcp::is_ok(&created), "pair_create failed: {created}");
    let code = created["data"]["code"]
        .as_str()
        .expect("pairing code")
        .to_owned();

    let join_r1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id}),
        )
        .await;
    assert!(mcp::is_ok(&join_r1), "pair_join round 1 failed: {join_r1}");
    let request: PairingRequest =
        serde_json::from_value(join_r1["data"]["request"].clone()).expect("pairing request");

    let response = host
        .host_pair_answer(&request)
        .await
        .expect("host answers pairing request");
    let response_json = serde_json::to_string(&response).expect("serialize pairing response");

    let join_r2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code,
                "project_id": project_id,
                "response": response_json,
            }),
        )
        .await;
    assert!(mcp::is_ok(&join_r2), "pair_join round 2 failed: {join_r2}");

    // Round 2 submitted `PairingProof` to the host's mailbox through `InProcessRelaySink`.
    let proof_frames = drain_and_ack(relay, project_id, &host.device_fp);
    assert_eq!(proof_frames.len(), 1, "expected one pairing proof frame");
    assert!(
        !String::from_utf8_lossy(&proof_frames[0].ciphertext).contains(&code),
        "pairing code must never travel over the relay"
    );
    host.observe_relay_bytes(&proof_frames[0].ciphertext)
        .await
        .expect("host completes pairing from relay-delivered proof");

    assert_eq!(
        host.peers_online(),
        prior_host + 1,
        "host established one additional session"
    );
    assert!(host.established_peers().contains(&joiner.device_fp));
    assert_eq!(
        joiner.peers_online(),
        prior_joiner + 1,
        "joiner established one additional session"
    );
    assert!(joiner.established_peers().contains(&host.device_fp));
    assert!(
        relay
            .drain_in(project_id, &joiner.device_fp)
            .expect("joiner mailbox")
            .is_empty(),
        "joiner mailbox starts clean after pairing"
    );
    code
}

/// Query `/v1/events/pending?since=0` through the real loopback axum router.
async fn get_pending_events(node: &Arc<Node>) -> Value {
    let app = control_router(ApiState::new(Arc::clone(node)));
    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/events/pending?since=0")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid JSON response")
}

/// Assert that `needle` appears in neither the forwarded bytes nor the relay log.
fn assert_relay_opaque(relay: &Relay, ciphertext: &[u8], needle: &str) {
    assert!(
        !ciphertext
            .windows(needle.len())
            .any(|window| window == needle.as_bytes()),
        "relay ciphertext leaked plaintext marker"
    );
    assert!(
        !relay.rendered_log().contains(needle),
        "relay log leaked plaintext marker"
    );
}

#[tokio::test]
async fn two_nodes_pair_and_exchange_sealed_board_messages_over_opaque_relay() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay, PROJECT_ID).await;
    let (joiner, _joiner_dir) = make_node(&relay, PROJECT_ID).await;

    let _code = pair_nodes(&host, &joiner, &relay, PROJECT_ID).await;

    // 1. Host posts a board message -> sealed -> relay -> joiner replica + /v1/events/pending.
    let host_secret = "HOST-SECRET-PAYLOAD-42a9";
    let posted = host
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT_ID, "channel": "general", "text": host_secret}),
        )
        .await;
    assert!(mcp::is_ok(&posted), "host board_post failed: {posted}");

    let to_joiner = drain_and_ack(&relay, PROJECT_ID, &joiner.device_fp);
    assert_eq!(to_joiner.len(), 1, "one sealed frame queued for joiner");
    assert_relay_opaque(&relay, &to_joiner[0].ciphertext, host_secret);

    let sealed_to_joiner: SealedFrame =
        serde_json::from_slice(&to_joiner[0].ciphertext).expect("decode sealed frame");
    let (outsider, _outsider_dir) = make_node(&relay, PROJECT_ID).await;
    assert_ne!(sealed_to_joiner.ciphertext, host_secret.as_bytes());
    assert!(!sealed_to_joiner
        .ciphertext
        .windows(host_secret.len())
        .any(|w| w == host_secret.as_bytes()));
    assert_eq!(
        outsider
            .handle_inbound_frame(&sealed_to_joiner)
            .await
            .unwrap_err(),
        ErrorCode::NotPaired
    );
    assert!(outsider.events.pending(0).is_empty());
    let joiner_outcome = joiner
        .handle_inbound_frame(&sealed_to_joiner)
        .await
        .expect("joiner opens and applies host frame");
    assert_eq!(joiner_outcome.written, 1);
    assert!(joiner_outcome.event.is_some());

    let joiner_board = joiner
        .call(
            "peerpact_board_read",
            &json!({"project_id": PROJECT_ID, "channel": "general"}),
        )
        .await;
    assert!(mcp::is_ok(&joiner_board));
    let joiner_msgs = joiner_board["data"]["messages"]
        .as_array()
        .expect("joiner messages array");
    assert_eq!(joiner_msgs.len(), 1);
    assert_eq!(
        joiner_msgs[0]["author_fp"].as_str(),
        Some(host.device_fp.as_str())
    );
    assert!(joiner_msgs[0]["body"]
        .as_str()
        .expect("message body")
        .contains(host_secret));

    let joiner_pending = get_pending_events(&joiner).await;
    assert_eq!(joiner_pending["count"], 1);
    assert_eq!(joiner_pending["events"][0]["body"], host_secret);
    assert_eq!(joiner_pending["events"][0]["author_fp"], host.device_fp);

    // 2. Joiner replies -> sealed -> relay -> host replica + /v1/events/pending.
    let joiner_secret = "JOINER-REPLY-PAYLOAD-7f1e";
    let replied = joiner
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT_ID, "channel": "general", "text": joiner_secret}),
        )
        .await;
    assert!(mcp::is_ok(&replied), "joiner board_post failed: {replied}");

    let to_host = drain_and_ack(&relay, PROJECT_ID, &host.device_fp);
    assert_eq!(to_host.len(), 1, "one sealed reply queued for host");
    assert_relay_opaque(&relay, &to_host[0].ciphertext, joiner_secret);

    let sealed_to_host: SealedFrame =
        serde_json::from_slice(&to_host[0].ciphertext).expect("decode sealed reply");
    let host_outcome = host
        .handle_inbound_frame(&sealed_to_host)
        .await
        .expect("host opens and applies joiner reply");
    assert_eq!(host_outcome.written, 1);
    assert!(host_outcome.event.is_some());

    let host_board = host
        .call(
            "peerpact_board_read",
            &json!({"project_id": PROJECT_ID, "channel": "general"}),
        )
        .await;
    assert!(mcp::is_ok(&host_board));
    let host_msgs = host_board["data"]["messages"]
        .as_array()
        .expect("host messages array");
    assert_eq!(host_msgs.len(), 2);
    assert!(host_msgs[1]["body"]
        .as_str()
        .expect("reply body")
        .contains(joiner_secret));

    let host_pending = get_pending_events(&host).await;
    assert_eq!(host_pending["count"], 1);
    assert_eq!(host_pending["events"][0]["body"], joiner_secret);
    assert_eq!(host_pending["events"][0]["author_fp"], joiner.device_fp);
}

#[tokio::test]
async fn wrong_pairing_code_fails_with_hash_mismatch() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay, PROJECT_ID).await;
    let (joiner, _joiner_dir) = make_node(&relay, PROJECT_ID).await;

    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": PROJECT_ID, "role": "observer"}),
        )
        .await;
    assert!(mcp::is_ok(&created));
    let code = created["data"]["code"].as_str().expect("code");
    let wrong_code = if code == "AAAAAA" { "BBBBBB" } else { "AAAAAA" };

    let join_r1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": wrong_code, "project_id": PROJECT_ID}),
        )
        .await;
    assert!(mcp::is_ok(&join_r1));
    let request: PairingRequest =
        serde_json::from_value(join_r1["data"]["request"].clone()).expect("pairing request");

    let response = host
        .host_pair_answer(&request)
        .await
        .expect("SPAKE2 answer succeeds before transcript key confirmation");
    let response_json = serde_json::to_string(&response).expect("serialize response");

    let join_r2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": wrong_code,
                "project_id": PROJECT_ID,
                "response": response_json,
            }),
        )
        .await;
    assert!(!mcp::is_ok(&join_r2), "wrong code must not succeed");
    assert_eq!(mcp::error_code(&join_r2), Some(ErrorCode::HashMismatch));
    assert_eq!(host.peers_online(), 0);
    assert_eq!(joiner.peers_online(), 0);
}

#[tokio::test]
async fn revoked_peer_frames_are_rejected_with_peer_revoked() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay, PROJECT_ID).await;
    let (joiner, _joiner_dir) = make_node(&relay, PROJECT_ID).await;

    let _code = pair_nodes(&host, &joiner, &relay, PROJECT_ID).await;

    let revoked = host
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint": joiner.device_fp}),
        )
        .await;
    assert!(mcp::is_ok(&revoked), "pair_revoke failed: {revoked}");
    assert_eq!(host.peers_online(), 0, "revocation drops live session");

    let post = joiner
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT_ID, "channel": "general", "text": "after revocation"}),
        )
        .await;
    assert!(mcp::is_ok(&post));

    let forwarded = drain_and_ack(&relay, PROJECT_ID, &host.device_fp);
    assert_eq!(forwarded.len(), 1);
    let sealed: SealedFrame =
        serde_json::from_slice(&forwarded[0].ciphertext).expect("decode sealed frame");

    let err = host
        .handle_inbound_frame(&sealed)
        .await
        .expect_err("revoked peer frame must be rejected");
    assert_eq!(err, ErrorCode::PeerRevoked);

    let board = host
        .call(
            "peerpact_board_read",
            &json!({"project_id": PROJECT_ID, "channel": "general"}),
        )
        .await;
    assert!(mcp::is_ok(&board));
    assert!(
        board["data"]["messages"]
            .as_array()
            .expect("messages array")
            .is_empty(),
        "revoked frame must not be persisted"
    );
    assert!(
        host.events.pending(0).is_empty(),
        "revoked frame must not wake host"
    );
}

/// Actual sealed file packets between two independent stores; interruption at
/// exactly three of five chunks, then restore the receiving node's identity,
/// pairing session and transfer cursor without restarting the transfer.
#[tokio::test]
async fn artifact_transfer_resumes_at_sixty_percent_after_receiver_restart() {
    let relay = Relay::with_auth(peerpact_relay::RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay_server = relay.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, peerpact_relay::relay_router(relay_server))
            .await
            .unwrap()
    });
    async fn setup(relay: &Relay, url: &str, base: &std::path::Path) -> Arc<Node> {
        let (id, _) = peerpact_node::identity::load_or_create(&base.join("identity.key")).unwrap();
        let store = Store::open(&base.join("replica.db")).await.unwrap();
        let ws = base.join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        let n = Arc::new(
            Node::with_identity(
                store,
                Ports::default(),
                id,
                Some(ws.clone()),
                base.join("blobs"),
            )
            .unwrap(),
        );
        relay.register_in(PROJECT_ID, &n.device_fp).unwrap();
        n.set_sink(Arc::new(
            peerpact_node::RelayHttpSink::new(url, PROJECT_ID, n.device_fp.clone())
                .unwrap()
                .with_signing_key(n.signing_secret_bytes()),
        ));
        let bind = n
            .call(
                "peerpact_workspace_bind",
                &json!({"abs_root":ws,"project_id":PROJECT_ID}),
            )
            .await;
        assert!(mcp::is_ok(&bind), "{bind}");
        n
    }
    async fn call(node: &Node, args: Value) -> Value {
        let mut args = args;
        args["project_id"] = json!(PROJECT_ID);
        let x = node.call("peerpact_artifact_transfer", &args).await;
        assert!(mcp::is_ok(&x), "artifact {args}: {x}");
        x["data"].clone()
    }
    async fn deliver(relay: &Relay, node: &Node) -> usize {
        let frames = drain_and_ack(relay, PROJECT_ID, &node.device_fp);
        for f in &frames {
            let sealed: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node.handle_inbound_frame(&sealed)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "delivery receiver={} sender={} seq={} kind={:?}: {e:?}",
                        node.device_fp, sealed.header.sender, sealed.header.seq, sealed.header.kind
                    )
                });
        }
        let _flushed = node.flush_outbox().await;
        frames.len()
    }
    let ad = tempfile::tempdir().unwrap();
    let bd = tempfile::tempdir().unwrap();
    let a = setup(&relay, &url, ad.path()).await;
    let mut b = setup(&relay, &url, bd.path()).await;
    pair_nodes(&a, &b, &relay, PROJECT_ID).await;
    let oversized = ad.path().join("workspace/too-big.bin");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(2 * 1024 * 1024 * 1024 + 1)
        .unwrap();
    let refused=a.call("peerpact_artifact_transfer",&json!({"action":"offer","project_id":PROJECT_ID,"rel_path":"too-big.bin","peer_fp":b.device_fp})).await;
    assert!(!mcp::is_ok(&refused));
    std::fs::remove_file(oversized).unwrap();
    let bytes = (0..5 * 65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    std::fs::write(ad.path().join("workspace/report.bin"), &bytes).unwrap();
    let offered = call(
        &a,
        json!({"action":"offer","rel_path":"report.bin","peer_fp":b.device_fp}),
    )
    .await;
    let id = offered["id"].as_str().unwrap().to_owned();
    assert_eq!(deliver(&relay, &b).await, 1);
    assert_eq!(
        call(&b, json!({"action":"status","id":id})).await["state"],
        "offered"
    );
    assert!(!bd.path().join("workspace/report.bin").exists());
    let denied = b
        .call(
            "peerpact_artifact_transfer",
            &json!({"action":"pull","id":id,"project_id":PROJECT_ID}),
        )
        .await;
    assert!(!mcp::is_ok(&denied));
    use peerpact_node::artifact_transfer::Packet;
    use peerpact_node::PeerFrame;
    let packet = |hash: String| PeerFrame::Artifact {
        project_id: PROJECT_ID.into(),
        packet: Packet::Data {
            id: id.clone(),
            index: 0,
            hash,
            bytes_hex: hex::encode(&bytes[..65536]),
        },
    };
    call(&b, json!({"action":"accept","id":id})).await;
    for i in 0..3 {
        call(&b, json!({"action":"pull","id":id})).await;
        if i == 0 {
            let wrong = a
                .seal_for(PROJECT_ID, &b.device_fp, &packet("00".repeat(32)))
                .unwrap()
                .unwrap();
            assert_eq!(
                b.handle_inbound_frame(&wrong).await.unwrap_err(),
                ErrorCode::HashMismatch
            );
            assert_eq!(
                call(&b, json!({"action":"status","id":id})).await["received_chunks"],
                0
            );
        }
        assert_eq!(deliver(&relay, &a).await, 1);
        assert_eq!(deliver(&relay, &b).await, 1);
        if i == 0 {
            let duplicate = a
                .seal_for(
                    PROJECT_ID,
                    &b.device_fp,
                    &packet(blake3::hash(&bytes[..65536]).to_hex().to_string()),
                )
                .unwrap()
                .unwrap();
            b.handle_inbound_frame(&duplicate).await.unwrap();
            let wrong = a
                .seal_for(PROJECT_ID, &b.device_fp, &packet("00".repeat(32)))
                .unwrap()
                .unwrap();
            assert_eq!(
                b.handle_inbound_frame(&wrong).await.unwrap_err(),
                ErrorCode::HashMismatch
            );
        }
        assert_eq!(
            call(&b, json!({"action":"status","id":id})).await["received_chunks"],
            i + 1
        );
    }
    tracing::debug!("receiver restart");
    let fp = b.device_fp.clone();
    drop(b);
    b = setup(&relay, &url, bd.path()).await;
    assert_eq!(b.device_fp, fp);
    assert_eq!(b.restore_persisted_sessions().await.unwrap(), 1);
    assert_eq!(
        call(&b, json!({"action":"status","id":id})).await["received_chunks"],
        3
    );
    for i in 3..5 {
        let result = call(&b, json!({"action":"pull","id":id})).await;
        // Outbox failure backoff is not a transfer failure. Wait for the already
        // queued sealed pull; do not issue a new pull during route recovery.
        let mut delivered = 0;
        for _ in 0..25 {
            delivered = deliver(&relay, &a).await;
            if delivered > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let _flushed = b.flush_outbox().await;
        }
        let pending: (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(MAX(next_attempt_at), 0) FROM outbox WHERE acked_at IS NULL",
        )
        .fetch_one(b.store.pool())
        .await
        .unwrap();
        assert_eq!(delivered,1,"post-restart pull {i}: result={result} pending={pending:?} relay_watermark={} diagnostics={}",relay.watermark(PROJECT_ID,&b.device_fp),b.call("peerpact_diagnostics",&json!({})).await);
        assert_eq!(deliver(&relay, &b).await, 1);
        assert_eq!(
            call(&b, json!({"action":"status","id":id})).await["received_chunks"],
            i + 1
        );
    }
    assert_eq!(
        call(&b, json!({"action":"status","id":id})).await["state"],
        "complete"
    );
    assert_eq!(deliver(&relay, &a).await, 1);
    assert_eq!(
        call(&a, json!({"action":"status","id":id})).await["state"],
        "complete"
    );
    assert!(!bd.path().join("workspace/report.bin").exists());
    let traversal=b.call("peerpact_artifact_transfer",&json!({"action":"materialize","id":id,"project_id":PROJECT_ID,"rel_path":"../escape.bin"})).await;
    assert!(!mcp::is_ok(&traversal));
    call(
        &b,
        json!({"action":"materialize","id":id,"rel_path":"report.bin"}),
    )
    .await;
    let received = std::fs::read(bd.path().join("workspace/report.bin")).unwrap();
    assert_eq!(blake3::hash(&received), blake3::hash(&bytes));
    let overwrite=b.call("peerpact_artifact_transfer",&json!({"action":"materialize","id":id,"project_id":PROJECT_ID,"rel_path":"report.bin"})).await;
    assert!(!mcp::is_ok(&overwrite));
    // Fifty chunks exceed the ordinary 30-frame/minute loop breaker; the
    // explicitly accepted data lane must finish without model polling.
    tracing::debug!("manual restart completed");
    let large_bytes = (0..50 * 65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    std::fs::write(ad.path().join("workspace/auto.bin"), &large_bytes).unwrap();
    let offered = call(
        &a,
        json!({"action":"offer","rel_path":"auto.bin","peer_fp":b.device_fp}),
    )
    .await;
    let auto_id = offered["id"].as_str().unwrap().to_owned();
    assert_eq!(deliver(&relay, &b).await, 1);
    call(&b, json!({"action":"accept","id":auto_id,"auto":true})).await;
    for _ in 0..30 {
        assert_eq!(deliver(&relay, &a).await, 1);
        assert_eq!(deliver(&relay, &b).await, 1);
    }
    assert_eq!(
        call(&b, json!({"action":"status","id":auto_id})).await["received_chunks"],
        30
    );
    // The sender receives pull 30 and its sealed data reaches the relay ACK.
    // Drop that acknowledged response before receiver application. The sender
    // compacted its ACKed outbox data, but retains its immutable source snapshot.
    assert_eq!(deliver(&relay, &a).await, 1);
    assert_eq!(drain_and_ack(&relay, PROJECT_ID, &b.device_fp).len(), 1);
    let retained = ad
        .path()
        .join("artifact-transfer-v1")
        .join(format!("{auto_id}.part"));
    assert!(retained.is_file());
    let compacted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbox WHERE acked_at IS NOT NULL AND length(frame_blob)=0",
    )
    .fetch_one(a.store.pool())
    .await
    .unwrap();
    assert!(compacted >= 31);
    // Restart receiver. No code calls "pull" or "resume" again.

    tracing::debug!("receiver restart");
    let fp = b.device_fp.clone();
    drop(b);
    b = setup(&relay, &url, bd.path()).await;
    assert_eq!(b.device_fp, fp);
    assert_eq!(b.restore_persisted_sessions().await.unwrap(), 1);
    assert_eq!(
        call(&b, json!({"action":"status","id":auto_id})).await["received_chunks"],
        30
    );
    let mut completed = false;
    for _ in 0..220 {
        let _flushed = b.flush_outbox().await;
        // Drive only transport delivery; the recovery handshake and next pull
        // are queued by the daemon, never by an agent/user command.
        let _to_a = deliver(&relay, &a).await;
        let _to_b = deliver(&relay, &b).await;
        let received = call(&b, json!({"action":"status","id":auto_id})).await;
        let sent = call(&a, json!({"action":"status","id":auto_id})).await;
        if received["state"] == "complete" && sent["state"] == "complete" {
            completed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(
        completed,
        "auto transfer not completed after signed session recovery"
    );
    assert_eq!(
        call(&b, json!({"action":"status","id":auto_id})).await["received_chunks"],
        50
    );
    call(
        &b,
        json!({"action":"materialize","id":auto_id,"rel_path":"auto.bin"}),
    )
    .await;
    assert_eq!(
        blake3::hash(&std::fs::read(bd.path().join("workspace/auto.bin")).unwrap()),
        blake3::hash(&large_bytes)
    );
    assert!(
        !retained.exists(),
        "sender staging must survive until verified receipt and then be cleaned"
    );
    assert!(ad.path().join("workspace/auto.bin").is_file());
    // Agent-message rate limits remain independent; explicitly exhaust the normal
    // receive bucket after the transfer, then a signed Board frame must be refused.
    for _ in 0..30 {
        let _admitted = b
            .rate_limiter
            .admit(&a.device_fp, PROJECT_ID, peerpact_store::now_ms());
    }
    let board=a.call("peerpact_board_post",&json!({"project_id":PROJECT_ID,"channel":"general","text":"ordinary loop breaker still applies"})).await;
    assert!(mcp::is_ok(&board), "{board}");
    let messages = drain_and_ack(&relay, PROJECT_ID, &b.device_fp);
    assert_eq!(messages.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&messages[0].ciphertext).unwrap();
    assert_eq!(
        b.handle_inbound_frame(&sealed).await.unwrap_err(),
        ErrorCode::RateLimited
    );
    let cd = tempfile::tempdir().unwrap();
    let c = setup(&relay, &url, cd.path()).await;
    pair_nodes(&b, &c, &relay, PROJECT_ID).await;
    let forged = c
        .seal_for(
            PROJECT_ID,
            &b.device_fp,
            &PeerFrame::Artifact {
                project_id: PROJECT_ID.into(),
                packet: Packet::Cancel { id: id.clone() },
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        b.handle_inbound_frame(&forged).await.unwrap_err(),
        ErrorCode::ConsentRequired
    );
    assert_eq!(
        call(&b, json!({"action":"status","id":id})).await["state"],
        "complete"
    );
    server.abort();
}
