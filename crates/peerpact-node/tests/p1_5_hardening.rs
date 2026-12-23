//! P1.5 Security & Usability Hardening acceptance and regression tests (SPEC §5.1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::peer::sync;
use peerpact_node::server::{control_router, metrics_router, ApiState};
use peerpact_node::tools::INLINE_BLOB_LIMIT;
use peerpact_node::workflow::{goal_create, GoalCreateParams};
use peerpact_node::{mcp, FrameSink, Node, PairingProof, PairingRequest, PeerFrame, Ports};
use peerpact_proto::{canonical_lease_key, ErrorCode};
use peerpact_relay::{relay_router, Relay, RelayAuthConfig};
use peerpact_store::Store;
use peerpact_sync::validate_rel_path;
use peerpact_transport::wire::RelayHttpWsTransport;
use serde_json::{json, Value};
use tower::ServiceExt;

fn now_epoch_ms() -> u64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

async fn make_node(ws: Option<std::path::PathBuf>) -> (Arc<Node>, tempfile::TempDir) {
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
            ws,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    (node, dir)
}

#[derive(Debug, PartialEq, Eq)]
struct DbSnapshot {
    tasks: Vec<(String, String, String)>,
    messages_count: i64,
    goals_workflows_count: i64,
    audit_count: i64,
    kill_switch_db: Option<String>,
    kill_switch_mem: bool,
    armed: bool,
}

async fn snapshot_state(state: &ApiState) -> DbSnapshot {
    let pool = state.node.store.pool();
    let tasks: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT task_id, state, COALESCE(verifier_fp, '') FROM tasks ORDER BY task_id",
    )
    .fetch_all(pool)
    .await
    .expect("query tasks");
    let messages_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(pool)
        .await
        .expect("count messages");
    let goals_workflows_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM local_device WHERE k LIKE 'goal.%' OR k LIKE 'workflow.%'",
    )
    .fetch_one(pool)
    .await
    .expect("count goals/workflows");
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(pool)
        .await
        .expect("count audit_log");
    let kill_switch_db = state
        .node
        .store
        .get_local("kill_switch")
        .await
        .expect("get kill_switch");
    DbSnapshot {
        tasks,
        messages_count,
        goals_workflows_count,
        audit_count,
        kill_switch_db,
        kill_switch_mem: state.node.kill_switch.is_engaged(),
        armed: state.armed.load(Ordering::SeqCst),
    }
}

#[tokio::test]
async fn p1_5_relay_project_isolation_ed25519_bearer_auth_and_delivered_watermark() {
    // 1. In-process (project_id, fp) isolation + non-destructive drain_in + ack_in.
    let mem_relay = Relay::new();
    mem_relay.register_in("proj-a", "bob").unwrap();
    mem_relay.register_in("proj-b", "bob").unwrap();

    let f1 = mem_relay
        .submit("proj-a", "alice", "bob", 1, b"cipher-a1")
        .unwrap();
    let f2 = mem_relay
        .submit("proj-a", "alice", "bob", 2, b"cipher-a2")
        .unwrap();
    assert_eq!(f1.delivery_seq, 1);
    assert_eq!(f2.delivery_seq, 2);

    // Frame submitted to ("proj-a", "bob") is invisible to ("proj-b", "bob").
    assert!(mem_relay.drain_in("proj-b", "bob").unwrap().is_empty());

    // drain_in is non-destructive until ack_in advances delivered_watermark.
    let first_drain = mem_relay.drain_in("proj-a", "bob").unwrap();
    assert_eq!(first_drain.len(), 2);
    let second_drain = mem_relay.drain_in("proj-a", "bob").unwrap();
    assert_eq!(second_drain.len(), 2);

    // Partial ack up to delivery_seq 1 prunes f1 and keeps f2.
    assert_eq!(mem_relay.ack_in("proj-a", "bob", 1).unwrap(), 1);
    assert_eq!(mem_relay.delivered_watermark("proj-a", "bob"), 1);
    let after_partial = mem_relay.drain_in("proj-a", "bob").unwrap();
    assert_eq!(after_partial.len(), 1);
    assert_eq!(after_partial[0].delivery_seq, 2);
    assert_eq!(after_partial[0].ciphertext, b"cipher-a2");

    // Full ack prunes f2; delivered_watermark never moves backwards.
    assert_eq!(mem_relay.ack_in("proj-a", "bob", 2).unwrap(), 2);
    assert_eq!(mem_relay.ack_in("proj-a", "bob", 1).unwrap(), 2);
    assert!(mem_relay.drain_in("proj-a", "bob").unwrap().is_empty());

    // 2. HTTP + WS authenticated relay: Ed25519 PoP + shared bearer token.
    let bearer = "relay-shared-secret-99";
    let auth_relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: Some(bearer.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_relay = auth_relay.clone();
    let srv = tokio::spawn(async move { axum::serve(listener, relay_router(srv_relay)).await });

    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    // /health stays open without auth.
    let health = client
        .get(format!("{base_url}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let alice = Identity::generate();
    let bob = Identity::generate();
    let eve = Identity::generate();
    let alice_fp = alice.fingerprint().to_hex();
    let bob_fp = bob.fingerprint().to_hex();

    // Missing/empty bearer -> 401; wrong bearer -> 403 on all /v1/relay/* routes.
    for (method, path, body) in [
        (
            "POST",
            "/v1/relay/register",
            json!({"peer": bob_fp, "project_id": "proj-a"}),
        ),
        (
            "POST",
            "/v1/relay/submit",
            json!({
                "project_id": "proj-a",
                "from": alice_fp,
                "to": bob_fp,
                "watermark": 1,
                "ciphertext": "deadbeef"
            }),
        ),
        ("GET", "/v1/relay/drain", Value::Null),
        (
            "POST",
            "/v1/relay/ack",
            json!({"project_id": "proj-a", "peer": bob_fp, "watermark": 1}),
        ),
        ("GET", "/v1/relay/ws", Value::Null),
    ] {
        let url = if method == "GET" {
            format!("{base_url}{path}?project_id=proj-a&peer={bob_fp}")
        } else {
            format!("{base_url}{path}")
        };
        let req_missing = if method == "GET" {
            client.get(&url)
        } else {
            client.post(&url).json(&body)
        };
        assert_eq!(
            req_missing.send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED,
            "missing bearer on {path}"
        );

        let req_empty = if method == "GET" {
            client.get(&url).header("authorization", "Bearer ")
        } else {
            client
                .post(&url)
                .header("authorization", "Bearer ")
                .json(&body)
        };
        assert_eq!(
            req_empty.send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED,
            "empty bearer on {path}"
        );

        let req_wrong = if method == "GET" {
            client.get(&url).bearer_auth("wrong-bearer")
        } else {
            client.post(&url).bearer_auth("wrong-bearer").json(&body)
        };
        assert_eq!(
            req_wrong.send().await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "wrong bearer on {path}"
        );
    }

    // Valid bearer without Ed25519 PoP -> 401.
    let unauth_reg = client
        .post(format!("{base_url}/v1/relay/register"))
        .bearer_auth(bearer)
        .json(&json!({"peer": bob_fp, "project_id": "proj-a"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_reg.status(), StatusCode::UNAUTHORIZED);

    let unauth_drain = client
        .get(format!(
            "{base_url}/v1/relay/drain?project_id=proj-a&peer={bob_fp}"
        ))
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_drain.status(), StatusCode::UNAUTHORIZED);

    // Register Bob properly via RelayHttpWsTransport with signing key + bearer.
    let bob_rx = RelayHttpWsTransport::new(&base_url, "proj-a", &bob_fp, &alice_fp)
        .unwrap()
        .with_signing_key(bob.signing_secret_bytes())
        .with_bearer_token(Some(bearer.to_owned()));
    bob_rx.register().await.expect("bob register");

    // Wrong Ed25519 key attempting to register as bob_fp -> 403.
    let ts = now_epoch_ms();
    let reg_msg = format!("peerpact-relay-register-v1:proj-a:{bob_fp}:{ts}");
    let eve_sig = hex::encode(eve.sign(reg_msg.as_bytes()));
    let forged_reg = client
        .post(format!("{base_url}/v1/relay/register"))
        .bearer_auth(bearer)
        .json(&json!({
            "peer": bob_fp,
            "project_id": "proj-a",
            "pubkey_hex": eve.public().signing_key,
            "ts_ms": ts,
            "sig_hex": eve_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forged_reg.status(), StatusCode::FORBIDDEN);

    // Wrong Ed25519 key attempting to drain Bob's mailbox -> 403.
    let drain_msg = format!("peerpact-relay-drain-v1:proj-a:{bob_fp}:{ts}");
    let eve_drain_sig = hex::encode(eve.sign(drain_msg.as_bytes()));
    let forged_drain = client
        .get(format!(
            "{base_url}/v1/relay/drain?project_id=proj-a&peer={bob_fp}"
        ))
        .bearer_auth(bearer)
        .header("x-peerpact-pubkey", &eve.public().signing_key)
        .header("x-peerpact-ts", ts.to_string())
        .header("x-peerpact-sig", eve_drain_sig)
        .send()
        .await
        .unwrap();
    assert_eq!(forged_drain.status(), StatusCode::FORBIDDEN);

    // Alice submits sealed bytes to Bob over authenticated HTTP; Bob drains idempotently then acks.
    let alice_tx = RelayHttpWsTransport::new(&base_url, "proj-a", &alice_fp, &bob_fp)
        .unwrap()
        .with_signing_key(alice.signing_secret_bytes())
        .with_bearer_token(Some(bearer.to_owned()));
    alice_tx.register().await.expect("alice register");
    alice_tx.submit(b"sealed-payload-1").await.expect("submit");

    let drained1 = bob_rx.drain().await.expect("drain 1");
    assert_eq!(drained1.len(), 1);
    assert_eq!(drained1[0].bytes(), b"sealed-payload-1");
    let seq = drained1[0].delivery_seq;
    assert_eq!(seq, 1);

    let drained2 = bob_rx.drain().await.expect("drain 2 non-destructive");
    assert_eq!(drained2.len(), 1);

    let acked_wm = bob_rx.ack(seq).await.expect("ack");
    assert_eq!(acked_wm, 1);
    assert!(bob_rx.drain().await.expect("drain after ack").is_empty());

    srv.abort();
}

#[tokio::test]
async fn p1_5_loopback_control_token_enforces_auth_with_zero_db_mutation() {
    let (node, _dir) = make_node(None).await;

    // Seed an accepted task and a board message so unauthorized mutations would be observable.
    node.store
        .upsert_project("p-auth", "p-auth", None)
        .await
        .unwrap();
    node.store
        .ensure_channel("p-auth:general", "p-auth", "general")
        .await
        .unwrap();
    let prop = node
        .call(
            "peerpact_task_propose",
            &json!({"project_id": "p-auth", "title": "Auth guard task"}),
        )
        .await;
    assert!(mcp::is_ok(&prop));
    let task_id = prop["data"]["task_id"].as_str().unwrap().to_owned();
    assert!(mcp::is_ok(
        &node
            .call("peerpact_task_accept", &json!({"task_id": task_id}))
            .await
    ));
    assert!(mcp::is_ok(
        &node
            .call(
                "peerpact_board_post",
                &json!({"project_id": "p-auth", "text": "seed msg"})
            )
            .await
    ));

    let token = "ctrl-token-abcdef0123456789";
    let state = ApiState::with_control_token(Arc::clone(&node), Some(token.to_owned()));
    let app = control_router(state.clone());

    let routes: Vec<(&str, &str, String)> = vec![
        (
            "POST",
            "/mcp",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "peerpact_board_post",
                    "arguments": {"project_id": "p-auth", "text": "unauth mcp"}
                }
            })
            .to_string(),
        ),
        ("GET", "/v1/tools", String::new()),
        (
            "POST",
            "/v1/tools/peerpact_task_update",
            json!({"task_id": task_id, "state": "blocked", "reason": "unauth"}).to_string(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_kill_switch",
            json!({"engage": true}).to_string(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_board_post",
            json!({"project_id": "p-auth", "text": "unauth board"}).to_string(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_workflow_run",
            json!({"mode": "teamwork", "goal": "unauth wf", "project_id": "p-auth"}).to_string(),
        ),
        ("POST", "/v1/events/arm", "{}".to_owned()),
        ("GET", "/v1/events/pending?since=0", String::new()),
        ("GET", "/v1/events/next?since=0&timeout=0", String::new()),
        ("POST", "/v1/events/ack", json!({"seq": 999}).to_string()),
        ("GET", "/v1/deck?project_id=p-auth", String::new()),
    ];

    for (method, uri, body) in &routes {
        let before = snapshot_state(&state).await;

        // 1. Missing Authorization header (omit Content-Type on POST to verify 401 beats 415).
        let req_missing = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("host", "127.0.0.1:8787")
            .body(Body::from(body.clone()))
            .unwrap();
        let resp_missing = app.clone().oneshot(req_missing).await.unwrap();
        assert_eq!(
            resp_missing.status(),
            StatusCode::UNAUTHORIZED,
            "missing auth on {method} {uri}"
        );
        assert_eq!(
            snapshot_state(&state).await,
            before,
            "missing auth mutated state on {method} {uri}"
        );

        // 2. Empty "Bearer " -> 401.
        let mut builder_empty = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("host", "127.0.0.1:8787")
            .header("authorization", "Bearer ");
        if *method == "POST" {
            builder_empty = builder_empty.header("content-type", "application/json");
        }
        let resp_empty = app
            .clone()
            .oneshot(builder_empty.body(Body::from(body.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp_empty.status(),
            StatusCode::UNAUTHORIZED,
            "empty Bearer on {method} {uri}"
        );
        assert_eq!(
            snapshot_state(&state).await,
            before,
            "empty Bearer mutated state on {method} {uri}"
        );

        // 3. Wrong token -> 401.
        let mut builder_wrong = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("host", "127.0.0.1:8787")
            .header("authorization", "Bearer wrong-token");
        if *method == "POST" {
            builder_wrong = builder_wrong.header("content-type", "application/json");
        }
        let resp_wrong = app
            .clone()
            .oneshot(builder_wrong.body(Body::from(body.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp_wrong.status(),
            StatusCode::UNAUTHORIZED,
            "wrong token on {method} {uri}"
        );
        assert_eq!(
            snapshot_state(&state).await,
            before,
            "wrong token mutated state on {method} {uri}"
        );
    }

    // Valid token -> 200 on every route!
    for (method, uri, body) in &routes {
        let mut builder = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("host", "127.0.0.1:8787")
            .header("authorization", format!("Bearer {token}"));
        if *method == "POST" {
            builder = builder.header("content-type", "application/json");
        }
        let resp = app
            .clone()
            .oneshot(builder.body(Body::from(body.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "valid token failed on {method} {uri}"
        );
        if *uri == "/v1/tools/peerpact_kill_switch" {
            // Release kill switch so subsequent workflow_run / board_post can succeed if needed.
            let rel_req = Request::builder()
                .method("POST")
                .uri("/v1/tools/peerpact_kill_switch")
                .header("host", "127.0.0.1:8787")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"engage": false}).to_string()))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(rel_req).await.unwrap().status(),
                StatusCode::OK
            );
        }
    }

    // /v1/deck returns expected shape and reflects the authorized mutations.
    let deck_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/deck?project_id=p-auth")
                .header("host", "127.0.0.1:8787")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deck_resp.status(), StatusCode::OK);
    let deck_bytes = deck_resp.into_body().collect().await.unwrap().to_bytes();
    let deck_json: Value = serde_json::from_slice(&deck_bytes).unwrap();
    assert_eq!(deck_json["ok"], true);
    assert_eq!(deck_json["data"]["device_fp"], node.device_fp);
    assert_eq!(deck_json["data"]["killed"], false);
    assert!(!deck_json["data"]["workflows"]
        .as_array()
        .unwrap()
        .is_empty());

    // /health on metrics_router stays unauthenticated.
    let health_resp = metrics_router(state)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn p1_5_cli_pair_persists_across_processes_and_forbids_swallowing_auth_errors() {
    let dir_a = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_peerpact-node");

    // Reserve an unused port so CLI pair create takes offline persistence path cleanly.
    let unused_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    // Process 1: `peerpact-node pair create` exits after persisting host pairing state.
    let out = Command::new(bin)
        .arg("--data-dir")
        .arg(dir_a.path())
        .arg("--mcp-port")
        .arg(unused_port.to_string())
        .arg("--json")
        .args([
            "pair",
            "create",
            "--project-id",
            "proj-cli-p15",
            "--role",
            "collaborator",
        ])
        .output()
        .expect("run pair create");
    assert!(
        out.status.success(),
        "pair create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let created: Value = serde_json::from_slice(&out.stdout).expect("parse pair create JSON");
    assert!(mcp::is_ok(&created), "{created}");
    let code = created["data"]["code"].as_str().unwrap().to_owned();

    // Process 2 (in-process Node opening same data_dir): restores persisted host pairing state.
    let (id_a, _fp_a) = peerpact_node::identity::load_or_create(
        &peerpact_node::identity::identity_path(dir_a.path()),
    )
    .unwrap();
    let store_a = Store::open(&dir_a.path().join("replica.db")).await.unwrap();
    let host_a = Node::with_identity(
        store_a,
        Ports::default(),
        id_a,
        None,
        dir_a.path().join("blobs"),
    )
    .unwrap();
    host_a.restore_persisted_pairing_state().await.unwrap();

    // Drive 2 wrong attempts, close, reopen again, drive 3 more -> burned at 5th attempt!
    let (joiner, _dir_j) = make_node(None).await;
    let bad_req = PairingRequest {
        project_id: "proj-cli-p15".into(),
        spake2_share: "deadbeef".into(),
        identity: joiner.public_identity(),
        github_username: None,
        repo: None,
        display_name: None,
    };
    for _ in 0..2 {
        assert!(host_a.host_pair_answer(&bad_req).await.is_err());
    }
    drop(host_a);

    let (id_a2, _) = peerpact_node::identity::load_or_create(
        &peerpact_node::identity::identity_path(dir_a.path()),
    )
    .unwrap();
    let store_a2 = Store::open(&dir_a.path().join("replica.db")).await.unwrap();
    let host_a2 = Node::with_identity(
        store_a2,
        Ports::default(),
        id_a2,
        None,
        dir_a.path().join("blobs"),
    )
    .unwrap();
    host_a2.restore_persisted_pairing_state().await.unwrap();
    for _ in 0..3 {
        assert!(host_a2.host_pair_answer(&bad_req).await.is_err());
    }

    // 6th attempt even with real code must fail with NotPaired (persisted burn across restart).
    let j1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": "proj-cli-p15"}),
        )
        .await;
    assert!(mcp::is_ok(&j1));
    let real_req: PairingRequest = serde_json::from_value(j1["data"]["request"].clone()).unwrap();
    assert_eq!(
        host_a2.host_pair_answer(&real_req).await.unwrap_err(),
        ErrorCode::NotPaired
    );

    // Live daemon forwarding must NEVER swallow 401/403 when wrong control.token is presented.
    let (live_node, live_dir) = make_node(None).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_port = listener.local_addr().unwrap().port();
    let live_state =
        ApiState::with_control_token(Arc::clone(&live_node), Some("expected-secret".to_owned()));
    let srv = tokio::spawn(async move { axum::serve(listener, control_router(live_state)).await });

    let cli_wrong_token = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .arg("--data-dir")
            .arg(live_dir.path())
            .arg("--mcp-port")
            .arg(live_port.to_string())
            .env("PEERPACT_CONTROL_TOKEN", "wrong-secret")
            .args([
                "pair",
                "create",
                "--project-id",
                "proj-live",
                "--role",
                "observer",
            ])
            .output()
            .expect("run pair create against live daemon")
    })
    .await
    .unwrap();
    assert!(
        !cli_wrong_token.status.success(),
        "CLI pair create must fail rather than falling back offline on HTTP 403"
    );
    srv.abort();
}

#[tokio::test]
async fn p1_5_oversized_files_above_64kib_return_version_unsupported() {
    let ws_dir = tempfile::tempdir().unwrap();
    let ws = ws_dir.path().to_path_buf();
    let (node, _dir) = make_node(Some(ws.clone())).await;

    std::fs::write(ws.join("ok.bin"), vec![0x61u8; INLINE_BLOB_LIMIT]).unwrap();
    std::fs::write(ws.join("too_big.bin"), vec![0x62u8; INLINE_BLOB_LIMIT + 1]).unwrap();

    // <= 64 KiB succeeds cleanly.
    let ok_res = node
        .call("peerpact_file_send", &json!({"rel_path": "ok.bin"}))
        .await;
    assert!(mcp::is_ok(&ok_res), "{ok_res}");

    // > 64 KiB returns VersionUnsupported with clear hint and zero DB/blob writes.
    let blobs_before = node.blobs.list().unwrap().len();
    let audits_before = node.store.audit_tail(50).await.unwrap().len();
    let bad_send = node
        .call("peerpact_file_send", &json!({"rel_path": "too_big.bin"}))
        .await;
    assert_eq!(
        mcp::error_code(&bad_send),
        Some(ErrorCode::VersionUnsupported)
    );
    let hint = bad_send["error"]["hint"].as_str().unwrap_or("");
    assert!(hint.contains("64 KiB") || bad_send.to_string().contains("65536"));
    assert_eq!(node.blobs.list().unwrap().len(), blobs_before);
    assert_eq!(
        node.store.audit_tail(50).await.unwrap().len(),
        audits_before
    );

    // sync_now rejects oversized changed file and leaves sync.manifest.default untouched.
    let bad_sync = node.call("peerpact_sync_now", &json!({})).await;
    assert_eq!(
        mcp::error_code(&bad_sync),
        Some(ErrorCode::VersionUnsupported)
    );
    assert!(bad_sync.to_string().contains("too_big.bin"));
    assert!(node
        .store
        .get_local("sync.manifest.default")
        .await
        .unwrap()
        .is_none());

    std::fs::remove_file(ws.join("too_big.bin")).unwrap();
    let ok_sync = node.call("peerpact_sync_now", &json!({})).await;
    assert!(mcp::is_ok(&ok_sync), "{ok_sync}");
    assert!(node
        .store
        .get_local("sync.manifest.default")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn p1_5_parent_goal_id_validation_rejects_empty_missing_and_cross_project() {
    let (node, _dir) = make_node(None).await;

    let other_parent = goal_create(
        &node,
        GoalCreateParams {
            project_id: "proj-other".into(),
            title: "Other project parent".into(),
            description: String::new(),
            workflow_mode: "teamwork".into(),
            parent_goal_id: None,
            subtasks: vec![],
            assigned_to: None,
            dispatch: false,
        },
    )
    .await
    .unwrap();

    let count_goals = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM local_device WHERE k LIKE 'goal.%'")
            .fetch_one(node.store.pool())
            .await
            .unwrap()
    };
    let baseline_count = count_goals().await;

    for bad_parent in ["", "   ", "goal-missing", other_parent.goal_id.as_str()] {
        let err = goal_create(
            &node,
            GoalCreateParams {
                project_id: "proj-main".into(),
                title: "Child goal".into(),
                description: String::new(),
                workflow_mode: "teamwork".into(),
                parent_goal_id: Some(bad_parent.to_owned()),
                subtasks: vec![],
                assigned_to: None,
                dispatch: false,
            },
        )
        .await
        .expect_err("invalid parent_goal_id must fail");
        assert_eq!(err.code, ErrorCode::PathConflict, "parent={bad_parent:?}");
        assert_eq!(count_goals().await, baseline_count, "0 rows written");
    }

    // Same-project parent succeeds.
    let same_parent = goal_create(
        &node,
        GoalCreateParams {
            project_id: "proj-main".into(),
            title: "Main parent".into(),
            description: String::new(),
            workflow_mode: "teamwork".into(),
            parent_goal_id: None,
            subtasks: vec![],
            assigned_to: None,
            dispatch: false,
        },
    )
    .await
    .unwrap();

    let child = goal_create(
        &node,
        GoalCreateParams {
            project_id: "proj-main".into(),
            title: "Valid child".into(),
            description: String::new(),
            workflow_mode: "teamwork".into(),
            parent_goal_id: Some(same_parent.goal_id.clone()),
            subtasks: vec![],
            assigned_to: None,
            dispatch: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        child.parent_goal_id.as_deref(),
        Some(same_parent.goal_id.as_str())
    );
}

#[tokio::test]
async fn p1_5_path_policy_and_canonical_lease_key_parity() {
    let ws_dir = tempfile::tempdir().unwrap();
    let root = ws_dir.path().to_path_buf();
    let (node, _dir) = make_node(Some(root.clone())).await;

    let cases: [(&str, Result<&str, ErrorCode>); 17] = [
        ("../x", Err(ErrorCode::PathEscape)),
        ("/abs", Err(ErrorCode::PathEscape)),
        (r"a\b", Err(ErrorCode::PathConflict)),
        ("C:x", Err(ErrorCode::PathConflict)),
        ("CON", Err(ErrorCode::PathConflict)),
        ("NUL.txt", Err(ErrorCode::PathConflict)),
        ("a<b>c", Err(ErrorCode::PathConflict)),
        ("...", Err(ErrorCode::PathConflict)),
        ("a\0b", Err(ErrorCode::PathConflict)),
        ("a\nb", Err(ErrorCode::PathConflict)),
        ("src/foo.rs.", Ok("src/foo.rs")),
        ("./src//foo.rs", Ok("src/foo.rs")),
        (".git/config", Err(ErrorCode::ConsentRequired)),
        (".peerpact/id", Err(ErrorCode::ConsentRequired)),
        (".env", Err(ErrorCode::ConsentRequired)),
        ("secrets.pem", Err(ErrorCode::ConsentRequired)),
        ("id_rsa", Err(ErrorCode::ConsentRequired)),
    ];

    for (input, expected) in cases {
        let lease_res = canonical_lease_key(input);
        let node_lease_res = node.canonical_lease_path(input);
        match expected {
            Ok(norm) => {
                assert_eq!(lease_res.unwrap(), norm, "canonical_lease_key({input:?})");
                assert_eq!(
                    node_lease_res.unwrap(),
                    norm,
                    "node.canonical_lease_path({input:?})"
                );
                let validated = validate_rel_path(&root, input).unwrap();
                assert!(validated.starts_with(&root));
            }
            Err(code) => {
                assert_eq!(
                    lease_res.as_ref().map_err(|e| e.code),
                    Err(code),
                    "canonical_lease_key({input:?}) => {lease_res:?}"
                );
                assert_eq!(
                    node_lease_res.as_ref().map_err(|e| e.code),
                    Err(code),
                    "node.canonical_lease_path({input:?}) => {node_lease_res:?}"
                );
                if code != ErrorCode::ConsentRequired {
                    assert_eq!(
                        validate_rel_path(&root, input).map_err(|e| e.code),
                        Err(code),
                        "validate_rel_path({input:?})"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn p1_5_flush_outbox_1hz_per_peer_cap_recovers_after_cooldown() {
    #[derive(Debug)]
    struct SelectiveSink {
        fail_peer: String,
        hits: Mutex<HashMap<String, usize>>,
    }
    #[async_trait::async_trait]
    impl FrameSink for SelectiveSink {
        async fn submit(
            &self,
            _project_id: &str,
            to: &str,
            _frame: &[u8],
        ) -> Result<(), ErrorCode> {
            if let Ok(mut guard) = self.hits.lock() {
                *guard.entry(to.to_owned()).or_insert(0) += 1;
            }
            if to == self.fail_peer {
                Err(ErrorCode::NotPaired)
            } else {
                Ok(())
            }
        }
    }

    let (node, _dir) = make_node(None).await;
    let sink = Arc::new(SelectiveSink {
        fail_peer: "peer-dead".to_owned(),
        hits: Mutex::new(HashMap::new()),
    });
    node.set_sink(Arc::clone(&sink) as Arc<dyn FrameSink>);

    node.store
        .enqueue_to("msg-dead-1", "p1", Some("peer-dead"), b"{}")
        .await
        .unwrap();
    node.store
        .enqueue_to("msg-live-1", "p1", Some("peer-live"), b"{}")
        .await
        .unwrap();

    // Pass 1: peer-dead hits 1 time and fails, peer-live delivers immediately.
    assert_eq!(node.flush_outbox().await, 1);
    assert_eq!(sink.hits.lock().unwrap().get("peer-dead").copied(), Some(1));
    assert_eq!(sink.hits.lock().unwrap().get("peer-live").copied(), Some(1));

    // Pass 2 within < 200ms: peer-dead stays throttled (still 1 hit), peer-live delivers immediately.
    node.store
        .enqueue_to("msg-live-2", "p1", Some("peer-live"), b"{}")
        .await
        .unwrap();
    assert_eq!(node.flush_outbox().await, 1);
    assert_eq!(sink.hits.lock().unwrap().get("peer-dead").copied(), Some(1));
    assert_eq!(sink.hits.lock().unwrap().get("peer-live").copied(), Some(2));

    // After >= 1_050ms cooldown expires, peer-dead retries once.
    tokio::time::sleep(Duration::from_millis(1_080)).await;
    assert_eq!(node.flush_outbox().await, 0);
    assert_eq!(sink.hits.lock().unwrap().get("peer-dead").copied(), Some(2));

    // Installing a new sink clears cooldown & backoff immediately.
    let healthy = Arc::new(SelectiveSink {
        fail_peer: "none".to_owned(),
        hits: Mutex::new(HashMap::new()),
    });
    node.set_sink(Arc::clone(&healthy) as Arc<dyn FrameSink>);
    assert_eq!(node.flush_outbox().await, 1);
    assert_eq!(
        healthy.hits.lock().unwrap().get("peer-dead").copied(),
        Some(1)
    );
}

#[tokio::test]
async fn p1_5_record_peer_display_name_non_clobber_and_verifier_fp_sticky() {
    let (host, _dh) = make_node(None).await;
    let (joiner, _dj) = make_node(None).await;
    joiner
        .store
        .set_local("alias", "Alice-Display")
        .await
        .unwrap();

    // Pair round 1: joiner carries display_name="Alice-Display".
    let c1 = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": "proj-meta", "role": "collaborator"}),
        )
        .await;
    let code1 = c1["data"]["code"].as_str().unwrap().to_owned();
    let j1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code1, "project_id": "proj-meta"}),
        )
        .await;
    let req1: PairingRequest = serde_json::from_value(j1["data"]["request"].clone()).unwrap();
    assert_eq!(req1.display_name.as_deref(), Some("Alice-Display"));
    let resp1 = host.host_pair_answer(&req1).await.unwrap();
    let j1_done = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code1,
                "project_id": "proj-meta",
                "response": serde_json::to_string(&resp1).unwrap()
            }),
        )
        .await;
    let proof1: PairingProof = serde_json::from_value(j1_done["data"]["proof"].clone()).unwrap();
    host.host_pair_complete(&proof1).await.unwrap();

    // Clear alias on joiner and re-pair without display_name: host must NOT clobber "Alice-Display" back to hex.
    sqlx::query("DELETE FROM local_device WHERE k = 'alias'")
        .execute(joiner.store.pool())
        .await
        .unwrap();
    let c2 = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": "proj-meta", "role": "collaborator"}),
        )
        .await;
    let code2 = c2["data"]["code"].as_str().unwrap().to_owned();
    let j2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code2, "project_id": "proj-meta"}),
        )
        .await;
    let req2: PairingRequest = serde_json::from_value(j2["data"]["request"].clone()).unwrap();
    assert_eq!(req2.display_name, None);
    let resp2 = host.host_pair_answer(&req2).await.unwrap();
    let j2_done = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code2,
                "project_id": "proj-meta",
                "response": serde_json::to_string(&resp2).unwrap()
            }),
        )
        .await;
    let proof2: PairingProof = serde_json::from_value(j2_done["data"]["proof"].clone()).unwrap();
    host.host_pair_complete(&proof2).await.unwrap();

    let stored_name: String = sqlx::query_scalar(
        "SELECT display_name FROM peers WHERE project_id = 'proj-meta' AND fingerprint = ?",
    )
    .bind(&joiner.device_fp)
    .fetch_one(host.store.pool())
    .await
    .unwrap();
    assert_eq!(stored_name, "Alice-Display");

    // apply_task keeps verifier_fp sticky across worker updates and records actual verifier on verified.
    let (rep, _dr) = make_node(None).await;
    sync::apply(
        &rep,
        "coord-fp",
        &PeerFrame::Task {
            project_id: "proj-meta".into(),
            task_id: "t-sticky".into(),
            title: "Sticky verifier".into(),
            state: "proposed".into(),
            contract_json: json!({"assigned_to": "worker-fp"}).to_string(),
        },
    )
    .await
    .unwrap();

    for next_state in ["accepted", "active", "submitted"] {
        sync::apply(
            &rep,
            "worker-fp",
            &PeerFrame::Task {
                project_id: "proj-meta".into(),
                task_id: "t-sticky".into(),
                title: String::new(),
                state: next_state.into(),
                contract_json: if next_state == "submitted" {
                    r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into()
                } else {
                    String::new()
                },
            },
        )
        .await
        .unwrap();
        let ver: Option<String> =
            sqlx::query_scalar("SELECT verifier_fp FROM tasks WHERE task_id = 't-sticky'")
                .fetch_one(rep.store.pool())
                .await
                .unwrap();
        assert_eq!(ver.as_deref(), Some("coord-fp"), "after {next_state}");
    }

    sync::apply(
        &rep,
        "reviewer-fp",
        &PeerFrame::Task {
            project_id: "proj-meta".into(),
            task_id: "t-sticky".into(),
            title: String::new(),
            state: "verified".into(),
            contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
        },
    )
    .await
    .unwrap();
    let final_ver: Option<String> =
        sqlx::query_scalar("SELECT verifier_fp FROM tasks WHERE task_id = 't-sticky'")
            .fetch_one(rep.store.pool())
            .await
            .unwrap();
    assert_eq!(final_ver.as_deref(), Some("reviewer-fp"));
}
