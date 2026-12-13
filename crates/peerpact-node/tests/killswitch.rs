//! Kill-switch tests (spec M6 step 2, S10).
//!
//! The assertion that matters is not "the tool returned Killed" — it is "the tool
//! returned Killed *and* nothing was written". A switch that reports refusal while
//! a message still lands in the outbox is worse than no switch, because it looks
//! like it worked.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use peerpact_node::mcp;
use peerpact_node::server::{dispatch, ApiState};
use peerpact_node::tools::{Node, Ports};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde_json::{json, Value};

async fn setup() -> (Node, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        None,
        dir.path().join("blobs"),
    )
    .expect("node");
    (node, dir)
}

/// Tools that would put bytes on the wire, and must therefore be refused.
const EGRESS_TOOLS: [&str; 9] = [
    "peerpact_board_post",
    "peerpact_channel_join",
    "peerpact_pair_create",
    "peerpact_pair_join",
    "peerpact_pair_approve",
    "peerpact_pair_revoke",
    "peerpact_task_propose",
    "peerpact_lease_acquire",
    "peerpact_telemetry_report",
];

#[tokio::test]
async fn blocks_egress_when_on() {
    let (node, _dir) = setup().await;
    node.kill_switch.engage();

    for tool in EGRESS_TOOLS {
        let args = json!({
            "text": "hello",
            "project_id": "p1",
            "rel_path": "src/app.ts",
            "fingerprint": "aabbccdd",
            "role": "observer",
            "title": "t",
            "code": "K7M2QX",
            "kind": "quota_low",
            "channel": "general"
        });
        let result = node.call(tool, &args).await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::Killed),
            "{tool} was not refused by the kill switch"
        );
    }

    // Nothing was written: the board is empty and no sequence was consumed.
    assert_eq!(
        node.store.high_seq("p1", "p1:general").await.expect("high"),
        0
    );
    let message_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(node.store.pool())
        .await
        .expect("count");
    assert_eq!(message_count, 0);
    assert_eq!(node.store.audit_tail(10).await.expect("audit").len(), 0);
}

#[tokio::test]
async fn status_reports_killed() {
    let (node, _dir) = setup().await;
    node.kill_switch.engage();
    let result = node.call("peerpact_status", &json!({})).await;
    assert!(mcp::is_ok(&result));
    assert_eq!(result["data"]["killed"], true);
}

#[tokio::test]
async fn switching_off_restores_service() {
    let (node, _dir) = setup().await;
    node.kill_switch.engage();
    let refused = node
        .call(
            "peerpact_board_post",
            &json!({"text": "x", "project_id": "p1"}),
        )
        .await;
    assert_eq!(mcp::error_code(&refused), Some(ErrorCode::Killed));

    let released = node
        .call("peerpact_kill_switch", &json!({"engage": false}))
        .await;
    assert_eq!(released["data"]["killed"], false);

    let accepted = node
        .call(
            "peerpact_board_post",
            &json!({"text": "x", "project_id": "p1"}),
        )
        .await;
    assert!(mcp::is_ok(&accepted), "post after release: {accepted}");
}

#[tokio::test]
async fn the_switch_is_audited() {
    let (node, _dir) = setup().await;
    let engaged = node
        .call("peerpact_kill_switch", &json!({"engage": true}))
        .await;
    assert!(mcp::is_ok(&engaged), "engage: {engaged}");
    let entries = node.store.audit_tail(10).await.expect("audit");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "kill_switch");
    assert_eq!(entries[0].actor, "user");
}

#[tokio::test]
async fn the_switch_survives_a_node_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("replica.db");
    {
        let store = Store::open(&path).await.expect("store");
        let node = Node::new(
            store,
            Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .expect("node");
        let engaged = node
            .call("peerpact_kill_switch", &json!({"engage": true}))
            .await;
        assert!(mcp::is_ok(&engaged), "engage before restart: {engaged}");
    }
    let store = Store::open(&path).await.expect("reopen");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        None,
        dir.path().join("blobs"),
    )
    .expect("node");
    node.kill_switch
        .restore(&node.store)
        .await
        .expect("restore");
    assert!(node.kill_switch.is_engaged());
}

#[tokio::test]
async fn a_refusal_is_counted_in_metrics() {
    let (node, dir) = setup().await;
    node.kill_switch.engage();
    let state = ApiState::new(Arc::new(node));
    let response = dispatch(
        &state,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "peerpact_board_post", "arguments": {"text": "x"}}
        }),
    )
    .await;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let payload: Value = serde_json::from_str(text).expect("json");
    assert_eq!(mcp::error_code(&payload), Some(ErrorCode::Killed));
    assert!(state
        .metrics
        .render()
        .contains("peerpact_killed_refusals_total 1"));
    drop(dir);
}

#[tokio::test]
async fn blocks_new_egress_tools_with_zero_writes() {
    let (node, dir) = setup().await;
    node.kill_switch.engage();

    let cases: [(&str, Value); 4] = [
        (
            "peerpact_workflow_run",
            json!({
                "mode": "teamwork",
                "goal": "Blocked workflow",
                "project_id": "p1",
                "owned_paths": ["src/a.rs"],
            }),
        ),
        (
            "peerpact_goal_create",
            json!({
                "title": "Blocked dispatched goal",
                "project_id": "p1",
                "workflow_mode": "teamwork",
                "dispatch": true,
            }),
        ),
        (
            "peerpact_git_sync",
            json!({
                "project_id": "p1",
                "mode": "push",
            }),
        ),
        (
            "peerpact_auth_import",
            json!({
                "content": "{}",
                "role": "observer",
                "accept_pair": true,
            }),
        ),
    ];

    for (tool, args) in cases {
        let res = node.call(tool, &args).await;
        assert_eq!(
            mcp::error_code(&res),
            Some(ErrorCode::Killed),
            "{tool} must fail closed with ErrorCode::Killed: {res}"
        );
    }

    let message_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let task_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let peer_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let outbox_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let goal_wf_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM local_device WHERE k LIKE 'goal.%' OR k LIKE 'workflow.%'",
    )
    .fetch_one(node.store.pool())
    .await
    .unwrap();
    assert_eq!(message_count, 0);
    assert_eq!(task_count, 0);
    assert_eq!(peer_count, 0);
    assert_eq!(outbox_count, 0);
    assert_eq!(goal_wf_count, 0);
    assert!(node.store.audit_tail(20).await.unwrap().is_empty());

    // Local-only read / export / inbox operations remain allowed when killed.
    let goal_list_res = node.call("peerpact_goal_list", &json!({})).await;
    assert!(mcp::is_ok(&goal_list_res));
    let auth_export_res = node
        .call("peerpact_auth_export", &json!({"format": "json"}))
        .await;
    assert!(mcp::is_ok(&auth_export_res));
    let git_inbox_res = node
        .call("peerpact_git_sync", &json!({"mode": "inbox"}))
        .await;
    assert!(mcp::is_ok(&git_inbox_res));
    drop(dir);
}

#[tokio::test]
async fn queued_outbox_frames_do_not_flush_when_killed() {
    use peerpact_node::{FrameSink, InProcessRelaySink};
    use peerpact_relay::Relay;

    let (node, dir) = setup().await;
    let relay = Relay::new();
    let peer_fp = "11223344";
    relay.register_in("p1", &node.device_fp).unwrap();
    relay.register_in("p1", peer_fp).unwrap();
    let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(
        relay.clone(),
        node.device_fp.clone(),
    ));
    node.set_sink(sink);

    node.store
        .enqueue_to("msg-ks-1", "p1", Some(peer_fp), b"sealed-bytes")
        .await
        .expect("enqueue");
    assert_eq!(node.store.pending_count().await.unwrap(), 1);

    // Engage kill switch before flushing: flush_outbox must return 0 and deliver nothing.
    node.kill_switch.engage();
    assert_eq!(node.flush_outbox().await, 0);
    assert_eq!(node.store.pending_count().await.unwrap(), 1);
    assert!(relay.drain_in("p1", peer_fp).unwrap().is_empty());

    // Release kill switch: queued frame flushes cleanly.
    node.kill_switch.release();
    assert_eq!(node.flush_outbox().await, 1);
    assert_eq!(node.store.pending_count().await.unwrap(), 0);
    let drained = relay.drain_in("p1", peer_fp).unwrap();
    assert_eq!(drained.len(), 1);
    relay
        .ack_in("p1", peer_fp, drained[0].delivery_seq)
        .unwrap();
    drop(dir);
}

#[tokio::test]
async fn serve_relay_client_sends_zero_requests_when_killed() {
    use axum::http::StatusCode;
    use axum::Router;
    use peerpact_node::peer::server::serve_relay_client;
    use peerpact_node::{FrameSink, RelayHttpSink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_handler = Arc::clone(&hits);
    let app = Router::new().fallback(move || {
        let hits = Arc::clone(&hits_handler);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_server = tokio::spawn(async move { axum::serve(listener, app).await });

    let (node, dir) = setup().await;
    let node = Arc::new(node);
    let relay_url = format!("http://{addr}");
    let sink: Arc<dyn FrameSink> =
        Arc::new(RelayHttpSink::new(relay_url.clone(), "p1", node.device_fp.clone()).unwrap());
    node.set_sink(sink);
    node.store
        .enqueue_to("msg-relay-ks-1", "p1", Some("11223344"), b"sealed-bytes")
        .await
        .expect("enqueue");

    // Engage kill switch before starting serve_relay_client.
    node.kill_switch.engage();
    let client_task = tokio::spawn(serve_relay_client(Arc::clone(&node), relay_url));

    // Wait across multiple DRAIN_POLL_INTERVAL ticks (250 ms each).
    tokio::time::sleep(std::time::Duration::from_millis(650)).await;

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "serve_relay_client must make zero HTTP/WS requests while kill switch is engaged"
    );
    assert_eq!(node.store.pending_count().await.unwrap(), 1);

    client_task.abort();
    mock_server.abort();
    drop(dir);
}
