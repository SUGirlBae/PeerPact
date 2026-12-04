//! Kill-switch tests (spec M6 step 2, S10).
//!
//! The assertion that matters is not "the tool returned Killed" — it is "the tool
//! returned Killed *and* nothing was written". A switch that reports refusal while
//! a message still lands in the outbox is worse than no switch, because it looks
//! like it worked.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aicomm_node::mcp;
use aicomm_node::server::{dispatch, ApiState};
use aicomm_node::tools::{Node, Ports};
use aicomm_proto::ErrorCode;
use aicomm_store::Store;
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
    "ai_comm_board_post",
    "ai_comm_channel_join",
    "ai_comm_pair_create",
    "ai_comm_pair_join",
    "ai_comm_pair_approve",
    "ai_comm_pair_revoke",
    "ai_comm_task_propose",
    "ai_comm_lease_acquire",
    "ai_comm_telemetry_report",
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
    let result = node.call("ai_comm_status", &json!({})).await;
    assert!(mcp::is_ok(&result));
    assert_eq!(result["data"]["killed"], true);
}

#[tokio::test]
async fn switching_off_restores_service() {
    let (node, _dir) = setup().await;
    node.kill_switch.engage();
    let refused = node
        .call(
            "ai_comm_board_post",
            &json!({"text": "x", "project_id": "p1"}),
        )
        .await;
    assert_eq!(mcp::error_code(&refused), Some(ErrorCode::Killed));

    let released = node
        .call("ai_comm_kill_switch", &json!({"engage": false}))
        .await;
    assert_eq!(released["data"]["killed"], false);

    let accepted = node
        .call(
            "ai_comm_board_post",
            &json!({"text": "x", "project_id": "p1"}),
        )
        .await;
    assert!(mcp::is_ok(&accepted), "post after release: {accepted}");
}

#[tokio::test]
async fn the_switch_is_audited() {
    let (node, _dir) = setup().await;
    let engaged = node
        .call("ai_comm_kill_switch", &json!({"engage": true}))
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
            .call("ai_comm_kill_switch", &json!({"engage": true}))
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
            "params": {"name": "ai_comm_board_post", "arguments": {"text": "x"}}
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
        .contains("aicomm_killed_refusals_total 1"));
    drop(dir);
}
