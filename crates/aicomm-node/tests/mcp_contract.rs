//! MCP contract test (spec §9.6, §11.1).
//!
//! Asserts the surface an Antigravity client will actually see: 39 tools, all
//! prefixed, the exact spec names in the exact grouping, and — the part that
//! matters most — that a failed call always carries one of the twelve codes and
//! never an invented one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aicomm_node::mcp::{self, TOOLS};
use aicomm_node::server::{dispatch, ApiState};
use aicomm_node::tools::{Node, Ports};
use aicomm_proto::ErrorCode;
use aicomm_store::Store;
use serde_json::{json, Value};

/// The exact 39 names of spec §9.6, in spec order.
const SPEC_NAMES: [&str; 39] = [
    "ai_comm_status",
    "ai_comm_pair_create",
    "ai_comm_pair_join",
    "ai_comm_pair_approve",
    "ai_comm_pair_revoke",
    "ai_comm_peer_list",
    "ai_comm_board_post",
    "ai_comm_board_read",
    "ai_comm_board_search",
    "ai_comm_channel_list",
    "ai_comm_channel_join",
    "ai_comm_wait",
    "ai_comm_inbox",
    "ai_comm_task_propose",
    "ai_comm_task_accept",
    "ai_comm_task_decline",
    "ai_comm_task_update",
    "ai_comm_task_submit",
    "ai_comm_task_verify",
    "ai_comm_boost_request",
    "ai_comm_boost_round",
    "ai_comm_boost_conclude",
    "ai_comm_file_send",
    "ai_comm_file_fetch",
    "ai_comm_blob_list",
    "ai_comm_blob_verify",
    "ai_comm_workspace_bind",
    "ai_comm_workspace_status",
    "ai_comm_sync_now",
    "ai_comm_lease_acquire",
    "ai_comm_lease_release",
    "ai_comm_conflict_list",
    "ai_comm_conflict_resolve",
    "ai_comm_env_doctor",
    "ai_comm_env_bootstrap",
    "ai_comm_telemetry_report",
    "ai_comm_diagnostics",
    "ai_comm_audit_tail",
    "ai_comm_kill_switch",
];

async fn state() -> (ApiState, tempfile::TempDir) {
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
    (ApiState::new(Arc::new(node)), dir)
}

#[test]
fn all_39_tools_listed() {
    assert_eq!(TOOLS.len(), 39);
    let names: Vec<&str> = TOOLS.iter().map(|tool| tool.name).collect();
    assert_eq!(names, SPEC_NAMES.to_vec());
}

#[test]
fn every_tool_is_prefixed() {
    for tool in &TOOLS {
        assert!(
            tool.name.starts_with("ai_comm_"),
            "{} is not prefixed",
            tool.name
        );
    }
}

#[test]
fn group_counts_match_the_spec_table() {
    use aicomm_node::ToolGroup;
    let count = |group: ToolGroup| TOOLS.iter().filter(|tool| tool.group == group).count();
    // 6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 4 == 39
    assert_eq!(count(ToolGroup::Lifecycle), 6);
    assert_eq!(count(ToolGroup::Board), 5);
    assert_eq!(count(ToolGroup::Wait), 2);
    assert_eq!(count(ToolGroup::Task), 6);
    assert_eq!(count(ToolGroup::Boost), 3);
    assert_eq!(count(ToolGroup::File), 4);
    assert_eq!(count(ToolGroup::Workspace), 7);
    assert_eq!(count(ToolGroup::Env), 2);
    assert_eq!(count(ToolGroup::Ops), 4);
}

#[tokio::test]
async fn tools_list_over_json_rpc_has_all_39() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tools = response["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 39);
    for (index, tool) in tools.iter().enumerate() {
        assert_eq!(tool["name"].as_str(), Some(SPEC_NAMES[index]));
    }
}

#[tokio::test]
async fn initialize_reports_the_server() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({"jsonrpc": "2.0", "id": 7, "method": "initialize"}),
    )
    .await;
    assert_eq!(response["id"], 7);
    assert_eq!(response["result"]["serverInfo"]["name"], "ai-comm");
}

#[tokio::test]
async fn unknown_method_is_a_json_rpc_error() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "resources/list"}),
    )
    .await;
    assert_eq!(response["error"]["code"], -32601);
}

#[tokio::test]
async fn every_tool_answers_with_a_valid_envelope() {
    let (state, _dir) = state().await;
    for tool in &TOOLS {
        let response = dispatch(
            &state,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool.name, "arguments": {
                    "text": "x",
                    // `ai_comm_wait` blocks for up to 240 s by default. Zero is
                    // a legal timeout and exercises the same wake-or-timeout
                    // path, so the contract test stays a contract test instead
                    // of becoming a four-minute sleep.
                    "timeout_s": 0
                }}
            }),
        )
        .await;
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{} returned no text content", tool.name));
        let payload: Value = serde_json::from_str(text).expect("tool result is JSON");
        let ok = payload
            .get("ok")
            .and_then(Value::as_bool)
            .expect("ok field");
        if !ok {
            let code = mcp::error_code(&payload)
                .unwrap_or_else(|| panic!("{} returned an unknown error code", tool.name));
            assert!(
                ErrorCode::ALL.contains(&code),
                "{} returned {code}",
                tool.name
            );
        }
    }
}

#[tokio::test]
async fn invalid_input_returns_an_error_object() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ai_comm_board_post", "arguments": {}}
        }),
    )
    .await;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let payload: Value = serde_json::from_str(text).expect("json");
    assert_eq!(payload["ok"], false);
    assert!(payload["error"]["code"].is_string());
    assert!(payload["error"]["message"].is_string());
    assert!(payload["error"]["hint"].is_string());
    let code = mcp::error_code(&payload).expect("one of the twelve");
    assert!(ErrorCode::ALL.contains(&code));
}

#[tokio::test]
async fn an_unknown_tool_is_refused_not_silently_ignored() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ai_comm_does_not_exist", "arguments": {}}
        }),
    )
    .await;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let payload: Value = serde_json::from_str(text).expect("json");
    assert_eq!(
        mcp::error_code(&payload),
        Some(ErrorCode::VersionUnsupported)
    );
}

#[tokio::test]
async fn status_shape_is_stable() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ai_comm_status", "arguments": {}}
        }),
    )
    .await;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let payload: Value = serde_json::from_str(text).expect("json");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["killed"], false);
    assert_eq!(payload["data"]["tools"], 39);
    assert!(payload["data"]["ports"]["mcp"]
        .as_str()
        .unwrap_or_default()
        .starts_with("127.0.0.1:"));
    assert!(payload["data"]["ports"]["metrics"]
        .as_str()
        .unwrap_or_default()
        .starts_with("127.0.0.1:"));
    assert!(payload["data"]["ports"]["peer"]
        .as_str()
        .unwrap_or_default()
        .starts_with("0.0.0.0:"));
}
