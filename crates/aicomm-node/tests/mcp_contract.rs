//! MCP contract test (spec §9.6, §11.1, M5 §3.2).
//!
//! Asserts the surface an Antigravity client will actually see: 50 tools, all
//! prefixed, the exact spec names in the exact grouping, HTTP REST dispatch,
//! `mcp-stdio` JSON-RPC round-trip, and — the part that matters most — that a
//! failed call always carries one of the twelve codes and never an invented one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;

use aicomm_node::mcp::{self, TOOLS};
use aicomm_node::server::{control_router, dispatch, ApiState};
use aicomm_node::tools::{Node, Ports};
use aicomm_proto::ErrorCode;
use aicomm_store::Store;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

/// The exact 39 names of spec §9.6, preserved at indices 0..39.
const SPEC_PREFIX_39: [&str; 39] = [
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

/// The exact 50 names of spec §9.6 + M5 §3.2, in spec order.
const SPEC_NAMES: [&str; 50] = [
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
    "ai_comm_goal_create",
    "ai_comm_goal_list",
    "ai_comm_workflow_run",
    "ai_comm_workflow_status",
    "ai_comm_git_status",
    "ai_comm_git_diff",
    "ai_comm_git_branch",
    "ai_comm_git_commit",
    "ai_comm_git_sync",
    "ai_comm_auth_export",
    "ai_comm_auth_import",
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
fn all_50_tools_listed_with_39_prefix_preserved() {
    assert_eq!(TOOLS.len(), 50);
    let names: Vec<&str> = TOOLS.iter().map(|tool| tool.name).collect();
    assert_eq!(&names[..39], &SPEC_PREFIX_39);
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
    // 6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 4 + 4 + 5 + 2 == 50
    assert_eq!(count(ToolGroup::Lifecycle), 6);
    assert_eq!(count(ToolGroup::Board), 5);
    assert_eq!(count(ToolGroup::Wait), 2);
    assert_eq!(count(ToolGroup::Task), 6);
    assert_eq!(count(ToolGroup::Boost), 3);
    assert_eq!(count(ToolGroup::File), 4);
    assert_eq!(count(ToolGroup::Workspace), 7);
    assert_eq!(count(ToolGroup::Env), 2);
    assert_eq!(count(ToolGroup::Ops), 4);
    assert_eq!(count(ToolGroup::Goal), 4);
    assert_eq!(count(ToolGroup::Git), 5);
    assert_eq!(count(ToolGroup::Auth), 2);
}

#[tokio::test]
async fn tools_list_over_json_rpc_has_all_50() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tools = response["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 50);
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
    assert_eq!(payload["data"]["tools"], 50);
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

#[tokio::test]
async fn http_tools_and_events_ack_endpoints_work() {
    let (state, _dir) = state().await;
    let app = control_router(state.clone());

    // 1. GET /v1/tools returns all 50 tools with typed inputSchema.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/tools")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_bytes = list_resp.into_body().collect().await.unwrap().to_bytes();
    let list_json: Value = serde_json::from_slice(&list_bytes).unwrap();
    let tools = list_json["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 50);
    assert_eq!(
        tools[41]["inputSchema"]["properties"]["max_rounds"]["type"],
        "integer"
    );

    // 2. POST /v1/tools/ai_comm_status calls the node tool.
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tools/ai_comm_status")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_bytes = status_resp.into_body().collect().await.unwrap().to_bytes();
    let status_json: Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_json["ok"], true);
    assert_eq!(status_json["data"]["tools"], 50);

    // 3. POST /v1/events/ack persists coldstart.cursor in local_device.
    let ack_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events/ack")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"seq":42}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);
    let ack_bytes = ack_resp.into_body().collect().await.unwrap().to_bytes();
    let ack_json: Value = serde_json::from_slice(&ack_bytes).unwrap();
    assert_eq!(ack_json["ok"], true);
    assert_eq!(ack_json["seq"], 42);
    assert_eq!(
        state
            .node
            .store
            .get_local("coldstart.cursor")
            .await
            .unwrap()
            .as_deref(),
        Some("42")
    );
    assert_eq!(state.node.events.allocate_seq(), 43);
}

#[test]
fn mcp_stdio_round_trips_json_rpc_without_corrupting_stdout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_aicomm-node");
    let mut child = Command::new(bin)
        .arg("mcp-stdio")
        .env("AI_COMM_DATA_DIR", dir.path())
        .env("AI_COMM_LOG_LEVEL", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aicomm-node mcp-stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ai_comm_status", "arguments": {}}
            })
        )
        .unwrap();
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().expect("stdout");
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.expect("read stdout line"))
        .collect();
    let status = child.wait().expect("wait mcp-stdio");
    assert!(status.success(), "mcp-stdio exited with {status}");
    assert_eq!(
        lines.len(),
        3,
        "expected 3 JSON-RPC responses (notification must be silent), got: {lines:?}"
    );

    let r1: Value = serde_json::from_str(&lines[0]).expect("valid JSON response 1");
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["serverInfo"]["name"], "ai-comm");

    let r2: Value = serde_json::from_str(&lines[1]).expect("valid JSON response 2");
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 50);

    let r3: Value = serde_json::from_str(&lines[2]).expect("valid JSON response 3");
    assert_eq!(r3["id"], 3);
    let inner: Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["ok"], true);
    assert_eq!(inner["data"]["tools"], 50);
}

#[test]
fn mcp_stdio_rejects_non_object_json_with_invalid_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_aicomm-node");
    let mut child = Command::new(bin)
        .arg("mcp-stdio")
        .env("AI_COMM_DATA_DIR", dir.path())
        .env("AI_COMM_LOG_LEVEL", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aicomm-node mcp-stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, "123").unwrap();
        writeln!(stdin, "[]").unwrap();
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().expect("stdout");
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.expect("read stdout line"))
        .collect();
    let status = child.wait().expect("wait mcp-stdio");
    assert!(status.success(), "mcp-stdio exited with {status}");
    assert_eq!(lines.len(), 2, "expected 2 -32600 responses, got {lines:?}");

    for line in lines {
        let resp: Value = serde_json::from_str(&line).expect("valid JSON-RPC error");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert!(resp["id"].is_null());
        assert_eq!(resp["error"]["code"], -32600);
        assert_eq!(resp["error"]["message"], "Invalid Request");
    }
}
