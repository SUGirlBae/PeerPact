//! MCP contract test (spec §9.6, §11.1, M5 §3.2).
//!
//! Asserts the surface an Antigravity client will actually see: 52 tools, all
//! prefixed, the exact spec names in the exact grouping, HTTP REST dispatch,
//! `mcp-stdio` JSON-RPC round-trip, and — the part that matters most — that a
//! failed call always carries one of the twelve codes and never an invented one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_node::mcp::{self, TOOLS};
use peerpact_node::server::{control_router, dispatch, ApiState};
use peerpact_node::tools::{Node, Ports};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde_json::{json, Value};
use tower::ServiceExt;

/// The exact 39 names of spec §9.6, preserved at indices 0..39.
const SPEC_PREFIX_39: [&str; 39] = [
    "peerpact_status",
    "peerpact_pair_create",
    "peerpact_pair_join",
    "peerpact_pair_approve",
    "peerpact_pair_revoke",
    "peerpact_peer_list",
    "peerpact_board_post",
    "peerpact_board_read",
    "peerpact_board_search",
    "peerpact_channel_list",
    "peerpact_channel_join",
    "peerpact_wait",
    "peerpact_inbox",
    "peerpact_task_propose",
    "peerpact_task_accept",
    "peerpact_task_decline",
    "peerpact_task_update",
    "peerpact_task_submit",
    "peerpact_task_verify",
    "peerpact_boost_request",
    "peerpact_boost_round",
    "peerpact_boost_conclude",
    "peerpact_file_send",
    "peerpact_file_fetch",
    "peerpact_blob_list",
    "peerpact_blob_verify",
    "peerpact_workspace_bind",
    "peerpact_workspace_status",
    "peerpact_sync_now",
    "peerpact_lease_acquire",
    "peerpact_lease_release",
    "peerpact_conflict_list",
    "peerpact_conflict_resolve",
    "peerpact_env_doctor",
    "peerpact_env_bootstrap",
    "peerpact_telemetry_report",
    "peerpact_diagnostics",
    "peerpact_audit_tail",
    "peerpact_kill_switch",
];

/// The 52 names of spec §9.6 + M5 §3.2, in spec order.
const SPEC_NAMES: [&str; 52] = [
    "peerpact_status",
    "peerpact_pair_create",
    "peerpact_pair_join",
    "peerpact_pair_approve",
    "peerpact_pair_revoke",
    "peerpact_peer_list",
    "peerpact_board_post",
    "peerpact_board_read",
    "peerpact_board_search",
    "peerpact_channel_list",
    "peerpact_channel_join",
    "peerpact_wait",
    "peerpact_inbox",
    "peerpact_task_propose",
    "peerpact_task_accept",
    "peerpact_task_decline",
    "peerpact_task_update",
    "peerpact_task_submit",
    "peerpact_task_verify",
    "peerpact_boost_request",
    "peerpact_boost_round",
    "peerpact_boost_conclude",
    "peerpact_file_send",
    "peerpact_file_fetch",
    "peerpact_blob_list",
    "peerpact_blob_verify",
    "peerpact_workspace_bind",
    "peerpact_workspace_status",
    "peerpact_sync_now",
    "peerpact_lease_acquire",
    "peerpact_lease_release",
    "peerpact_conflict_list",
    "peerpact_conflict_resolve",
    "peerpact_env_doctor",
    "peerpact_env_bootstrap",
    "peerpact_telemetry_report",
    "peerpact_diagnostics",
    "peerpact_audit_tail",
    "peerpact_kill_switch",
    "peerpact_probe",
    "peerpact_goal_create",
    "peerpact_goal_list",
    "peerpact_workflow_run",
    "peerpact_workflow_status",
    "peerpact_git_status",
    "peerpact_git_diff",
    "peerpact_git_branch",
    "peerpact_git_commit",
    "peerpact_git_sync",
    "peerpact_auth_export",
    "peerpact_auth_import",
    "peerpact_artifact_transfer",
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

fn wait_for_stdio_child(child: &mut Child) -> (Vec<String>, String) {
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let stdout_reader = thread::spawn(move || {
        BufReader::new(stdout)
            .lines()
            .collect::<std::io::Result<Vec<_>>>()
    });
    let stderr_reader = thread::spawn(move || {
        let mut text = String::new();
        BufReader::new(stderr)
            .read_to_string(&mut text)
            .map(|_| text)
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut failure = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                failure = Some("mcp-stdio exceeded the 20s deadline".to_owned());
                if let Err(err) = child.kill() {
                    failure = Some(format!("{}; kill failed: {err}", failure.unwrap()));
                }
                break child.wait().expect("reap timed-out mcp-stdio");
            }
            Err(err) => {
                failure = Some(format!("failed to poll mcp-stdio: {err}"));
                if let Err(kill_err) = child.kill() {
                    failure = Some(format!("{}; kill failed: {kill_err}", failure.unwrap()));
                }
                break child.wait().expect("reap mcp-stdio after poll error");
            }
        }
    };
    let lines = stdout_reader
        .join()
        .expect("stdout reader panicked")
        .expect("read stdout");
    let stderr = stderr_reader
        .join()
        .expect("stderr reader panicked")
        .expect("read stderr");
    if let Some(failure) = failure {
        panic!("{failure}; stdout={lines:?}; stderr={stderr}");
    }
    assert!(
        status.success(),
        "mcp-stdio exited with {status}; stdout={lines:?}; stderr={stderr}"
    );
    (lines, stderr)
}

fn run_mcp_stdio(requests: &[Value]) -> Vec<String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = env!("CARGO_BIN_EXE_peerpact-node");
    let mut child = Command::new(bin)
        .arg("mcp-stdio")
        .env("PEERPACT_DATA_DIR", dir.path())
        .env("PEERPACT_LOG_LEVEL", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peerpact-node mcp-stdio");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for request in requests {
            writeln!(stdin, "{request}").expect("write JSON-RPC request");
        }
        stdin.flush().expect("flush JSON-RPC requests");
    }
    wait_for_stdio_child(&mut child).0
}

#[test]
fn all_52_tools_listed_with_39_prefix_preserved() {
    assert_eq!(TOOLS.len(), 52);
    let names: Vec<&str> = TOOLS.iter().map(|tool| tool.name).collect();
    assert_eq!(&names[..39], &SPEC_PREFIX_39);
    assert_eq!(names, SPEC_NAMES.to_vec());
}

#[test]
fn every_tool_is_prefixed() {
    for tool in &TOOLS {
        assert!(
            tool.name.starts_with("peerpact_"),
            "{} is not prefixed",
            tool.name
        );
    }
}

#[test]
fn group_counts_match_the_spec_table() {
    use peerpact_node::ToolGroup;
    let count = |group: ToolGroup| TOOLS.iter().filter(|tool| tool.group == group).count();
    // 6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 5 + 4 + 5 + 2 == 51 legacy + one artifact tool
    assert_eq!(count(ToolGroup::Lifecycle), 6);
    assert_eq!(count(ToolGroup::Board), 5);
    assert_eq!(count(ToolGroup::Wait), 2);
    assert_eq!(count(ToolGroup::Task), 6);
    assert_eq!(count(ToolGroup::Boost), 3);
    assert_eq!(count(ToolGroup::File), 5);
    assert_eq!(count(ToolGroup::Workspace), 7);
    assert_eq!(count(ToolGroup::Env), 2);
    assert_eq!(count(ToolGroup::Ops), 5);
    assert!(TOOLS
        .iter()
        .any(|tool| tool.group == ToolGroup::Ops && tool.name == "peerpact_probe"));
    assert_eq!(count(ToolGroup::Goal), 4);
    assert_eq!(count(ToolGroup::Git), 5);
    assert_eq!(count(ToolGroup::Auth), 2);
}

#[tokio::test]
async fn tools_list_over_json_rpc_has_all_52() {
    let (state, _dir) = state().await;
    let response = dispatch(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tools = response["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 52);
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
    assert_eq!(response["result"]["serverInfo"]["name"], "peerpact");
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
async fn ping_is_empty_and_http_notifications_are_accepted_without_a_body() {
    let (state, _dir) = state().await;
    let ping = dispatch(&state, &json!({"jsonrpc":"2.0","id":9,"method":"ping"})).await;
    assert_eq!(ping["id"], 9);
    assert_eq!(ping["result"], json!({}));

    let response = control_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

enum ExpectedToolResult {
    Success(Value),
    Error(ErrorCode, &'static str),
}

struct ToolFixture {
    name: &'static str,
    args: Value,
    expected: ExpectedToolResult,
}

fn tool_ok(name: &'static str, args: Value, data: Value) -> ToolFixture {
    ToolFixture {
        name,
        args,
        expected: ExpectedToolResult::Success(data),
    }
}

fn tool_err(
    name: &'static str,
    args: Value,
    code: ErrorCode,
    message: &'static str,
) -> ToolFixture {
    ToolFixture {
        name,
        args,
        expected: ExpectedToolResult::Error(code, message),
    }
}

fn assert_payload_subset(tool: &str, actual: &Value, expected: &Value, path: &str) {
    match expected {
        Value::Object(expected) => {
            let actual = actual
                .as_object()
                .unwrap_or_else(|| panic!("{tool}: {path} must be an object: {actual}"));
            for (key, expected_value) in expected {
                let actual_value = actual
                    .get(key)
                    .unwrap_or_else(|| panic!("{tool}: missing {path}.{key}: {actual:?}"));
                assert_payload_subset(tool, actual_value, expected_value, &format!("{path}.{key}"));
            }
        }
        Value::Array(expected) => {
            let actual = actual
                .as_array()
                .unwrap_or_else(|| panic!("{tool}: {path} must be an array: {actual}"));
            assert_eq!(
                actual.len(),
                expected.len(),
                "{tool}: {path} array length mismatch: {actual:?}"
            );
            for (index, (actual_value, expected_value)) in actual.iter().zip(expected).enumerate() {
                assert_payload_subset(
                    tool,
                    actual_value,
                    expected_value,
                    &format!("{path}[{index}]"),
                );
            }
        }
        Value::String(marker) if marker == "<nonempty-string>" => {
            assert!(
                actual.as_str().is_some_and(|value| !value.is_empty()),
                "{tool}: {path} must be a nonempty string: {actual}"
            );
        }
        Value::String(marker) if marker == "<array>" => {
            assert!(
                actual.is_array(),
                "{tool}: {path} must be an array: {actual}"
            );
        }
        Value::String(marker) if marker == "<nonempty-array>" => {
            assert!(
                actual.as_array().is_some_and(|items| !items.is_empty()),
                "{tool}: {path} must be a nonempty array: {actual}"
            );
        }
        Value::String(marker) if marker == "<positive-number>" => {
            assert!(
                actual.as_u64().is_some_and(|value| value > 0),
                "{tool}: {path} must be a positive number: {actual}"
            );
        }
        Value::String(marker) if marker == "<number>" => {
            assert!(
                actual.is_number(),
                "{tool}: {path} must be a number: {actual}"
            );
        }
        Value::String(marker) if marker == "<boolean>" => {
            assert!(
                actual.is_boolean(),
                "{tool}: {path} must be a boolean: {actual}"
            );
        }
        _ => assert_eq!(actual, expected, "{tool}: payload mismatch at {path}"),
    }
}

fn init_git_workspace(root: &std::path::Path) {
    let run = |args: &[&str]| {
        let output = Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "")
            .output()
            .unwrap_or_else(|err| panic!("git {args:?} failed to launch: {err}"));
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "MCP Contract"]);
    run(&["config", "user.email", "mcp-contract@example.invalid"]);
    run(&["add", "fixture.txt"]);
    run(&["commit", "-m", "initial fixture"]);
}

#[tokio::test]
async fn every_tool_has_a_real_fixture_and_an_exact_result_contract() {
    let (state, dir) = state().await;
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).expect("create workspace");
    std::fs::write(workspace.join("fixture.txt"), "fixture payload\n").expect("write fixture");
    std::fs::write(workspace.join("commit.txt"), "commit payload\n").expect("write commit fixture");
    init_git_workspace(&workspace);
    state.node.set_workspace_root(Some(workspace.clone()));
    let auth_fingerprint = state.node.public_identity().fingerprint.to_hex();

    let missing = "deadbeef";
    let missing_hash = "00".repeat(32);
    let fixtures = vec![
        tool_ok(
            "peerpact_status",
            json!({"project_id":"contract"}),
            json!({"device_fp":"aabbccdd","project_id":"contract","tools":52,"killed":false}),
        ),
        tool_ok(
            "peerpact_pair_create",
            json!({"project_id":"contract","role":"observer"}),
            json!({"project_id":"contract","role":"observer","code":"<nonempty-string>","spake2_share":"<nonempty-string>"}),
        ),
        tool_ok(
            "peerpact_pair_join",
            json!({"code":"ABCDEF","project_id":"contract"}),
            json!({"code":"ABCDEF","code_len":6,"project_id":"contract","state":"awaiting_host_answer","request":{"project_id":"contract"}}),
        ),
        tool_err(
            "peerpact_pair_approve",
            json!({"fingerprint":missing,"role":"observer","project_id":"contract"}),
            ErrorCode::NotPaired,
            "no pending peer",
        ),
        tool_ok(
            "peerpact_pair_revoke",
            json!({"fingerprint":missing}),
            json!({"fingerprint":missing,"revoked_rows":0,"content_key_rotated":false}),
        ),
        tool_ok(
            "peerpact_peer_list",
            json!({"project_id":"contract"}),
            json!({"peers":[]}),
        ),
        tool_ok(
            "peerpact_board_post",
            json!({"project_id":"contract","channel":"general","text":"contract board message"}),
            json!({"project_id":"contract","channel":"general","seq":1,"msg_id":"<nonempty-string>","redacted":false}),
        ),
        tool_ok(
            "peerpact_board_read",
            json!({"project_id":"contract","channel":"general"}),
            json!({"channel":"general","messages":"<nonempty-array>"}),
        ),
        tool_ok(
            "peerpact_board_search",
            json!({"project_id":"contract","query":"contract board"}),
            json!({"hits":"<nonempty-array>"}),
        ),
        tool_ok(
            "peerpact_channel_list",
            json!({"project_id":"contract"}),
            json!({"channels":["general"]}),
        ),
        tool_ok(
            "peerpact_channel_join",
            json!({"project_id":"contract","channel":"general","action":"subscribe"}),
            json!({"project_id":"contract","channel":"general","action":"subscribe","subscribed":true}),
        ),
        tool_ok(
            "peerpact_wait",
            json!({"since_seq":1,"timeout_s":0}),
            json!({"event":null}),
        ),
        tool_ok(
            "peerpact_inbox",
            json!({"since_seq":1}),
            json!({"events":[],"count":0}),
        ),
        tool_ok(
            "peerpact_task_propose",
            json!({"project_id":"contract","title":"contract task","owned_paths":["src/lib.rs"],"acceptance":["cargo test"]}),
            json!({"task_id":"<nonempty-string>","state":"proposed"}),
        ),
        tool_err(
            "peerpact_task_accept",
            json!({"project_id":"contract","task_id":"missing-task"}),
            ErrorCode::NotPaired,
            "no task missing-task",
        ),
        tool_err(
            "peerpact_task_decline",
            json!({"project_id":"contract","task_id":"missing-task","reason":"not applicable"}),
            ErrorCode::NotPaired,
            "no task missing-task",
        ),
        tool_err(
            "peerpact_task_update",
            json!({"project_id":"contract","task_id":"missing-task","state":"blocked"}),
            ErrorCode::NotPaired,
            "no task missing-task",
        ),
        tool_err(
            "peerpact_task_submit",
            json!({"project_id":"contract","task_id":"missing-task","evidence":"test log"}),
            ErrorCode::NotPaired,
            "no task missing-task",
        ),
        tool_err(
            "peerpact_task_verify",
            json!({"project_id":"contract","task_id":"missing-task","verdict":"approve"}),
            ErrorCode::NotPaired,
            "no task missing-task",
        ),
        tool_ok(
            "peerpact_boost_request",
            json!({"project_id":"contract","question":"Why is the sky blue?","max_rounds":2,"turn_budget":4}),
            json!({"boost_id":"<nonempty-string>","state":"open","max_rounds":2,"turn_budget":4}),
        ),
        tool_err(
            "peerpact_boost_round",
            json!({"boost_id":"missing-boost","text":"one round"}),
            ErrorCode::NotPaired,
            "no boost missing-boost",
        ),
        tool_err(
            "peerpact_boost_conclude",
            json!({"boost_id":"missing-boost","conclusion":"finished"}),
            ErrorCode::NotPaired,
            "no boost",
        ),
        tool_ok(
            "peerpact_file_send",
            json!({"rel_path":"fixture.txt"}),
            json!({"rel_path":"fixture.txt","blake3":"<nonempty-string>","size_bytes":16}),
        ),
        tool_err(
            "peerpact_file_fetch",
            json!({"hash":missing_hash.clone(),"rel_path":"fetched.txt"}),
            ErrorCode::HashMismatch,
            "blob",
        ),
        tool_ok(
            "peerpact_blob_list",
            json!({}),
            json!({"count":1,"blobs":"<nonempty-array>"}),
        ),
        tool_err(
            "peerpact_blob_verify",
            json!({"hash":missing_hash}),
            ErrorCode::HashMismatch,
            "blob",
        ),
        tool_ok(
            "peerpact_workspace_bind",
            json!({"project_id":"contract","abs_root":workspace}),
            json!({"binding_id":"aabbccdd:contract","abs_root":"<nonempty-string>"}),
        ),
        tool_ok(
            "peerpact_workspace_status",
            json!({}),
            json!({"bound":true,"files":"<positive-number>","manifest_hash":"<nonempty-string>"}),
        ),
        tool_ok(
            "peerpact_sync_now",
            json!({}),
            json!({"bound":true,"files":"<positive-number>","changed_files":"<positive-number>","frames_queued":0,"peers_online":0}),
        ),
        tool_ok(
            "peerpact_lease_acquire",
            json!({"project_id":"contract","rel_path":"src/lib.rs","ttl_s":60}),
            json!({"rel_path":"src/lib.rs","holder_fp":"aabbccdd","expires_at":"<number>"}),
        ),
        tool_ok(
            "peerpact_lease_release",
            json!({"project_id":"contract","rel_path":"src/lib.rs"}),
            json!({"rel_path":"src/lib.rs","released":true}),
        ),
        tool_ok("peerpact_conflict_list", json!({}), json!({"conflicts":[]})),
        tool_err(
            "peerpact_conflict_resolve",
            json!({"rel_path":"fixture.txt"}),
            ErrorCode::PathConflict,
            "not a conflict sidecar",
        ),
        tool_ok(
            "peerpact_env_doctor",
            json!({"project_id":"contract"}),
            json!({"project_id":"contract","plan_sha256":"<nonempty-string>","consent_required":"<boolean>"}),
        ),
        tool_err(
            "peerpact_env_bootstrap",
            json!({"project_id":"contract","plan_sha256":"00".repeat(32),"consent_token":"operator-approved"}),
            ErrorCode::ConsentRequired,
            "no plan with that digest",
        ),
        tool_ok(
            "peerpact_telemetry_report",
            json!({"project_id":"contract","kind":"quota_low","severity":"info","detail":{"remaining":1}}),
            json!({"kind":"quota_low","severity":"info","persisted":true,"queued":true,"sent":0}),
        ),
        tool_ok(
            "peerpact_diagnostics",
            json!({}),
            json!({"health":"ok","killed":false,"transport_history":"<array>"}),
        ),
        tool_ok(
            "peerpact_audit_tail",
            json!({"limit":5}),
            json!({"entries":"<nonempty-array>"}),
        ),
        tool_ok(
            "peerpact_kill_switch",
            json!({"engage":false}),
            json!({"killed":false}),
        ),
        tool_ok(
            "peerpact_probe",
            json!({"project_id":"contract","to":missing,"timeout_ms":1}),
            json!({"project_id":"contract","probes":[{"project_id":"contract","to":missing,"probe_id":"<nonempty-string>","status":404,"detail":"not_paired","latency_ms":"<number>"}]}),
        ),
        tool_ok(
            "peerpact_goal_create",
            json!({"project_id":"contract","title":"contract goal","workflow_mode":"teamwork"}),
            json!({"goal_id":"<nonempty-string>","title":"contract goal","workflow_mode":"teamwork"}),
        ),
        tool_ok(
            "peerpact_goal_list",
            json!({"project_id":"contract"}),
            json!({"count":1,"goals":"<nonempty-array>"}),
        ),
        tool_ok(
            "peerpact_workflow_run",
            json!({"project_id":"contract","mode":"teamwork","goal":"contract workflow","owned_paths":["src/lib.rs"]}),
            json!({"workflow_id":"<nonempty-string>","mode":"teamwork","goal_title":"contract workflow"}),
        ),
        tool_err(
            "peerpact_workflow_status",
            json!({"project_id":"contract","workflow_id":"missing-workflow"}),
            ErrorCode::NotPaired,
            "no workflow",
        ),
        tool_ok(
            "peerpact_git_status",
            json!({"project_id":"contract"}),
            json!({"is_repo":true,"branch":"main","head_oid":"<nonempty-string>","ahead":0,"behind":0}),
        ),
        tool_ok(
            "peerpact_git_diff",
            json!({"paths":["fixture.txt"],"max_bytes":4096}),
            json!({"diff":"","truncated":false,"total_bytes":0}),
        ),
        tool_ok(
            "peerpact_git_branch",
            json!({"action":"list"}),
            json!({"action":"list","current_branch":"main","branches":"<nonempty-array>"}),
        ),
        tool_ok(
            "peerpact_git_commit",
            json!({"message":"contract commit","paths":["commit.txt"],"author_name":"MCP Contract","author_email":"mcp-contract@example.invalid"}),
            json!({"commit_oid":"<nonempty-string>","branch":"main","committed_paths":["commit.txt"]}),
        ),
        tool_ok(
            "peerpact_git_sync",
            json!({"project_id":"contract","mode":"inbox"}),
            json!({"mode":"inbox","project_id":"contract","staged_patches":[],"applied":null}),
        ),
        tool_ok(
            "peerpact_auth_export",
            json!({"format":"json","project_id":"contract","display_name":"Contract Node"}),
            json!({"format":"json","card":{"format_version":"peerpact-peer-auth-v1","project_id":"contract","fingerprint":auth_fingerprint},"content":"<nonempty-string>","tunnel_injected":false}),
        ),
        tool_err(
            "peerpact_auth_import",
            json!({"content":"$exported_card","format":"json","accept_pair":false}),
            ErrorCode::PathConflict,
            "cannot import this node's own auth card",
        ),
        tool_ok(
            "peerpact_artifact_transfer",
            json!({"action":"list","project_id":"contract"}),
            json!({"transfers":[]}),
        ),
    ];
    assert_eq!(fixtures.len(), TOOLS.len());
    assert_eq!(
        fixtures
            .iter()
            .map(|fixture| fixture.name)
            .collect::<Vec<_>>(),
        SPEC_NAMES
    );

    let mut exported_card = None;
    for fixture in fixtures {
        let mut args = fixture.args;
        if fixture.name == "peerpact_auth_import" {
            args["content"] = Value::String(
                exported_card
                    .clone()
                    .expect("auth_export must precede auth_import"),
            );
        }
        let response = dispatch(
            &state,
            &json!({
                "jsonrpc": "2.0",
                "id": fixture.name,
                "method": "tools/call",
                "params": {"name": fixture.name, "arguments": args}
            }),
        )
        .await;
        assert_eq!(response["id"], fixture.name);
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{} returned no text content: {response}", fixture.name));
        let payload: Value = serde_json::from_str(text)
            .unwrap_or_else(|err| panic!("{} returned invalid JSON: {err}: {text}", fixture.name));
        match fixture.expected {
            ExpectedToolResult::Success(expected) => {
                assert_eq!(payload["ok"], true, "{}: {payload}", fixture.name);
                assert_payload_subset(fixture.name, &payload["data"], &expected, "data");
                if fixture.name == "peerpact_auth_export" {
                    exported_card = Some(
                        payload["data"]["content"]
                            .as_str()
                            .expect("auth export content")
                            .to_owned(),
                    );
                }
            }
            ExpectedToolResult::Error(code, message) => {
                assert_eq!(payload["ok"], false, "{}: {payload}", fixture.name);
                assert_eq!(
                    mcp::error_code(&payload),
                    Some(code),
                    "{}: {payload}",
                    fixture.name
                );
                assert!(
                    payload["error"]["message"]
                        .as_str()
                        .is_some_and(|actual| actual.contains(message)),
                    "{}: expected error containing {message:?}: {payload}",
                    fixture.name
                );
                assert!(
                    payload["error"]["hint"]
                        .as_str()
                        .is_some_and(|hint| !hint.is_empty()),
                    "{}: missing error hint: {payload}",
                    fixture.name
                );
            }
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
            "params": {"name": "peerpact_board_post", "arguments": {}}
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
            "params": {"name": "peerpact_does_not_exist", "arguments": {}}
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
            "params": {"name": "peerpact_status", "arguments": {}}
        }),
    )
    .await;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    let payload: Value = serde_json::from_str(text).expect("json");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["killed"], false);
    assert_eq!(payload["data"]["tools"], 52);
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

    // 1. GET /v1/tools returns all 52 tools with typed inputSchema.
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
    assert_eq!(tools.len(), 52);
    // Look the tool up by name, never by index: an insertion anywhere in TOOLS
    // must not silently retarget this assertion.
    let workflow_run = tools
        .iter()
        .find(|tool| tool["name"] == "peerpact_workflow_run")
        .expect("peerpact_workflow_run must be advertised");
    assert_eq!(
        workflow_run["inputSchema"]["properties"]["max_rounds"]["type"],
        "integer"
    );

    // 2. POST /v1/tools/peerpact_status calls the node tool.
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tools/peerpact_status")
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
    assert_eq!(status_json["data"]["tools"], 52);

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

    // 4. Membership HTTP routes are protected and dispatch cleanly.
    let auth_app = control_router(state);
    let auth_res = auth_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/members/authority")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"project_id":"contract-m"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let auth_status = auth_res.status();
    let auth_bytes = auth_res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        auth_status,
        StatusCode::OK,
        "members/authority failed: {}",
        String::from_utf8_lossy(&auth_bytes)
    );
    let auth_json: Value = serde_json::from_slice(&auth_bytes).unwrap();
    assert_eq!(auth_json["ok"], true);

    let list_members_res = auth_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/members/list?project_id=contract-m")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_members_res.status(), StatusCode::OK);
    let list_members_bytes = list_members_res
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let list_members_json: Value = serde_json::from_slice(&list_members_bytes).unwrap();
    assert_eq!(list_members_json["ok"], true);
    assert_eq!(list_members_json["data"]["memberships"], json!([]));
}

#[test]
fn mcp_stdio_round_trips_json_rpc_without_corrupting_stdout() {
    let lines = run_mcp_stdio(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "peerpact_status", "arguments": {}}
        }),
    ]);
    assert_eq!(
        lines.len(),
        3,
        "expected 3 JSON-RPC responses (notification must be silent), got: {lines:?}"
    );

    let r1: Value = serde_json::from_str(&lines[0]).expect("valid JSON response 1");
    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["serverInfo"]["name"], "peerpact");

    let r2: Value = serde_json::from_str(&lines[1]).expect("valid JSON response 2");
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 52);

    let r3: Value = serde_json::from_str(&lines[2]).expect("valid JSON response 3");
    assert_eq!(r3["id"], 3);
    let inner: Value =
        serde_json::from_str(r3["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["ok"], true);
    assert_eq!(inner["data"]["tools"], 52);
}

#[test]
fn mcp_stdio_rejects_non_object_json_with_invalid_request() {
    let lines = run_mcp_stdio(&[json!(123), json!([])]);
    assert_eq!(lines.len(), 2, "expected 2 -32600 responses, got {lines:?}");

    for line in lines {
        let resp: Value = serde_json::from_str(&line).expect("valid JSON-RPC error");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert!(resp["id"].is_null());
        assert_eq!(resp["error"]["code"], -32600);
        assert_eq!(resp["error"]["message"], "Invalid Request");
    }
}
