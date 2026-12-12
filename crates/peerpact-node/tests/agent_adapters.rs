//! Multi-agent adapter, cross-language schema parity, and HTTP/stdio round-trip
//! acceptance tests (spec M5 §3.6, R2/R3/R4/R5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use peerpact_node::mcp::{self, TOOLS};
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::tools::{Node, Ports};
use peerpact_store::Store;
use serde_json::{json, Value};

fn workspace_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("failed to parse JSON {}: {err}", path.display()))
}

fn init_temp_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "")
            .output()
            .unwrap_or_else(|err| panic!("git {args:?} failed to launch: {err}"));
        assert!(
            out.status.success(),
            "git {args:?} failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run(&["init"]);
    run(&["config", "user.name", "Adapter Test"]);
    run(&["config", "user.email", "adapter-test@example.invalid"]);
    std::fs::write(dir.join("README.md"), "# Temp Adapter Repo\n").expect("write README.md");
    run(&["add", "README.md"]);
    run(&["commit", "-m", "initial commit"]);
}

/// Parse `[section]` headers and `key = value` lines from a TOML file.
fn parse_toml_sections(text: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].trim().to_owned();
            sections.entry(current.clone()).or_default();
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            sections
                .entry(current.clone())
                .or_default()
                .insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    sections
}

#[test]
fn cross_language_schema_parity_with_deepseek_openai_and_registry() {
    let root = workspace_root();
    let openai_path = root.join("plugin/adapters/deepseek/tools-openai.json");
    let registry_path = root.join("plugin/adapters/registry.json");

    let openai_val = read_json(&openai_path);
    let openai_tools = openai_val
        .as_array()
        .expect("tools-openai.json must be a JSON array");
    assert_eq!(
        openai_tools.len(),
        TOOLS.len(),
        "tools-openai.json must declare all {} tools",
        TOOLS.len()
    );

    let mcp_list = mcp::tool_list();
    let mcp_tools = mcp_list["tools"].as_array().expect("mcp::tool_list tools");
    assert_eq!(mcp_tools.len(), TOOLS.len());

    let valid_types = ["string", "integer", "boolean", "array", "object"];

    for (idx, spec) in TOOLS.iter().enumerate() {
        let item = &openai_tools[idx];
        assert_eq!(item["type"].as_str(), Some("function"));

        let func = &item["function"];
        assert_eq!(
            func["name"].as_str(),
            Some(spec.name),
            "tool index {idx} name mismatch"
        );
        assert_eq!(
            func["description"].as_str(),
            Some(spec.summary),
            "{} description differs from MCP",
            spec.name
        );

        let params = &func["parameters"];
        assert_eq!(params["type"].as_str(), Some("object"));
        assert_eq!(params["additionalProperties"].as_bool(), Some(true));

        let req_actual: Vec<&str> = params["required"]
            .as_array()
            .unwrap_or_else(|| panic!("{} parameters.required must be array", spec.name))
            .iter()
            .map(|v| v.as_str().expect("required arg string"))
            .collect();
        assert_eq!(
            req_actual, spec.required,
            "{} required fields mismatch",
            spec.name
        );

        let props = params["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{} properties must be object", spec.name));
        assert_eq!(
            props.get("args").and_then(|v| v["type"].as_str()),
            Some("object"),
            "{} must accept object args",
            spec.name
        );

        for req in spec.required {
            let prop = props
                .get(*req)
                .unwrap_or_else(|| panic!("{} missing required property {req}", spec.name));
            assert_eq!(
                prop["type"].as_str(),
                Some("string"),
                "{}.{req} required property must have type string",
                spec.name
            );
        }

        let rust_schema = mcp::input_schema(spec);
        assert_eq!(
            params, &rust_schema,
            "{} parameters drifted from Rust mcp::input_schema",
            spec.name
        );
        assert_eq!(mcp_tools[idx]["name"].as_str(), Some(spec.name));
        assert_eq!(mcp_tools[idx]["inputSchema"], rust_schema);

        let rust_props = rust_schema["properties"]
            .as_object()
            .expect("rust schema properties");

        for (prop_name, prop_def) in props {
            let ty = prop_def["type"]
                .as_str()
                .unwrap_or_else(|| panic!("{}.{prop_name} missing JSON schema type", spec.name));
            assert!(
                valid_types.contains(&ty),
                "{}.{prop_name} has invalid JSON schema type '{ty}'",
                spec.name
            );
            assert!(
                prop_def["description"]
                    .as_str()
                    .is_some_and(|d| !d.trim().is_empty()),
                "{}.{prop_name} missing description",
                spec.name
            );
            if let Some(rust_prop) = rust_props.get(prop_name) {
                assert_eq!(
                    rust_prop["type"].as_str(),
                    Some(ty),
                    "{}.{prop_name} JSON schema type drifted from Rust TOOLS",
                    spec.name
                );
            }
        }

        // Bidirectional parity: every Rust TOOLS property (required, optional, args)
        // must also be present in tools-openai.json with matching JSON Schema type.
        for (rust_name, rust_prop) in rust_props {
            let openai_prop = props.get(rust_name).unwrap_or_else(|| {
                panic!(
                    "{}.{rust_name} present in Rust TOOLS but missing from tools-openai.json",
                    spec.name
                )
            });
            assert_eq!(
                openai_prop["type"].as_str(),
                rust_prop["type"].as_str(),
                "{}.{rust_name} type mismatch between Rust TOOLS and tools-openai.json",
                spec.name
            );
        }
    }

    let registry = read_json(&registry_path);
    assert_eq!(registry["schema"].as_u64(), Some(1));
    assert_eq!(registry["protocol_version"].as_u64(), Some(1));
    assert_eq!(
        registry["mcp_http_url"].as_str(),
        Some("http://127.0.0.1:8787/mcp")
    );
    assert_eq!(
        registry["rest_base_url"].as_str(),
        Some("http://127.0.0.1:8787")
    );
    assert_eq!(
        registry["stdio_transports"]["windows"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        registry["stdio_transports"]["linux_wsl"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        registry["stdio_transports"]["linux_wsl"]["args"][0].as_str(),
        Some("plugin/scripts/mcp-stdio-bridge.mjs")
    );

    let adapters = registry["adapters"]
        .as_object()
        .expect("registry.adapters object");
    for key in [
        "antigravity",
        "qoder",
        "codex",
        "claude-code",
        "qwen-code",
        "deepseek",
        "hermes",
    ] {
        let entry = adapters
            .get(key)
            .unwrap_or_else(|| panic!("registry missing adapter '{key}'"));
        assert!(entry["id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(entry["display_name"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(entry["transports"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()));
        assert!(entry["cli"]["binary"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(entry["cli"]["args_template"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()));

        let config_paths = entry["config_paths"]
            .as_object()
            .unwrap_or_else(|| panic!("adapter '{key}' missing config_paths"));
        for (label, rel) in config_paths {
            if label.starts_with("host_") {
                continue;
            }
            let rel_str = rel.as_str().expect("config_path string");
            assert!(
                root.join(rel_str).is_file(),
                "adapter '{key}.{label}' points to missing file {rel_str}"
            );
        }
    }

    // Qoder host paths match live qodercli config layout (user settings.json + project .mcp.json).
    let qoder_cfg = &adapters["qoder"]["config_paths"];
    assert_eq!(
        qoder_cfg["host_user_settings"].as_str(),
        Some("~/.qoder/settings.json")
    );
    assert_eq!(qoder_cfg["host_project_mcp"].as_str(), Some(".mcp.json"));
}

#[test]
fn concrete_adapter_configs_and_plugin_manifests_are_valid() {
    let root = workspace_root();

    // 1. Canonical plugin/mcp_config.json & plugin/hooks.json
    let plugin_mcp = read_json(&root.join("plugin/mcp_config.json"));
    assert_eq!(
        plugin_mcp["mcpServers"]["peerpact"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        plugin_mcp["mcpServers"]["peerpact"]["args"][0].as_str(),
        Some("./scripts/mcp-stdio-bridge.mjs")
    );

    let plugin_hooks = read_json(&root.join("plugin/hooks.json"));
    let events_cfg = &plugin_hooks["peerpact-events"];
    assert_eq!(events_cfg["enabled"].as_bool(), Some(true));
    assert_eq!(
        events_cfg["SessionStart"][0]["command"].as_str(),
        Some("node ./scripts/wait-event.mjs --arm")
    );
    assert_eq!(
        events_cfg["PreInvocation"][0]["command"].as_str(),
        Some("node ./scripts/wait-event.mjs --drain")
    );
    assert_eq!(
        events_cfg["PreToolUse"][0]["matcher"].as_str(),
        Some("write_to_file|replace_file_content|multi_replace_file_content")
    );
    assert_eq!(
        events_cfg["PreToolUse"][0]["hooks"][0]["command"].as_str(),
        Some("node ./scripts/wait-event.mjs --lease-guard")
    );
    assert_eq!(
        events_cfg["Stop"][0]["command"].as_str(),
        Some("node ./scripts/wait-event.mjs --stop")
    );
    assert_eq!(events_cfg["Stop"][0]["timeout"].as_u64(), Some(5));

    // 2. Qoder mcp.json & hooks.json
    let qoder_mcp = read_json(&root.join("plugin/adapters/qoder/mcp.json"));
    assert_eq!(
        qoder_mcp["mcpServers"]["peerpact"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        qoder_mcp["mcpServers"]["peerpact"]["args"][0].as_str(),
        Some("plugin/scripts/mcp-stdio-bridge.mjs")
    );
    assert_eq!(
        qoder_mcp["mcpServers"]["peerpact"]["env"]["PEERPACT_MCP_URL"].as_str(),
        Some("http://127.0.0.1:8787/mcp")
    );

    let qoder_hooks = read_json(&root.join("plugin/adapters/qoder/hooks.json"));
    for (event_name, expected_flag) in [
        ("SessionStart", "--arm"),
        ("UserPromptSubmit", "--drain"),
        ("PreToolUse", "--drain"),
        ("Stop", "--drain"),
    ] {
        let hook_entry = &qoder_hooks["hooks"][event_name][0]["hooks"][0];
        assert_eq!(hook_entry["type"].as_str(), Some("command"));
        let cmd = hook_entry["command"].as_str().expect("qoder hook command");
        assert!(cmd.contains("wait-event.mjs") && cmd.contains(expected_flag));
        assert_eq!(hook_entry["timeout"].as_u64(), Some(10));
    }

    // 3. Codex config.toml
    let codex_text = std::fs::read_to_string(root.join("plugin/adapters/codex/config.toml"))
        .expect("read codex/config.toml");
    let codex_sections = parse_toml_sections(&codex_text);
    let codex_srv = codex_sections
        .get("mcp_servers.peerpact")
        .expect("missing [mcp_servers.peerpact]");
    assert_eq!(
        codex_srv.get("command").map(String::as_str),
        Some("\"node\"")
    );
    let codex_args: Value = serde_json::from_str(
        codex_srv
            .get("args")
            .expect("missing args in [mcp_servers.peerpact]"),
    )
    .expect("codex args must parse as JSON string array");
    assert_eq!(codex_args, json!(["plugin/scripts/mcp-stdio-bridge.mjs"]));
    let codex_env = codex_sections
        .get("mcp_servers.peerpact.env")
        .expect("missing [mcp_servers.peerpact.env]");
    assert_eq!(
        codex_env.get("PEERPACT_MCP_URL").map(String::as_str),
        Some("\"http://127.0.0.1:8787/mcp\"")
    );

    // 4. Claude Code .mcp.json & hooks.json
    let claude_mcp = read_json(&root.join("plugin/adapters/claude-code/.mcp.json"));
    assert_eq!(
        claude_mcp["mcpServers"]["peerpact"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        claude_mcp["mcpServers"]["peerpact"]["args"][0].as_str(),
        Some("plugin/scripts/mcp-stdio-bridge.mjs")
    );
    assert_eq!(
        claude_mcp["mcpServers"]["peerpact"]["env"]["PEERPACT_MCP_URL"].as_str(),
        Some("http://127.0.0.1:8787/mcp")
    );

    let claude_hooks = read_json(&root.join("plugin/adapters/claude-code/hooks.json"));
    for (event_name, expected_flag) in [
        ("SessionStart", "--arm"),
        ("UserPromptSubmit", "--drain"),
        ("PreToolUse", "--drain"),
        ("Stop", "--drain"),
    ] {
        let hook_entry = &claude_hooks["hooks"][event_name][0]["hooks"][0];
        assert_eq!(hook_entry["type"].as_str(), Some("command"));
        let cmd = hook_entry["command"].as_str().expect("claude hook command");
        assert!(cmd.contains("wait-event.mjs") && cmd.contains(expected_flag));
        assert_eq!(hook_entry["timeout"].as_u64(), Some(5));
    }

    // 5. Qwen Code settings.json
    let qwen_settings = read_json(&root.join("plugin/adapters/qwen-code/settings.json"));
    assert_eq!(qwen_settings["$version"].as_u64(), Some(4));
    assert_eq!(
        qwen_settings["mcpServers"]["peerpact"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        qwen_settings["mcpServers"]["peerpact"]["args"][0].as_str(),
        Some("plugin/scripts/mcp-stdio-bridge.mjs")
    );
    assert_eq!(
        qwen_settings["mcpServers"]["peerpact"]["env"]["PEERPACT_MCP_URL"].as_str(),
        Some("http://127.0.0.1:8787/mcp")
    );
    for (event_name, expected_flag) in [
        ("SessionStart", "--arm"),
        ("UserPromptSubmit", "--drain"),
        ("PreToolUse", "--drain"),
    ] {
        let hook_entry = &qwen_settings["hooks"][event_name][0]["hooks"][0];
        assert_eq!(hook_entry["type"].as_str(), Some("command"));
        let cmd = hook_entry["command"].as_str().expect("qwen hook command");
        assert!(cmd.contains("wait-event.mjs") && cmd.contains(expected_flag));
    }

    // 6. Hermes mcp_config.json & SKILL.md
    let hermes_mcp = read_json(&root.join("plugin/adapters/hermes/mcp_config.json"));
    assert_eq!(
        hermes_mcp["mcpServers"]["peerpact"]["command"].as_str(),
        Some("node")
    );
    assert_eq!(
        hermes_mcp["mcpServers"]["peerpact"]["args"][0].as_str(),
        Some("plugin/scripts/mcp-stdio-bridge.mjs")
    );
    assert_eq!(
        hermes_mcp["mcpServers"]["peerpact"]["env"]["PEERPACT_MCP_URL"].as_str(),
        Some("http://127.0.0.1:8787/mcp")
    );

    let hermes_skill = std::fs::read_to_string(root.join("plugin/adapters/hermes/SKILL.md"))
        .expect("read hermes/SKILL.md");
    assert!(hermes_skill.contains("<peer-content>"));
    assert!(hermes_skill.contains("peerpact_lease_acquire"));
    assert!(hermes_skill.contains("peerpact_workflow_run"));
    assert!(hermes_skill.contains("peerpact_git_status"));
    assert!(hermes_skill.contains("peerpact_auth_export"));
    assert!(hermes_skill.contains("peerpact_auth_import"));

    // 7. Shared scripts exist
    assert!(root.join("plugin/scripts/mcp-stdio-bridge.mjs").is_file());
    assert!(root.join("plugin/scripts/agent-dispatch.mjs").is_file());
}

#[tokio::test]
async fn loopback_http_tools_and_r2_r3_r4_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("create repo dir");
    init_temp_git_repo(&repo_dir);

    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let node = Node::new(
        store,
        Ports::default(),
        "11223344",
        None,
        dir.path().join("blobs"),
    )
    .expect("node");
    let state = ApiState::new(Arc::new(node));
    let app = control_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve loopback");
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. GET /v1/tools
    let tools_resp = client
        .get(format!("{base}/v1/tools"))
        .send()
        .await
        .expect("GET /v1/tools");
    assert_eq!(tools_resp.status(), reqwest::StatusCode::OK);
    let tools_json: Value = tools_resp.json().await.expect("parse /v1/tools JSON");
    let tools_arr = tools_json["tools"].as_array().expect("tools array");
    assert_eq!(tools_arr.len(), 50);
    for (idx, spec) in TOOLS.iter().enumerate() {
        assert_eq!(tools_arr[idx]["name"].as_str(), Some(spec.name));
    }

    // 2. POST /v1/tools/peerpact_goal_create
    let goal_resp = client
        .post(format!("{base}/v1/tools/peerpact_goal_create"))
        .json(&json!({
            "title": "adapter-http-goal",
            "description": "Verify R2 via /v1/tools",
            "workflow_mode": "teamwork"
        }))
        .send()
        .await
        .expect("POST peerpact_goal_create");
    assert_eq!(goal_resp.status(), reqwest::StatusCode::OK);
    let goal_json: Value = goal_resp.json().await.expect("parse goal response");
    assert_eq!(goal_json["ok"], true);
    assert_eq!(goal_json["data"]["title"], "adapter-http-goal");
    assert_eq!(goal_json["data"]["workflow_mode"], "teamwork");

    // 3. Bind temp git repo & invoke POST /v1/tools/peerpact_git_status
    let bind_resp = client
        .post(format!("{base}/v1/tools/peerpact_workspace_bind"))
        .json(&json!({ "abs_root": repo_dir }))
        .send()
        .await
        .expect("POST peerpact_workspace_bind");
    assert_eq!(bind_resp.status(), reqwest::StatusCode::OK);
    let bind_json: Value = bind_resp.json().await.expect("parse bind response");
    assert_eq!(bind_json["ok"], true);

    let git_resp = client
        .post(format!("{base}/v1/tools/peerpact_git_status"))
        .json(&json!({}))
        .send()
        .await
        .expect("POST peerpact_git_status");
    assert_eq!(git_resp.status(), reqwest::StatusCode::OK);
    let git_json: Value = git_resp.json().await.expect("parse git_status response");
    assert_eq!(git_json["ok"], true);
    assert_eq!(git_json["data"]["is_repo"], true);
    assert!(git_json["data"]["branch"]
        .as_str()
        .is_some_and(|b| !b.is_empty()));
    assert!(git_json["data"]["head_oid"]
        .as_str()
        .is_some_and(|oid| !oid.is_empty()));

    // 4. POST /v1/tools/peerpact_auth_export
    let auth_resp = client
        .post(format!("{base}/v1/tools/peerpact_auth_export"))
        .json(&json!({ "format": "json", "project_id": "adapter-test" }))
        .send()
        .await
        .expect("POST peerpact_auth_export");
    assert_eq!(auth_resp.status(), reqwest::StatusCode::OK);
    let auth_json: Value = auth_resp.json().await.expect("parse auth_export response");
    assert_eq!(auth_json["ok"], true);
    assert_eq!(auth_json["data"]["format"], "json");
    assert_eq!(
        auth_json["data"]["card"]["format_version"],
        "peerpact-peer-auth-v1"
    );
    assert_eq!(auth_json["data"]["card"]["project_id"], "adapter-test");
    let exported_content = auth_json["data"]["content"]
        .as_str()
        .expect("exported auth content");
    assert!(!exported_content.contains("signing="));
    assert!(!exported_content.contains("static="));

    server_handle.abort();
}

#[test]
fn mcp_stdio_round_trips_r2_r3_r4_tools_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&data_dir).expect("create data dir");
    std::fs::create_dir_all(&repo_dir).expect("create repo dir");
    init_temp_git_repo(&repo_dir);

    let bin = env!("CARGO_BIN_EXE_peerpact-node");
    let mut child = Command::new(bin)
        .arg("mcp-stdio")
        .env("PEERPACT_DATA_DIR", &data_dir)
        .env("PEERPACT_LOG_LEVEL", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peerpact-node mcp-stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let requests = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "peerpact_goal_create",
                    "arguments": {"title": "stdio-goal", "workflow_mode": "swarm"}
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "peerpact_workspace_bind",
                    "arguments": {"abs_root": repo_dir}
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "peerpact_git_status",
                    "arguments": {}
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "peerpact_auth_export",
                    "arguments": {"format": "md", "project_id": "stdio-project"}
                }
            }),
        ];
        for req in requests {
            writeln!(stdin, "{req}").expect("write JSON-RPC line");
        }
        stdin.flush().expect("flush stdin");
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
        6,
        "expected 6 JSON-RPC responses, got: {lines:?}"
    );

    let parse_tool_payload = |line: &str, expected_id: u64| -> Value {
        let rpc: Value = serde_json::from_str(line).expect("valid JSON-RPC response");
        assert_eq!(rpc["id"], expected_id);
        let text = rpc["result"]["content"][0]["text"]
            .as_str()
            .expect("tool content[0].text");
        serde_json::from_str(text).expect("valid tool JSON envelope")
    };

    let init_resp: Value = serde_json::from_str(&lines[0]).expect("init JSON");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "peerpact");

    let list_resp: Value = serde_json::from_str(&lines[1]).expect("tools/list JSON");
    assert_eq!(list_resp["id"], 2);
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 50);

    let goal_payload = parse_tool_payload(&lines[2], 3);
    assert_eq!(goal_payload["ok"], true);
    assert_eq!(goal_payload["data"]["title"], "stdio-goal");
    assert_eq!(goal_payload["data"]["workflow_mode"], "swarm");

    let bind_payload = parse_tool_payload(&lines[3], 4);
    assert_eq!(bind_payload["ok"], true);

    let git_payload = parse_tool_payload(&lines[4], 5);
    assert_eq!(git_payload["ok"], true);
    assert_eq!(git_payload["data"]["is_repo"], true);

    let auth_payload = parse_tool_payload(&lines[5], 6);
    assert_eq!(auth_payload["ok"], true);
    assert_eq!(auth_payload["data"]["format"], "md");
    assert_eq!(
        auth_payload["data"]["card"]["format_version"],
        "peerpact-peer-auth-v1"
    );
    assert_eq!(auth_payload["data"]["card"]["project_id"], "stdio-project");
}
