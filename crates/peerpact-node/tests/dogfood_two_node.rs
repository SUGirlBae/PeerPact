//! Real-binary two-node / two-agent dogfooding E2E test (SPEC §3.2, §5.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::ffi::OsStr;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use peerpact_crypto::Identity;
use peerpact_node::identity::{identity_path, load as load_identity};
use peerpact_node::{mcp, PairingRequest};
use peerpact_transport::wire::RelayHttpWsTransport;
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, Row, TypeInfo, ValueRef};

const PROJECT_ID: &str = "proj-dogfood";

struct ChildGuard {
    label: &'static str,
    child: Option<Child>,
}

impl ChildGuard {
    fn new(label: &'static str, child: Child) -> Self {
        Self {
            label,
            child: Some(child),
        }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().expect("child still running").id()
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.kill()
                .unwrap_or_else(|err| panic!("kill {} (pid {}): {err}", self.label, c.id()));
            c.wait()
                .unwrap_or_else(|err| panic!("reap {} (pid {}): {err}", self.label, c.id()));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _kill_result = child.kill();
            let _wait_result = child.wait();
        }
    }
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn resolve_relay_bin() -> PathBuf {
    if let Some(path) = std::env::var_os("CARGO_BIN_EXE_peerpact-relay") {
        let pb = PathBuf::from(path);
        if pb.exists() {
            return pb;
        }
    }
    let node_bin = Path::new(env!("CARGO_BIN_EXE_peerpact-node"));
    let exe_name = format!("peerpact-relay{}", std::env::consts::EXE_SUFFIX);
    if let Some(bin_dir) = node_bin.parent() {
        let sibling = bin_dir.join(&exe_name);
        if sibling.exists() {
            return sibling;
        }
    }
    // Standalone fallback when `cargo test -p peerpact-node` ran without prior `peerpact-relay` build:
    // build into a separate target dir to avoid contending on the outer cargo `.cargo-lock`.
    let fallback_target = std::env::temp_dir().join("peerpact-relay-fallback-target");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .current_dir(repo_root())
        .args([
            "build",
            "--locked",
            "-p",
            "peerpact-relay",
            "--bin",
            "peerpact-relay",
        ])
        .arg("--target-dir")
        .arg(&fallback_target)
        .output()
        .expect("build peerpact-relay fallback binary");
    assert!(
        out.status.success(),
        "failed to build peerpact-relay: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fallback_target.join("debug").join(exe_name)
}

async fn wait_http_200(client: &reqwest::Client, url: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.get(url).send().await {
            if resp.status() == reqwest::StatusCode::OK {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for HTTP 200 on {url}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_urls_unreachable(client: &reqwest::Client, urls: &[String], token: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut all_unreachable = true;
        for url in urls {
            let result = client
                .get(url)
                .header("authorization", format!("Bearer {token}"))
                .send()
                .await;
            if result.is_ok() {
                all_unreachable = false;
                break;
            }
        }
        if all_unreachable {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "old node endpoints still reachable: {urls:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_file_nonempty(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let trimmed = text.trim().to_owned();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for non-empty file {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn post_tool(
    client: &reqwest::Client,
    mcp_port: u16,
    token: &str,
    tool: &str,
    args: Value,
) -> Value {
    let url = format!("http://127.0.0.1:{mcp_port}/v1/tools/{tool}");
    let body_str = serde_json::to_string(&args).expect("serialize tool args");
    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body_str)
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST {url} failed: {e}"));
    let status = resp.status();
    let bytes = resp.bytes().await.expect("read tool response bytes");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from {tool} (status {status}): {e}: {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    assert_eq!(status, reqwest::StatusCode::OK, "{tool} -> {parsed}");
    assert!(mcp::is_ok(&parsed), "{tool} returned error: {parsed}");
    parsed
}

async fn get_authed_json(client: &reqwest::Client, url: &str, token: &str) -> Value {
    let resp = client
        .get(url)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {url} failed: {e}"));
    let status = resp.status();
    let bytes = resp.bytes().await.expect("read response bytes");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "GET {url} status {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).expect("valid JSON response")
}

fn run_node_cli(data_dir: &Path, mcp_port: Option<u16>, args: &[&str]) -> Value {
    let bin = env!("CARGO_BIN_EXE_peerpact-node");
    let mut cmd = Command::new(bin);
    cmd.arg("--data-dir").arg(data_dir);
    if let Some(port) = mcp_port {
        cmd.arg("--mcp-port").arg(port.to_string());
    }
    cmd.arg("--json").args(args);
    let out = cmd.output().expect("execute peerpact-node CLI");
    assert!(
        out.status.success(),
        "peerpact-node {:?} failed (status {:?}): stdout={} stderr={}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "CLI {:?} invalid JSON: {e}; stdout={}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn node_binary() -> PathBuf {
    let out = Command::new("node")
        .args(["-p", "process.execPath"])
        .output()
        .expect("resolve Node.js executable");
    assert!(
        out.status.success(),
        "resolve Node.js executable: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let path = String::from_utf8(out.stdout).expect("Node.js path is UTF-8");
    PathBuf::from(path.trim())
}

#[allow(clippy::too_many_arguments)]
fn run_coldstart_once(
    node_bin: &Path,
    script: &Path,
    port: u16,
    since: i64,
    data_dir: &Path,
    path: &OsStr,
    mock_log: &Path,
    mock_mode: &str,
) -> Result<Vec<Value>, Vec<Value>> {
    let stdout_path = mock_log.with_extension("stdout.log");
    let stderr_path = mock_log.with_extension("stderr.log");
    let stdout = std::fs::File::create(&stdout_path).expect("create coldstart stdout log");
    let stderr = std::fs::File::create(&stderr_path).expect("create coldstart stderr log");
    let mut child = Command::new(node_bin)
        .arg(script)
        .arg("--once")
        .arg("--port")
        .arg(port.to_string())
        .arg("--since")
        .arg(since.to_string())
        .env("PATH", path)
        .env("PEERPACT_MOCK_CODEX_LOG", mock_log)
        .env("PEERPACT_MOCK_CODEX_MODE", mock_mode)
        .env("PEERPACT_DATA_DIR", data_dir)
        .env("PEERPACT_AGENT_ADAPTER", "codex")
        .env("PEERPACT_COLDSTART", "on")
        .env("PEERPACT_COLDSTART_ACTIVE_CHECK", "off")
        .env_remove("PEERPACT_CURSOR_FILE")
        .env_remove("PEERPACT_ACK_CURSOR")
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn coldstart-daemon.mjs --once");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = 'wait: loop {
        if let Some(status) = child.try_wait().expect("poll coldstart child") {
            break 'wait Some(status);
        }
        if Instant::now() >= deadline {
            if let Some(status) = child.try_wait().expect("recheck coldstart child") {
                break 'wait Some(status);
            }
            #[cfg(windows)]
            {
                let termination = Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &child.id().to_string()])
                    .output()
                    .expect("taskkill timed-out coldstart tree");
                assert!(
                    termination.status.success(),
                    "taskkill coldstart failed: {}",
                    String::from_utf8_lossy(&termination.stderr)
                );
            }
            #[cfg(not(windows))]
            child.kill().expect("kill timed-out coldstart child");
            let _exit_status = child.wait().expect("reap timed-out coldstart child");
            break 'wait None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let timed_out = status.is_none();
    let stdout = std::fs::read(&stdout_path).expect("read coldstart stdout");
    let stderr = std::fs::read(&stderr_path).expect("read coldstart stderr");
    if let Some(status) = status {
        assert!(
            status.success(),
            "coldstart-daemon.mjs failed: stdout={} stderr={}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }
    let stderr = String::from_utf8(stderr).expect("coldstart stderr is UTF-8");
    let records: Vec<Value> = stderr
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("malformed coldstart audit line {line:?}: {err}"))
        })
        .collect();
    assert!(!records.is_empty(), "coldstart emitted no audit records");
    if timed_out {
        Err(records)
    } else {
        Ok(records)
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_node_daemon(
    label: &'static str,
    data_dir: &Path,
    mcp_port: u16,
    peer_port: u16,
    metrics_port: u16,
    relay_url: &str,
    relay_token: &str,
    ws_dir: &Path,
) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_peerpact-node");
    let stderr = std::fs::File::create(ws_dir.join(format!("{label}.stderr.log")))
        .expect("create node stderr log");
    let child = Command::new(bin)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--mcp-port")
        .arg(mcp_port.to_string())
        .arg("--peer-port")
        .arg(peer_port.to_string())
        .arg("--metrics-port")
        .arg(metrics_port.to_string())
        .arg("serve")
        .env("PEERPACT_RELAY_URL", relay_url)
        .env("PEERPACT_RELAY_TOKEN", relay_token)
        .env("PEERPACT_WORKSPACE", ws_dir)
        .env("PEERPACT_MAINTENANCE_INTERVAL_S", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn peerpact-node serve");
    ChildGuard::new(label, child)
}

#[derive(Debug, PartialEq, Eq)]
struct NodeSqlSnapshot {
    tasks: Vec<(String, String, String)>,
    messages_count: i64,
    kill_switch_db: Option<String>,
    table_rows: Vec<(&'static str, Vec<Vec<String>>)>,
}

async fn snapshot_db_readonly(db_path: &Path) -> NodeSqlSnapshot {
    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let mut conn = SqliteConnection::connect_with(&opts)
        .await
        .expect("open readonly sqlite");
    let tasks: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT task_id, state, COALESCE(assignee_fp, '') FROM tasks ORDER BY task_id",
    )
    .fetch_all(&mut conn)
    .await
    .expect("query tasks");
    let messages_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&mut conn)
        .await
        .expect("count messages");
    let kill_switch_db: Option<String> =
        sqlx::query_scalar("SELECT v FROM local_device WHERE k = 'kill_switch'")
            .fetch_optional(&mut conn)
            .await
            .expect("query kill_switch");

    const TABLES: [&str; 13] = [
        "projects",
        "peers",
        "workspace_bindings",
        "channels",
        "messages",
        "tasks",
        "boost_sessions",
        "file_leases",
        "artifact_blobs",
        "outbox",
        "telemetry_events",
        "audit_log",
        "local_device",
    ];
    let mut table_rows = Vec::new();
    for table in TABLES {
        let rows = sqlx::query(&format!("SELECT * FROM {table} ORDER BY rowid"))
            .fetch_all(&mut conn)
            .await
            .unwrap_or_else(|err| panic!("snapshot {table}: {err}"));
        let mut encoded_rows = Vec::new();
        for row in rows {
            let mut encoded_row = Vec::new();
            for index in 0..row.len() {
                let raw = row.try_get_raw(index).expect("read SQLite column");
                let encoded = if raw.is_null() {
                    "null".to_owned()
                } else {
                    match raw.type_info().name() {
                        "INTEGER" => row
                            .try_get::<i64, _>(index)
                            .expect("SQLite INTEGER")
                            .to_string(),
                        "REAL" => {
                            format!("{:?}", row.try_get::<f64, _>(index).expect("SQLite REAL"))
                        }
                        "TEXT" => row.try_get::<String, _>(index).expect("SQLite TEXT"),
                        "BLOB" => format!(
                            "hex:{}",
                            hex::encode(row.try_get::<Vec<u8>, _>(index).expect("SQLite BLOB"))
                        ),
                        other => panic!("unsupported SQLite column type {other} in {table}"),
                    }
                };
                encoded_row.push(encoded);
            }
            encoded_rows.push(encoded_row);
        }
        table_rows.push((table, encoded_rows));
    }
    conn.close().await.expect("close readonly sqlite");
    NodeSqlSnapshot {
        tasks,
        messages_count,
        kill_switch_db,
        table_rows,
    }
}

#[tokio::test]
async fn dogfood_two_node_real_binaries_e2e() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");
    let root = repo_root();

    // 1. Spawn real peerpact-relay with PEERPACT_RELAY_TOKEN and verify auth gates.
    eprintln!("DOGFOOD stage 1: relay");
    let relay_port = pick_free_port();
    let relay_url = format!("http://127.0.0.1:{relay_port}");
    let relay_token = "dogfood-relay-secret-token";
    let relay_bin = resolve_relay_bin();
    let _relay_guard = ChildGuard::new(
        "peerpact-relay",
        Command::new(&relay_bin)
            .args(["--port", &relay_port.to_string()])
            .env("PEERPACT_RELAY_TOKEN", relay_token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn peerpact-relay"),
    );

    wait_http_200(
        &client,
        &format!("{relay_url}/health"),
        Duration::from_secs(15),
    )
    .await;

    let unauth_drain = client
        .get(format!(
            "{relay_url}/v1/relay/drain?project_id={PROJECT_ID}&peer=deadbeef&ts_ms=1"
        ))
        .send()
        .await
        .expect("unauth relay drain");
    assert!(
        matches!(
            unauth_drain.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "expected 401/403 for unauthenticated relay drain, got {}",
        unauth_drain.status()
    );

    let wrong_bearer_drain = client
        .get(format!(
            "{relay_url}/v1/relay/drain?project_id={PROJECT_ID}&peer=deadbeef&ts_ms=1"
        ))
        .header("authorization", "Bearer wrong-relay-token")
        .send()
        .await
        .expect("wrong bearer relay drain");
    assert!(
        matches!(
            wrong_bearer_drain.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ),
        "expected 401/403 for wrong relay token, got {}",
        wrong_bearer_drain.status()
    );

    // 2. Init & spawn two real peerpact-node daemons, run CLI pairing + pair_approve.
    eprintln!("DOGFOOD stage 2: pairing");
    let ws_tmp = tempfile::tempdir().expect("ws tempdir");
    let dir_a = tempfile::tempdir().expect("dir_a tempdir");
    let dir_b = tempfile::tempdir().expect("dir_b tempdir");
    std::fs::write(ws_tmp.path().join("alpha.txt"), "alpha\n").unwrap();
    std::fs::write(ws_tmp.path().join("beta.txt"), "beta\n").unwrap();
    std::fs::write(ws_tmp.path().join("gamma.txt"), "gamma\n").unwrap();

    let init_a = run_node_cli(dir_a.path(), None, &["init", "--name", "Alpha"]);
    let init_b = run_node_cli(dir_b.path(), None, &["init", "--name", "Beta"]);
    let fp_a = init_a["device_fp"].as_str().expect("fp_a").to_owned();
    let fp_b = init_b["device_fp"].as_str().expect("fp_b").to_owned();

    let a_mcp = pick_free_port();
    let a_peer = pick_free_port();
    let a_metrics = pick_free_port();
    let b_mcp = pick_free_port();
    let b_peer = pick_free_port();
    let b_metrics = pick_free_port();

    let _node_a = spawn_node_daemon(
        "node_a",
        dir_a.path(),
        a_mcp,
        a_peer,
        a_metrics,
        &relay_url,
        relay_token,
        ws_tmp.path(),
    );
    let mut node_b = Some(spawn_node_daemon(
        "node_b",
        dir_b.path(),
        b_mcp,
        b_peer,
        b_metrics,
        &relay_url,
        relay_token,
        ws_tmp.path(),
    ));

    wait_http_200(
        &client,
        &format!("http://127.0.0.1:{a_metrics}/health"),
        Duration::from_secs(15),
    )
    .await;
    wait_http_200(
        &client,
        &format!("http://127.0.0.1:{b_metrics}/health"),
        Duration::from_secs(15),
    )
    .await;

    let tok_a =
        wait_file_nonempty(&dir_a.path().join("control.token"), Duration::from_secs(10)).await;
    let tok_b =
        wait_file_nonempty(&dir_b.path().join("control.token"), Duration::from_secs(10)).await;

    // CLI pair create on node_a + CLI pair join on node_b.
    let created = run_node_cli(
        dir_a.path(),
        Some(a_mcp),
        &[
            "pair",
            "create",
            "--project-id",
            PROJECT_ID,
            "--role",
            "collaborator",
        ],
    );
    assert!(mcp::is_ok(&created), "CLI pair create failed: {created}");
    let code = created["data"]["code"]
        .as_str()
        .expect("pairing code")
        .to_owned();

    let join_r1 = run_node_cli(
        dir_b.path(),
        Some(b_mcp),
        &["pair", "join", "--code", &code, "--project-id", PROJECT_ID],
    );
    assert!(mcp::is_ok(&join_r1), "CLI pair join r1 failed: {join_r1}");
    let req_val = join_r1["data"]["request"].clone();
    let _req_check: PairingRequest =
        serde_json::from_value(req_val.clone()).expect("valid PairingRequest");

    // Submit PairingRequest over the real authenticated relay using an ephemeral courier
    // identity so we do not consume node_b's watermark=1 for (PROJECT_ID, fp_b, fp_a).
    let id_courier = Identity::generate();
    let courier_fp = id_courier.fingerprint().to_hex();
    let courier_to_a = RelayHttpWsTransport::new(&relay_url, PROJECT_ID, &courier_fp, &fp_a)
        .expect("transport courier->a")
        .with_signing_key(id_courier.signing_secret_bytes())
        .with_bearer_token(Some(relay_token.to_owned()));
    courier_to_a.register().await.expect("register courier->a");
    let req_bytes = serde_json::to_vec(&req_val).expect("serialize request");
    courier_to_a
        .submit(&req_bytes)
        .await
        .expect("submit PairingRequest");

    let (id_b, _) = load_identity(&identity_path(dir_b.path())).expect("load id_b");
    let b_to_a_tx = RelayHttpWsTransport::new(&relay_url, PROJECT_ID, &fp_b, &fp_a)
        .expect("transport b->a")
        .with_signing_key(id_b.signing_secret_bytes())
        .with_bearer_token(Some(relay_token.to_owned()));

    // Wait for node_a to answer -> relay -> node_b without calling pair join round 1 repeatedly
    // (repeating round 1 without --response would overwrite joiner's SPAKE2 share).
    let pair_deadline = Instant::now() + Duration::from_secs(15);
    let pair_start = Instant::now();
    loop {
        if let Ok(frames) = b_to_a_tx.drain().await {
            if let Some(resp_frame) = frames.first() {
                let acked = b_to_a_tx
                    .ack(resp_frame.delivery_seq)
                    .await
                    .expect("ack pairing response");
                assert!(
                    acked >= resp_frame.delivery_seq,
                    "pairing ACK regressed: {acked} < {}",
                    resp_frame.delivery_seq
                );
                let resp_str = String::from_utf8_lossy(&resp_frame.ciphertext).into_owned();
                let r2_direct = run_node_cli(
                    dir_b.path(),
                    Some(b_mcp),
                    &[
                        "pair",
                        "join",
                        "--code",
                        &code,
                        "--project-id",
                        PROJECT_ID,
                        "--response",
                        &resp_str,
                    ],
                );
                assert!(
                    mcp::is_ok(&r2_direct) && r2_direct["data"]["proof"]["signature"].is_string(),
                    "pair join r2 direct failed: {r2_direct}"
                );
                break;
            }
        }
        // Fallback if node_b's daemon inbox drained the response directly into state.pairing_response.
        if pair_start.elapsed() > Duration::from_secs(2) {
            let r2 = run_node_cli(
                dir_b.path(),
                Some(b_mcp),
                &["pair", "join", "--code", &code, "--project-id", PROJECT_ID],
            );
            assert!(
                mcp::is_ok(&r2) && r2["data"]["proof"]["signature"].is_string(),
                "pair join r2 deposited failed: {r2}"
            );
            break;
        }
        assert!(
            Instant::now() < pair_deadline,
            "timed out waiting for CLI pair join completion"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Wait until both nodes see each other in peerpact_peer_list.
    let peer_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let peers_a = post_tool(
            &client,
            a_mcp,
            &tok_a,
            "peerpact_peer_list",
            json!({"project_id": PROJECT_ID}),
        )
        .await;
        let peers_b = post_tool(
            &client,
            b_mcp,
            &tok_b,
            "peerpact_peer_list",
            json!({"project_id": PROJECT_ID}),
        )
        .await;
        let a_has_b = peers_a["data"]["peers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|p| p["fingerprint"] == fp_b));
        let b_has_a = peers_b["data"]["peers"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|p| p["fingerprint"] == fp_a));
        if a_has_b && b_has_a {
            break;
        }
        assert!(
            Instant::now() < peer_deadline,
            "timed out waiting for peer pinning: a={peers_a} b={peers_b}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_pair_approve",
        json!({"fingerprint": fp_b, "role": "collaborator", "project_id": PROJECT_ID}),
    )
    .await;
    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_pair_approve",
        json!({"fingerprint": fp_a, "role": "collaborator", "project_id": PROJECT_ID}),
    )
    .await;

    // 3. workflow_run: teamwork, swarm, boost across both real nodes.
    // 3a. Teamwork
    eprintln!("DOGFOOD stage 3a: teamwork");
    let tw = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_workflow_run",
        json!({
            "mode": "teamwork",
            "project_id": PROJECT_ID,
            "goal": "Dogfood teamwork workflow",
            "peers": [fp_b],
            "owned_paths": ["alpha.txt"],
        }),
    )
    .await;
    let tw_wf_id = tw["data"]["workflow_id"]
        .as_str()
        .expect("teamwork workflow_id")
        .to_owned();
    let tw_task_id = tw["data"]["subtasks"][0]["task_id"]
        .as_str()
        .expect("teamwork task_id")
        .to_owned();

    let tw_b_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let deck_b = get_authed_json(
            &client,
            &format!("http://127.0.0.1:{b_mcp}/v1/deck?project_id={PROJECT_ID}"),
            &tok_b,
        )
        .await;
        if deck_b["data"]["tasks"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|t| t["task_id"] == tw_task_id))
        {
            break;
        }
        assert!(
            Instant::now() < tw_b_deadline,
            "node_b never received teamwork task"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_task_accept",
        json!({"project_id": PROJECT_ID, "task_id": tw_task_id}),
    )
    .await;
    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_task_update",
        json!({"project_id": PROJECT_ID, "task_id": tw_task_id, "state": "active"}),
    )
    .await;
    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_task_submit",
        json!({"project_id": PROJECT_ID, "task_id": tw_task_id, "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}}),
    )
    .await;

    let tw_a_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let deck_a = get_authed_json(
            &client,
            &format!("http://127.0.0.1:{a_mcp}/v1/deck?project_id={PROJECT_ID}"),
            &tok_a,
        )
        .await;
        if deck_a["data"]["tasks"].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|t| t["task_id"] == tw_task_id && t["state"] == "submitted")
        }) {
            break;
        }
        assert!(
            Instant::now() < tw_a_deadline,
            "node_a never saw submitted task"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_task_verify",
        json!({"project_id": PROJECT_ID, "task_id": tw_task_id}),
    )
    .await;
    let tw_status = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_workflow_status",
        json!({"project_id": PROJECT_ID, "workflow_id": tw_wf_id}),
    )
    .await;
    assert_eq!(tw_status["data"]["subtasks"][0]["state"], "verified");

    // 3b. Swarm
    eprintln!("DOGFOOD stage 3b: swarm");
    let swarm = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_workflow_run",
        json!({
            "mode": "swarm",
            "project_id": PROJECT_ID,
            "goal": "Dogfood swarm workflow",
            "peers": [fp_b],
            "owned_paths": ["beta.txt"],
            "channel": "general",
        }),
    )
    .await;
    let swarm_board_a = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_board_read",
        json!({"project_id": PROJECT_ID, "channel": "general"}),
    )
    .await;
    let swarm_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let board_b = post_tool(
            &client,
            b_mcp,
            &tok_b,
            "peerpact_board_read",
            json!({"project_id": PROJECT_ID, "channel": "general"}),
        )
        .await;
        if board_b["data"]["messages"].as_array().is_some_and(|arr| {
            arr.iter().any(|m| {
                m["body"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Dogfood swarm workflow")
            })
        }) {
            break;
        }
        if Instant::now() >= swarm_deadline {
            let relay_frames = b_to_a_tx
                .drain()
                .await
                .expect("drain node_b relay mailbox after swarm timeout");
            let relay_seqs: Vec<u64> = relay_frames
                .iter()
                .map(|frame| frame.delivery_seq)
                .collect();
            panic!(
                "node_b never received swarm brief: swarm={swarm} board_a={swarm_board_a} board_b={board_b} relay_seqs={relay_seqs:?} node_a_stderr={} node_b_stderr={}",
                std::fs::read_to_string(ws_tmp.path().join("node_a.stderr.log"))
                    .unwrap_or_else(|err| format!("<read failed: {err}>")),
                std::fs::read_to_string(ws_tmp.path().join("node_b.stderr.log"))
                    .unwrap_or_else(|err| format!("<read failed: {err}>"))
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 3c. Boost
    eprintln!("DOGFOOD stage 3c: boost");
    let boost = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_workflow_run",
        json!({
            "mode": "boost",
            "project_id": PROJECT_ID,
            "goal": "Dogfood boost escalation",
            "peers": [fp_b],
            "max_rounds": 3,
            "turn_budget": 4,
        }),
    )
    .await;
    let boost_wf_id = boost["data"]["workflow_id"]
        .as_str()
        .expect("boost workflow_id")
        .to_owned();
    let boost_id = boost["data"]["boost"]["boost_id"]
        .as_str()
        .expect("boost_id")
        .to_owned();
    let db_b_path = dir_b.path().join("replica.db");
    let boost_b_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let opts = SqliteConnectOptions::new()
            .filename(&db_b_path)
            .read_only(true);
        if let Ok(mut conn) = SqliteConnection::connect_with(&opts).await {
            let exists: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM boost_sessions WHERE boost_id = ?")
                    .bind(&boost_id)
                    .fetch_one(&mut conn)
                    .await
                    .unwrap_or(0);
            if exists > 0 {
                break;
            }
        }
        assert!(
            Instant::now() < boost_b_deadline,
            "node_b never received boost request"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_boost_round",
        json!({"boost_id": boost_id, "text": "BOOST_ROUND_FROM_B"}),
    )
    .await;
    let boost_a_deadline = Instant::now() + Duration::from_secs(15);
    let expected_round_msg_id = format!("boost-{boost_id}-r1-{fp_b}");
    let expected_round_body = json!({
        "type": "boost.round",
        "boost_id": boost_id,
        "round_index": 1,
        "text": "BOOST_ROUND_FROM_B",
        "state": "active",
        "conclusion": null,
    });
    loop {
        let st = post_tool(
            &client,
            a_mcp,
            &tok_a,
            "peerpact_workflow_status",
            json!({"project_id": PROJECT_ID, "workflow_id": boost_wf_id}),
        )
        .await;
        let boost_board_a = post_tool(
            &client,
            a_mcp,
            &tok_a,
            "peerpact_board_read",
            json!({"project_id": PROJECT_ID, "channel": "boost", "limit": 500}),
        )
        .await;
        let exact_round_arrived = boost_board_a["data"]["messages"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|m| {
                    m["msg_id"].as_str() == Some(expected_round_msg_id.as_str())
                        && m["author_fp"] == fp_b
                        && m["kind"] == "boost.round"
                        && m["body"]
                            .as_str()
                            .and_then(|body| serde_json::from_str::<Value>(body).ok())
                            .as_ref()
                            == Some(&expected_round_body)
                })
            });
        if st["data"]["boost"]["rounds_used"].as_i64().unwrap_or(0) == 1 && exact_round_arrived {
            break;
        }
        assert!(
            Instant::now() < boost_a_deadline,
            "node_a never received exact BOOST_ROUND_FROM_B transcript from {fp_b}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_boost_conclude",
        json!({"boost_id": boost_id, "conclusion": "BOOST_CONCLUDED_OK"}),
    )
    .await;
    let boost_done_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let opts = SqliteConnectOptions::new()
            .filename(&db_b_path)
            .read_only(true);
        if let Ok(mut conn) = SqliteConnection::connect_with(&opts).await {
            let row: Option<(String, Option<String>)> =
                sqlx::query_as("SELECT state, conclusion FROM boost_sessions WHERE boost_id = ?")
                    .bind(&boost_id)
                    .fetch_optional(&mut conn)
                    .await
                    .ok()
                    .flatten();
            if let Some((st, conc)) = row {
                if st == "concluded" && conc.as_deref() == Some("BOOST_CONCLUDED_OK") {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < boost_done_deadline,
            "node_b never received boost conclusion"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 4. Real `node plugin/scripts/wait-event.mjs --drain` against node_b.
    eprintln!("DOGFOOD stage 4: wait-event");
    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_board_post",
        json!({"project_id": PROJECT_ID, "channel": "general", "text": "WAIT_EVENT_PING"}),
    )
    .await;
    let wait_ping_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let board_b = post_tool(
            &client,
            b_mcp,
            &tok_b,
            "peerpact_board_read",
            json!({"project_id": PROJECT_ID, "channel": "general"}),
        )
        .await;
        if board_b["data"]["messages"].as_array().is_some_and(|arr| {
            arr.iter()
                .any(|m| m["body"].as_str().unwrap_or("").contains("WAIT_EVENT_PING"))
        }) {
            break;
        }
        assert!(
            Instant::now() < wait_ping_deadline,
            "WAIT_EVENT_PING did not arrive"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let wait_script = root.join("plugin/scripts/wait-event.mjs");
    let drain_out1 = Command::new("node")
        .arg(&wait_script)
        .arg("--drain")
        .env("PEERPACT_PORT_MCP", b_mcp.to_string())
        .env("PEERPACT_DATA_DIR", dir_b.path())
        .output()
        .expect("run wait-event.mjs --drain");
    assert!(
        drain_out1.status.success(),
        "wait-event.mjs --drain failed: {}",
        String::from_utf8_lossy(&drain_out1.stderr)
    );
    let drain_json1: Value =
        serde_json::from_slice(&drain_out1.stdout).expect("parse wait-event stdout");
    let sys_msg = drain_json1["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("injectSteps systemMessage");
    assert!(sys_msg.contains("<peer-content"), "{sys_msg}");
    assert!(sys_msg.contains("WAIT_EVENT_PING"), "{sys_msg}");
    assert!(
        !sys_msg.contains(&tok_b),
        "control.token leaked into hook output"
    );

    let drain_out2 = Command::new("node")
        .arg(&wait_script)
        .arg("--drain")
        .env("PEERPACT_PORT_MCP", b_mcp.to_string())
        .env("PEERPACT_DATA_DIR", dir_b.path())
        .output()
        .expect("run wait-event.mjs --drain second time");
    assert!(drain_out2.status.success());
    let drain_json2: Value = serde_json::from_slice(&drain_out2.stdout).expect("parse empty json");
    assert_eq!(drain_json2, json!({}));

    // 5. Real `node plugin/scripts/coldstart-daemon.mjs --once` against node_b.
    eprintln!("DOGFOOD stage 5: coldstart success");
    let pending_before = get_authed_json(
        &client,
        &format!("http://127.0.0.1:{b_mcp}/v1/events/pending?since=0"),
        &tok_b,
    )
    .await;
    let since_seq = pending_before["events"]
        .as_array()
        .and_then(|arr| arr.iter().filter_map(|e| e["seq"].as_i64()).max())
        .unwrap_or(0);

    let mock_bin_dir = tempfile::tempdir().expect("mock bin tempdir");
    let mock_log = mock_bin_dir.path().join("codex_args.log");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mock_codex = mock_bin_dir.path().join("codex");
        std::fs::write(
            &mock_codex,
            "#!/usr/bin/env sh\nprintf '%s\\n' \"$@\" >> \"$PEERPACT_MOCK_CODEX_LOG\"\nif [ \"${PEERPACT_MOCK_CODEX_MODE:-}\" = \"nonzero\" ]; then printf 'MOCK_CODEX_NONZERO\\n' >&2; exit 23; fi\n",
        )
        .expect("write mock codex");
        std::fs::set_permissions(&mock_codex, std::fs::Permissions::from_mode(0o755))
            .expect("chmod mock codex");
    }
    #[cfg(windows)]
    {
        std::fs::write(
            mock_bin_dir.path().join("codex.mjs"),
            r#"import { appendFileSync } from 'node:fs';
appendFileSync(process.env.PEERPACT_MOCK_CODEX_LOG, `${process.argv.slice(2).join('\n')}\n`);
if (process.env.PEERPACT_MOCK_CODEX_MODE === 'nonzero') {
  console.error('MOCK_CODEX_NONZERO');
  process.exit(23);
}
"#,
        )
        .expect("write mock codex Node entry point");
        std::fs::write(
            mock_bin_dir.path().join("codex.cmd"),
            "@echo off\r\nnode \"%~dp0codex.mjs\" %*\r\n",
        )
        .expect("write mock codex Windows shim");
    }

    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_task_propose",
        json!({
            "project_id": PROJECT_ID,
            "title": "COLDSTART_WAKE_TASK",
            "assigned_to": fp_b,
        }),
    )
    .await;
    let cs_wait_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let p = get_authed_json(
            &client,
            &format!("http://127.0.0.1:{b_mcp}/v1/events/pending?since={since_seq}"),
            &tok_b,
        )
        .await;
        if p["count"].as_u64().unwrap_or(0) >= 1 {
            break;
        }
        assert!(
            Instant::now() < cs_wait_deadline,
            "coldstart wake event never arrived"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let coldstart_script = root.join("plugin/scripts/coldstart-daemon.mjs");
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let augmented_path = std::env::join_paths(
        std::iter::once(mock_bin_dir.path().to_path_buf()).chain(std::env::split_paths(&orig_path)),
    )
    .expect("prepend mock bin directory to PATH");
    let node_bin = node_binary();
    let cs_records = run_coldstart_once(
        &node_bin,
        &coldstart_script,
        b_mcp,
        since_seq,
        dir_b.path(),
        &augmented_path,
        &mock_log,
        "ok",
    )
    .expect("coldstart success process");
    let cs_wake = cs_records
        .iter()
        .find(|record| record["action"] == "coldstart.wake")
        .expect("coldstart wake audit record");
    assert_eq!(cs_wake["result"], "woken");
    assert_eq!(cs_wake["reason"], "created");
    assert_eq!(cs_wake["target"], "task.propose");
    assert_eq!(cs_wake["peer_fingerprint"], fp_a);
    let codex_log = std::fs::read_to_string(&mock_log).expect("read mock codex log");
    assert!(codex_log.contains("exec"), "{codex_log}");
    assert!(codex_log.contains("<peer-content"), "{codex_log}");
    assert!(codex_log.contains("COLDSTART_WAKE_TASK"), "{codex_log}");

    // Spawn failure must be visible as a failed wake and must not invoke the mock.
    eprintln!("DOGFOOD stage 5: coldstart spawn failure");
    let missing_bin_dir = tempfile::tempdir().expect("missing bin tempdir");
    let missing_path = std::env::join_paths(std::iter::once(missing_bin_dir.path()))
        .expect("construct empty executable PATH");
    let spawn_failure_log = mock_bin_dir.path().join("spawn-failure-codex.log");
    let spawn_records = run_coldstart_once(
        &node_bin,
        &coldstart_script,
        b_mcp,
        since_seq,
        dir_b.path(),
        &missing_path,
        &spawn_failure_log,
        "ok",
    )
    .expect("coldstart spawn-failure process");
    let spawn_wake = spawn_records
        .iter()
        .find(|record| record["action"] == "coldstart.wake")
        .expect("spawn failure wake audit record");
    assert_eq!(spawn_wake["result"], "failed");
    assert_eq!(spawn_wake["reason"], "cli-failed");
    assert!(
        !spawn_failure_log.exists(),
        "missing codex executable unexpectedly ran"
    );

    // A real nonzero adapter exit must not be misreported as a successful wake.
    eprintln!("DOGFOOD stage 5: coldstart nonzero exit");
    let nonzero_log = mock_bin_dir.path().join("nonzero-codex.log");
    let nonzero_records = run_coldstart_once(
        &node_bin,
        &coldstart_script,
        b_mcp,
        since_seq,
        dir_b.path(),
        &augmented_path,
        &nonzero_log,
        "nonzero",
    )
    .expect("coldstart nonzero-exit process");
    let nonzero_wake = nonzero_records
        .iter()
        .find(|record| record["action"] == "coldstart.wake")
        .expect("nonzero exit wake audit record");
    assert_eq!(nonzero_wake["result"], "failed");
    assert_eq!(nonzero_wake["reason"], "cli-failed");
    assert!(std::fs::read_to_string(&nonzero_log)
        .expect("read nonzero codex log")
        .contains("COLDSTART_WAKE_TASK"));

    // Malformed node output must produce a parse-error audit, never a false wake.
    eprintln!("DOGFOOD stage 5: coldstart malformed output");
    use std::io::{Read as _, Write as _};
    let malformed_listener = TcpListener::bind("127.0.0.1:0").expect("bind malformed server");
    let malformed_port = malformed_listener
        .local_addr()
        .expect("malformed server address")
        .port();
    let malformed_server = std::thread::spawn(move || {
        let (mut stream, _) = malformed_listener
            .accept()
            .expect("accept coldstart malformed-output request");
        let request_bytes = stream
            .read(&mut [0_u8; 4096])
            .expect("read coldstart malformed-output request");
        assert!(request_bytes > 0, "empty coldstart HTTP request");
        let body = "{not-json";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .expect("write malformed coldstart response");
    });
    let malformed_log = mock_bin_dir.path().join("malformed-codex.log");
    let malformed_records = run_coldstart_once(
        &node_bin,
        &coldstart_script,
        malformed_port,
        0,
        dir_b.path(),
        &missing_path,
        &malformed_log,
        "ok",
    )
    .expect_err("malformed node output must keep coldstart in bounded retry/failure");
    malformed_server
        .join()
        .expect("join malformed-output server");
    assert!(malformed_records.iter().any(|record| {
        record["event"] == "coldstart.poll_error"
            && record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("JSON"))
    }));
    assert!(!malformed_records
        .iter()
        .any(|record| { record["action"] == "coldstart.wake" && record["result"] == "woken" }));
    assert!(!malformed_log.exists());

    // 6. Live PeerUI against real node_a 8787: positive + negative auth & SQLite invariance.
    eprintln!("DOGFOOD stage 6: PeerUI and DB invariance");
    let ui_task = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_task_propose",
        json!({
            "project_id": PROJECT_ID,
            "title": "PeerUI toggle task",
            "assigned_to": fp_a,
        }),
    )
    .await;
    let ui_tid = ui_task["data"]["task_id"]
        .as_str()
        .expect("ui_tid")
        .to_owned();
    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_task_accept",
        json!({"project_id": PROJECT_ID, "task_id": ui_tid}),
    )
    .await;
    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_task_update",
        json!({"project_id": PROJECT_ID, "task_id": ui_tid, "state": "active"}),
    )
    .await;

    let db_a_path = dir_a.path().join("replica.db");
    let snap_before = snapshot_db_readonly(&db_a_path).await;

    // Direct negative HTTP checks (missing, empty, and wrong Bearer credentials -> 401)
    for (method, path, body) in [
        (
            "GET",
            format!("/v1/deck?project_id={PROJECT_ID}"),
            String::new(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_task_update".to_owned(),
            json!({"project_id": PROJECT_ID, "task_id": ui_tid, "state": "blocked"}).to_string(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_kill_switch".to_owned(),
            json!({"engage": true}).to_string(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_board_post".to_owned(),
            json!({"project_id": PROJECT_ID, "text": "FORBIDDEN_POST"}).to_string(),
        ),
        (
            "POST",
            "/v1/tools/peerpact_workflow_run".to_owned(),
            json!({"mode": "swarm", "project_id": PROJECT_ID, "goal": "FORBIDDEN_WF"}).to_string(),
        ),
    ] {
        let url = format!("http://127.0.0.1:{a_mcp}{path}");
        for (hdr, expected) in [
            (None, reqwest::StatusCode::UNAUTHORIZED),
            (Some("Bearer "), reqwest::StatusCode::UNAUTHORIZED),
            (
                Some("Bearer wrong-dogfood-token"),
                reqwest::StatusCode::UNAUTHORIZED,
            ),
        ] {
            let mut req = if method == "GET" {
                client.get(&url)
            } else {
                client
                    .post(&url)
                    .header("content-type", "application/json")
                    .body(body.clone())
            };
            if let Some(auth) = hdr {
                req = req.header("authorization", auth);
            }
            let resp = req.send().await.expect("negative auth request");
            assert_eq!(
                resp.status(),
                expected,
                "unexpected status for {method} {path} ({hdr:?})"
            );
        }
    }

    // PeerUI negative driver (missing + wrong control.token through handler.mjs + node_client.mjs)
    let handler_path = root.join("plugin/sidecars/peer_ui/lib/handler.mjs");
    let client_path = root.join("plugin/sidecars/peer_ui/lib/node_client.mjs");
    let neg_js = format!(
        r#"
import assert from 'node:assert/strict';
import {{ pathToFileURL }} from 'node:url';
const {{ createNodeClient }} = await import(pathToFileURL(process.env.PEERUI_CLIENT_PATH).href);
const {{ createPeerUiHandler }} = await import(pathToFileURL(process.env.PEERUI_HANDLER_PATH).href);
const baseUrl = 'http://127.0.0.1:{a_mcp}';
for (const [token, expected] of [['', 401], ['wrong-peerui-token', 401]]) {{
  const nc = createNodeClient({{ baseUrl, token, dataDir: process.env.PEERUI_DATA_DIR, env: {{}} }});
  const h = createPeerUiHandler({{ nodeClient: nc }});
  const rState = await h.dispatch({{ method: 'GET', url: '/api/state?project_id={PROJECT_ID}' }});
  assert.equal(rState.status, expected);
  for (const [route, payload] of [
    ['/api/actions/task-pause', {{ project_id: '{PROJECT_ID}', task_id: '{ui_tid}' }}],
    ['/api/actions/kill-switch', {{ engage: true }}],
    ['/api/actions/board-post', {{ project_id: '{PROJECT_ID}', text: 'BLOCKED_UI' }}],
    ['/api/actions/workflow-run', {{ mode: 'swarm', project_id: '{PROJECT_ID}', goal: 'BLOCKED_WF' }}],
  ]) {{
    const rAct = await h.dispatch({{ method: 'POST', url: route, body: JSON.stringify(payload) }});
    assert.equal(rAct.status, expected, `expected ${{expected}} on ${{route}}`);
  }}
}}
"#
    );
    let neg_js_path = mock_bin_dir.path().join("peerui-negative.mjs");
    std::fs::write(&neg_js_path, &neg_js).expect("write PeerUI negative JS");
    let neg_out = Command::new("node")
        .arg(&neg_js_path)
        .env("PEERUI_CLIENT_PATH", &client_path)
        .env("PEERUI_HANDLER_PATH", &handler_path)
        .env("PEERUI_DATA_DIR", mock_bin_dir.path().join("missing-data"))
        .output()
        .expect("run PeerUI negative JS");
    assert!(
        neg_out.status.success(),
        "PeerUI negative check failed: {}",
        String::from_utf8_lossy(&neg_out.stderr)
    );

    let snap_after_neg = snapshot_db_readonly(&db_a_path).await;
    assert_eq!(
        snap_after_neg, snap_before,
        "401 requests must cause ZERO SQLite state mutation on node_a"
    );

    // PeerUI positive driver (valid control.token loaded from dir_a)
    let pos_js = format!(
        r#"
import assert from 'node:assert/strict';
import {{ pathToFileURL }} from 'node:url';
const {{ createNodeClient }} = await import(pathToFileURL(process.env.PEERUI_CLIENT_PATH).href);
const {{ createPeerUiHandler }} = await import(pathToFileURL(process.env.PEERUI_HANDLER_PATH).href);
const nc = createNodeClient({{ baseUrl: 'http://127.0.0.1:{a_mcp}', dataDir: process.env.PEERUI_DATA_DIR, env: {{}} }});
const h = createPeerUiHandler({{ nodeClient: nc }});
const st = await h.dispatch({{ method: 'GET', url: '/api/state?project_id={PROJECT_ID}' }});
assert.equal(st.status, 200);
assert.equal(st.body.ok, true);
assert.equal(JSON.stringify(st.body).includes('{tok_a}'), false);

const bp = await h.dispatch({{ method: 'POST', url: '/api/actions/board-post', body: JSON.stringify({{ project_id: '{PROJECT_ID}', text: 'PEERUI_BOARD_MSG' }}) }});
assert.equal(bp.status, 200);
assert.equal(bp.body.ok, true, JSON.stringify(bp.body));

const wf = await h.dispatch({{ method: 'POST', url: '/api/actions/workflow-run', body: JSON.stringify({{ mode: 'teamwork', project_id: '{PROJECT_ID}', goal: 'PeerUI workflow', peers: ['{fp_b}'], owned_paths: ['gamma.txt'] }}) }});
assert.equal(wf.status, 200);
assert.equal(wf.body.ok, true, JSON.stringify(wf.body));
const workflowId = wf.body.data.workflow_id;
assert.equal(typeof workflowId, 'string');
assert.notEqual(workflowId.length, 0);
assert.equal(wf.body.data.mode, 'teamwork');
assert.equal(wf.body.data.state, 'open');
assert.equal(wf.body.data.subtasks.length, 1);
assert.equal(typeof wf.body.data.subtasks[0].task_id, 'string');
assert.notEqual(wf.body.data.subtasks[0].task_id.length, 0);
assert.equal(wf.body.data.subtasks[0].assigned_to, '{fp_b}');
assert.equal(wf.body.data.subtasks[0].state, 'proposed');
assert.deepEqual(wf.body.data.subtasks[0].owned_paths, ['gamma.txt']);

const pause = await h.dispatch({{ method: 'POST', url: '/api/actions/task-pause', body: JSON.stringify({{ project_id: '{PROJECT_ID}', task_id: '{ui_tid}' }}) }});
assert.equal(pause.status, 200);
assert.equal(pause.body.ok, true, JSON.stringify(pause.body));
process.stdout.write(JSON.stringify({{ workflowId, taskId: wf.body.data.subtasks[0].task_id, boardMsgId: bp.body.data.msg_id }}));
"#
    );
    let pos_js_path = mock_bin_dir.path().join("peerui-positive.mjs");
    std::fs::write(&pos_js_path, &pos_js).expect("write PeerUI positive JS");
    let pos_out = Command::new("node")
        .arg(&pos_js_path)
        .env("PEERUI_CLIENT_PATH", &client_path)
        .env("PEERUI_HANDLER_PATH", &handler_path)
        .env("PEERUI_DATA_DIR", dir_a.path())
        .output()
        .expect("run PeerUI positive JS");
    assert!(
        pos_out.status.success(),
        "PeerUI positive check failed: {}",
        String::from_utf8_lossy(&pos_out.stderr)
    );
    let pos_result: Value =
        serde_json::from_slice(&pos_out.stdout).expect("parse PeerUI positive result");
    let peerui_wf_id = pos_result["workflowId"]
        .as_str()
        .expect("PeerUI workflow ID");
    let peerui_task_id = pos_result["taskId"].as_str().expect("PeerUI subtask ID");
    let peerui_msg_id = pos_result["boardMsgId"]
        .as_str()
        .expect("PeerUI board msg ID");

    let peerui_board = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_board_read",
        json!({"project_id": PROJECT_ID, "channel": "general", "limit": 500}),
    )
    .await;
    let expected_peerui_body = json!({
        "type": "board",
        "text": "PEERUI_BOARD_MSG",
        "mentions": [],
    });
    let peerui_messages: Vec<&Value> = peerui_board["data"]["messages"]
        .as_array()
        .expect("PeerUI board messages")
        .iter()
        .filter(|message| message["msg_id"] == peerui_msg_id)
        .collect();
    assert_eq!(
        peerui_messages.len(),
        1,
        "exact PeerUI board message missing"
    );
    assert_eq!(peerui_messages[0]["author_fp"], fp_a);
    assert_eq!(peerui_messages[0]["kind"], "board");
    let peerui_body: Value = serde_json::from_str(
        peerui_messages[0]["body"]
            .as_str()
            .expect("PeerUI body string"),
    )
    .expect("parse PeerUI board body");
    assert_eq!(peerui_body, expected_peerui_body);

    let peerui_status = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_workflow_status",
        json!({"project_id": PROJECT_ID, "workflow_id": peerui_wf_id}),
    )
    .await;
    assert_eq!(peerui_status["data"]["workflow_id"], peerui_wf_id);
    assert_eq!(peerui_status["data"]["mode"], "teamwork");
    assert_eq!(peerui_status["data"]["state"], "open");
    let peerui_subtasks = peerui_status["data"]["subtasks"]
        .as_array()
        .expect("PeerUI workflow subtasks");
    assert_eq!(peerui_subtasks.len(), 1);
    assert_eq!(peerui_subtasks[0]["task_id"], peerui_task_id);
    assert_eq!(peerui_subtasks[0]["assigned_to"], fp_b);
    assert_eq!(peerui_subtasks[0]["state"], "proposed");
    assert_eq!(peerui_subtasks[0]["owned_paths"], json!(["gamma.txt"]));

    let snap_paused = snapshot_db_readonly(&db_a_path).await;
    assert!(snap_paused.messages_count > snap_before.messages_count);
    assert!(
        snap_paused
            .tasks
            .iter()
            .any(|(id, st, _)| id == &ui_tid && st == "blocked"),
        "task-pause should transition {ui_tid} to blocked"
    );

    let pos_resume_kill_js = format!(
        r#"
import assert from 'node:assert/strict';
import {{ pathToFileURL }} from 'node:url';
const {{ createNodeClient }} = await import(pathToFileURL(process.env.PEERUI_CLIENT_PATH).href);
const {{ createPeerUiHandler }} = await import(pathToFileURL(process.env.PEERUI_HANDLER_PATH).href);
const nc = createNodeClient({{ baseUrl: 'http://127.0.0.1:{a_mcp}', dataDir: process.env.PEERUI_DATA_DIR, env: {{}} }});
const h = createPeerUiHandler({{ nodeClient: nc }});
const res = await h.dispatch({{ method: 'POST', url: '/api/actions/task-resume', body: JSON.stringify({{ project_id: '{PROJECT_ID}', task_id: '{ui_tid}' }}) }});
assert.equal(res.status, 200);
assert.equal(res.body.ok, true, JSON.stringify(res.body));
const ksOn = await h.dispatch({{ method: 'POST', url: '/api/actions/kill-switch', body: JSON.stringify({{ engage: true, reason: 'ui-test' }}) }});
assert.equal(ksOn.status, 200);
assert.equal(ksOn.body.ok, true, JSON.stringify(ksOn.body));
"#
    );
    let rk_js_path = mock_bin_dir.path().join("peerui-resume-kill.mjs");
    std::fs::write(&rk_js_path, &pos_resume_kill_js).expect("write PeerUI resume+kill JS");
    let rk_out = Command::new("node")
        .arg(&rk_js_path)
        .env("PEERUI_CLIENT_PATH", &client_path)
        .env("PEERUI_HANDLER_PATH", &handler_path)
        .env("PEERUI_DATA_DIR", dir_a.path())
        .output()
        .expect("run PeerUI resume+kill JS");
    assert!(
        rk_out.status.success(),
        "PeerUI resume+kill failed: {}",
        String::from_utf8_lossy(&rk_out.stderr)
    );
    let snap_killed = snapshot_db_readonly(&db_a_path).await;
    assert!(
        snap_killed
            .tasks
            .iter()
            .any(|(id, st, _)| id == &ui_tid && st == "active"),
        "task-resume should restore {ui_tid} to active"
    );
    assert_eq!(snap_killed.kill_switch_db.as_deref(), Some("1"));

    // Release kill switch so node_a resumes network delivery for steps 7 & 8.
    let release_js = format!(
        r#"
import assert from 'node:assert/strict';
import {{ pathToFileURL }} from 'node:url';
const {{ createNodeClient }} = await import(pathToFileURL(process.env.PEERUI_CLIENT_PATH).href);
const {{ createPeerUiHandler }} = await import(pathToFileURL(process.env.PEERUI_HANDLER_PATH).href);
const nc = createNodeClient({{ baseUrl: 'http://127.0.0.1:{a_mcp}', dataDir: process.env.PEERUI_DATA_DIR, env: {{}} }});
const h = createPeerUiHandler({{ nodeClient: nc }});
const ksOff = await h.dispatch({{ method: 'POST', url: '/api/actions/kill-switch', body: JSON.stringify({{ engage: false }}) }});
assert.equal(ksOff.status, 200);
assert.equal(ksOff.body.ok, true, JSON.stringify(ksOff.body));
"#
    );
    let release_js_path = mock_bin_dir.path().join("peerui-release-kill.mjs");
    std::fs::write(&release_js_path, &release_js).expect("write PeerUI release JS");
    let rel_out = Command::new("node")
        .arg(&release_js_path)
        .env("PEERUI_CLIENT_PATH", &client_path)
        .env("PEERUI_HANDLER_PATH", &handler_path)
        .env("PEERUI_DATA_DIR", dir_a.path())
        .output()
        .expect("release kill switch via PeerUI");
    assert!(rel_out.status.success());

    // 7. Disconnect node_b, prove relay queuing, then restart a distinct child.
    eprintln!("DOGFOOD stage 7: offline recovery");
    let old_b_pid = node_b.as_ref().expect("node_b running").id();
    node_b.take().expect("node_b running").stop();
    let old_b_urls = vec![
        format!("http://127.0.0.1:{b_metrics}/health"),
        format!("http://127.0.0.1:{b_mcp}/v1/deck?project_id={PROJECT_ID}"),
    ];
    wait_urls_unreachable(&client, &old_b_urls, &tok_b).await;

    let offline_baseline = b_to_a_tx
        .drain()
        .await
        .expect("drain baseline node_b relay mailbox")
        .iter()
        .map(|frame| frame.delivery_seq)
        .max()
        .unwrap_or(0);
    post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_board_post",
        json!({"project_id": PROJECT_ID, "channel": "general", "text": "OFFLINE_RECOVERY_MSG"}),
    )
    .await;

    let queued_deadline = Instant::now() + Duration::from_secs(15);
    let queued_delivery_seq = loop {
        let queued = b_to_a_tx
            .drain()
            .await
            .expect("observe queued offline frame");
        if let Some(frame) = queued
            .iter()
            .find(|frame| frame.delivery_seq > offline_baseline)
        {
            let delivery_seq = frame.delivery_seq;
            let still_queued = b_to_a_tx
                .drain()
                .await
                .expect("confirm offline frame remains unacknowledged");
            assert!(
                still_queued
                    .iter()
                    .any(|frame| frame.delivery_seq == delivery_seq),
                "offline frame was ACKed before node_b restarted"
            );
            break delivery_seq;
        }
        assert!(
            Instant::now() < queued_deadline,
            "relay never exposed an unacknowledged offline frame"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let _node_b_restarted = spawn_node_daemon(
        "node_b_restarted",
        dir_b.path(),
        b_mcp,
        b_peer,
        b_metrics,
        &relay_url,
        relay_token,
        ws_tmp.path(),
    );
    assert_ne!(
        _node_b_restarted.id(),
        old_b_pid,
        "recovery must use a new child process"
    );
    wait_http_200(
        &client,
        &format!("http://127.0.0.1:{b_metrics}/health"),
        Duration::from_secs(15),
    )
    .await;

    let rec_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let board_b = post_tool(
            &client,
            b_mcp,
            &tok_b,
            "peerpact_board_read",
            json!({"project_id": PROJECT_ID, "channel": "general"}),
        )
        .await;
        if board_b["data"]["messages"].as_array().is_some_and(|arr| {
            arr.iter().any(|m| {
                m["body"]
                    .as_str()
                    .unwrap_or("")
                    .contains("OFFLINE_RECOVERY_MSG")
            })
        }) {
            break;
        }
        assert!(
            Instant::now() < rec_deadline,
            "restarted node_b never received OFFLINE_RECOVERY_MSG"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Check relay delivered_watermark advanced past the frame observed offline.
    let relay_ack_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let remaining = b_to_a_tx.drain().await.expect("drain node_b relay mailbox");
        if remaining.is_empty() {
            break;
        }
        assert!(
            Instant::now() < relay_ack_deadline,
            "offline delivery {queued_delivery_seq} was not ACKed; {} frames remain",
            remaining.len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 8. quota_exhausted telemetry from node_b -> coordinator node_a reclaims once.
    eprintln!("DOGFOOD stage 8: quota reclaim");
    let q_prop = post_tool(
        &client,
        a_mcp,
        &tok_a,
        "peerpact_task_propose",
        json!({
            "project_id": PROJECT_ID,
            "title": "Quota reclaim dogfood task",
            "assigned_to": fp_b,
        }),
    )
    .await;
    let q_tid = q_prop["data"]["task_id"]
        .as_str()
        .expect("q_tid")
        .to_owned();

    let q_b_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let deck_b = get_authed_json(
            &client,
            &format!("http://127.0.0.1:{b_mcp}/v1/deck?project_id={PROJECT_ID}"),
            &tok_b,
        )
        .await;
        if deck_b["data"]["tasks"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|t| t["task_id"] == q_tid))
        {
            break;
        }
        assert!(
            Instant::now() < q_b_deadline,
            "node_b never received {q_tid}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_task_accept",
        json!({"project_id": PROJECT_ID, "task_id": q_tid}),
    )
    .await;
    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_task_update",
        json!({"project_id": PROJECT_ID, "task_id": q_tid, "state": "active"}),
    )
    .await;

    let q_active_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let snap = snapshot_db_readonly(&db_a_path).await;
        if snap
            .tasks
            .iter()
            .any(|(id, st, _)| id == &q_tid && st == "active")
        {
            break;
        }
        assert!(
            Instant::now() < q_active_deadline,
            "node_a never saw {q_tid} active"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    post_tool(
        &client,
        b_mcp,
        &tok_b,
        "peerpact_telemetry_report",
        json!({"kind": "quota_exhausted", "project_id": PROJECT_ID, "detail": "exhausted"}),
    )
    .await;

    let reclaim_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let snap = snapshot_db_readonly(&db_a_path).await;
        if snap
            .tasks
            .iter()
            .any(|(id, st, assignee)| id == &q_tid && st == "proposed" && assignee.is_empty())
        {
            break;
        }
        assert!(
            Instant::now() < reclaim_deadline,
            "coordinator node_a never reclaimed {q_tid} after quota_exhausted"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let count_reclaim_events = || async {
        let p = get_authed_json(
            &client,
            &format!("http://127.0.0.1:{a_mcp}/v1/events/pending?since=0"),
            &tok_a,
        )
        .await;
        p["events"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|e| {
                        let kind = e["kind"].as_str().unwrap_or("");
                        (kind == "task.reclaimable" || kind == "task.reassigned")
                            && e["body"].as_str().unwrap_or("").contains(&q_tid)
                    })
                    .count()
            })
            .unwrap_or(0)
    };
    // The reclaim event is emitted asynchronously relative to the DB snapshot
    // transition we poll above; on slower schedulers (e.g. macOS runners) it
    // may lag the `proposed`+empty-assignee visibility by a few hundred ms.
    // Wait for it with the same bounded-poll pattern used elsewhere, then
    // assert the stability invariants (exactly one, and it does not regrow).
    let reclaim_event_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if count_reclaim_events().await >= 1 {
            break;
        }
        assert!(
            Instant::now() < reclaim_event_deadline,
            "coordinator node_a never emitted a reclaim event for {q_tid}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let n1 = count_reclaim_events().await;
    assert_eq!(n1, 1, "expected exactly 1 reclaim event for {q_tid}");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let n2 = count_reclaim_events().await;
    assert_eq!(
        n2, 1,
        "reclaim event count must not grow on maintenance ticks"
    );
}
