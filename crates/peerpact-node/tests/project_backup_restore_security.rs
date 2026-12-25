//! CLI security integration tests for `project-export` and `project-restore`.
//!
//! Covers Shiro Issue #10 end-to-end through the real `peerpact-node` binary:
//! symlink / non-regular input refusal, OS writer-lock exclusivity while `serve`
//! holds the replica locks, cross-project ID collision atomic refusal, stale
//! snapshot rollback refusal, idempotent current-state re-restore, and
//! monotonic sequence/timestamp preservation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_store::{NewMessage, Store};
use serde_json::Value;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn harden_dir(path: &Path) {
    #[cfg(windows)]
    peerpact_node::win_acl::harden_private_dir(path).expect("harden private dir");
    #[cfg(not(windows))]
    let _ = path;
}

fn reserve_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("local_addr").port())
        .collect()
}

fn base_cli_command(data_dir: &Path, mcp_port: u16) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_peerpact-node"));
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--mcp-port")
        .arg(mcp_port.to_string())
        .arg("--json")
        .env_remove("PEERPACT_RELAY_URL")
        .env_remove("PEERPACT_RELAY_TOKEN")
        .env_remove("PEERPACT_CONFIG")
        .env_remove("PEERPACT_DATA_DIR")
        .env_remove("PEERPACT_PORT_MCP")
        .env_remove("PEERPACT_PORT_PEER")
        .env_remove("PEERPACT_PORT_METRICS")
        .env_remove("PEERPACT_PORT_TUNNEL_INGRESS")
        .env("PEERPACT_COLDSTART", "off")
        .env("PEERPACT_PEER_BIND", "127.0.0.1")
        .env("PEERPACT_UPDATE_OFFLINE", "1")
        .env("PEERPACT_PROBE_INTERVAL_S", "0");
    cmd
}

struct Daemon {
    child: Child,
    mcp: u16,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _killed = self.child.kill();
        let _reaped = self.child.wait();
    }
}

impl Daemon {
    fn spawn(state_dir: &Path, ports: &[u16]) -> Self {
        let child = base_cli_command(state_dir, ports[0])
            .arg("--peer-port")
            .arg(ports[1].to_string())
            .arg("--metrics-port")
            .arg(ports[2].to_string())
            .arg("--tunnel-ingress-port")
            .arg(ports[3].to_string())
            .arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn peerpact-node serve");
        Self {
            child,
            mcp: ports[0],
        }
    }

    async fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while tokio::net::TcpStream::connect(("127.0.0.1", self.mcp))
            .await
            .is_err()
        {
            if let Some(status) = self.child.try_wait().expect("poll daemon") {
                panic!("peerpact-node serve exited early with {status}");
            }
            assert!(Instant::now() < deadline, "daemon did not listen in time");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn create_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("create unix file symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).expect("create windows file symlink");
}

fn parse_stdout_json(output: &Output, label: &str) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "{label}: invalid JSON stdout ({err}); status={:?}; stdout={stdout}; stderr={stderr}",
            output.status
        )
    })
}

fn assert_cli_error_json(output: &Output, label: &str, expected_terms: &[&str]) -> String {
    assert!(
        !output.status.success(),
        "{label}: expected non-zero exit, got {:?}; stdout={}; stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "{label}: expected exit code 1, got {:?}",
        output.status.code()
    );
    let json = parse_stdout_json(output, label);
    assert_eq!(json["ok"], false, "{label}: {json}");
    assert_eq!(json["error"]["code"], "cli_error", "{label}: {json}");
    let message = json["error"]["message"]
        .as_str()
        .expect("error.message string")
        .to_owned();
    let lower = message.to_ascii_lowercase();
    assert!(
        expected_terms
            .iter()
            .any(|term| lower.contains(&term.to_ascii_lowercase())),
        "{label}: expected one of {expected_terms:?} in error.message, got: {message}"
    );
    message
}

fn export_via_cli(
    scratch_data_dir: &Path,
    state_dir: &Path,
    project_id: &str,
    out_path: &Path,
    mcp_port: u16,
) -> Value {
    let output = base_cli_command(scratch_data_dir, mcp_port)
        .args(["project-export", "--project-id", project_id, "--state-dir"])
        .arg(state_dir)
        .arg("--out")
        .arg(out_path)
        .output()
        .expect("run project-export");
    assert!(
        output.status.success(),
        "project-export failed: status={:?} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output, "project-export");
    assert_eq!(json["ok"], true, "{json}");
    assert_eq!(json["project_id"], project_id, "{json}");
    let checksum = json["checksum_blake3"]
        .as_str()
        .expect("checksum_blake3 string");
    assert_eq!(checksum.len(), 64, "{json}");
    json
}

fn restore_via_cli(
    scratch_data_dir: &Path,
    state_dir: &Path,
    in_path: &Path,
    mcp_port: u16,
) -> Output {
    base_cli_command(scratch_data_dir, mcp_port)
        .arg("project-restore")
        .arg("--in")
        .arg(in_path)
        .arg("--state-dir")
        .arg(state_dir)
        .output()
        .expect("run project-restore")
}

fn restore_stdin_via_cli(
    scratch_data_dir: &Path,
    state_dir: &Path,
    payload: &[u8],
    mcp_port: u16,
) -> Output {
    let mut child = base_cli_command(scratch_data_dir, mcp_port)
        .args(["project-restore", "--in", "-", "--state-dir"])
        .arg(state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn project-restore stdin");
    child
        .stdin
        .take()
        .expect("stdin handle")
        .write_all(payload)
        .expect("write stdin payload");
    child
        .wait_with_output()
        .expect("wait project-restore stdin")
}

async fn open_store(dir: &Path) -> Store {
    Store::open_with_additive_migrations(&dir.join("replica.db"))
        .await
        .expect("open store")
}

async fn close_store(store: Store) {
    store.pool().close().await;
}

async fn seed_task(
    store: &Store,
    task_id: &str,
    project_id: &str,
    title: &str,
    author_fp: &str,
    ts: i64,
) {
    sqlx::query(
        "INSERT INTO tasks (
            task_id, project_id, title, contract_json, state, author_fp,
            assignee_fp, verifier_fp, created_at, updated_at
         ) VALUES (?, ?, ?, '{}', 'proposed', ?, NULL, NULL, ?, ?)",
    )
    .bind(task_id)
    .bind(project_id)
    .bind(title)
    .bind(author_fp)
    .bind(ts)
    .bind(ts)
    .execute(store.pool())
    .await
    .expect("seed task");
}

#[tokio::test]
async fn cli_project_export_and_restore_refuse_symlink_and_non_regular_inputs() {
    let temp = tempfile::tempdir().expect("tempdir");
    let scratch_data = temp.path().join("scratch-data");
    let src_dir = temp.path().join("src");
    let out_dir = temp.path().join("out");
    let dst_uncreated: PathBuf = temp.path().join("dst-uncreated");
    std::fs::create_dir_all(&scratch_data).unwrap();
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    harden_dir(&scratch_data);
    harden_dir(&src_dir);
    harden_dir(&out_dir);

    let store = open_store(&src_dir).await;
    store
        .upsert_project("proj-sym", "Symlink Test", None)
        .await
        .unwrap();
    store
        .ensure_channel("ch-sym", "proj-sym", "general")
        .await
        .unwrap();
    close_store(store).await;

    let free_port = reserve_ports(1)[0];
    let backup_path = out_dir.join("proj-sym.json");
    export_via_cli(&scratch_data, &src_dir, "proj-sym", &backup_path, free_port);

    // Export refuses to overwrite a symlink destination path.
    let sentinel = out_dir.join("sentinel.txt");
    std::fs::write(&sentinel, b"SENTINEL_UNTOUCHED").unwrap();
    let out_link = out_dir.join("out-link.json");
    create_file_symlink(&sentinel, &out_link);
    let out_sym = base_cli_command(&scratch_data, free_port)
        .args(["project-export", "--project-id", "proj-sym", "--state-dir"])
        .arg(&src_dir)
        .arg("--out")
        .arg(&out_link)
        .output()
        .expect("run project-export symlink");
    assert_cli_error_json(
        &out_sym,
        "project-export symlink out",
        &["symlink", "reparse"],
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"SENTINEL_UNTOUCHED");

    // Restore refuses a symlink input path without creating target_dir.
    let in_link = out_dir.join("in-link.json");
    create_file_symlink(&backup_path, &in_link);
    let restore_sym = restore_via_cli(&scratch_data, &dst_uncreated, &in_link, free_port);
    assert_cli_error_json(
        &restore_sym,
        "project-restore symlink in",
        &["regular non-symlink file", "symlink"],
    );
    assert!(!dst_uncreated.exists(), "target dir must not be created");

    // Restore refuses a directory passed as `--in`.
    let restore_dir = restore_via_cli(&scratch_data, &dst_uncreated, &out_dir, free_port);
    assert_cli_error_json(
        &restore_dir,
        "project-restore directory in",
        &["regular non-symlink file"],
    );
    assert!(!dst_uncreated.exists(), "target dir must not be created");

    // Restore via stdin refuses a tampered checksum without creating target_dir.
    let mut parsed: Value = serde_json::from_slice(&std::fs::read(&backup_path).unwrap()).unwrap();
    parsed["payload"]["project"]["name"] = Value::String("Tampered".to_owned());
    let tampered = serde_json::to_vec(&parsed).unwrap();
    let restore_tampered =
        restore_stdin_via_cli(&scratch_data, &dst_uncreated, &tampered, free_port);
    assert_cli_error_json(
        &restore_tampered,
        "project-restore tampered stdin",
        &["hash_mismatch"],
    );
    assert!(!dst_uncreated.exists(), "target dir must not be created");
}

#[tokio::test]
async fn cli_project_restore_refuses_while_serve_holds_writer_lock_and_recovers_after_stop() {
    let ports = reserve_ports(5);
    let temp = tempfile::tempdir().expect("tempdir");
    let scratch_data = temp.path().join("scratch-data");
    let src_dir = temp.path().join("src");
    let state_dir = temp.path().join("live-state");
    let out_dir = temp.path().join("out");
    for d in [&scratch_data, &src_dir, &state_dir, &out_dir] {
        std::fs::create_dir_all(d).unwrap();
        harden_dir(d);
    }

    let store = open_store(&src_dir).await;
    store
        .upsert_project("proj-lock-src", "Lock Source", None)
        .await
        .unwrap();
    store
        .ensure_channel("ch-lock-src", "proj-lock-src", "general")
        .await
        .unwrap();
    close_store(store).await;

    let backup_path = out_dir.join("proj-lock-src.json");
    export_via_cli(
        &scratch_data,
        &src_dir,
        "proj-lock-src",
        &backup_path,
        ports[4],
    );

    let mut daemon = Daemon::spawn(&state_dir, &ports[..4]);
    daemon.wait_ready().await;

    // Different --mcp-port proves OS file lock refusal rather than TCP probe refusal.
    let refused_other_port = restore_via_cli(&scratch_data, &state_dir, &backup_path, ports[4]);
    assert_cli_error_json(
        &refused_other_port,
        "project-restore while serve running (different mcp port)",
        &[
            "local peerpact replica is in use",
            "local peerpact replica already open",
        ],
    );

    // Same --mcp-port also refuses.
    let refused_same_port = restore_via_cli(&scratch_data, &state_dir, &backup_path, ports[0]);
    assert_cli_error_json(
        &refused_same_port,
        "project-restore while serve running (same mcp port)",
        &[
            "local peerpact replica is in use",
            "local peerpact replica already open",
        ],
    );

    // Live daemon remains healthy after refused restore attempts.
    let status_out = base_cli_command(&state_dir, ports[0])
        .arg("status")
        .output()
        .expect("run live status");
    assert!(
        status_out.status.success(),
        "live status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json = parse_stdout_json(&status_out, "live status");
    assert_eq!(status_json["ok"], true, "{status_json}");

    // Killing and reaping the child releases OS replica locks cleanly.
    drop(daemon);

    let recovered = restore_via_cli(&scratch_data, &state_dir, &backup_path, ports[4]);
    assert!(
        recovered.status.success(),
        "project-restore after daemon stop failed: status={:?} stdout={} stderr={}",
        recovered.status,
        String::from_utf8_lossy(&recovered.stdout),
        String::from_utf8_lossy(&recovered.stderr)
    );
    let report = parse_stdout_json(&recovered, "project-restore after stop");
    assert_eq!(report["project_id"], "proj-lock-src", "{report}");
    assert_eq!(report["channels_restored"], 1, "{report}");

    let reopened = open_store(&state_dir).await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = 'proj-lock-src'")
            .fetch_one(reopened.pool())
            .await
            .unwrap();
    close_store(reopened).await;
    assert_eq!(count, 1);
}

#[tokio::test]
async fn cli_project_restore_refuses_cross_project_collision_with_json_error() {
    let free_port = reserve_ports(1)[0];
    let temp = tempfile::tempdir().expect("tempdir");
    let scratch_data = temp.path().join("scratch-data");
    let src_dir = temp.path().join("src");
    let dst_all = temp.path().join("dst-all");
    let dst_task_only = temp.path().join("dst-task-only");
    let out_dir = temp.path().join("out");
    for d in [&scratch_data, &src_dir, &dst_all, &dst_task_only, &out_dir] {
        std::fs::create_dir_all(d).unwrap();
        harden_dir(d);
    }

    let src = open_store(&src_dir).await;
    src.upsert_project("proj-a", "Alpha", None).await.unwrap();
    src.ensure_channel("ch-shared", "proj-a", "alpha-chan")
        .await
        .unwrap();
    src.insert_message(&NewMessage {
        msg_id: "msg-shared",
        project_id: "proj-a",
        channel_id: "ch-shared",
        seq: Some(1),
        author_fp: "aa11",
        kind: "board",
        body_json: r#"{"text":"alpha"}"#,
        ref_seq: None,
        created_at: 100,
    })
    .await
    .unwrap();
    seed_task(&src, "task-shared", "proj-a", "alpha-task", "aa11", 100).await;
    close_store(src).await;

    let backup_a = out_dir.join("proj-a.json");
    export_via_cli(&scratch_data, &src_dir, "proj-a", &backup_a, free_port);

    // Case 1: colliding channel_id, msg_id, and task_id belonging to proj-b.
    let dst1 = open_store(&dst_all).await;
    dst1.upsert_project("proj-b", "Beta", None).await.unwrap();
    dst1.ensure_channel("ch-shared", "proj-b", "beta-chan")
        .await
        .unwrap();
    dst1.insert_message(&NewMessage {
        msg_id: "msg-shared",
        project_id: "proj-b",
        channel_id: "ch-shared",
        seq: Some(1),
        author_fp: "bb22",
        kind: "board",
        body_json: r#"{"text":"beta"}"#,
        ref_seq: None,
        created_at: 200,
    })
    .await
    .unwrap();
    seed_task(&dst1, "task-shared", "proj-b", "beta-task", "bb22", 200).await;
    close_store(dst1).await;

    let out1 = restore_via_cli(&scratch_data, &dst_all, &backup_a, free_port);
    assert_cli_error_json(&out1, "cross-project full collision", &["path_conflict"]);

    let check1 = open_store(&dst_all).await;
    let proj_a_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = 'proj-a'")
            .fetch_one(check1.pool())
            .await
            .unwrap();
    let (ch_pid, ch_name): (String, String) =
        sqlx::query_as("SELECT project_id, name FROM channels WHERE channel_id = 'ch-shared'")
            .fetch_one(check1.pool())
            .await
            .unwrap();
    let (msg_pid, msg_body): (String, String) =
        sqlx::query_as("SELECT project_id, body_json FROM messages WHERE msg_id = 'msg-shared'")
            .fetch_one(check1.pool())
            .await
            .unwrap();
    let (task_pid, task_title): (String, String) =
        sqlx::query_as("SELECT project_id, title FROM tasks WHERE task_id = 'task-shared'")
            .fetch_one(check1.pool())
            .await
            .unwrap();
    close_store(check1).await;

    assert_eq!(proj_a_count, 0, "proj-a must roll back completely");
    assert_eq!((ch_pid.as_str(), ch_name.as_str()), ("proj-b", "beta-chan"));
    assert_eq!(msg_pid, "proj-b");
    assert!(msg_body.contains("beta") && !msg_body.contains("alpha"));
    assert_eq!(
        (task_pid.as_str(), task_title.as_str()),
        ("proj-b", "beta-task")
    );

    // Case 2: only task_id collides; channel/message/project rows must all roll back.
    let dst2 = open_store(&dst_task_only).await;
    dst2.upsert_project("proj-b", "Beta", None).await.unwrap();
    dst2.ensure_channel("ch-beta-only", "proj-b", "beta-chan")
        .await
        .unwrap();
    seed_task(&dst2, "task-shared", "proj-b", "beta-task", "bb22", 200).await;
    close_store(dst2).await;

    let out2 = restore_via_cli(&scratch_data, &dst_task_only, &backup_a, free_port);
    assert_cli_error_json(
        &out2,
        "cross-project task-only collision",
        &["path_conflict"],
    );

    let check2 = open_store(&dst_task_only).await;
    let proj_a_count2: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = 'proj-a'")
            .fetch_one(check2.pool())
            .await
            .unwrap();
    let ch_shared_count2: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM channels WHERE channel_id = 'ch-shared'")
            .fetch_one(check2.pool())
            .await
            .unwrap();
    let msg_shared_count2: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE msg_id = 'msg-shared'")
            .fetch_one(check2.pool())
            .await
            .unwrap();
    let (task_pid2, task_title2): (String, String) =
        sqlx::query_as("SELECT project_id, title FROM tasks WHERE task_id = 'task-shared'")
            .fetch_one(check2.pool())
            .await
            .unwrap();
    close_store(check2).await;

    assert_eq!(proj_a_count2, 0);
    assert_eq!(ch_shared_count2, 0);
    assert_eq!(msg_shared_count2, 0);
    assert_eq!(
        (task_pid2.as_str(), task_title2.as_str()),
        ("proj-b", "beta-task")
    );
}

#[tokio::test]
async fn cli_project_restore_refuses_stale_snapshot_rollback_and_allows_idempotent_rerestore() {
    let free_port = reserve_ports(1)[0];
    let temp = tempfile::tempdir().expect("tempdir");
    let scratch_data = temp.path().join("scratch-data");
    let src_dir = temp.path().join("src");
    let dst_dir = temp.path().join("dst");
    let out_dir = temp.path().join("out");
    for d in [&scratch_data, &src_dir, &dst_dir, &out_dir] {
        std::fs::create_dir_all(d).unwrap();
        harden_dir(d);
    }

    let pubkey_bytes = [0x11u8; 32];
    let pubkey_hex = hex::encode(pubkey_bytes);

    // Seed stale snapshot (gen=3 grant, pinned, seq=2, last_seq=2).
    let src = open_store(&src_dir).await;
    src.upsert_project("proj-rb", "Rollback Guard", None)
        .await
        .unwrap();
    src.ensure_channel("ch-rb", "proj-rb", "general")
        .await
        .unwrap();
    src.set_local("seq.proj-rb.ch-rb", "2").await.unwrap();
    sqlx::query("UPDATE projects SET last_seq = 2, updated_at = 200 WHERE project_id = 'proj-rb'")
        .execute(src.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role,
            pubkey, paired_at, last_seen_at, trust_state
         ) VALUES ('proj-rb', 'fp-alice', 'Alice', NULL, 'linux-x64', 'collaborator', ?, 100, 200, 'pinned')",
    )
    .bind(pubkey_bytes.as_slice())
    .execute(src.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
            op, role, issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES ('proj-rb', ?, 'fp-alice', 'auth-hex', 3, 'grant', 'collaborator', 200, NULL, '{\"gen\":3}', 'sig3', 200)",
    )
    .bind(&pubkey_hex)
    .execute(src.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO membership_watermarks (
            project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
         ) VALUES ('proj-rb', ?, 200, 3, 200)",
    )
    .bind(&pubkey_hex)
    .execute(src.pool())
    .await
    .unwrap();
    close_store(src).await;

    let stale_backup = out_dir.join("stale.json");
    export_via_cli(&scratch_data, &src_dir, "proj-rb", &stale_backup, free_port);

    // Seed live DB (gen=10 revoke, watermark=10, revoked, seq=10, last_seq=10).
    let dst = open_store(&dst_dir).await;
    dst.upsert_project("proj-rb", "Rollback Guard", None)
        .await
        .unwrap();
    dst.ensure_channel("ch-rb", "proj-rb", "general")
        .await
        .unwrap();
    dst.set_local("seq.proj-rb.ch-rb", "10").await.unwrap();
    sqlx::query(
        "UPDATE projects SET last_seq = 10, updated_at = 1000 WHERE project_id = 'proj-rb'",
    )
    .execute(dst.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role,
            pubkey, paired_at, last_seen_at, trust_state
         ) VALUES ('proj-rb', 'fp-alice', 'Alice', NULL, 'linux-x64', 'collaborator', ?, 100, 1000, 'revoked')",
    )
    .bind(pubkey_bytes.as_slice())
    .execute(dst.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
            op, role, issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES ('proj-rb', ?, 'fp-alice', 'auth-hex', 10, 'revoke', 'collaborator', 1000, NULL, '{\"gen\":10}', 'sig10', 1000)",
    )
    .bind(&pubkey_hex)
    .execute(dst.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO membership_watermarks (
            project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
         ) VALUES ('proj-rb', ?, 1000, 10, 1000)",
    )
    .bind(&pubkey_hex)
    .execute(dst.pool())
    .await
    .unwrap();
    close_store(dst).await;

    let rollback_out = restore_via_cli(&scratch_data, &dst_dir, &stale_backup, free_port);
    assert_cli_error_json(
        &rollback_out,
        "stale snapshot rollback",
        &["version_unsupported"],
    );

    let check = open_store(&dst_dir).await;
    let (generation, op): (i64, String) = sqlx::query_as(
        "SELECT generation, op FROM project_memberships WHERE project_id = 'proj-rb' AND subject_pubkey = ?",
    )
    .bind(&pubkey_hex)
    .fetch_one(check.pool())
    .await
    .unwrap();
    let (max_obs, max_gen): (i64, i64) = sqlx::query_as(
        "SELECT max_observed_at_ms, max_generation FROM membership_watermarks WHERE project_id = 'proj-rb' AND subject_pubkey = ?",
    )
    .bind(&pubkey_hex)
    .fetch_one(check.pool())
    .await
    .unwrap();
    let (trust_state, last_seen): (String, i64) = sqlx::query_as(
        "SELECT trust_state, last_seen_at FROM peers WHERE project_id = 'proj-rb' AND fingerprint = 'fp-alice'",
    )
    .fetch_one(check.pool())
    .await
    .unwrap();
    let (last_seq, updated_at): (i64, i64) =
        sqlx::query_as("SELECT last_seq, updated_at FROM projects WHERE project_id = 'proj-rb'")
            .fetch_one(check.pool())
            .await
            .unwrap();
    let seq_val = check.get_local("seq.proj-rb.ch-rb").await.unwrap();
    close_store(check).await;

    assert_eq!((generation, op.as_str()), (10, "revoke"));
    assert_eq!((max_obs, max_gen), (1000, 10));
    assert_eq!((trust_state.as_str(), last_seen), ("revoked", 1000));
    assert_eq!((last_seq, updated_at), (10, 1000));
    assert_eq!(seq_val.as_deref(), Some("10"));

    // Idempotent re-restore of the exact current snapshot must succeed.
    let current_backup = out_dir.join("current.json");
    export_via_cli(
        &scratch_data,
        &dst_dir,
        "proj-rb",
        &current_backup,
        free_port,
    );
    let rerestore = restore_via_cli(&scratch_data, &dst_dir, &current_backup, free_port);
    assert!(
        rerestore.status.success(),
        "idempotent re-restore failed: status={:?} stdout={} stderr={}",
        rerestore.status,
        String::from_utf8_lossy(&rerestore.stdout),
        String::from_utf8_lossy(&rerestore.stderr)
    );
    let report = parse_stdout_json(&rerestore, "idempotent re-restore");
    assert_eq!(report["project_id"], "proj-rb", "{report}");
    assert_eq!(report["memberships_restored"], 1, "{report}");
}

#[tokio::test]
async fn cli_project_restore_preserves_monotonic_seq_and_project_watermarks() {
    let free_port = reserve_ports(1)[0];
    let temp = tempfile::tempdir().expect("tempdir");
    let scratch_data = temp.path().join("scratch-data");
    let src_dir = temp.path().join("src");
    let dst_dir = temp.path().join("dst");
    let out_dir = temp.path().join("out");
    for d in [&scratch_data, &src_dir, &dst_dir, &out_dir] {
        std::fs::create_dir_all(d).unwrap();
        harden_dir(d);
    }

    let pubkey_bytes = [0x22u8; 32];

    let src = open_store(&src_dir).await;
    src.upsert_project("proj-seq", "Monotonic Seq", None)
        .await
        .unwrap();
    src.ensure_channel("ch-seq", "proj-seq", "general")
        .await
        .unwrap();
    src.set_local("seq.proj-seq.ch-seq", "2").await.unwrap();
    sqlx::query("UPDATE projects SET last_seq = 2, updated_at = 200 WHERE project_id = 'proj-seq'")
        .execute(src.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role,
            pubkey, paired_at, last_seen_at, trust_state
         ) VALUES ('proj-seq', 'fp-bob', 'Bob', NULL, 'windows-x64', 'observer', ?, 100, 200, 'revoked')",
    )
    .bind(pubkey_bytes.as_slice())
    .execute(src.pool())
    .await
    .unwrap();
    close_store(src).await;

    let older_backup = out_dir.join("older-seq.json");
    export_via_cli(
        &scratch_data,
        &src_dir,
        "proj-seq",
        &older_backup,
        free_port,
    );

    let dst = open_store(&dst_dir).await;
    dst.upsert_project("proj-seq", "Monotonic Seq", None)
        .await
        .unwrap();
    dst.ensure_channel("ch-seq", "proj-seq", "general")
        .await
        .unwrap();
    dst.set_local("seq.proj-seq.ch-seq", "10").await.unwrap();
    sqlx::query(
        "UPDATE projects SET last_seq = 10, updated_at = 1000 WHERE project_id = 'proj-seq'",
    )
    .execute(dst.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role,
            pubkey, paired_at, last_seen_at, trust_state
         ) VALUES ('proj-seq', 'fp-bob', 'Bob', NULL, 'windows-x64', 'observer', ?, 100, 1000, 'revoked')",
    )
    .bind(pubkey_bytes.as_slice())
    .execute(dst.pool())
    .await
    .unwrap();
    close_store(dst).await;

    let out = restore_via_cli(&scratch_data, &dst_dir, &older_backup, free_port);
    assert!(
        out.status.success(),
        "monotonic seq restore failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_stdout_json(&out, "monotonic seq restore");
    assert_eq!(report["project_id"], "proj-seq", "{report}");

    let check = open_store(&dst_dir).await;
    let seq_val = check.get_local("seq.proj-seq.ch-seq").await.unwrap();
    let (last_seq, updated_at): (i64, i64) =
        sqlx::query_as("SELECT last_seq, updated_at FROM projects WHERE project_id = 'proj-seq'")
            .fetch_one(check.pool())
            .await
            .unwrap();
    let (trust_state, last_seen): (String, i64) = sqlx::query_as(
        "SELECT trust_state, last_seen_at FROM peers WHERE project_id = 'proj-seq' AND fingerprint = 'fp-bob'",
    )
    .fetch_one(check.pool())
    .await
    .unwrap();
    close_store(check).await;

    assert_eq!(seq_val.as_deref(), Some("10"));
    assert_eq!((last_seq, updated_at), (10, 1000));
    assert_eq!((trust_state.as_str(), last_seen), ("revoked", 1000));
}
