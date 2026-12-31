//! CLI security integration tests for `project-export` and `project-restore`.
//!
//! Covers Shiro Issue #10 end-to-end through the real `peerpact-node` binary:
//! symlink / non-regular input refusal, OS writer-lock exclusivity while `serve`
//! holds the replica locks, cross-project ID collision atomic refusal, stale
//! snapshot rollback refusal, idempotent current-state re-restore, and
//! monotonic sequence/timestamp preservation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_crypto::Identity;
use peerpact_node::roster::{
    apply_membership_record_at, pin_project_authority, MembershipRole, MembershipTerm,
    SignedMembershipRecord,
};
use peerpact_store::{NewMessage, ScopedProjectBackup, Store};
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
    project_id: &str,
    state_dir: &Path,
    in_path: &Path,
    mcp_port: u16,
) -> Output {
    base_cli_command(scratch_data_dir, mcp_port)
        .args(["project-restore", "--project-id", project_id, "--in"])
        .arg(in_path)
        .arg("--state-dir")
        .arg(state_dir)
        .output()
        .expect("run project-restore")
}

fn restore_stdin_via_cli(
    scratch_data_dir: &Path,
    project_id: &str,
    state_dir: &Path,
    payload: &[u8],
    mcp_port: u16,
) -> Output {
    let mut child = base_cli_command(scratch_data_dir, mcp_port)
        .args([
            "project-restore",
            "--project-id",
            project_id,
            "--in",
            "-",
            "--state-dir",
        ])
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

fn authority_local_key(project_id: &str) -> String {
    format!(
        "project_membership_authority.v1.{}",
        hex::encode(project_id.as_bytes())
    )
}

async fn seed_neighbor_project(store: &Store, project_id: &str) {
    store
        .upsert_project(project_id, "Neighbor Project", None)
        .await
        .unwrap();
    store
        .ensure_channel("ch-neighbor", project_id, "neighbor")
        .await
        .unwrap();
    store
        .insert_message(&NewMessage {
            msg_id: "msg-neighbor-1",
            project_id,
            channel_id: "ch-neighbor",
            seq: Some(1),
            author_fp: "cc33",
            kind: "board",
            body_json: r#"{"text":"neighbor-untouched"}"#,
            ref_seq: None,
            created_at: 500,
        })
        .await
        .unwrap();
    store
        .set_local(&format!("seq.{project_id}.ch-neighbor"), "1")
        .await
        .unwrap();
}

async fn semantic_db_snapshot(dir: &Path) -> Value {
    let store = open_store(dir).await;
    let pool = store.pool();
    let projects: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT project_id, name, last_seq, updated_at FROM projects ORDER BY project_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let channels: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT channel_id, project_id, name FROM channels ORDER BY project_id, channel_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let messages: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT msg_id, project_id, channel_id, author_fp, body_json FROM messages ORDER BY project_id, msg_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let peers: Vec<(String, String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT project_id, fingerprint, role, last_seen_at, trust_state FROM peers ORDER BY project_id, fingerprint",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let tasks: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT task_id, project_id, title, state FROM tasks ORDER BY project_id, task_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    type MembershipSnapshotRow = (
        String,
        String,
        String,
        String,
        i64,
        String,
        String,
        i64,
        Option<i64>,
        String,
        String,
        i64,
    );
    let memberships: Vec<MembershipSnapshotRow> = sqlx::query_as(
        "SELECT project_id, subject_pubkey, subject_fp, authority_pubkey, generation, op, role, issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         FROM project_memberships ORDER BY project_id, subject_pubkey",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let watermarks: Vec<(String, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
         FROM membership_watermarks ORDER BY project_id, subject_pubkey",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let local_device: Vec<(String, String)> = sqlx::query_as(
        "SELECT k, v FROM local_device WHERE k LIKE 'project_membership_authority.v1.%' OR k LIKE 'seq.%' ORDER BY k",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    close_store(store).await;
    serde_json::json!({
        "projects": projects,
        "channels": channels,
        "messages": messages,
        "peers": peers,
        "tasks": tasks,
        "memberships": memberships,
        "watermarks": watermarks,
        "local_device": local_device,
    })
}

fn assert_cli_error_json_all(output: &Output, label: &str, expected_terms: &[&str]) -> String {
    let message = assert_cli_error_json(output, label, expected_terms);
    let lower = message.to_ascii_lowercase();
    for term in expected_terms {
        assert!(
            lower.contains(&term.to_ascii_lowercase()),
            "{label}: expected '{term}' in error.message, got: {message}"
        );
    }
    message
}

fn write_sealed_backup(path: &Path, backup: &ScopedProjectBackup) {
    std::fs::write(path, serde_json::to_vec_pretty(backup).unwrap()).unwrap();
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

    // Restore refuses missing and empty --project-id before touching target_dir.
    let missing_pid = base_cli_command(&scratch_data, free_port)
        .args(["project-restore", "--in"])
        .arg(&backup_path)
        .arg("--state-dir")
        .arg(&dst_uncreated)
        .output()
        .expect("run project-restore missing project-id");
    assert_cli_error_json(
        &missing_pid,
        "project-restore missing project-id",
        &["--project-id"],
    );
    assert!(!dst_uncreated.exists(), "target dir must not be created");

    let empty_pid = restore_via_cli(&scratch_data, "", &dst_uncreated, &backup_path, free_port);
    assert_cli_error_json(
        &empty_pid,
        "project-restore empty project-id",
        &["restore_project_mismatch"],
    );
    assert!(!dst_uncreated.exists(), "target dir must not be created");

    // Restore refuses a symlink input path without creating target_dir.
    let in_link = out_dir.join("in-link.json");
    create_file_symlink(&backup_path, &in_link);
    let restore_sym = restore_via_cli(
        &scratch_data,
        "proj-sym",
        &dst_uncreated,
        &in_link,
        free_port,
    );
    assert_cli_error_json(
        &restore_sym,
        "project-restore symlink in",
        &["regular non-symlink file", "symlink"],
    );
    assert!(!dst_uncreated.exists(), "target dir must not be created");

    // Restore refuses a directory passed as `--in`.
    let restore_dir = restore_via_cli(
        &scratch_data,
        "proj-sym",
        &dst_uncreated,
        &out_dir,
        free_port,
    );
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
    let restore_tampered = restore_stdin_via_cli(
        &scratch_data,
        "proj-sym",
        &dst_uncreated,
        &tampered,
        free_port,
    );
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
    let refused_other_port = restore_via_cli(
        &scratch_data,
        "proj-lock-src",
        &state_dir,
        &backup_path,
        ports[4],
    );
    assert_cli_error_json(
        &refused_other_port,
        "project-restore while serve running (different mcp port)",
        &[
            "local peerpact replica is in use",
            "local peerpact replica already open",
        ],
    );

    // Same --mcp-port also refuses.
    let refused_same_port = restore_via_cli(
        &scratch_data,
        "proj-lock-src",
        &state_dir,
        &backup_path,
        ports[0],
    );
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

    let recovered = restore_via_cli(
        &scratch_data,
        "proj-lock-src",
        &state_dir,
        &backup_path,
        ports[4],
    );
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

    let out1 = restore_via_cli(&scratch_data, "proj-a", &dst_all, &backup_a, free_port);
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

    let out2 = restore_via_cli(
        &scratch_data,
        "proj-a",
        &dst_task_only,
        &backup_a,
        free_port,
    );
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

    let authority = Identity::generate();
    let alice = Identity::generate();
    let alice_pub = alice.public();
    let pubkey_hex = alice_pub.signing_key.clone();
    let pubkey_bytes = hex::decode(&pubkey_hex).unwrap();
    let alice_fp = alice_pub.fingerprint.to_hex();
    let base_ms = peerpact_store::now_ms();

    let grant_gen3 = SignedMembershipRecord::create_grant(
        &authority,
        "proj-rb",
        alice_pub.clone(),
        3,
        base_ms - 10_000,
        MembershipTerm::Days30,
        MembershipRole::Collaborator,
    )
    .unwrap();
    let revoke_gen10 = SignedMembershipRecord::create_revoke(
        &authority,
        "proj-rb",
        alice_pub.clone(),
        10,
        base_ms - 5_000,
        MembershipRole::Collaborator,
    )
    .unwrap();

    // Seed stale snapshot (gen=3 grant, pinned authority, seq=2, last_seq=2).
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
         ) VALUES ('proj-rb', ?, 'Alice', NULL, 'linux-x64', 'collaborator', ?, 100, 200, 'pinned')",
    )
    .bind(&alice_fp)
    .bind(pubkey_bytes.as_slice())
    .execute(src.pool())
    .await
    .unwrap();
    pin_project_authority(&src, "proj-rb", &authority.public(), base_ms - 20_000)
        .await
        .unwrap();
    apply_membership_record_at(&src, &grant_gen3, base_ms - 10_000)
        .await
        .unwrap();
    close_store(src).await;

    let stale_backup = out_dir.join("stale.json");
    export_via_cli(&scratch_data, &src_dir, "proj-rb", &stale_backup, free_port);

    // Seed live DB (gen=10 revoke, watermark=10, revoked, seq=10, last_seq=10) + neighbor.
    let dst = open_store(&dst_dir).await;
    seed_neighbor_project(&dst, "proj-neighbor").await;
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
         ) VALUES ('proj-rb', ?, 'Alice', NULL, 'linux-x64', 'collaborator', ?, 100, 1000, 'pinned')",
    )
    .bind(&alice_fp)
    .bind(pubkey_bytes.as_slice())
    .execute(dst.pool())
    .await
    .unwrap();
    pin_project_authority(&dst, "proj-rb", &authority.public(), base_ms - 20_000)
        .await
        .unwrap();
    apply_membership_record_at(&dst, &revoke_gen10, base_ms - 5_000)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE peers SET last_seen_at = 1000 WHERE project_id = 'proj-rb' AND fingerprint = ?",
    )
    .bind(&alice_fp)
    .execute(dst.pool())
    .await
    .unwrap();
    close_store(dst).await;

    let pre_rb = semantic_db_snapshot(&dst_dir).await;
    let rollback_out =
        restore_via_cli(&scratch_data, "proj-rb", &dst_dir, &stale_backup, free_port);
    assert_cli_error_json_all(
        &rollback_out,
        "stale snapshot rollback",
        &["version_unsupported", "stale membership generation"],
    );
    let post_rb = semantic_db_snapshot(&dst_dir).await;
    assert_eq!(
        pre_rb, post_rb,
        "stale rollback must make 0 semantic changes"
    );

    let check = open_store(&dst_dir).await;
    let (generation, op): (i64, String) = sqlx::query_as(
        "SELECT generation, op FROM project_memberships WHERE project_id = 'proj-rb' AND subject_pubkey = ?",
    )
    .bind(&pubkey_hex)
    .fetch_one(check.pool())
    .await
    .unwrap();
    let max_gen: i64 = sqlx::query_scalar(
        "SELECT max_generation FROM membership_watermarks WHERE project_id = 'proj-rb' AND subject_pubkey = ?",
    )
    .bind(&pubkey_hex)
    .fetch_one(check.pool())
    .await
    .unwrap();
    let (trust_state, last_seen): (String, i64) = sqlx::query_as(
        "SELECT trust_state, last_seen_at FROM peers WHERE project_id = 'proj-rb' AND fingerprint = ?",
    )
    .bind(&alice_fp)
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
    assert_eq!(max_gen, 10);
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
    let rerestore = restore_via_cli(
        &scratch_data,
        "proj-rb",
        &dst_dir,
        &current_backup,
        free_port,
    );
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
    assert_eq!(
        pre_rb,
        semantic_db_snapshot(&dst_dir).await,
        "idempotent re-restore must preserve semantic state and neighbor"
    );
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

    let out = restore_via_cli(
        &scratch_data,
        "proj-seq",
        &dst_dir,
        &older_backup,
        free_port,
    );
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

#[tokio::test]
async fn cli_project_restore_enforces_issue10_authority_and_record_contract() {
    let free_port = reserve_ports(1)[0];
    let temp = tempfile::tempdir().expect("tempdir");
    let scratch_data = temp.path().join("scratch-data");
    let src_dir = temp.path().join("src");
    let out_dir = temp.path().join("out");
    let dst_missing_pin = temp.path().join("dst-missing-pin");
    let dst_wrong_pin = temp.path().join("dst-wrong-pin");
    let dst_malformed_pin = temp.path().join("dst-malformed-pin");
    let dst_wrong_proj = temp.path().join("dst-wrong-proj");
    let dst_invalid_rec = temp.path().join("dst-invalid-rec");
    let dst_stale = temp.path().join("dst-stale");
    let dst_good = temp.path().join("dst-good");
    let dst_untimed = temp.path().join("dst-untimed");
    for d in [
        &scratch_data,
        &src_dir,
        &out_dir,
        &dst_missing_pin,
        &dst_wrong_pin,
        &dst_malformed_pin,
        &dst_wrong_proj,
        &dst_invalid_rec,
        &dst_stale,
        &dst_good,
        &dst_untimed,
    ] {
        std::fs::create_dir_all(d).unwrap();
        harden_dir(d);
    }

    let pid = "proj-issue10";
    let neighbor_pid = "proj-neighbor";
    let authority_a = Identity::generate();
    let authority_b = Identity::generate();
    let member_1 = Identity::generate();
    let member_2 = Identity::generate();
    let base_ms = peerpact_store::now_ms();

    let grant_1 = SignedMembershipRecord::create_grant(
        &authority_a,
        pid,
        member_1.public(),
        1,
        base_ms - 10_000,
        MembershipTerm::Days30,
        MembershipRole::Collaborator,
    )
    .unwrap();
    let grant_2 = SignedMembershipRecord::create_grant(
        &authority_a,
        pid,
        member_2.public(),
        1,
        base_ms - 10_000,
        MembershipTerm::Days30,
        MembershipRole::Observer,
    )
    .unwrap();
    let grant_1_gen2 = SignedMembershipRecord::create_grant(
        &authority_a,
        pid,
        member_1.public(),
        2,
        base_ms - 5_000,
        MembershipTerm::Days30,
        MembershipRole::Collaborator,
    )
    .unwrap();

    let src = open_store(&src_dir).await;
    src.upsert_project(pid, "Issue10 Timed", None)
        .await
        .unwrap();
    src.ensure_channel("ch-timed", pid, "general")
        .await
        .unwrap();
    src.insert_message(&NewMessage {
        msg_id: "msg-timed-1",
        project_id: pid,
        channel_id: "ch-timed",
        seq: Some(1),
        author_fp: &member_1.public().fingerprint.to_hex(),
        kind: "board",
        body_json: r#"{"text":"signed-board"}"#,
        ref_seq: None,
        created_at: base_ms - 9_000,
    })
    .await
    .unwrap();
    src.set_local(&format!("seq.{pid}.ch-timed"), "1")
        .await
        .unwrap();
    pin_project_authority(&src, pid, &authority_a.public(), base_ms - 20_000)
        .await
        .unwrap();
    apply_membership_record_at(&src, &grant_1, base_ms - 10_000)
        .await
        .unwrap();
    apply_membership_record_at(&src, &grant_2, base_ms - 10_000)
        .await
        .unwrap();
    close_store(src).await;

    let timed_path = out_dir.join("timed.json");
    export_via_cli(&scratch_data, &src_dir, pid, &timed_path, free_port);
    let timed_backup: ScopedProjectBackup =
        serde_json::from_slice(&std::fs::read(&timed_path).unwrap()).unwrap();
    assert_eq!(timed_backup.payload.project_memberships.len(), 2);
    assert_eq!(timed_backup.payload.membership_watermarks.len(), 3);
    assert!(
        timed_backup
            .payload
            .membership_watermarks
            .iter()
            .any(|wm| wm.subject_pubkey == "__project_clock__" && wm.max_generation == 0),
        "timed backup must include __project_clock__ sentinel watermark"
    );

    // Negative 1: restore_project_mismatch (valid backup, wrong expected --project-id).
    let wrong_proj = open_store(&dst_wrong_proj).await;
    seed_neighbor_project(&wrong_proj, neighbor_pid).await;
    pin_project_authority(&wrong_proj, pid, &authority_a.public(), base_ms - 20_000)
        .await
        .unwrap();
    close_store(wrong_proj).await;
    let pre = semantic_db_snapshot(&dst_wrong_proj).await;
    let out = restore_via_cli(
        &scratch_data,
        neighbor_pid,
        &dst_wrong_proj,
        &timed_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_project_mismatch",
        &["restore_project_mismatch"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_wrong_proj).await);

    // Negative 2: restore_pin_missing (populated neighbor DB with no pin for pid).
    let missing_pin = open_store(&dst_missing_pin).await;
    seed_neighbor_project(&missing_pin, neighbor_pid).await;
    close_store(missing_pin).await;
    let pre = semantic_db_snapshot(&dst_missing_pin).await;
    let out = restore_via_cli(&scratch_data, pid, &dst_missing_pin, &timed_path, free_port);
    assert_cli_error_json_all(&out, "restore_pin_missing", &["restore_pin_missing"]);
    assert_eq!(pre, semantic_db_snapshot(&dst_missing_pin).await);

    // Negative 3: restore_authority_mismatch (target pinned to authority B, archive signed by A).
    let wrong_pin = open_store(&dst_wrong_pin).await;
    seed_neighbor_project(&wrong_pin, neighbor_pid).await;
    pin_project_authority(&wrong_pin, pid, &authority_b.public(), base_ms - 20_000)
        .await
        .unwrap();
    close_store(wrong_pin).await;
    let pre = semantic_db_snapshot(&dst_wrong_pin).await;
    let out = restore_via_cli(&scratch_data, pid, &dst_wrong_pin, &timed_path, free_port);
    assert_cli_error_json_all(
        &out,
        "restore_authority_mismatch",
        &["restore_authority_mismatch"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_wrong_pin).await);

    // Authority mismatch must fire BEFORE general signature validation even when sig is corrupted.
    let mut wrong_auth_bad_sig = timed_backup.payload.clone();
    let mut forged_rec = grant_1.clone();
    forged_rec.signature_hex = "00".repeat(64);
    let wrong_auth_row = wrong_auth_bad_sig
        .project_memberships
        .iter_mut()
        .find(|r| r.subject_pubkey == grant_1.subject.signing_key)
        .expect("grant_1 row present in timed backup");
    wrong_auth_row.record_json = serde_json::to_string(&forged_rec).unwrap();
    wrong_auth_row.signature_hex = forged_rec.signature_hex.clone();
    let wrong_auth_bad_sig_path = out_dir.join("wrong-auth-bad-sig.json");
    write_sealed_backup(
        &wrong_auth_bad_sig_path,
        &ScopedProjectBackup::seal(wrong_auth_bad_sig).unwrap(),
    );
    let out = restore_via_cli(
        &scratch_data,
        pid,
        &dst_wrong_pin,
        &wrong_auth_bad_sig_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_authority_mismatch takes precedence over signature",
        &["restore_authority_mismatch"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_wrong_pin).await);

    // Negative 4: restore_record_invalid (corrupted sig, diverged column, invalid watermark, malformed pin).
    let invalid_rec = open_store(&dst_invalid_rec).await;
    seed_neighbor_project(&invalid_rec, neighbor_pid).await;
    pin_project_authority(&invalid_rec, pid, &authority_a.public(), base_ms - 20_000)
        .await
        .unwrap();
    close_store(invalid_rec).await;
    let pre = semantic_db_snapshot(&dst_invalid_rec).await;

    // 4a. Matching authority, corrupted signature.
    let mut bad_sig_payload = timed_backup.payload.clone();
    let mut bad_sig_rec = grant_1.clone();
    bad_sig_rec.signature_hex = "ff".repeat(64);
    let bad_sig_row = bad_sig_payload
        .project_memberships
        .iter_mut()
        .find(|r| r.subject_pubkey == grant_1.subject.signing_key)
        .expect("grant_1 row present in timed backup");
    bad_sig_row.record_json = serde_json::to_string(&bad_sig_rec).unwrap();
    bad_sig_row.signature_hex = bad_sig_rec.signature_hex.clone();
    let bad_sig_path = out_dir.join("bad-sig.json");
    write_sealed_backup(
        &bad_sig_path,
        &ScopedProjectBackup::seal(bad_sig_payload).unwrap(),
    );
    let out = restore_via_cli(
        &scratch_data,
        pid,
        &dst_invalid_rec,
        &bad_sig_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_record_invalid bad sig",
        &["restore_record_invalid", "signature"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_invalid_rec).await);

    // 4b. Column diverges from signed record_json (role escalated collaborator -> owner).
    let mut diverged_payload = timed_backup.payload.clone();
    let diverged_row = diverged_payload
        .project_memberships
        .iter_mut()
        .find(|r| r.subject_pubkey == grant_1.subject.signing_key)
        .expect("grant_1 row present in timed backup");
    diverged_row.role = "owner".to_owned();
    let diverged_path = out_dir.join("diverged-role.json");
    write_sealed_backup(
        &diverged_path,
        &ScopedProjectBackup::seal(diverged_payload).unwrap(),
    );
    let out = restore_via_cli(
        &scratch_data,
        pid,
        &dst_invalid_rec,
        &diverged_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_record_invalid diverged role",
        &["restore_record_invalid", "diverge"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_invalid_rec).await);

    // 4c. Invalid watermark subject_pubkey and non-zero clock sentinel generation.
    let mut bad_wm_key_payload = timed_backup.payload.clone();
    if let Some(wm) = bad_wm_key_payload
        .membership_watermarks
        .iter_mut()
        .find(|w| w.subject_pubkey != "__project_clock__")
    {
        wm.subject_pubkey = "not-a-valid-key".to_owned();
    }
    let bad_wm_key_path = out_dir.join("bad-wm-key.json");
    write_sealed_backup(
        &bad_wm_key_path,
        &ScopedProjectBackup::seal(bad_wm_key_payload).unwrap(),
    );
    let out = restore_via_cli(
        &scratch_data,
        pid,
        &dst_invalid_rec,
        &bad_wm_key_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_record_invalid bad watermark key",
        &["restore_record_invalid"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_invalid_rec).await);

    let mut bad_clock_wm_payload = timed_backup.payload.clone();
    if let Some(wm) = bad_clock_wm_payload
        .membership_watermarks
        .iter_mut()
        .find(|w| w.subject_pubkey == "__project_clock__")
    {
        wm.max_generation = 1;
    }
    let bad_clock_wm_path = out_dir.join("bad-clock-wm.json");
    write_sealed_backup(
        &bad_clock_wm_path,
        &ScopedProjectBackup::seal(bad_clock_wm_payload).unwrap(),
    );
    let out = restore_via_cli(
        &scratch_data,
        pid,
        &dst_invalid_rec,
        &bad_clock_wm_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_record_invalid clock sentinel non-zero gen",
        &["restore_record_invalid"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_invalid_rec).await);

    // 4d. Malformed authority pin JSON in target DB.
    let malformed_pin = open_store(&dst_malformed_pin).await;
    seed_neighbor_project(&malformed_pin, neighbor_pid).await;
    malformed_pin
        .set_local(&authority_local_key(pid), "{not-valid-json")
        .await
        .unwrap();
    close_store(malformed_pin).await;
    let pre = semantic_db_snapshot(&dst_malformed_pin).await;
    let out = restore_via_cli(
        &scratch_data,
        pid,
        &dst_malformed_pin,
        &timed_path,
        free_port,
    );
    assert_cli_error_json_all(
        &out,
        "restore_record_invalid malformed pin JSON",
        &["restore_record_invalid"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_malformed_pin).await);

    // Negative 5: stale generation (target already renewed to gen=2).
    let stale_dst = open_store(&dst_stale).await;
    seed_neighbor_project(&stale_dst, neighbor_pid).await;
    pin_project_authority(&stale_dst, pid, &authority_a.public(), base_ms - 20_000)
        .await
        .unwrap();
    apply_membership_record_at(&stale_dst, &grant_1_gen2, base_ms - 5_000)
        .await
        .unwrap();
    close_store(stale_dst).await;
    let pre = semantic_db_snapshot(&dst_stale).await;
    let out = restore_via_cli(&scratch_data, pid, &dst_stale, &timed_path, free_port);
    assert_cli_error_json_all(
        &out,
        "stale membership generation rollback",
        &["version_unsupported", "stale membership generation"],
    );
    assert_eq!(pre, semantic_db_snapshot(&dst_stale).await);

    // Positive 1: pre-pinned timed restore onto target containing neighbor project + idempotent replay.
    let good = open_store(&dst_good).await;
    seed_neighbor_project(&good, neighbor_pid).await;
    pin_project_authority(&good, pid, &authority_a.public(), base_ms - 20_000)
        .await
        .unwrap();
    let expected_pin = good.get_local(&authority_local_key(pid)).await.unwrap();
    close_store(good).await;
    let neighbor_before = {
        let s = open_store(&dst_good).await;
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT msg_id, body_json FROM messages WHERE project_id = ?")
                .bind(neighbor_pid)
                .fetch_all(s.pool())
                .await
                .unwrap();
        close_store(s).await;
        rows
    };

    let out = restore_via_cli(&scratch_data, pid, &dst_good, &timed_path, free_port);
    assert!(
        out.status.success(),
        "pre-pinned timed restore failed: status={:?} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_stdout_json(&out, "pre-pinned timed restore");
    assert_eq!(report["project_id"], pid, "{report}");
    assert_eq!(report["memberships_restored"], 2, "{report}");
    assert_eq!(report["messages_restored"], 1, "{report}");

    let after_first = semantic_db_snapshot(&dst_good).await;
    let check = open_store(&dst_good).await;
    assert_eq!(
        check.get_local(&authority_local_key(pid)).await.unwrap(),
        expected_pin,
        "local authority pin must stay untouched"
    );
    let neighbor_after: Vec<(String, String)> =
        sqlx::query_as("SELECT msg_id, body_json FROM messages WHERE project_id = ?")
            .bind(neighbor_pid)
            .fetch_all(check.pool())
            .await
            .unwrap();
    assert_eq!(neighbor_after, neighbor_before);
    close_store(check).await;

    // Idempotent replay via stdin with matching --project-id.
    let timed_bytes = std::fs::read(&timed_path).unwrap();
    let replay = restore_stdin_via_cli(&scratch_data, pid, &dst_good, &timed_bytes, free_port);
    assert!(
        replay.status.success(),
        "timed stdin idempotent replay failed: status={:?} stdout={} stderr={}",
        replay.status,
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    assert_eq!(after_first, semantic_db_snapshot(&dst_good).await);

    // Positive 2: untimed restore with explicit --project-id onto fresh target DB.
    let untimed_src = temp.path().join("untimed-src");
    std::fs::create_dir_all(&untimed_src).unwrap();
    harden_dir(&untimed_src);
    let us = open_store(&untimed_src).await;
    seed_neighbor_project(&us, "proj-untimed").await;
    close_store(us).await;
    let untimed_path = out_dir.join("untimed.json");
    export_via_cli(
        &scratch_data,
        &untimed_src,
        "proj-untimed",
        &untimed_path,
        free_port,
    );
    let untimed_out = restore_via_cli(
        &scratch_data,
        "proj-untimed",
        &dst_untimed,
        &untimed_path,
        free_port,
    );
    assert!(
        untimed_out.status.success(),
        "untimed restore failed: status={:?} stdout={} stderr={}",
        untimed_out.status,
        String::from_utf8_lossy(&untimed_out.stdout),
        String::from_utf8_lossy(&untimed_out.stderr)
    );
    let untimed_report = parse_stdout_json(&untimed_out, "untimed restore");
    assert_eq!(untimed_report["project_id"], "proj-untimed");
    assert_eq!(untimed_report["memberships_restored"], 0);
}
