//! Actual CLI -> authenticated loopback daemon -> signed Board delivery.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use serde_json::{json, Value};
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Daemon {
    child: Child,
    dir: PathBuf,
    mcp: u16,
    peer: u16,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _killed = self.child.kill();
        let _reaped = self.child.wait();
    }
}
impl Daemon {
    fn command(dir: &Path, ports: &[u16]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_peerpact-node"));
        command
            .arg("--data-dir")
            .arg(dir)
            .arg("--mcp-port")
            .arg(ports[0].to_string())
            .arg("--peer-port")
            .arg(ports[1].to_string())
            .arg("--metrics-port")
            .arg(ports[2].to_string())
            .arg("--tunnel-ingress-port")
            .arg(ports[3].to_string())
            .env_remove("PEERPACT_RELAY_URL")
            .env_remove("PEERPACT_RELAY_TOKEN")
            .env("PEERPACT_COLDSTART", "off")
            .env("PEERPACT_PEER_BIND", "127.0.0.1")
            .env("PEERPACT_UPDATE_OFFLINE", "1")
            .env("PEERPACT_PROBE_INTERVAL_S", "0");
        command
    }
    fn new(dir: &Path, ports: &[u16]) -> Self {
        let child = Self::command(dir, ports)
            .arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            child,
            dir: dir.to_owned(),
            mcp: ports[0],
            peer: ports[1],
        }
    }
    fn call(&self, args: &[&str]) -> Value {
        let result = Command::new(env!("CARGO_BIN_EXE_peerpact-node"))
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--mcp-port")
            .arg(self.mcp.to_string())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "CLI {args:?} failed: {} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        let json: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(json["ok"], true, "{json}");
        json["data"].clone()
    }
    fn conversation(&self, input: &Value) -> Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_peerpact-node"))
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--mcp-port")
            .arg(self.mcp.to_string())
            .arg("--json")
            .args(["conversation", "--confirm"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "conversation CLI failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["ok"], true, "{response}");
        response["data"].clone()
    }
    async fn bind_workspace(&self, project: &str) {
        let token = std::fs::read_to_string(self.dir.join("control.token")).unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response: Value = client
            .post(format!(
                "http://127.0.0.1:{}/v1/tools/peerpact_workspace_bind",
                self.mcp
            ))
            .bearer_auth(token.trim())
            .json(&json!({"project_id":project,"abs_root":self.dir}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(response["ok"], true, "{response}");
    }
    fn ensure_running(&mut self, started: Instant) -> std::io::Result<()> {
        if let Some(status) = self.child.try_wait()? {
            let code = status
                .code()
                .map_or_else(|| "none".to_owned(), |n| n.to_string());
            return Err(std::io::Error::other(format!(
                "daemon exited before readiness: exit_code={code} elapsed_ms={}",
                started.elapsed().as_millis()
            )));
        }
        Ok(())
    }
    async fn wait_ready(&mut self) -> std::io::Result<()> {
        // Return the error to the caller: QA records the panic location, not stderr.
        let started = Instant::now();
        let ready = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                self.ensure_running(started)?;
                if tokio::net::TcpStream::connect(("127.0.0.1", self.mcp))
                    .await
                    .is_ok()
                {
                    return self.ensure_running(started);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        match ready {
            Ok(result) => result,
            Err(_) => {
                self.ensure_running(started)?;
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "daemon not listening: elapsed_ms={}",
                        started.elapsed().as_millis()
                    ),
                ))
            }
        }
    }
    async fn wait_board(&self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let data = self.call(&["message", "--project-id", "bound-cli-lab", "read"]);
            if data.to_string().contains(text) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "actual recipient Board did not contain marker"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
// A rejected second daemon must exit promptly; on regression, kill only this
// synthetic child before failing instead of waiting forever for a live serve.
#[cfg(any(unix, windows))]
async fn assert_writer_refused(mut command: Command) {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _killed = child.kill();
            let _reaped = child.wait();
            panic!("conflicting local writer did not exit");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "conflicting writer was accepted");
    let diagnostics = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        diagnostics.contains("local PeerPact replica already open"),
        "unexpected failure: {diagnostics}"
    );
}

#[tokio::test]
async fn readiness_rejects_an_exited_child_even_with_an_unrelated_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut daemon = Daemon {
        child: Command::new(env!("CARGO_BIN_EXE_peerpact-node"))
            .arg("--help")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
        dir: temp.path().to_owned(),
        mcp: listener.local_addr().unwrap().port(),
        peer: 0,
    };
    assert!(daemon.child.wait().unwrap().success());
    let err = daemon.wait_ready().await.unwrap_err();
    let diagnostic = err.to_string();
    assert!(diagnostic.contains("daemon exited before readiness"));
    assert!(diagnostic.contains("elapsed_ms="));
    assert!(diagnostic.contains("exit_code=0"));
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn cli_one_writer_per_replica_even_on_different_ports() {
    let listeners: Vec<_> = (0..12)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    drop(listeners);
    let temp = tempfile::tempdir().unwrap();
    let primary = temp.path().join("primary");
    let separate = temp.path().join("separate");
    let mut first = Daemon::new(&primary, &ports[..4]);
    first.wait_ready().await.expect("primary daemon not ready");

    for subcommand in ["serve", "init", "mcp-stdio"] {
        let mut conflicting = Daemon::command(&primary, &ports[4..8]);
        conflicting.arg("--json").arg(subcommand);
        assert_writer_refused(conflicting).await;
    }
    // Live status still reaches the original daemon instead of opening a Node.
    first.call(&["status"]);
    let mut independent = Daemon::new(&separate, &ports[4..8]);
    independent
        .wait_ready()
        .await
        .expect("independent daemon not ready");
    independent.call(&["status"]);
    drop(first);

    // Killing/reaping the original synthetic process releases the OS lock.
    // The same data directory can be used again without deleting lock files.
    let mut restarted = Daemon::new(&primary, &ports[8..]);
    restarted
        .wait_ready()
        .await
        .expect("restarted daemon not ready");
    restarted.call(&["status"]);
}

#[tokio::test]
async fn cli_bound_open_reply_import_then_actual_two_way_board() {
    // Keep all ephemeral ports reserved together so the test cannot pick the same
    // port twice. Only these isolated child daemons are stopped by Drop.
    let listeners: Vec<_> = (0..8)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    drop(listeners);
    let temp = tempfile::tempdir().unwrap();
    let mut opener = Daemon::new(&temp.path().join("opener"), &ports[..4]);
    let mut issuer = Daemon::new(&temp.path().join("issuer"), &ports[4..]);
    opener.wait_ready().await.expect("opener daemon not ready");
    issuer.wait_ready().await.expect("issuer daemon not ready");
    let opener_endpoint = format!("127.0.0.1:{}", opener.peer);
    let issuer_endpoint = format!("127.0.0.1:{}", issuer.peer);
    let opening = opener.call(&[
        "auth",
        "bound-open",
        "--project-id",
        "bound-cli-lab",
        "--endpoint",
        &opener_endpoint,
    ]);
    let opening_path = temp.path().join("opening.json");
    std::fs::write(&opening_path, opening["content"].as_str().unwrap()).unwrap();
    let reply = issuer.call(&[
        "auth",
        "bound-reply",
        "--project-id",
        "bound-cli-lab",
        "--role",
        "collaborator",
        "--endpoint",
        &issuer_endpoint,
        "--in",
        opening_path.to_str().unwrap(),
    ]);
    let reply_path = temp.path().join("reply.json");
    std::fs::write(&reply_path, reply["content"].as_str().unwrap()).unwrap();
    let imported = opener.call(&[
        "auth",
        "bound-import",
        "--project-id",
        "bound-cli-lab",
        "--role",
        "collaborator",
        "--in",
        reply_path.to_str().unwrap(),
    ]);
    assert_eq!(imported["session_established"], true);
    let opener_fp = opening["card"]["card"]["fingerprint"].as_str().unwrap();
    let issuer_fp = reply["card"]["responder"]["fingerprint"].as_str().unwrap();
    issuer.call(&[
        "message",
        "--project-id",
        "bound-cli-lab",
        "send",
        "--to",
        opener_fp,
        "--text",
        "bound-cli-issuer-first",
    ]);
    opener.wait_board("bound-cli-issuer-first").await;
    opener.call(&[
        "message",
        "--project-id",
        "bound-cli-lab",
        "send",
        "--to",
        issuer_fp,
        "--text",
        "bound-cli-opener-reply",
    ]);
    issuer.wait_board("bound-cli-opener-reply").await;
    let p = "bound-cli-lab";
    issuer.bind_workspace(p).await;
    opener.bind_workspace(p).await;
    let made=issuer.conversation(&json!({"action":"create","project_id":p,"provider":"codex","local_session_id":"fixture-local-A","title":"A shared"}));
    let conv = made["conversation_id"].as_str().unwrap();
    let invite = issuer.conversation(
        &json!({"action":"invite","project_id":p,"conversation_id":conv,"recipient_fp":opener_fp}),
    );
    let participant=opener.conversation(&json!({"action":"join","project_id":p,"provider":"antigravity","local_session_id":"fixture-local-B","title":"B shared","invitation":invite["invitation"]}));
    issuer.conversation(
        &json!({"action":"import","project_id":p,"card":participant["participant_card"]}),
    );
    assert!(!made.to_string().contains("fixture-local-A"));
    assert!(!participant.to_string().contains("fixture-local-B"));
    issuer.call(&[
        "message",
        "--project-id",
        p,
        "--conversation-id",
        conv,
        "send",
        "--to",
        opener_fp,
        "--text",
        "conversation-CLI-directed",
    ]);
    opener.wait_board("conversation-CLI-directed").await;
    let scoped = opener.call(&[
        "message",
        "--project-id",
        p,
        "--conversation-id",
        conv,
        "read",
    ]);
    assert!(scoped.to_string().contains("conversation-CLI-directed"));
    assert!(!scoped.to_string().contains("bound-cli-issuer-first"));
    assert_eq!(scoped["messages"].as_array().unwrap().len(), 1);
    let seq = scoped["messages"][0]["seq"].as_i64().unwrap().to_string();
    opener.call(&[
        "message",
        "--project-id",
        p,
        "--conversation-id",
        conv,
        "send",
        "--to",
        issuer_fp,
        "--ref-seq",
        &seq,
        "--text",
        "conversation-CLI-reply",
    ]);
    issuer.wait_board("conversation-CLI-reply").await;
    let scoped = issuer.call(&[
        "message",
        "--project-id",
        p,
        "--conversation-id",
        conv,
        "read",
    ]);
    assert_eq!(scoped["messages"].as_array().unwrap().len(), 2);
    assert!(!scoped.to_string().contains("bound-cli-opener-reply"));
}
