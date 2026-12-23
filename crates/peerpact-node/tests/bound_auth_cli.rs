//! Actual CLI -> authenticated loopback daemon -> signed Board delivery.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use serde_json::Value;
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
    fn new(dir: &Path, ports: &[u16]) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_peerpact-node"))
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
            .arg("serve")
            .env_remove("PEERPACT_RELAY_URL")
            .env_remove("PEERPACT_RELAY_TOKEN")
            .env("PEERPACT_COLDSTART", "off")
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
    async fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while tokio::net::TcpStream::connect(("127.0.0.1", self.mcp))
            .await
            .is_err()
        {
            assert!(Instant::now() < deadline, "daemon not listening");
            tokio::time::sleep(Duration::from_millis(50)).await;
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
    let opener = Daemon::new(&temp.path().join("opener"), &ports[..4]);
    let issuer = Daemon::new(&temp.path().join("issuer"), &ports[4..]);
    opener.wait_ready().await;
    issuer.wait_ready().await;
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
}
