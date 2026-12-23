//! Actual private transport-server CLI process, isolated loopback + test state.
//! The payload is an opaque synthetic byte fixture. This verifies relay restart
//! consistency, not actual PeerPact node/Board or backup restoration.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic)]

use ed25519_dalek::{Signer, SigningKey};
use peerpact_relay_core::{
    action_message, ciphertext_hash, fingerprint_from_pubkey, register_message, submit_message,
};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PROJECT: &str = "synthetic-server-test";

struct TestProcess(Child);
impl Drop for TestProcess {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _waited = self.0.wait();
    }
}

fn clock_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn fingerprint(key: &SigningKey) -> String {
    fingerprint_from_pubkey(&key.verifying_key().to_bytes())
}

fn start(port: u16, state: &Path, token: &str) -> TestProcess {
    start_extra(port, state, token, &[])
}

fn start_extra(port: u16, state: &Path, token: &str, extra: &[&str]) -> TestProcess {
    TestProcess(
        Command::new(env!("CARGO_BIN_EXE_peerpact-relay"))
            .args(["server", "--port", &port.to_string(), "--state-dir"])
            .arg(state)
            .args(extra)
            .env_remove("PEERPACT_RELAY_STATE_DIR")
            .env("PEERPACT_RELAY_TOKEN", token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

async fn healthy(client: &Client, base: &str, process: &mut TestProcess) {
    for _ in 0..40 {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "private server exited before health"
        );
        if let Ok(response) = client.get(format!("{base}/health")).send().await {
            if response.status() == StatusCode::OK {
                let body = response.json::<Value>().await.unwrap();
                assert_eq!(body["role"], "relay");
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("private server did not reach healthy state");
}

async fn register(client: &Client, base: &str, token: &str, key: &SigningKey) {
    let ts = clock_ms();
    let fp = fingerprint(key);
    let sig = key.sign(register_message(PROJECT, &fp, ts).as_bytes());
    let response = client
        .post(format!("{base}/v1/relay/register"))
        .bearer_auth(token)
        .json(&json!({
            "project_id": PROJECT,
            "peer": fp,
            "pubkey_hex": hex::encode(key.verifying_key().to_bytes()),
            "ts_ms": ts,
            "sig_hex": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

fn headers(
    request: reqwest::RequestBuilder,
    key: &SigningKey,
    action: &str,
    watermark: Option<u64>,
) -> reqwest::RequestBuilder {
    let ts = clock_ms();
    let msg = action_message(action, PROJECT, &fingerprint(key), ts, watermark);
    request
        .header(
            "x-peerpact-pubkey",
            hex::encode(key.verifying_key().to_bytes()),
        )
        .header("x-peerpact-ts", ts.to_string())
        .header(
            "x-peerpact-sig",
            hex::encode(key.sign(msg.as_bytes()).to_bytes()),
        )
}

async fn drain(client: &Client, base: &str, token: &str, key: &SigningKey) -> Value {
    let fp = fingerprint(key);
    let req = client
        .get(format!("{base}/v1/relay/drain"))
        .query(&[("project_id", PROJECT), ("peer", fp.as_str())])
        .bearer_auth(token);
    let response = headers(req, key, "drain", None).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn private_server_process_retains_opaque_unacked_frame_through_restart() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private-state");
    // Bind a temporary loopback socket to choose an unused port, then release
    // it immediately before the bounded subprocess start.
    let available = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = available.local_addr().unwrap().port();
    drop(available);
    let base = format!("http://127.0.0.1:{port}");
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let token = format!("fixture-only-admission-{}", "x".repeat(32));
    let alice = SigningKey::from_bytes(&[41; 32]); // non-secret synthetic keys
    let bob = SigningKey::from_bytes(&[42; 32]);

    let mut process = start(port, &state, &token);
    healthy(&client, &base, &mut process).await;
    assert_eq!(
        client
            .post(format!("{base}/v1/relay/register"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/archive/export"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    register(&client, &base, &token, &alice).await;
    register(&client, &base, &token, &bob).await;
    let ciphertext = [0x01, 0x02, 0x55, 0xaa, 0xff];
    let sig = alice.sign(
        submit_message(
            PROJECT,
            &fingerprint(&alice),
            &fingerprint(&bob),
            1,
            &ciphertext_hash(&ciphertext),
        )
        .as_bytes(),
    );
    let submit = json!({
        "project_id": PROJECT,
        "from": fingerprint(&alice),
        "to": fingerprint(&bob),
        "watermark": 1,
        "ciphertext": hex::encode(ciphertext),
        "pubkey_hex": hex::encode(alice.verifying_key().to_bytes()),
        "ts_ms": clock_ms(),
        "sig_hex": hex::encode(sig.to_bytes())
    });
    let response = client
        .post(format!("{base}/v1/relay/submit"))
        .bearer_auth(&token)
        .json(&submit)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let delivery = response.json::<Value>().await.unwrap()["delivery_seq"]
        .as_u64()
        .unwrap();
    // Simulated recipient remains offline/unacknowledged; process is stopped
    // after durable submit returns and reopened on the exact same state.
    drop(process);
    let mut process = start(port, &state, &token);
    healthy(&client, &base, &mut process).await;
    let before = drain(&client, &base, &token, &bob).await;
    assert_eq!(before["count"], 1);
    assert_eq!(before["frames"][0]["ciphertext"], hex::encode(ciphertext));
    let again = client
        .post(format!("{base}/v1/relay/submit"))
        .bearer_auth(&token)
        .json(&submit)
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::CONFLICT);
    assert_eq!(drain(&client, &base, &token, &bob).await["count"], 1);
    let ack = client
        .post(format!("{base}/v1/relay/ack"))
        .bearer_auth(&token)
        .json(&json!({"project_id":PROJECT,"peer":fingerprint(&bob),"watermark":delivery}));
    assert_eq!(
        headers(ack, &bob, "ack", Some(delivery))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(drain(&client, &base, &token, &bob).await["count"], 0);
    drop(process);

    let mut process = start(port, &state, &token);
    healthy(&client, &base, &mut process).await;
    assert_eq!(drain(&client, &base, &token, &bob).await["count"], 0);
}

#[tokio::test]
async fn private_archive_retains_after_ack_and_restart_and_refuses_quota_atomically() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap().join("state");
    let parent = temp.path().join("exports");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = parent.join("archive.json");
    let grant = parent.join("grant.json");
    let avail = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = avail.local_addr().unwrap().port();
    drop(avail);
    let base = format!("http://127.0.0.1:{port}");
    let token = format!("fixture-only-admission-{}", "x".repeat(32));
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let alice = SigningKey::from_bytes(&[51; 32]);
    let bob = SigningKey::from_bytes(&[52; 32]);
    let flags = [
        "--archive-project",
        PROJECT,
        "--confirm-project-archive",
        "--archive-max-frames",
        "1",
        "--archive-max-bytes",
        "5",
    ];
    let mut process = start_extra(port, &state, &token, &flags);
    healthy(&client, &base, &mut process).await;
    register(&client, &base, &token, &alice).await;
    register(&client, &base, &token, &bob).await;
    let make_submit = |watermark, ciphertext: &[u8]| {
        let sig = alice.sign(
            submit_message(
                PROJECT,
                &fingerprint(&alice),
                &fingerprint(&bob),
                watermark,
                &ciphertext_hash(ciphertext),
            )
            .as_bytes(),
        );
        json!({"project_id":PROJECT,"from":fingerprint(&alice),"to":fingerprint(&bob),"watermark":watermark,"ciphertext":hex::encode(ciphertext),"pubkey_hex":hex::encode(alice.verifying_key().to_bytes()),"ts_ms":clock_ms(),"sig_hex":hex::encode(sig.to_bytes())})
    };
    let payload = [1, 2, 3, 4, 5];
    for w in 1..=2 {
        let response = client
            .post(format!("{base}/v1/relay/submit"))
            .bearer_auth(&token)
            .json(&make_submit(w, &payload))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.json::<Value>().await.unwrap()["delivery_seq"], w);
    }
    let refused = client
        .post(format!("{base}/v1/relay/submit"))
        .bearer_auth(&token)
        .json(&make_submit(3, &[9]))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(drain(&client, &base, &token, &bob).await["count"], 2);
    let now = clock_ms();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&grant)
        .unwrap();
    file.write_all(&serde_json::to_vec(&json!({"operation":"opaque_transport_archive_export","project_id":PROJECT,"state_dir":state,"output":output,"issued_ms":now,"expires_ms":now+60_000})).unwrap()).unwrap();
    drop(file);
    let export = |project: &str| {
        Command::new(env!("CARGO_BIN_EXE_peerpact-relay"))
            .args(["archive-export", "--state-dir"])
            .arg(&state)
            .args(["--project-id", project, "--grant-file"])
            .arg(&grant)
            .arg("--output")
            .arg(&output)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    assert!(!export(PROJECT), "running server lock");
    assert!(!output.exists());
    let ack = client
        .post(format!("{base}/v1/relay/ack"))
        .bearer_auth(&token)
        .json(&json!({"project_id":PROJECT,"peer":fingerprint(&bob),"watermark":2}));
    assert_eq!(
        headers(ack, &bob, "ack", Some(2))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    drop(process);
    let mut process = start_extra(port, &state, &token, &flags);
    healthy(&client, &base, &mut process).await;
    assert_eq!(drain(&client, &base, &token, &bob).await["count"], 0);
    let retry = client
        .post(format!("{base}/v1/relay/submit"))
        .bearer_auth(&token)
        .json(&make_submit(3, &payload))
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::OK);
    assert_eq!(
        retry.json::<Value>().await.unwrap()["delivery_seq"],
        3,
        "quota did not consume watermark or sequence"
    );
    drop(process);
    assert!(!export("unapproved-project"));
    assert!(export(PROJECT));
    assert_eq!(
        std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let exported = std::fs::read_to_string(&output).unwrap();
    assert!(!exported.contains(&token));
    let parsed: Value = serde_json::from_str(&exported).unwrap();
    assert_eq!(parsed["format"], "peerpact-opaque-transport-archive-v1");
    let records = parsed["journal"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["frame"]["watermark"], 1);
    assert_eq!(records[0]["frame"]["ciphertext"], hex::encode(payload));
    assert!(!export(PROJECT), "no overwrite");
}
