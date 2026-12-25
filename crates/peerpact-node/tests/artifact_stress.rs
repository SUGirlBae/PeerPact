//! Opt-in private-loopback synthetic artifact stress. Ignored by default.
//! No provider credentials, public relay, model, or existing workspace.
//! Run on an authorized Linux lab with an explicit scratch root and OS timeout.
//! Source-only fixture until independently built and verified.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use peerpact_crypto::{
    session::{InitiatorHandshake, ResponderHandshake, Session},
    Identity, PublicIdentity,
};
use peerpact_node::{mcp, Node, Ports, RelayHttpSink, SealedFrame};
use peerpact_relay::{Relay, RelayAuthConfig};
use peerpact_store::Store;
use serde_json::{json, Value};
use std::os::unix::fs::MetadataExt;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const PROJECT: &str = "artifact-stress-local-only";
const CHUNK: u64 = 65536;
const GIB: u64 = 1024 * 1024 * 1024;
const TIME_CAP: Duration = Duration::from_secs(3 * 60 * 60);

fn streaming_hash(path: &Path) -> (String, u64) {
    let mut file = File::open(path).unwrap();
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0u8; CHUNK as usize];
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        bytes += n as u64;
        hash.update(&buffer[..n]);
    }
    (hash.finalize().to_hex().to_string(), bytes)
}
fn allocated(path: &Path) -> u64 {
    let metadata = fs::symlink_metadata(path).unwrap();
    if metadata.is_dir() {
        fs::read_dir(path)
            .unwrap()
            .map(|e| allocated(&e.unwrap().path()))
            .sum()
    } else {
        metadata.blocks().saturating_mul(512)
    }
}
fn rss_peak_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap()
}
fn guard(root: &Path, peak_disk: &mut u64, peak_rss: &mut u64) {
    assert!(
        fs4::available_space(root).unwrap() >= GIB,
        "stop: scratch disk free space below 1GiB"
    );
    *peak_disk = (*peak_disk).max(allocated(root));
    *peak_rss = (*peak_rss).max(rss_peak_kib());
    assert!(
        *peak_rss < 1024 * 1024,
        "stop: test process peak RSS >=1GiB"
    );
}
async fn tool(node: &Node, args: Value) -> Value {
    let mut args = args;
    args["project_id"] = json!(PROJECT);
    let result = node.call("peerpact_artifact_transfer", &args).await;
    assert!(mcp::is_ok(&result), "artifact op failed: {result}");
    result["data"].clone()
}
async fn node(root: &Path, id: Identity, relay: &Relay, url: &str) -> Arc<Node> {
    let workspace = root.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let n = Arc::new(
        Node::with_identity(
            Store::open_with_additive_migrations(&root.join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            id,
            Some(workspace.clone()),
            root.join("blobs"),
        )
        .unwrap(),
    );
    relay.register_in(PROJECT, &n.device_fp).unwrap();
    n.set_sink(Arc::new(
        RelayHttpSink::new(url, PROJECT, n.device_fp.clone())
            .unwrap()
            .with_signing_key(n.signing_secret_bytes()),
    ));
    let bound = n
        .call(
            "peerpact_workspace_bind",
            &json!({"project_id":PROJECT,"abs_root":workspace}),
        )
        .await;
    assert!(mcp::is_ok(&bound), "{bound}");
    n
}
async fn install(n: &Node, peer: &PublicIdentity, session: Session) {
    n.install_persisted_session(peer, PROJECT, "collaborator", session)
        .await;
    let fp = peer.fingerprint.to_hex();
    sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,?,'synthetic','collaborator',?,?,'pinned')")
       .bind(PROJECT).bind(&fp).bind(&fp).bind(hex::decode(&peer.signing_key).unwrap()).bind(peerpact_store::now_ms())
       .execute(n.store.pool()).await.unwrap();
}
async fn deliver(relay: &Relay, node: &Node) -> usize {
    let incoming = relay.drain_in(PROJECT, &node.device_fp).unwrap();
    for f in &incoming {
        let frame: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        node.handle_inbound_frame(&frame)
            .await
            .unwrap_or_else(|e| panic!("sealed delivery failed: {e:?}"));
    }
    if let Some(last) = incoming.iter().map(|f| f.delivery_seq).max() {
        relay.ack_in(PROJECT, &node.device_fp, last).unwrap();
    }
    let _flushed = node.flush_outbox().await;
    incoming.len()
}
async fn run(root: &Path, size: u64) {
    assert!(size == 64 * 1024 * 1024 || size == 2 * GIB);
    let base_a = root.join("a");
    let base_b = root.join("b");
    fs::create_dir_all(&base_a).unwrap();
    fs::create_dir_all(&base_b).unwrap();
    assert!(
        fs4::available_space(root).unwrap() >= size.saturating_mul(3).saturating_add(GIB),
        "stop: require 3x file size plus 1GiB headroom"
    );
    let (ida, _) = peerpact_node::identity::load_or_create(&base_a.join("identity.key")).unwrap();
    let (idb, _) = peerpact_node::identity::load_or_create(&base_b.join("identity.key")).unwrap();
    let pa = ida.public();
    let pb = idb.public();
    let init = InitiatorHandshake::start(&ida, &idb.fingerprint());
    let resp = ResponderHandshake::answer(&idb, &ida.fingerprint(), init.public_key()).unwrap();
    let sa = init.finish(resp.public_key()).unwrap();
    let sb = resp.finish().unwrap();
    let relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server_relay = relay.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, peerpact_relay::relay_router(server_relay))
            .await
            .unwrap()
    });
    let a = node(&base_a, ida, &relay, &url).await;
    let mut b = node(&base_b, idb, &relay, &url).await;
    install(&a, &pb, sa).await;
    install(&b, &pa, sb).await;
    let source = base_a.join("workspace/synthetic.bin");
    // Sparse synthetic zeros, but every 64KiB is read and transmitted; no
    // whole-file Vec, no archive, no user data, no public connection.
    File::create(&source).unwrap().set_len(size).unwrap();
    let (expected, bytes) = streaming_hash(&source);
    assert_eq!(bytes, size);
    let start = Instant::now();
    let mut peak_disk = 0u64;
    let mut peak_rss = 0u64;
    let offer = tool(
        &a,
        json!({"action":"offer","peer_fp":b.device_fp,"rel_path":"synthetic.bin"}),
    )
    .await;
    assert_eq!(offer["hash"], expected);
    let id = offer["id"].as_str().unwrap().to_owned();
    assert_eq!(deliver(&relay, &b).await, 1);
    assert_eq!(
        tool(&b, json!({"action":"status","id":id})).await["state"],
        "offered"
    );
    tool(&b, json!({"action":"accept","id":id,"auto":true})).await;
    let total = size.div_ceil(CHUNK);
    let cutoff = total * 60 / 100;
    for i in 0..cutoff {
        assert_eq!(deliver(&relay, &a).await, 1);
        assert_eq!(deliver(&relay, &b).await, 1);
        if i % 256 == 0 {
            guard(root, &mut peak_disk, &mut peak_rss);
            tracing::info!(
                "checkpoint progress {}/{} elapsed {:.2?}",
                i + 1,
                total,
                start.elapsed()
            );
        }
    }
    let before = tool(&b, json!({"action":"status","id":id})).await;
    assert_eq!(before["received_chunks"], cutoff);
    // Drop exactly the next Data after sender/relay acknowledgement. Receiver
    // never opens it; this deliberately exercises authenticated gap recovery.
    assert_eq!(deliver(&relay, &a).await, 1);
    let drop = relay.drain_in(PROJECT, &b.device_fp).unwrap();
    assert_eq!(drop.len(), 1);
    relay
        .ack_in(PROJECT, &b.device_fp, drop[0].delivery_seq)
        .unwrap();
    let retained = base_a
        .join("artifact-transfer-v1")
        .join(format!("{id}.part"));
    assert!(retained.exists());
    let expected_fp = b.device_fp.clone();
    std::mem::drop(b);
    let (idb, _) = peerpact_node::identity::load_or_create(&base_b.join("identity.key")).unwrap();
    b = node(&base_b, idb, &relay, &url).await;
    assert_eq!(b.device_fp, expected_fp);
    assert_eq!(b.restore_persisted_sessions().await.unwrap(), 1);
    assert_eq!(
        tool(&b, json!({"action":"status","id":id})).await["received_chunks"],
        cutoff
    );
    tracing::info!("interrupted at {cutoff}/{total} chunks, receiver restarted");
    // Drive only the fixture transport/outbox tick. No manual pull/resume,
    // no AI model polling. After recovery the accepted transfer drives itself.
    loop {
        let _flushed = b.flush_outbox().await;
        let _to_a = deliver(&relay, &a).await;
        let _to_b = deliver(&relay, &b).await;
        let status = tool(&b, json!({"action":"status","id":id})).await;
        let sent = tool(&a, json!({"action":"status","id":id})).await;
        let count = status["received_chunks"].as_u64().unwrap();
        if status["state"] == "complete" && sent["state"] == "complete" {
            assert_eq!(count, total);
            break;
        }
        if count % 256 == 0 {
            guard(root, &mut peak_disk, &mut peak_rss);
        }
        tokio::time::sleep(Duration::from_millis(if _to_a + _to_b == 0 {
            200
        } else {
            1
        }))
        .await;
    }
    assert!(!retained.exists());
    assert!(source.is_file());
    tool(
        &b,
        json!({"action":"materialize","id":id,"rel_path":"synthetic.bin"}),
    )
    .await;
    let destination = base_b.join("workspace/synthetic.bin");
    assert_eq!(streaming_hash(&destination), (expected.clone(), size));
    let exact: i64 = sqlx::query_scalar("SELECT complete FROM artifact_blobs WHERE hash=?")
        .bind(&expected)
        .fetch_one(b.store.pool())
        .await
        .unwrap();
    assert_eq!(exact, 1);
    guard(root, &mut peak_disk, &mut peak_rss);
    tracing::info!("PASS private artifact size={size} bytes, BLAKE3={expected}, interrupted={cutoff}/{total}, elapsed={:.2?}, allocated_peak={peak_disk} bytes, RSS_peak={peak_rss} KiB",start.elapsed());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicitly authorized private Linux stress: may take up to 3 hours and require >7GiB free"]
async fn artifact_private_loopback_stress() {
    // Preserve progress reporting for the opt-in fixture without printing directly
    // to stderr or enabling unrelated dependency logs.
    tracing_subscriber::fmt()
        .with_env_filter("artifact_stress=info")
        .with_test_writer()
        .without_time()
        .with_target(false)
        .with_level(false)
        .with_ansi(false)
        .try_init()
        .expect("initialize artifact stress test reporting");
    assert_eq!(
        std::env::var("PEERPACT_ARTIFACT_STRESS").as_deref(),
        Ok("1"),
        "explicit opt-in required"
    );
    let root = PathBuf::from(
        std::env::var("PEERPACT_ARTIFACT_STRESS_DIR").expect("explicit scratch directory required"),
    );
    let root = root.canonicalize().unwrap();
    assert!(root.is_dir());
    let mib = std::env::var("PEERPACT_ARTIFACT_STRESS_MIB")
        .unwrap_or_else(|_| "2048".into())
        .parse::<u64>()
        .unwrap();
    assert!(
        mib == 64 || mib == 2048,
        "only 64MiB preflight or 2GiB gate"
    );
    let fixture = tempfile::Builder::new()
        .prefix("pp-private-artifact-stress-")
        .tempdir_in(root)
        .unwrap();
    tokio::time::timeout(TIME_CAP, run(fixture.path(), mib * 1024 * 1024))
        .await
        .expect("stop: 3h stress timeout");
}
