//! Integration tests for R4 HTTP Quick Connect (`/v1/auth/*`), one-sided NAT
//! embedded ingress relay delivery, and R5 Version Check / Changelog endpoints.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::{mcp, Node, Ports};
use peerpact_relay::{Relay, RelayAuthConfig};
use peerpact_store::Store;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tower::ServiceExt;

static ENV_LOCK: Mutex<()> = Mutex::const_new(());

struct EnvReset(Vec<(String, Option<String>)>);

impl EnvReset {
    fn set(pairs: &[(&str, Option<&str>)]) -> Self {
        let mut prev = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            prev.push(((*k).to_owned(), std::env::var(k).ok()));
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        Self(prev)
    }
}

impl Drop for EnvReset {
    fn drop(&mut self) {
        for (k, prev) in self.0.drain(..) {
            match prev {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
    }
}

async fn make_node(alias: &str, peer_port: u16) -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let ports = Ports {
        mcp: 0,
        peer: peer_port,
        metrics: 0,
    };
    let node = Arc::new(
        Node::with_identity(store, ports, identity, None, dir.path().join("blobs")).expect("node"),
    );
    node.store.set_local("alias", alias).await.expect("alias");
    (node, dir)
}

async fn http_req(
    app: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:8787");
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let payload = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(b.to_owned())
    } else {
        Body::empty()
    };
    let resp = app.oneshot(builder.body(payload).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "{method} {uri} returned HTTP {status} with non-JSON body {:?}: {err}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, json)
}

async fn database_counts(node: &Node) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT 'projects', COUNT(*) FROM projects
         UNION ALL SELECT 'peers', COUNT(*) FROM peers
         UNION ALL SELECT 'workspace_bindings', COUNT(*) FROM workspace_bindings
         UNION ALL SELECT 'channels', COUNT(*) FROM channels
         UNION ALL SELECT 'messages', COUNT(*) FROM messages
         UNION ALL SELECT 'tasks', COUNT(*) FROM tasks
         UNION ALL SELECT 'boost_sessions', COUNT(*) FROM boost_sessions
         UNION ALL SELECT 'file_leases', COUNT(*) FROM file_leases
         UNION ALL SELECT 'artifact_blobs', COUNT(*) FROM artifact_blobs
         UNION ALL SELECT 'outbox', COUNT(*) FROM outbox
         UNION ALL SELECT 'telemetry_events', COUNT(*) FROM telemetry_events
         UNION ALL SELECT 'audit_log', COUNT(*) FROM audit_log
         UNION ALL SELECT 'local_device', COUNT(*) FROM local_device",
    )
    .fetch_all(node.store.pool())
    .await
    .expect("database counts")
}

#[cfg(unix)]
#[tokio::test]
async fn auth_export_auto_injects_active_tunnel_and_import_validates_strictly() {
    let _guard = ENV_LOCK.lock().await;
    let (node, dir) = make_node("TunnelExporter", 0).await;

    let ingress_relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ingress");
    let ingress_port = listener.local_addr().unwrap().port();
    let ingress_task = tokio::spawn(async move {
        axum::serve(listener, peerpact_relay::relay_router(ingress_relay)).await
    });
    node.set_tunnel_ingress_port(ingress_port)
        .expect("set ingress port");

    let mock_cf = dir.path().join("mock-cf.sh");
    std::fs::write(
        &mock_cf,
        "#!/bin/sh\necho 'INF | https://auth-inject-99.trycloudflare.com |' >&2\nexec sleep 30\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_cf, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let _env = EnvReset::set(&[
        ("PEERPACT_CLOUDFLARED_BIN", Some(mock_cf.to_str().unwrap())),
        ("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE", Some("1")),
        ("PEERPACT_TUNNEL_START_TIMEOUT_MS", Some("3000")),
        ("PEERPACT_RELAY_URL", None),
    ]);

    let tok = "ctrl-tok-auth";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // Before tunnel is enabled: relay_url is None and tunnel_injected is false.
    let (st, exp_before) = http_req(
        app.clone(),
        "POST",
        "/v1/auth/export",
        Some(tok),
        Some(r#"{"format":"md","project_id":"proj-auth-http"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exp_before["data"]["tunnel_injected"], false);
    assert!(exp_before["data"]["relay_url"].is_null());

    // Enable quick tunnel -> export auto-injects effective_url!
    let (st, _) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/enable",
        Some(tok),
        Some(r#"{"mode":"quick"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, exp_after) = http_req(
        app.clone(),
        "POST",
        "/v1/auth/export",
        Some(tok),
        Some(r#"{"format":"md","project_id":"proj-auth-http","relay_url":""}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "export after tunnel: {exp_after}");
    assert_eq!(exp_after["data"]["tunnel_injected"], true);
    assert_eq!(
        exp_after["data"]["relay_url"],
        "https://auth-inject-99.trycloudflare.com"
    );
    assert!(exp_after["data"]["card_text"]
        .as_str()
        .unwrap()
        .contains("https://auth-inject-99.trycloudflare.com"));

    let _ = http_req(app, "POST", "/v1/tunnel/disable", Some(tok), Some("{}")).await;
    ingress_task.abort();
}

#[tokio::test]
async fn auth_import_rejects_blank_invalid_role_and_tampering_on_every_platform() {
    let (exporter, _exporter_dir) = make_node("PortableExporter", 0).await;
    let (importer, _importer_dir) = make_node("PortableImporter", 0).await;
    let tok = "ctrl-tok-portable-import";
    let exporter_app = control_router(ApiState::with_control_token(
        Arc::clone(&exporter),
        Some(tok.to_owned()),
    ));
    let importer_app = control_router(ApiState::with_control_token(
        Arc::clone(&importer),
        Some(tok.to_owned()),
    ));

    let (st, exported) = http_req(
        exporter_app,
        "POST",
        "/v1/auth/export",
        Some(tok),
        Some(r#"{"format":"json","project_id":"proj-portable-import"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "export failed: {exported}");
    let card_text = exported["data"]["card_text"].as_str().expect("card text");

    let (st, blank) = http_req(
        importer_app.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(r#"{"content":"   "}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(blank["error"]["code"], "consent_required");
    assert_eq!(blank["error"]["message"], "content must not be empty");

    let (st, invalid_role) = http_req(
        importer_app.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(&json!({"content": card_text, "role": "admin"}).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(invalid_role["error"]["code"], "path_conflict");
    assert_eq!(
        invalid_role["error"]["message"],
        "unknown role 'admin'; expected owner, collaborator, or observer"
    );

    let tampered = card_text.replace("PortableExporter", "TamperedExporter");
    assert_ne!(
        tampered, card_text,
        "test must mutate the signed display name"
    );
    let (st, bad_signature) = http_req(
        importer_app.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(&json!({"content": tampered}).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_signature["error"]["code"], "hash_mismatch");
    assert!(bad_signature["error"]["message"]
        .as_str()
        .expect("signature error message")
        .starts_with("auth card signature verification failed:"));

    let (st, valid) = http_req(
        importer_app,
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(&json!({"content": card_text, "accept_pair": false}).to_string()),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "valid signed card was rejected: {valid}"
    );
    assert_eq!(valid["data"]["imported"], true);
    assert_eq!(valid["data"]["peer_fp"], exporter.device_fp);
}

#[tokio::test]
async fn one_sided_nat_embedded_ingress_delivers_bidirectionally() {
    let _guard = ENV_LOCK.lock().await;
    let _env = EnvReset::set(&[
        ("PEERPACT_RELAY_URL", None),
        ("PEERPACT_RELAY_TOKEN", None),
        ("PEERPACT_TUNNEL_INGRESS_TOKEN", None),
    ]);

    // Host A has embedded loopback Peer-Ingress Relay (require_peer_auth: true, no bearer).
    // Joiner B has NO PEERPACT_RELAY_URL and NO direct TCP listener (ports.peer occupied -> OfflineOutbox).
    let (host_a, _dir_a) = make_node("HostA", 0).await;
    let occupied = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let taken_port = occupied.local_addr().unwrap().port();
    let (joiner_b, _dir_b) = make_node("JoinerB", taken_port).await;

    let ingress_relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let ingress_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ingress");
    let ingress_port = ingress_listener.local_addr().unwrap().port();
    let ingress_task = tokio::spawn(async move {
        axum::serve(
            ingress_listener,
            peerpact_relay::relay_router(ingress_relay),
        )
        .await
    });
    host_a
        .set_tunnel_ingress_port(ingress_port)
        .expect("set ingress port");

    let handles_a = peerpact_node::peer::server::spawn(Arc::clone(&host_a)).await;
    let handles_b = peerpact_node::peer::server::spawn(Arc::clone(&joiner_b)).await;

    let tok = "ctrl-tok-nat";
    let app_a = control_router(ApiState::with_control_token(
        Arc::clone(&host_a),
        Some(tok.to_owned()),
    ));
    let app_b = control_router(ApiState::with_control_token(
        Arc::clone(&joiner_b),
        Some(tok.to_owned()),
    ));

    let project_id = "proj-one-sided-nat";
    let ingress_url = format!("http://127.0.0.1:{ingress_port}");

    // Export cards from A (carrying A's ingress relay URL) and B (NO relay URL, NO endpoint -> NAT!).
    let (st, exp_a) = http_req(
        app_a,
        "POST",
        "/v1/auth/export",
        Some(tok),
        Some(
            &json!({
                "format": "json",
                "project_id": project_id,
                "relay_url": ingress_url,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, exp_b) = http_req(
        app_b.clone(),
        "POST",
        "/v1/auth/export",
        Some(tok),
        Some(
            &json!({
                "format": "json",
                "project_id": project_id,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(exp_b["data"]["relay_url"].is_null());
    assert!(exp_b["data"]["endpoint"].is_null());

    // Host A imports NAT-ed Joiner B (B has no relay_url/endpoint; A knows nothing about where B lives).
    let (st, imp_a) = http_req(
        control_router(ApiState::with_control_token(
            Arc::clone(&host_a),
            Some(tok.to_owned()),
        )),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(
            &json!({
                "content": exp_b["data"]["card_text"],
                "role": "collaborator",
                "accept_pair": false,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "A import B failed: {imp_a}");
    assert_eq!(imp_a["data"]["imported"], true);

    // Joiner B imports Host A with accept_pair: true and A's ingress URL.
    let (st, imp_b) = http_req(
        app_b,
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(
            &json!({
                "content": exp_a["data"]["card_text"],
                "role": "collaborator",
                "accept_pair": true,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "B import A failed: {imp_b}");
    assert_eq!(imp_b["data"]["pair_queued"], true);

    // Poll the actual peer views with a deadline instead of assuming a fixed wall
    // delay is enough for registration and ingress setup.
    let peer_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let peers_a = host_a
            .call("peerpact_peer_list", &json!({"project_id": project_id}))
            .await;
        let peers_b = joiner_b
            .call("peerpact_peer_list", &json!({"project_id": project_id}))
            .await;
        let a_has_b = peers_a["data"]["peers"]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["fingerprint"] == joiner_b.device_fp));
        let b_has_a = peers_b["data"]["peers"]
            .as_array()
            .is_some_and(|peers| peers.iter().any(|p| p["fingerprint"] == host_a.device_fp));
        if a_has_b && b_has_a {
            break;
        }
        assert!(
            Instant::now() < peer_deadline,
            "timed out waiting for mutual ingress peer visibility: A={peers_a} B={peers_b}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // B -> A board post over A's embedded ingress.
    let b_post = joiner_b
        .call(
            "peerpact_board_post",
            &json!({ "project_id": project_id, "channel": "general", "text": "NAT_B_TO_A" }),
        )
        .await;
    assert!(mcp::is_ok(&b_post), "B post failed: {b_post}");

    let ev_a = host_a
        .events
        .wait_for(0, std::time::Duration::from_secs(5))
        .await
        .expect("Host A should receive B's message via embedded ingress");
    assert_eq!(ev_a.body, "NAT_B_TO_A");

    // A -> B board post: A has peer_relay.<B_fp> == None, so CompositeSink falls back to local_tunnel_ingress_url!
    let a_post = host_a
        .call(
            "peerpact_board_post",
            &json!({ "project_id": project_id, "channel": "general", "text": "HOST_A_TO_NAT_B" }),
        )
        .await;
    assert!(mcp::is_ok(&a_post), "A post failed: {a_post}");

    let ev_b = joiner_b
        .events
        .wait_for(0, std::time::Duration::from_secs(5))
        .await
        .expect("Joiner B should receive A's message over one-sided embedded ingress");
    assert_eq!(ev_b.body, "HOST_A_TO_NAT_B");

    for h in handles_a.tasks {
        h.abort();
    }
    for h in handles_b.tasks {
        h.abort();
    }
    ingress_task.abort();
    drop(occupied);
}

#[tokio::test]
async fn version_check_supports_custom_manifest_github_cache_and_offline() {
    let _guard = ENV_LOCK.lock().await;
    let (node, dir) = make_node("VersionNode", 0).await;

    let changelog_path = dir.path().join("CHANGELOG.md");
    std::fs::write(
        &changelog_path,
        "# Changelog\n\n## [0.1.0] - 2026-12-12\n### Added\n- Initial release\n",
    )
    .unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(AtomicUsize::new(0)); // 0 = custom manifest, 1 = github release
    let hits_c = Arc::clone(&hits);
    let mode_c = Arc::clone(&mode);

    let mock_router = Router::new().route(
        "/manifest.json",
        get(move || {
            let hits = Arc::clone(&hits_c);
            let mode = Arc::clone(&mode_c);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                if mode.load(Ordering::SeqCst) == 0 {
                    Json(json!({
                        "latest_version": "0.2.0",
                        "release_url": "https://example.test/releases/0.2.0",
                        "changelog_md": "## [0.2.0] - 2026-12-13\n### Added\n- Tunnel publishing\n",
                        "published_at": "2026-12-13T00:00:00Z"
                    }))
                } else {
                    Json(json!({
                        "tag_name": "v0.3.0",
                        "html_url": "https://github.com/SUGirlBae/PeerPact/releases/tag/v0.3.0",
                        "body": "## [0.3.0] - 2026-12-14\n- Swarm Graph v2\n",
                        "published_at": "2026-12-14T00:00:00Z"
                    }))
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move { axum::serve(listener, mock_router).await });
    let manifest_url = format!("http://{addr}/manifest.json");

    let _env = EnvReset::set(&[
        (
            "PEERPACT_CHANGELOG_PATH",
            Some(changelog_path.to_str().unwrap()),
        ),
        ("PEERPACT_UPDATE_MANIFEST_URL", Some(&manifest_url)),
        ("PEERPACT_UPDATE_OFFLINE", Some("0")),
    ]);

    let tok = "ctrl-tok-ver";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // 1. First GET /v1/version fetches custom manifest.
    let (st, v1) = http_req(app.clone(), "GET", "/v1/version", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v1["data"]["current_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v1["data"]["latest_version"], "0.2.0");
    assert_eq!(v1["data"]["has_update"], true);
    assert_eq!(v1["data"]["offline"], false);
    assert_eq!(v1["data"]["source"], "manifest");
    assert_eq!(v1["data"]["local_changelog"][0]["version"], "0.1.0");
    assert_eq!(v1["data"]["changelog"][0]["version"], "0.2.0");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Second GET /v1/version uses 300s cache (no extra HTTP hit).
    let (st, v2) = http_req(app.clone(), "GET", "/v1/version", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v2["data"]["source"], "cache");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. POST /v1/version/check forces refresh and parses GitHub Release JSON.
    mode.store(1, Ordering::SeqCst);
    let (st, v3) = http_req(
        app.clone(),
        "POST",
        "/v1/version/check",
        Some(tok),
        Some("{}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v3["data"]["latest_version"], "0.3.0");
    assert_eq!(v3["data"]["has_update"], true);
    assert_eq!(v3["data"]["source"], "github");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 4. Offline mode returns fail-soft offline: true + local_changelog.
    std::env::set_var("PEERPACT_UPDATE_OFFLINE", "1");
    let (st, v4) = http_req(app.clone(), "GET", "/v1/version", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v4["data"]["offline"], true);
    assert_eq!(v4["data"]["has_update"], false);
    assert_eq!(v4["data"]["source"], "offline");
    assert_eq!(v4["data"]["local_changelog"][0]["version"], "0.1.0");

    // 5. Unreachable manifest URL degrades fail-soft without failing HTTP call.
    std::env::set_var("PEERPACT_UPDATE_OFFLINE", "0");
    srv_task.abort();
    let (st, v5) = http_req(app, "POST", "/v1/version/check", Some(tok), Some("{}")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v5["data"]["offline"], true);
    assert_eq!(v5["data"]["has_update"], false);
    assert!(v5["data"]["error"].as_str().is_some());
    assert_eq!(v5["data"]["local_changelog"][0]["version"], "0.1.0");
}

#[tokio::test]
async fn auth_http_rejects_unsafe_relay_urls_on_export_and_import() {
    let _guard = ENV_LOCK.lock().await;
    let _env = EnvReset::set(&[("PEERPACT_RELAY_URL", None)]);

    let (exporter, _exporter_dir) = make_node("auth-relay-hygiene", 0).await;
    let (importer, _importer_dir) = make_node("auth-relay-importer", 0).await;
    let tok = "ctrl-tok-hygiene";
    let exporter_app = control_router(ApiState::with_control_token(
        Arc::clone(&exporter),
        Some(tok.to_owned()),
    ));
    let importer_app = control_router(ApiState::with_control_token(
        Arc::clone(&importer),
        Some(tok.to_owned()),
    ));

    // Start with a genuinely signed, importable card. Each negative below changes
    // only relay_url, so a dummy key or signature rejection cannot mask validation.
    let (st, exported) = http_req(
        exporter_app.clone(),
        "POST",
        "/v1/auth/export",
        Some(tok),
        Some(r#"{"format":"json","project_id":"proj-hygiene","relay_url":"https://relay.example.com"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid export failed: {exported}");
    let original_card: Value = serde_json::from_str(
        exported["data"]["card_text"]
            .as_str()
            .expect("signed JSON card"),
    )
    .expect("parse signed card");
    let (st, baseline) = http_req(
        importer_app.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(&json!({"content": original_card.to_string(), "accept_pair": false}).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid signed baseline: {baseline}");
    assert_eq!(baseline["data"]["imported"], true);

    for (bad_relay, expected_message) in [
        (
            "ftp://relay.example.com",
            "relay_url must use http:// or https:// with a valid host",
        ),
        (
            "https://user:pass@relay.example.com",
            "relay_url must not contain userinfo",
        ),
        (
            "https://@relay.example.com",
            "relay_url must not contain userinfo",
        ),
        (
            "https://relay.example.com?foo=bar",
            "relay_url must not contain a query string",
        ),
        (
            "https://relay.example.com?",
            "relay_url must not contain a query string",
        ),
        (
            "https://relay.example.com#frag",
            "relay_url must not contain a fragment",
        ),
        (
            "https://relay.example.com#",
            "relay_url must not contain a fragment",
        ),
    ] {
        let export_body = json!({
            "format": "json",
            "project_id": "proj-hygiene",
            "relay_url": bad_relay
        })
        .to_string();
        let (st, resp) = http_req(
            exporter_app.clone(),
            "POST",
            "/v1/auth/export",
            Some(tok),
            Some(&export_body),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "export accepted {bad_relay}");
        assert_eq!(resp["error"]["code"], "hash_mismatch");
        assert_eq!(
            resp["error"]["message"],
            format!("malformed auth card: {expected_message}")
        );

        let mut mutated = original_card.clone();
        mutated["relay_url"] = json!(bad_relay);
        assert_eq!(mutated["signature"], original_card["signature"]);
        let import_body = json!({
            "format": "json",
            "content": mutated.to_string(),
            "accept_pair": false
        })
        .to_string();
        let (st_imp, resp_imp) = http_req(
            importer_app.clone(),
            "POST",
            "/v1/auth/import",
            Some(tok),
            Some(&import_body),
        )
        .await;
        assert_eq!(
            st_imp,
            StatusCode::BAD_REQUEST,
            "import accepted {bad_relay}"
        );
        assert_eq!(resp_imp["error"]["code"], "hash_mismatch");
        assert_eq!(
            resp_imp["error"]["message"],
            format!("malformed auth card: {expected_message}"),
            "relay validation was masked for {bad_relay}"
        );
    }

    let peers = importer
        .call("peerpact_peer_list", &json!({"project_id": "proj-hygiene"}))
        .await;
    assert!(mcp::is_ok(&peers), "peer list failed: {peers}");
    assert_eq!(
        peers["data"]["peers"].as_array().expect("peers").len(),
        1,
        "failed imports must not add or replace peers"
    );
}

#[tokio::test]
async fn version_check_404_fallback_to_releases_and_github_main_and_error_cache() {
    let _guard = ENV_LOCK.lock().await;
    let (node, dir) = make_node("FallbackVersionNode", 0).await;

    let changelog_path = dir.path().join("CHANGELOG.md");
    std::fs::write(
        &changelog_path,
        "# Changelog\n\n## [0.1.0] - 2026-12-12\n### Added\n- Local baseline\n",
    )
    .unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let mode = Arc::new(AtomicUsize::new(0)); // 0=404->releases, 1=404->empty->main, 2=429 error
    let hits_r = Arc::clone(&hits);
    let mode_r = Arc::clone(&mode);

    let mock_router = Router::new()
        .route(
            "/releases/latest",
            get({
                let hits = Arc::clone(&hits);
                let mode = Arc::clone(&mode);
                move || async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if mode.load(Ordering::SeqCst) == 2 {
                        (StatusCode::TOO_MANY_REQUESTS, Json(json!({"message": "rate limit"})))
                    } else {
                        (StatusCode::NOT_FOUND, Json(json!({"message": "Not Found"})))
                    }
                }
            }),
        )
        .route(
            "/releases",
            get(move || async move {
                hits_r.fetch_add(1, Ordering::SeqCst);
                let m = mode_r.load(Ordering::SeqCst);
                if m == 0 {
                    (
                        StatusCode::OK,
                        Json(json!([
                            {
                                "tag_name": "v0.9.0-draft",
                                "draft": true,
                                "prerelease": false,
                                "html_url": "https://example.test/draft"
                            },
                            {
                                "tag_name": "v0.8.0-rc.1",
                                "draft": false,
                                "prerelease": true,
                                "html_url": "https://example.test/pre"
                            },
                            {
                                "tag_name": "v0.2.0",
                                "draft": false,
                                "prerelease": false,
                                "html_url": "https://github.com/SUGirlBae/PeerPact/releases/tag/v0.2.0",
                                "body": "## [0.2.0] - 2026-12-14\n### Added\n- Published release\n",
                                "published_at": "2026-12-14T00:00:00Z"
                            }
                        ])),
                    )
                } else {
                    (StatusCode::OK, Json(json!([])))
                }
            }),
        )
        .route(
            "/raw/Cargo.toml",
            get(|| async { "[workspace.package]\nversion = \"0.1.0\"\n" }),
        )
        .route(
            "/raw/CHANGELOG.md",
            get(|| async {
                "# Changelog\n\n## [Unreleased]\n\n### Added\n- Node handshake probe\n"
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move { axum::serve(listener, mock_router).await });

    node.version_checker()
        .set_endpoints(Some(peerpact_node::UpdateEndpoints::new(
            format!("http://{addr}/releases/latest"),
            format!("http://{addr}/releases?per_page=10"),
            format!("http://{addr}/raw/Cargo.toml"),
            format!("http://{addr}/raw/CHANGELOG.md"),
        )));

    let _env = EnvReset::set(&[
        (
            "PEERPACT_CHANGELOG_PATH",
            Some(changelog_path.to_str().unwrap()),
        ),
        ("PEERPACT_UPDATE_MANIFEST_URL", None),
        ("PEERPACT_UPDATE_OFFLINE", Some("0")),
    ]);

    let tok = "ctrl-tok-fallback";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // 1. 404 on /releases/latest probes /releases?per_page=10, skips draft & prerelease -> v0.2.0
    let (st, r1) = http_req(app.clone(), "GET", "/v1/version", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r1["data"]["source"], "github");
    assert_eq!(r1["data"]["latest_version"], "0.2.0");
    assert_eq!(r1["data"]["has_update"], true);
    assert_eq!(r1["data"]["offline"], false);
    assert!(r1["data"]["update_coordinator"].is_object());
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 2. Empty releases list falls back to raw Cargo.toml + CHANGELOG.md -> source: "github-main"
    mode.store(1, Ordering::SeqCst);
    let (st, r2) = http_req(
        app.clone(),
        "POST",
        "/v1/version/check",
        Some(tok),
        Some("{}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r2["data"]["source"], "github-main");
    assert_eq!(r2["data"]["latest_version"], "0.1.0");
    assert_eq!(r2["data"]["has_update"], false);
    assert_eq!(r2["data"]["offline"], false);
    assert_eq!(
        r2["data"]["release_url"],
        "https://github.com/SUGirlBae/PeerPact/releases"
    );
    assert_eq!(r2["data"]["changelog"][0]["version"], "Unreleased");

    // 3. Transient HTTP 429 error is cached on GET /v1/version, bypassed on POST /v1/version/check.
    mode.store(2, Ordering::SeqCst);
    let hits_before_429 = hits.load(Ordering::SeqCst);
    let (st, r3) = http_req(
        app.clone(),
        "POST",
        "/v1/version/check",
        Some(tok),
        Some("{}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r3["data"]["offline"], true);
    assert_eq!(r3["data"]["source"], "offline");
    assert!(r3["data"]["error"].as_str().unwrap().contains("429"));
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_429 + 1);

    let (st, r4) = http_req(app.clone(), "GET", "/v1/version", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r4["data"]["offline"], true);
    assert!(r4["data"]["error"].as_str().unwrap().contains("429"));
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_429 + 1);

    let (st, _) = http_req(app, "POST", "/v1/version/check", Some(tok), Some("{}")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_429 + 2);

    srv_task.abort();
}

#[tokio::test]
async fn version_apply_and_update_coordinator_activity_lifecycle() {
    let _guard = ENV_LOCK.lock().await;
    let _env = EnvReset::set(&[("PEERPACT_UPDATE_OFFLINE", Some("1"))]);

    let (node, dir) = make_node("ApplyVersionNode", 0).await;
    let tok = "ctrl-tok-apply";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // Reject path overrides with 403.
    for key in ["source_dir", "sourceDir", "target_dir", "targetDir"] {
        let (st, body) = http_req(
            app.clone(),
            "POST",
            "/v1/version/apply",
            Some(tok),
            Some(&json!({ key: "/tmp/evil" }).to_string()),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "forbidden");
    }

    // Never fake 200 without a verified staged binary (even if queue_update was called).
    node.version_coordinator().queue_update("0.2.0");
    let (st, body) = http_req(
        app.clone(),
        "POST",
        "/v1/version/apply",
        Some(tok),
        Some("{}"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"], "no_ready_update");

    // Populate active task, unexpired lease, and unacked outbox in SQLite.
    let now_ms = peerpact_store::now_ms();
    node.store
        .upsert_project("proj-up", "proj-up", None)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, contract_json, state, author_fp, created_at, updated_at)
         VALUES ('t1', 'proj-up', 'Busy', '{}', 'active', 'aabbccdd', ?, ?)",
    )
    .bind(now_ms)
    .bind(now_ms)
    .execute(node.store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO file_leases (project_id, rel_path, holder_fp, acquired_at, expires_at)
         VALUES ('proj-up', 'src/a.rs', 'aabbccdd', ?, ?)",
    )
    .bind(now_ms)
    .bind(now_ms + 60_000)
    .execute(node.store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO outbox (msg_id, project_id, peer_fp, frame_blob, attempts, next_attempt_at, acked_at, created_at)
         VALUES ('m1', 'proj-up', '11223344', X'01', 0, ?, NULL, ?)",
    )
    .bind(now_ms)
    .bind(now_ms)
    .execute(node.store.pool())
    .await
    .unwrap();

    let (st, ver) = http_req(app.clone(), "GET", "/v1/version", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver["data"]["update_coordinator"]["active_tasks"], 1);
    assert_eq!(ver["data"]["update_coordinator"]["active_leases"], 1);
    assert_eq!(ver["data"]["update_coordinator"]["outbox_pending"], 1);
    assert_eq!(
        ver["data"]["update_coordinator"]["pending_update"]["state"],
        "queuedUntilIdle"
    );

    // Stage through the production disk-discovery contract while workload is busy.
    // The explicit current path is a test-safe override; the HTTP request itself
    // carries no source/target path and must discover the same manifest again.
    let current_bin = dir.path().join("peerpact-node.exe");
    let staged_dir = dir.path().join("staged-update");
    let staged_bin = staged_dir.join("peerpact-node.exe");
    std::fs::create_dir_all(&staged_dir).unwrap();
    std::fs::write(&current_bin, b"v0.1.0").unwrap();
    std::fs::write(&staged_bin, b"v0.2.0").unwrap();
    let staged_sha256 = hex::encode(Sha256::digest(b"v0.2.0"));
    std::fs::write(
        staged_dir.join("manifest.json"),
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "version": "0.2.0",
            "binary": "peerpact-node.exe",
            "sha256": staged_sha256,
        }))
        .unwrap(),
    )
    .unwrap();
    let staged = node
        .version_coordinator()
        .stage_update_from_disk(dir.path(), Some(current_bin.clone()))
        .expect("discover disk manifest")
        .expect("manifest must produce a pending update");
    assert_eq!(
        staged.pending_update.as_ref().map(|p| p.version.as_str()),
        Some("0.2.0")
    );

    let (st, body) = http_req(
        app.clone(),
        "POST",
        "/v1/version/apply",
        Some(tok),
        Some("{}"),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(body["data"]["queued"], true);
    assert_eq!(body["data"]["state"], "queuedUntilIdle");

    // Drain workload counters in SQLite -> 200 applied and swaps executable.
    sqlx::query("UPDATE tasks SET state = 'verified' WHERE task_id = 't1'")
        .execute(node.store.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM file_leases")
        .execute(node.store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE outbox SET acked_at = ?")
        .bind(now_ms)
        .execute(node.store.pool())
        .await
        .unwrap();

    let (st, body) = http_req(
        app,
        "POST",
        "/v1/version/apply",
        Some(tok),
        Some(r#"{"version":"0.2.0"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["data"]["applied"], true);
    assert_eq!(body["data"]["version"], "0.2.0");
    assert_eq!(std::fs::read(&current_bin).unwrap(), b"v0.2.0");
    assert_eq!(
        std::fs::read(dir.path().join("peerpact-node.exe.old")).unwrap(),
        b"v0.1.0"
    );
}

#[tokio::test]
async fn version_apply_fails_closed_when_activity_store_is_closed() {
    let (node, _dir) = make_node("ClosedPoolVersionNode", 0).await;
    let tok = "ctrl-tok-closed-pool";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    node.store.pool().close().await;
    let (st, body) = http_req(app, "POST", "/v1/version/apply", Some(tok), Some("{}")).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "activity_check_failed");
    assert!(!node.version_coordinator().snapshot().applying);
    assert!(node
        .version_coordinator()
        .snapshot()
        .pending_update
        .is_none());
}

#[tokio::test]
async fn ops_mesh_harness_and_sessions_http_routes() {
    let (node, dir) = make_node("RoutesNode", 0).await;
    // The production node applies additive schema migrations before serving
    // routes; worktree events need the migrated local_domain_events table.
    node.store.apply_additive_migrations().await.unwrap();
    let tok = "ctrl-tok-routes";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // Every protected control route rejects both missing and wrong credentials.
    // Use a valid signed import card and valid mutating payloads where practical,
    // then prove the unauthorized calls did not change any persistent table.
    let other_identity = Identity::generate();
    let other_card = peerpact_node::manual_auth::ManualPeerAuthCard::create_signed(
        &other_identity,
        "proj-unauthorized",
        "UnauthorizedPeer",
        None,
        "test/arch",
        None,
        None,
        "22".repeat(16),
        None,
        None,
    )
    .expect("signed unauthorized-test card")
    .render(peerpact_node::manual_auth::AuthFormat::Json)
    .expect("render unauthorized-test card");
    let import_body = json!({"content": other_card, "accept_pair": false}).to_string();
    let sync_body = r#"{"project_id":"proj-unauthorized","sessions":[{"id":"s1","title":"Plan"}]}"#;
    let counts_before = database_counts(&node).await;
    let update_before = node.version_coordinator().snapshot();
    for (method, uri, body) in [
        (
            "POST",
            "/mcp",
            Some(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
        ),
        ("POST", "/v1/events/arm", Some("{}")),
        ("GET", "/v1/events/pending", None),
        ("GET", "/v1/events/next?timeout=0", None),
        ("POST", "/v1/events/ack", Some(r#"{"seq":0}"#)),
        ("GET", "/v1/tools", None),
        ("POST", "/v1/tools/peerpact_status", Some("{}")),
        ("GET", "/v1/deck", None),
        ("GET", "/v1/sync-settings", None),
        (
            "POST",
            "/v1/sync-settings",
            Some(r#"{"auto_handoff_on_stop":true}"#),
        ),
        ("GET", "/v1/graph", None),
        ("POST", "/v1/members/tags", Some("{}")),
        ("GET", "/v1/node/profile", None),
        ("POST", "/v1/node/profile", Some("{}")),
        ("GET", "/v1/probe/status", None),
        (
            "POST",
            "/v1/probe",
            Some(r#"{"project_id":"default","to":"deadbeef","timeout_ms":1}"#),
        ),
        ("GET", "/v1/tunnel/status", None),
        ("POST", "/v1/tunnel/enable", Some(r#"{"mode":"quick"}"#)),
        ("POST", "/v1/tunnel/disable", Some("{}")),
        ("GET", "/v1/tunnel/tailscale-check", None),
        ("POST", "/v1/tunnel/tailscale-enable", Some("{}")),
        (
            "POST",
            "/v1/auth/export",
            Some(r#"{"format":"json","project_id":"proj-unauthorized"}"#),
        ),
        ("POST", "/v1/auth/import", Some(import_body.as_str())),
        ("GET", "/v1/version", None),
        ("POST", "/v1/version/check", Some("{}")),
        ("POST", "/v1/version/apply", Some("{}")),
        ("GET", "/v1/ops/logs", None),
        ("GET", "/v1/ops/stats", None),
        ("GET", "/v1/ops/debug-bundle", None),
        ("GET", "/v1/mesh/status", None),
        (
            "POST",
            "/v1/mesh/settings",
            Some(r#"{"project_id":"default","auto_mesh":false}"#),
        ),
        ("GET", "/v1/harness/state", None),
        (
            "POST",
            "/v1/harness/task-ownership",
            Some(r#"{"project_id":"default","action":"list"}"#),
        ),
        (
            "POST",
            "/v1/harness/permissions",
            Some(r#"{"project_id":"proj-h","mode":"read_only"}"#),
        ),
        (
            "POST",
            "/v1/harness/worktree",
            Some(r#"{"path":".worktrees/a","branch":"feat/a"}"#),
        ),
        (
            "POST",
            "/v1/harness/integrate",
            Some(r#"{"action":"review","worktree_path":".worktrees/a","branch":"feat/a"}"#),
        ),
        ("GET", "/v1/sessions/tree", None),
        ("POST", "/v1/sessions/sync", Some(sync_body)),
        ("POST", "/v1/conversations", Some(r#"{"action":"create","project_id":"proj-h","provider":"codex","local_session_id":"fixture","title":"fixture"}"#)),
        ("POST", "/v1/sessions/conversation", Some(r#"{"action":"create","project_id":"proj-h","provider":"codex","local_session_id":"fixture","title":"fixture"}"#)),
        ("GET", "/v1/sessions/conversation-board?project_id=proj-h&conversation_id=conv-v1-00000000000000000000000000000000", None),
        (
            "POST",
            "/v1/sessions/fork",
            Some(r#"{"project_id":"proj-h","session_id":"s1"}"#),
        ),
        ("POST", "/v1/ui/ticket", Some("{}")),
        ("POST", "/v1/ui/events-ticket", Some("{}")),
    ] {
        for (token, expected_error) in [
            (None, "missing_control_token"),
            (
                Some("definitely-wrong-control-token"),
                "invalid_control_token",
            ),
        ] {
            let (st, response) = tokio::time::timeout(
                Duration::from_secs(2),
                http_req(app.clone(), method, uri, token, body),
            )
            .await
            .unwrap_or_else(|_| panic!("{method} {uri} hung with token {token:?}"));
            assert_eq!(
                st,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} token {token:?}: {response}"
            );
            assert_eq!(response["ok"], false);
            assert_eq!(response["error"], expected_error, "{method} {uri}");
        }
    }
    assert_eq!(database_counts(&node).await, counts_before);
    assert_eq!(node.version_coordinator().snapshot(), update_before);

    // Trigger a probe so OpsLogger records an entry.
    let (st, _) = http_req(
        app.clone(),
        "POST",
        "/v1/probe",
        Some(tok),
        Some(r#"{"project_id":"default","to":"deadbeef","timeout_ms":50}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, logs_resp) = http_req(
        app.clone(),
        "GET",
        "/v1/ops/logs?subsystem=probe&level=WARN&limit=10",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs_resp["data"]["logs"].as_array().unwrap().len(), 1);

    let (st, stats_resp) = http_req(app.clone(), "GET", "/v1/ops/stats", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        stats_resp["data"]["stats"]["total_events"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let (st, bundle_resp) =
        http_req(app.clone(), "GET", "/v1/ops/debug-bundle", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bundle_resp["data"]["redacted"], true);
    assert_eq!(
        bundle_resp["data"]["bundle"]["format"],
        "peerpact-ops-debug-v1"
    );

    // Mesh settings & graph/deck role_callsign propagation.
    let (st, bad_mesh) = http_req(
        app.clone(),
        "POST",
        "/v1/mesh/settings",
        Some(tok),
        Some(r#"{"role_callsign":"invalid-callsign"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_mesh["ok"], false);

    let (st, mesh_set) = http_req(
        app.clone(),
        "POST",
        "/v1/mesh/settings",
        Some(tok),
        Some(r#"{"project_id":"default","auto_mesh":false,"role_callsign":"@Reviewer(Lan)"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mesh_set["data"]["settings"]["auto_mesh"], false);
    assert_eq!(
        mesh_set["data"]["settings"]["role_callsign"],
        "@reviewer(Lan)"
    );

    let (st, mesh_get) = http_req(
        app.clone(),
        "GET",
        "/v1/mesh/status?project_id=default",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mesh_get["data"]["settings"]["auto_mesh"], false);
    assert_eq!(mesh_get["data"]["discovery_paused"], true);
    assert_eq!(mesh_get["data"]["transitive_peers"], json!([]));
    assert_eq!(
        mesh_get["data"]["settings"]["role_callsign"],
        "@reviewer(Lan)"
    );

    let (st, deck) = http_req(app.clone(), "GET", "/v1/deck", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        deck["data"]["capabilities"],
        json!({
            "remote_fork": false,
            "plugin_update": false,
            "open_in_browser": false,
            "clipboard_backend": false,
            "bound_auth_v2": true,
            "conversation_v1": true,
        })
    );
    assert_eq!(
        deck["data"]["local_node"]["role_callsign"],
        "@reviewer(Lan)"
    );
    assert_eq!(
        deck["data"]["graph"]["nodes"][0]["role_callsign"],
        "@reviewer(Lan)"
    );
    assert_eq!(
        deck["data"]["graph"]["members"][0]["role_callsign"],
        "@reviewer(Lan)"
    );

    // Harness permissions persist even when workspace is unbound.
    let (st, perm_set) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/permissions",
        Some(tok),
        Some(r#"{"project_id":"proj-h","mode":"strict_lease","hooks_enabled":false}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(perm_set["data"]["permission_mode"], "strict_lease");

    let (st, h_unbound) = http_req(
        app.clone(),
        "GET",
        "/v1/harness/state?project_id=proj-h",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h_unbound["data"]["workspace_bound"], false);
    assert_eq!(h_unbound["data"]["permission_mode"], "strict_lease");
    assert_eq!(h_unbound["data"]["hooks_enabled"], false);
    assert_eq!(h_unbound["data"]["worktrees"], json!([]));

    // Client workspace mismatch returns 403.
    let (st, _) = http_req(
        app.clone(),
        "GET",
        "/v1/harness/state?workspace=/tmp/evil",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Bind a real git repository and test worktree create + review + integrate.
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "Tester"]);
    run_git(&["config", "user.email", "tester@example.test"]);
    std::fs::write(repo_dir.join("README.md"), "hello\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "init"]);
    // Named projects must have a durable explicit binding; startup root alone
    // is not authority for an arbitrary project.
    let bound = node
        .call(
            "peerpact_workspace_bind",
            &json!({"project_id":"proj-h","abs_root":repo_dir}),
        )
        .await;
    assert!(mcp::is_ok(&bound), "{bound}");

    // Path traversal & mismatched workspace rejected.
    let (st, _) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/worktree",
        Some(tok),
        Some(&json!({ "project_id":"proj-h", "workspace": dir.path().to_str().unwrap(), "path": ".worktrees/a", "branch": "feat/a" }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Strict lease rejects mutation before path validation. Restore standard
    // permissions before independently testing traversal rejection.
    let (st, standard) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/permissions",
        Some(tok),
        Some(r#"{"project_id":"proj-h","mode":"accept_edits","hooks_enabled":false}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "restore standard: {standard}");

    let (st, _) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/worktree",
        Some(tok),
        Some(r#"{"project_id":"proj-h","path":"../escape","branch":"feat/a"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    for (mode, expected_error) in [
        ("read_only", "harness_read_only"),
        ("strict_lease", "strict_lease_required"),
    ] {
        let (st, permission) = http_req(
            app.clone(),
            "POST",
            "/v1/harness/permissions",
            Some(tok),
            Some(&json!({"project_id":"proj-h","mode":mode,"hooks_enabled":false}).to_string()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "set {mode}: {permission}");
        let (st, denied) = http_req(
            app.clone(),
            "POST",
            "/v1/harness/worktree",
            Some(tok),
            Some(r#"{"project_id":"proj-h","path":".worktrees/feat-a","branch":"feat/a"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{mode} must deny worktree");
        assert_eq!(denied["error"], expected_error);
        assert!(!repo_dir.join(".worktrees/feat-a").exists());
    }
    let (st, standard) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/permissions",
        Some(tok),
        Some(r#"{"project_id":"proj-h","mode":"accept_edits","hooks_enabled":false}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "restore standard: {standard}");

    let (st, wt_create) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/worktree",
        Some(tok),
        Some(r#"{"project_id":"proj-h","path":".worktrees/feat-a","branch":"feat/a"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create worktree: {wt_create}");

    // Make a commit inside the isolated worktree, then review & integrate.
    let wt_dir = repo_dir.join(".worktrees").join("feat-a");
    std::fs::write(wt_dir.join("feature.txt"), "feature\n").unwrap();
    let out = std::process::Command::new("git")
        .current_dir(&wt_dir)
        .args(["add", "feature.txt"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = std::process::Command::new("git")
        .current_dir(&wt_dir)
        .args([
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=tester@example.test",
            "commit",
            "-m",
            "feat",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    for (mode, expected_error) in [
        ("strict_lease", "strict_lease_required"),
        ("read_only", "harness_read_only"),
    ] {
        let (st, permission) = http_req(
            app.clone(),
            "POST",
            "/v1/harness/permissions",
            Some(tok),
            Some(&json!({"project_id":"proj-h","mode":mode,"hooks_enabled":false}).to_string()),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "set {mode} before integrate: {permission}"
        );

        let (st, review) = http_req(
            app.clone(),
            "POST",
            "/v1/harness/integrate",
            Some(tok),
            Some(r#"{"action":"review","project_id":"proj-h","worktree_path":".worktrees/feat-a","branch":"feat/a"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{mode} review is read-only: {review}");
        assert_eq!(review["data"]["integrated"], false);

        let (st, denied) = http_req(
            app.clone(),
            "POST",
            "/v1/harness/integrate/action",
            Some(tok),
            Some(r#"{"action":"integrate","project_id":"proj-h","worktree_path":".worktrees/feat-a","branch":"feat/a"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{mode} must deny integrate");
        assert_eq!(denied["error"], expected_error);
    }
    assert!(!repo_dir.join("feature.txt").is_file());
    let (st, standard_integrate) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/permissions",
        Some(tok),
        Some(r#"{"project_id":"proj-h","mode":"accept_edits","hooks_enabled":false}"#),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "standard integrate: {standard_integrate}"
    );

    let (st, rev) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/integrate",
        Some(tok),
        Some(r#"{"action":"review","project_id":"proj-h","worktree_path":".worktrees/feat-a","branch":"feat/a"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "review: {rev}");
    assert_eq!(rev["data"]["can_integrate"], true);
    assert_eq!(rev["data"]["integrated"], false);

    let (st, merged) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/integrate",
        Some(tok),
        Some(r#"{"action":"integrate","project_id":"proj-h","worktree_path":".worktrees/feat-a","branch":"feat/a"}"#),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "legacy unfenced integration must fail: {merged}"
    );
    assert!(!repo_dir.join("feature.txt").is_file());
    let (st, review) = http_req(app.clone(), "POST", "/v1/harness/integrate/action", Some(tok), Some(r#"{"action":"review","project_id":"proj-h","worktree_path":".worktrees/feat-a","branch":"feat/a","verifier_fp":"synthetic-independent-verifier"}"#)).await;
    assert_eq!(st, StatusCode::OK, "review: {review}");
    let review = &review["data"];
    let integration = json!({"action":"integrate","project_id":"proj-h","worktree_path":".worktrees/feat-a","worktree_id":review["worktree_id"],"lease_epoch":review["lease_epoch"],"review_id":review["review_id"],"expected_head_sha":review["worktree_head"],"expected_diff_sha256":review["committed"]["diff_sha256"],"expected_destination_head":review["destination_head"]}).to_string();
    let (st, merged) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/integrate/action",
        Some(tok),
        Some(&integration),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "explicit integrate: {merged}");
    assert_eq!(merged["data"]["integrated"], true);
    assert!(repo_dir.join("feature.txt").is_file());

    // Legacy raw session import is disabled without changing stored data.
    for body in [
        r#"{"project_id":"proj-h"}"#,
        r#"{"project_id":"proj-h","sessions":[{"id":"s1","title":"Plan"}]}"#,
    ] {
        let (st, reply) = http_req(
            app.clone(),
            "POST",
            "/v1/sessions/sync",
            Some(tok),
            Some(body),
        )
        .await;
        assert_eq!(st, StatusCode::GONE);
        assert_eq!(reply["error"], "raw_session_sync_disabled");
    }
    for key in ["sessions.tree.proj-h", "sessions.capsule.proj-h"] {
        assert_eq!(node.store.get_local(key).await.unwrap(), None, "{key}");
    }

    let (st, sess_fork) = http_req(
        app,
        "POST",
        "/v1/sessions/fork",
        Some(tok),
        Some(r#"{"project_id":"proj-h","session_id":"s1"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(sess_fork["ok"], false);
    assert_eq!(sess_fork["error"], "remote_fork_unsupported");
}

#[tokio::test]
async fn conversation_catalog_is_project_owner_scoped_and_legacy_sync_disabled() {
    use peerpact_store::event_store::{
        DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
    };
    let (node, dir) = make_node("CatalogNode", 0).await;
    node.store.apply_additive_migrations().await.unwrap();
    for p in ["catalog-a", "catalog-b"] {
        let result = node
            .call(
                "peerpact_workspace_bind",
                &json!({"project_id":p,"abs_root":dir.path().to_string_lossy()}),
            )
            .await;
        assert_eq!(result["ok"], true, "{result}");
    }
    let other = Identity::generate().fingerprint().to_hex();
    for (owner, project, thread, title) in [
        (
            node.device_fp.as_str(),
            "catalog-a",
            "app-local-a",
            "Same native ID A",
        ),
        (
            node.device_fp.as_str(),
            "catalog-a",
            "app-local-b",
            "Same native ID B",
        ),
        (
            node.device_fp.as_str(),
            "catalog-b",
            "app-other-project",
            "other project",
        ),
        (other.as_str(), "catalog-a", "app-local-a", "other owner"),
    ] {
        let ev = NewLocalDomainEvent {
            event_id: String::new(),
            schema_version: 1,
            event_type: "thread.opened".into(),
            occurred_at: peerpact_store::now_ms(),
            origin_device_fp: owner.into(),
            actor_fp: owner.into(),
            team_session_id: String::new(),
            stream_kind: "thread".into(),
            stream_id: format!("{owner}:{thread}"),
            expected_stream_version: 0,
            causation_id: String::new(),
            correlation_id: String::new(),
            idempotency_key: format!("{owner}-{thread}"),
            policy_epoch: 0,
            lifecycle_generation: 0,
            data_classification: DataClassification::PublicLocal,
            provenance: EventProvenance::SyntheticFixture,
            durability: EventDurability::Durable,
            payload: json!({"thread_id":thread,"project_id":project,"title":title}),
            metadata: json!({}),
            raw_hash: None,
        };
        node.store.append_event_and_project(&ev).await.unwrap();
    }
    node.store
        .set_local(
            "sessions.tree.catalog-a",
            r#"[{"id":"old-secret","title":"legacy data"}]"#,
        )
        .await
        .unwrap();
    let tok = "catalog-test-token";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.into()),
    ));
    let (status, page1) = http_req(
        app.clone(),
        "GET",
        "/v1/sessions/tree?project_id=catalog-a&limit=1",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["data"]["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(page1["data"]["scope"], "local_durable_catalog");
    let cursor = &page1["data"]["next_cursor"];
    let uri = format!(
        "/v1/sessions/tree?project_id=catalog-a&limit=1&before_updated_at={}&before_thread_id={}",
        cursor["before_updated_at"].as_i64().unwrap(),
        cursor["before_thread_id"].as_str().unwrap()
    );
    let (status, page2) = http_req(app.clone(), "GET", &uri, Some(tok), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["data"]["sessions"].as_array().unwrap().len(), 1);
    assert_ne!(
        page1["data"]["sessions"][0]["id"],
        page2["data"]["sessions"][0]["id"]
    );
    assert!(page2["data"]["next_cursor"].is_null());
    let combined = format!("{page1}{page2}");
    for absent in [
        "other owner",
        "other project",
        "old-secret",
        "messages",
        "native_ref",
    ] {
        assert!(!combined.contains(absent), "{absent}");
    }
    let (status, other_project) = http_req(
        app.clone(),
        "GET",
        "/v1/sessions/tree?project_id=catalog-b",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        other_project["data"]["sessions"][0]["title"],
        "other project"
    );
    let (status, _) = http_req(app.clone(), "GET", "/v1/sessions/tree", Some(tok), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = http_req(
        app.clone(),
        "GET",
        "/v1/sessions/tree?project_id=catalog-a&workspace=/not-the-bound-workspace",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = http_req(
        app,
        "POST",
        "/v1/sessions/sync",
        Some(tok),
        Some(r#"{"project_id":"catalog-a","sessions":[{"id":"replacement"}]}"#),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        node.store
            .get_local("sessions.tree.catalog-a")
            .await
            .unwrap()
            .unwrap(),
        r#"[{"id":"old-secret","title":"legacy data"}]"#
    );
}

#[tokio::test]
async fn ui_ticket_cookie_auth_and_loopback_assets() {
    let (node, _dir) = make_node("UiTicketNode", 0).await;
    let tok = "super-secret-control-token-xyz";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // Unauthenticated /ui and /ui/api/* return 401.
    for uri in ["/ui", "/ui/app.js", "/ui/preload.js", "/ui/api/state"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }

    // Mint ticket via Bearer-authenticated POST /v1/ui/ticket.
    let (st, ticket_resp) =
        http_req(app.clone(), "POST", "/v1/ui/ticket", Some(tok), Some("{}")).await;
    assert_eq!(st, StatusCode::OK);
    let url = ticket_resp["data"]["url"].as_str().unwrap().to_owned();
    assert!(url.starts_with("http://127.0.0.1:8787/ui?ticket="));
    let query_path = url.strip_prefix("http://127.0.0.1:8787").unwrap();

    // Non-loopback Host or Origin on /ui is rejected with 403.
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(query_path)
                .header("host", "evil.example:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    let bad_referer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(query_path)
                .header("host", "127.0.0.1:8787")
                .header("referer", "https://evil.example/page")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_referer.status(), StatusCode::FORBIDDEN);

    // Exchange single-use ticket -> 303 /ui + HttpOnly SameSite=Strict Path=/ui cookie.
    let exchange = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(query_path)
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exchange.status(), StatusCode::SEE_OTHER);
    assert_eq!(exchange.headers().get("location").unwrap(), "/ui");
    assert_eq!(exchange.headers().get("cache-control").unwrap(), "no-store");
    let set_cookie = exchange
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.starts_with("peerpact_ui="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/ui"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    // Replaying the same ticket fails with 401.
    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(query_path)
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // Valid cookie serves HTML, preload.js, and /ui/api/* without leaking control.token.
    for (uri, needle) in [
        ("/ui", "/ui/preload.js"),
        ("/ui/preload.js", "credentials: 'same-origin'"),
        ("/ui/app.js", "window.sidecar"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains(needle), "{uri} missing {needle}");
        assert!(!body.contains(tok), "{uri} must never leak control.token");
    }

    let api_state = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/api/state")
                .header("host", "127.0.0.1:8787")
                .header("cookie", &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_state.status(), StatusCode::OK);
    let api_json: Value =
        serde_json::from_slice(&api_state.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(api_json["ok"], true);
    assert_eq!(api_json["data"]["device_fp"], node.device_fp);
}

#[tokio::test]
async fn bulk_auth_http_preserves_single_response_and_reports_indexed_results() {
    let (importer, _dir) = make_node("BulkHTTP", 0).await;
    let token = "ctrl-tok-bulk-import-test";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&importer),
        Some(token.to_owned()),
    ));
    let signed = peerpact_node::manual_auth::ManualPeerAuthCard::create_signed(
        &Identity::generate(),
        "http-bulk",
        "TestPeer",
        None,
        "linux/x86_64",
        None,
        None,
        "00112233445566778899aabbccddeeff",
        None,
        None,
    )
    .unwrap();
    let mut tampered = signed.clone();
    tampered.display_name = "Changed without signature".to_owned();
    let content = serde_json::to_string(&[signed.clone(), tampered]).unwrap();
    let (st, body) = http_req(
        app.clone(),
        "POST",
        "/v1/auth/import",
        Some(token),
        Some(&json!({"content":content,"project_id":"http-bulk","role":"observer"}).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["imported"], 1);
    assert_eq!(body["data"]["rejected"], 1);
    assert_eq!(body["data"]["results"][1]["reason"], "invalid_card");
    let single = peerpact_node::manual_auth::ManualPeerAuthCard::create_signed(
        &Identity::generate(),
        "http-bulk",
        "SecondPeer",
        None,
        "linux/x86_64",
        None,
        None,
        "112233445566778899aabbccddeeff00",
        None,
        None,
    )
    .unwrap();
    let (st, body) = http_req(
        app,
        "POST",
        "/v1/auth/import",
        Some(token),
        Some(&json!({"content":serde_json::to_string(&single).unwrap()}).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["imported"], true);
    assert_eq!(body["data"]["peer_fp"], single.fingerprint);
}

#[tokio::test]
async fn explicit_bound_auth_rest_routes_and_capability() {
    let (opener, _odir) = make_node("bound-opener", 0).await;
    let (responder, _rdir) = make_node("bound-responder", 0).await;
    let token = "bound-http-test";
    let oa = control_router(ApiState::with_control_token(
        Arc::clone(&opener),
        Some(token.to_owned()),
    ));
    let ra = control_router(ApiState::with_control_token(
        Arc::clone(&responder),
        Some(token.to_owned()),
    ));
    let project = "bound-http-lab";
    let opening_body =
        json!({"format":"json","bound_mode":"open","project_id":project,"ttl_secs":600})
            .to_string();
    let (unauth, _) = http_req(
        oa.clone(),
        "POST",
        "/v1/auth/export",
        None,
        Some(&opening_body),
    )
    .await;
    assert_ne!(unauth, StatusCode::OK);
    let (status, out) = http_req(
        oa.clone(),
        "POST",
        "/v1/auth/export",
        Some(token),
        Some(&opening_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["data"]["bound_mode"], "open");
    assert_eq!(out["data"]["content"], out["data"]["card_text"]);
    assert_eq!(out["data"]["peer_fp"], opener.device_fp);
    let content = out["data"]["content"].as_str().unwrap();
    let reply_body=json!({"format":"json","bound_mode":"reply","project_id":project,"bound_opening":content,"role":"observer"}).to_string();
    let (status, reply) = http_req(
        ra.clone(),
        "POST",
        "/v1/auth/export",
        Some(token),
        Some(&reply_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["data"]["peer_fp"], responder.device_fp);
    assert_eq!(reply["data"]["bound_mode"], "reply");
    let mut broken = reply["data"]["card"].clone();
    broken["opening"]["card"]["unsigned_extension"] = json!("unknown");
    let denied=json!({"bound_mode":"reply","project_id":project,"content":broken.to_string(),"role":"observer"}).to_string();
    let (status, _) = http_req(
        oa.clone(),
        "POST",
        "/v1/auth/import",
        Some(token),
        Some(&denied),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let import_body=json!({"bound_mode":"reply","project_id":project,"format":"json","content":reply["data"]["content"],"role":"observer"}).to_string();
    let (status, imported) = http_req(
        oa.clone(),
        "POST",
        "/v1/auth/import",
        Some(token),
        Some(&import_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{imported}");
    assert_eq!(imported["data"]["session_established"], true);
    assert_eq!(imported["data"]["pair_queued"], false);
    assert_eq!(imported["data"]["peer_fp"], responder.device_fp);
    assert_eq!(imported["data"]["role"], "observer");
    let (status, deck) = http_req(
        oa,
        "GET",
        &format!("/v1/deck?project_id={project}"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deck}");
    assert_eq!(deck["data"]["capabilities"]["bound_auth_v2"], true);
}

#[tokio::test]
async fn signed_shared_conversation_two_nodes_durable_isolated_board() {
    use peerpact_node::bound_auth::{
        import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions,
    };
    use peerpact_node::{FrameSink, InProcessRelaySink, SealedFrame};
    let project = "conversation-lab";
    let (a, adir) = make_node("Catalog A", 0).await;
    let (b, bdir) = make_node("Catalog B", 0).await;
    let (observer, odir) = make_node("Catalog observer", 0).await;
    let (metadata, mdir) = make_node("Graph observer", 0).await;
    for (node, dir) in [
        (&a, &adir),
        (&b, &bdir),
        (&observer, &odir),
        (&metadata, &mdir),
    ] {
        node.store.apply_additive_migrations().await.unwrap();
        for p in [project, "another-project"] {
            assert_eq!(
                node.call(
                    "peerpact_workspace_bind",
                    &json!({"project_id":p,"abs_root":dir.path().to_string_lossy()})
                )
                .await["ok"],
                true
            );
        }
    }
    let opts = || BoundAuthOptions {
        project_id: project.into(),
        display_name: "conversation fixture".into(),
        peer_endpoint: None,
        relay_url: None,
        ttl_secs: 600,
    };
    let opening = open_bound_auth(&b, opts()).await.unwrap();
    let reply = reply_bound_auth(&a, &opening, opts(), "collaborator")
        .await
        .unwrap();
    import_bound_reply(&b, &reply, project, "collaborator")
        .await
        .unwrap();
    let opening = open_bound_auth(&observer, opts()).await.unwrap();
    let reply = reply_bound_auth(&a, &opening, opts(), "observer")
        .await
        .unwrap();
    import_bound_reply(&observer, &reply, project, "collaborator")
        .await
        .unwrap();
    // The independent graph observer is a project collaborator but not an
    // invited conversation participant. Both endpoints approve its project
    // graph metadata visibility; the managed conversation remains private.
    for n in [&a, &b] {
        let opening = open_bound_auth(&metadata, opts()).await.unwrap();
        let reply = reply_bound_auth(n, &opening, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&metadata, &reply, project, "collaborator")
            .await
            .unwrap();
    }
    let relay = Relay::new();
    for n in [&a, &b, &observer, &metadata] {
        relay.register_in(project, &n.device_fp).unwrap();
        let sink: Arc<dyn FrameSink> =
            Arc::new(InProcessRelaySink::new(relay.clone(), n.device_fp.clone()));
        n.set_sink(sink);
    }
    let token = "conversation-fixture-control";
    let ar = control_router(ApiState::with_control_token(
        Arc::clone(&a),
        Some(token.into()),
    ));
    let br = control_router(ApiState::with_control_token(
        Arc::clone(&b),
        Some(token.into()),
    ));
    for app in [ar.clone(), br.clone()] {
        let policy = json!({"project_id":project,"share_board_edges":true,
            "share_with":[metadata.public_identity()],"accept_from":[]});
        assert_eq!(
            http_req(
                app,
                "POST",
                "/v1/graph/observation-policy",
                Some(token),
                Some(&policy.to_string())
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    async fn post(app: Router, token: &str, body: Value) -> (StatusCode, Value) {
        http_req(
            app,
            "POST",
            "/v1/conversations",
            Some(token),
            Some(&body.to_string()),
        )
        .await
    }
    let create = json!({"action":"create","project_id":project,"provider":"codex","local_session_id":"raw-native-ABC","title":"First conversation"});
    let (st, ca) = post(ar.clone(), token, create.clone()).await;
    assert_eq!(st, StatusCode::OK, "{ca}");
    let conv = ca["data"]["conversation_id"].as_str().unwrap();
    assert!(!ca.to_string().contains("raw-native-ABC"));
    let (st, repeated) = post(ar.clone(), token, create.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ca["data"], repeated["data"]);
    let (st,other_project)=post(ar.clone(),token,json!({"action":"create","project_id":"another-project","provider":"codex","local_session_id":"raw-native-ABC","title":"Other project"})).await;
    assert_eq!(st, StatusCode::OK, "{other_project}");
    assert_ne!(other_project["data"]["conversation_id"], conv);
    let (st,denied)=post(ar.clone(),token,json!({"action":"invite","project_id":project,"conversation_id":conv,"recipient_fp":observer.device_fp})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{denied}");
    let (st,invite)=post(ar.clone(),token,json!({"action":"invite","project_id":project,"conversation_id":conv,"recipient_fp":b.device_fp})).await;
    assert_eq!(st, StatusCode::OK, "{invite}");
    let join = json!({"action":"join","project_id":project,"provider":"antigravity","local_session_id":"raw-native-CEF","title":"B local", "invitation":invite["data"]["invitation"]});
    let mut forged = join.clone();
    forged["invitation"]["body"]["conversation_id"] =
        json!("conv-v1-00000000000000000000000000000000");
    assert_eq!(
        post(br.clone(), token, forged).await.0,
        StatusCode::FORBIDDEN
    );
    let mut wrong = join.clone();
    wrong["project_id"] = json!("another-project");
    assert_eq!(
        post(br.clone(), token, wrong).await.0,
        StatusCode::FORBIDDEN
    );
    let (st, cb) = post(br.clone(), token, join.clone()).await;
    assert_eq!(st, StatusCode::OK, "{cb}");
    assert_eq!(cb["data"]["conversation_id"], conv);
    assert_ne!(cb["data"]["thread_id"], ca["data"]["thread_id"]);
    assert!(!cb.to_string().contains("raw-native-CEF"));
    assert_eq!(
        post(br.clone(), token, join.clone()).await.1["data"],
        cb["data"]
    );
    // Sender A must explicitly import the recipient's self-signed card before sending.
    let denied=a.call("peerpact_board_post",&json!({"project_id":project,"to":b.device_fp,"thread_id":conv,"text":"not yet authorized"})).await;
    assert_eq!(denied["ok"], false, "{denied}");
    let import =
        json!({"action":"import","project_id":project,"card":cb["data"]["participant_card"]});
    let mut forged = import.clone();
    forged["card"]["body"]["provider"] = json!("forged");
    assert_eq!(
        post(ar.clone(), token, forged).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(ar.clone(), token, import.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(post(ar.clone(), token, import).await.0, StatusCode::OK);
    assert_eq!(
        a.call(
            "peerpact_board_post",
            &json!({"project_id":project,"thread_id":conv,"text":"no broadcast"})
        )
        .await["ok"],
        false
    );
    assert_eq!(a.call("peerpact_board_post",&json!({"project_id":project,"to":b.device_fp,"thread_id":conv,"text":"wrong wake scope","wake_target":format!("@{}",b.public_identity().signing_key)})).await["ok"],false);
    let send=a.call("peerpact_board_post",&json!({"project_id":project,"to":b.device_fp,"thread_id":conv,"text":"shared conversation first","observe_graph":true,"markers":["graph.observe.alpha.v1"]})).await;
    assert_eq!(send["ok"], true, "{send}");
    let frames = relay.drain_in(project, &b.device_fp).unwrap();
    assert_eq!(frames.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
    let outcome = b.handle_inbound_frame(&sealed).await.unwrap();
    let received = outcome.event.unwrap();
    assert_eq!(received.thread_id.as_deref(), Some(conv));
    assert_eq!(received.body, "shared conversation first");
    let stored: String = sqlx::query_scalar("SELECT body_json FROM messages WHERE msg_id=?")
        .bind(send["data"]["msg_id"].as_str().unwrap())
        .fetch_one(b.store.pool())
        .await
        .unwrap();
    assert!(!stored.contains("graph.observe.alpha.v1"));
    b.flush_outbox().await;
    assert!(relay
        .drain_in(project, &metadata.device_fp)
        .unwrap()
        .is_empty());
    relay
        .ack_in(project, &b.device_fp, frames[0].delivery_seq)
        .unwrap();
    let reply=b.call("peerpact_board_post",&json!({"project_id":project,"to":a.device_fp,"thread_id":conv,"ref_seq":received.seq,"text":"shared conversation reply"})).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let frames = relay.drain_in(project, &a.device_fp).unwrap();
    assert_eq!(frames.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
    let received = a
        .handle_inbound_frame(&sealed)
        .await
        .unwrap()
        .event
        .unwrap();
    assert_eq!(received.thread_id.as_deref(), Some(conv));
    assert_eq!(received.body, "shared conversation reply");
    relay
        .ack_in(project, &a.device_fp, frames[0].delivery_seq)
        .unwrap();
    let (st,c2)=post(ar.clone(),token,json!({"action":"create","project_id":project,"provider":"codex","local_session_id":"raw-native-second","title":"Second independent conversation"})).await;
    assert_eq!(st, StatusCode::OK, "{c2}");
    let c2id = c2["data"]["conversation_id"].as_str().unwrap();
    assert_ne!(c2id, conv);
    let (_,i2)=post(ar.clone(),token,json!({"action":"invite","project_id":project,"conversation_id":c2id,"recipient_fp":b.device_fp})).await;
    let j2 = json!({"action":"join","project_id":project,"provider":"antigravity","local_session_id":"raw-native-CEF","title":"Conflict","invitation":i2["data"]["invitation"]});
    assert_eq!(post(br.clone(), token, j2).await.0, StatusCode::FORBIDDEN);
    let j2 = json!({"action":"join","project_id":project,"provider":"codex","local_session_id":"raw-native-ABC","title":"B same native ID as A","invitation":i2["data"]["invitation"]});
    let (st, b2) = post(br.clone(), token, j2).await;
    assert_eq!(st, StatusCode::OK, "{b2}");
    assert_ne!(
        b2["data"]["participant_card"]["body"]["opaque_handle"],
        ca["data"]["participant_card"]["body"]["opaque_handle"]
    );
    assert_eq!(b2["data"]["conversation_id"], c2id);
    let (st, cat) = http_req(
        br.clone(),
        "GET",
        &format!("/v1/sessions/tree?project_id={project}"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cat}");
    assert_eq!(cat["data"]["sessions"].as_array().unwrap().len(), 2);
    assert!(cat.to_string().contains(conv) && cat.to_string().contains(c2id));
    assert!(!cat.to_string().contains("raw-native"));
    let uri =
        format!("/v1/sessions/conversation-board?project_id={project}&conversation_id={conv}");
    let (status, history) = http_req(br.clone(), "GET", &uri, Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["data"]["messages"].as_array().unwrap().len(), 2);
    assert!(
        history.to_string().contains("shared conversation first")
            && history.to_string().contains("shared conversation reply")
    );
    let uri =
        format!("/v1/sessions/conversation-board?project_id={project}&conversation_id={c2id}");
    let (status, empty) = http_req(br.clone(), "GET", &uri, Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["data"]["messages"].as_array().unwrap().len(), 0);
    assert_eq!(
        http_req(
            br.clone(),
            "GET",
            &format!(
                "/v1/sessions/conversation-board?project_id=another-project&conversation_id={conv}"
            ),
            Some(token),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // A valid pinned participant can seal a raw marker bypassing its local
    // composer. The receiver still stores the Board without that graph marker
    // and must not emit a third-party receipt.
    let marked = peerpact_node::peer::frame::PeerFrame::Board {
        project_id: project.into(),
        channel: "general".into(),
        msg_id: "managed-marker-injection".into(),
        text: "private fixture".into(),
        seq: Some(998),
        mentions: vec![],
        tags: vec![],
        markers: vec![peerpact_node::peer::frame::BoardMarker {
            kind: "graph.observe.alpha.v1".into(),
            goal_id: None,
            task_id: None,
        }],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: Some(conv.into()),
        wake_target: None,
        attachments: vec![],
    };
    let sealed = a.seal_for(project, &b.device_fp, &marked).unwrap().unwrap();
    assert!(b
        .handle_inbound_frame(&sealed)
        .await
        .unwrap()
        .event
        .is_some());
    let stored: String = sqlx::query_scalar("SELECT body_json FROM messages WHERE msg_id=?")
        .bind("managed-marker-injection")
        .fetch_one(b.store.pool())
        .await
        .unwrap();
    assert!(!stored.contains("graph.observe.alpha.v1"));
    b.flush_outbox().await;
    assert!(relay
        .drain_in(project, &metadata.device_fp)
        .unwrap()
        .is_empty());
    // A pinned legacy/malicious sender cannot bypass the receiver-side membership check.
    let unknown = peerpact_node::peer::frame::PeerFrame::Board {
        project_id: project.into(),
        channel: "general".into(),
        msg_id: "unknown-conversation-frame".into(),
        text: "not joined".into(),
        seq: Some(999),
        mentions: vec![],
        tags: vec![],
        markers: vec![],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: Some("conv-v1-00000000000000000000000000000000".into()),
        wake_target: None,
        attachments: vec![],
    };
    let sealed = a
        .seal_for(project, &b.device_fp, &unknown)
        .unwrap()
        .unwrap();
    assert!(b.handle_inbound_frame(&sealed).await.is_err());
    let denied_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE msg_id=?")
        .bind("unknown-conversation-frame")
        .fetch_one(b.store.pool())
        .await
        .unwrap();
    assert_eq!(denied_rows, 0);
    // Reopen database with identical identity; durable projection/mapping
    // cannot rely on in-memory provider or transport session state.
    let id = Identity::from_secret_bytes(
        &b.identity().signing_secret_bytes(),
        &b.identity().static_secret_bytes(),
    )
    .unwrap();
    drop(br);
    drop(b);
    let reopened = Arc::new(
        Node::with_identity(
            Store::open_with_additive_migrations(&bdir.path().join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            id,
            None,
            bdir.path().join("blobs"),
        )
        .unwrap(),
    );
    let router = control_router(ApiState::with_control_token(reopened, Some(token.into())));
    let (st, cat_after) = http_req(
        router,
        "GET",
        &format!("/v1/sessions/tree?project_id={project}"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cat_after}");
    assert_eq!(cat_after["data"]["sessions"], cat["data"]["sessions"]);
}
