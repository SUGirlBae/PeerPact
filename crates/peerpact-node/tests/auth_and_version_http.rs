//! Integration tests for R4 HTTP Quick Connect (`/v1/auth/*`), one-sided NAT
//! embedded ingress relay delivery, and R5 Version Check / Changelog endpoints.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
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
        "#!/usr/bin/env bash\necho 'INF | https://auth-inject-99.trycloudflare.com |' >&2\nsleep 30\n",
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

    // Import validation checks (on a second node).
    let (node_b, _dir_b) = make_node("ImporterB", 0).await;
    let app_b = control_router(ApiState::with_control_token(
        Arc::clone(&node_b),
        Some(tok.to_owned()),
    ));

    let (st, _) = http_req(
        app_b.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(r#"{"content":"   "}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = http_req(
        app_b.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(
            &json!({
                "content": exp_after["data"]["card_text"],
                "role": "admin"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let tampered = exp_after["data"]["card_text"]
        .as_str()
        .unwrap()
        .replace("TunnelExporter", "TamperedExporter");
    let (st, _) = http_req(
        app_b.clone(),
        "POST",
        "/v1/auth/import",
        Some(tok),
        Some(&json!({ "content": tampered }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let _ = http_req(app, "POST", "/v1/tunnel/disable", Some(tok), Some("{}")).await;
    ingress_task.abort();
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

    // Wait briefly for B to register on A's embedded ingress and complete Hello v2.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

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

    let (node, _dir) = make_node("auth-relay-hygiene", 0).await;
    let tok = "ctrl-tok-hygiene";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    for bad_relay in [
        "ftp://relay.example.com",
        "https://user:pass@relay.example.com",
        "https://@relay.example.com",
        "https://relay.example.com?foo=bar",
        "https://relay.example.com?",
        "https://relay.example.com#frag",
        "https://relay.example.com#",
    ] {
        // Export must reject unsafe relay_url.
        let export_body = json!({
            "format": "json",
            "project_id": "proj-hygiene",
            "relay_url": bad_relay
        })
        .to_string();
        let (st, resp) = http_req(
            app.clone(),
            "POST",
            "/v1/auth/export",
            Some(tok),
            Some(&export_body),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "export should reject unsafe relay_url {bad_relay}"
        );
        assert_eq!(resp["ok"], false);

        // Import must also reject unsafe relay_url in parsed card.
        let card_json = json!({
            "schema": 1,
            "format_version": "1",
            "project_id": "proj-hygiene",
            "fingerprint": "0123456789abcdef",
            "signing_key": "00".repeat(32),
            "static_key": "11".repeat(32),
            "display_name": "EvilPeer",
            "os_arch": "linux/x86_64",
            "relay_url": bad_relay,
            "auth_epoch_salt": "22".repeat(16),
            "signature": "33".repeat(64)
        })
        .to_string();
        let import_body = json!({
            "format": "json",
            "content": card_json,
            "accept_pair": false
        })
        .to_string();
        let (st_imp, resp_imp) = http_req(
            app.clone(),
            "POST",
            "/v1/auth/import",
            Some(tok),
            Some(&import_body),
        )
        .await;
        assert_eq!(
            st_imp,
            StatusCode::BAD_REQUEST,
            "import should reject unsafe relay_url {bad_relay}"
        );
        assert_eq!(resp_imp["ok"], false);
    }
}
