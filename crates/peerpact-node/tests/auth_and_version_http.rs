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

    // Stage a real binary while workload is busy -> 202 queuedUntilIdle.
    let current_bin = dir.path().join("peerpact-node.exe");
    let staged_bin = dir.path().join("peerpact-node-staged.exe");
    std::fs::write(&current_bin, b"v0.1.0").unwrap();
    std::fs::write(&staged_bin, b"v0.2.0").unwrap();
    node.version_coordinator()
        .stage_update("0.2.0", Some(current_bin.clone()), staged_bin);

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
async fn ops_mesh_harness_and_sessions_http_routes() {
    let (node, dir) = make_node("RoutesNode", 0).await;
    let tok = "ctrl-tok-routes";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // Auth required on all new /v1/* routes.
    for (method, uri) in [
        ("GET", "/v1/ops/logs"),
        ("GET", "/v1/ops/stats"),
        ("GET", "/v1/ops/debug-bundle"),
        ("GET", "/v1/mesh/status"),
        ("POST", "/v1/mesh/settings"),
        ("GET", "/v1/harness/state"),
        ("POST", "/v1/harness/permissions"),
        ("POST", "/v1/harness/worktree"),
        ("POST", "/v1/harness/integrate"),
        ("GET", "/v1/sessions/tree"),
        ("POST", "/v1/sessions/sync"),
        ("POST", "/v1/sessions/fork"),
        ("POST", "/v1/ui/ticket"),
    ] {
        let (st, _) = http_req(app.clone(), method, uri, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }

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
    assert_eq!(
        mesh_get["data"]["settings"]["role_callsign"],
        "@reviewer(Lan)"
    );

    let (st, deck) = http_req(app.clone(), "GET", "/v1/deck", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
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
    node.set_workspace_root(Some(repo_dir.clone()));

    // Path traversal & mismatched workspace rejected.
    let (st, _) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/worktree",
        Some(tok),
        Some(&json!({ "workspace": dir.path().to_str().unwrap(), "path": ".worktrees/a", "branch": "feat/a" }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/worktree",
        Some(tok),
        Some(r#"{"path":"../escape","branch":"feat/a"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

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

    let (st, rev) = http_req(
        app.clone(),
        "POST",
        "/v1/harness/integrate",
        Some(tok),
        Some(r#"{"action":"review","worktree_path":".worktrees/feat-a","branch":"feat/a"}"#),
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
        Some(r#"{"action":"integrate","worktree_path":".worktrees/feat-a","branch":"feat/a"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "integrate: {merged}");
    assert_eq!(merged["data"]["integrated"], true);
    assert!(repo_dir.join("feature.txt").is_file());

    // Sessions routes.
    let (st, sess_sync) = http_req(
        app.clone(),
        "POST",
        "/v1/sessions/sync",
        Some(tok),
        Some(r#"{"project_id":"proj-h","sessions":[{"id":"s1","title":"Plan"}]}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sess_sync["data"]["synced"], true);

    let (st, sess_tree) = http_req(
        app.clone(),
        "GET",
        "/v1/sessions/tree?project_id=proj-h",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sess_tree["data"]["sessions"][0]["id"], "s1");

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
