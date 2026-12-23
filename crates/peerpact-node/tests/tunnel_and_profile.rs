//! Integration tests for R2 Tunnel Publishing (Cloudflare + Tailscale),
//! R3 NodeProfile sync, and Extended GraphSnapshot / DeckSnapshot contracts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::{
    mcp, validate_publish_port, FrameSink, InProcessRelaySink, Node, PeerFrame, Ports, SealedFrame,
};
use peerpact_proto::ErrorCode;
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

async fn make_node(
    relay: Option<(&Relay, &str)>,
    alias: &str,
) -> (Arc<Node>, Identity, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let id_clone = Identity::from_secret_bytes(
        &identity.signing_secret_bytes(),
        &identity.static_secret_bytes(),
    )
    .expect("clone identity");
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            identity,
            None,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    node.store.set_local("alias", alias).await.expect("alias");
    if let Some((r, pid)) = relay {
        r.register_in(pid, &node.device_fp)
            .expect("register relay mailbox");
        let sink: Arc<dyn FrameSink> =
            Arc::new(InProcessRelaySink::new(r.clone(), node.device_fp.clone()));
        node.set_sink(sink);
    }
    (node, id_clone, dir)
}

async fn http_req(
    app: axum::Router,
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
fn write_exec_script(dir: &std::path::Path, name: &str, content: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }
    path
}

#[test]
fn validate_publish_port_enforces_security_boundaries() {
    let ports = Ports {
        mcp: 8787,
        peer: 8788,
        metrics: 8790,
    };
    assert!(validate_publish_port(0, &ports).is_err());
    assert!(validate_publish_port(8787, &ports).is_err());
    assert!(validate_publish_port(8788, &ports).is_err());
    assert!(validate_publish_port(8790, &ports).is_err());
    assert!(validate_publish_port(8789, &ports).is_ok());
    assert!(validate_publish_port(18789, &ports).is_ok());
}

#[tokio::test]
async fn tunnel_and_profile_routes_enforce_control_guard() {
    let (node, _id, _dir) = make_node(None, "GuardNode").await;
    let tok = "ctrl-tok-tunnel-guard";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    for (method, uri) in [
        ("GET", "/v1/tunnel/status"),
        ("GET", "/v1/tunnel/tailscale-check"),
        ("GET", "/v1/node/profile"),
        ("POST", "/v1/tunnel/enable"),
        ("POST", "/v1/tunnel/disable"),
        ("POST", "/v1/tunnel/tailscale-enable"),
        ("POST", "/v1/node/profile"),
    ] {
        let (st, val) = http_req(app.clone(), method, uri, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{method} {uri} -> {val}");
    }

    let (st, _) = http_req(
        app.clone(),
        "GET",
        "/v1/tunnel/status",
        Some("wrong-token"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[cfg(unix)]
#[tokio::test]
async fn cloudflare_quick_and_named_lifecycle_and_token_redaction() {
    let _guard = ENV_LOCK.lock().await;
    let (node, _id, dir) = make_node(None, "TunnelHost").await;

    // Bind a real loopback ingress relay with require_peer_auth: true.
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

    let args_log = dir.path().join("cf_args.log");
    let env_tok_log = dir.path().join("cf_env_tok.log");
    let mock_cf = write_exec_script(
        dir.path(),
        "mock-cloudflared.sh",
        &format!(
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" > "{args_log}"
printf '%s\n' "${{TUNNEL_TOKEN:-}}" > "{env_tok_log}"
if [ "${{1:-}}" = "tunnel" ] && [ "${{2:-}}" = "--no-autoupdate" ] && [ "${{3:-}}" = "--url" ]; then
  if [ "${{MOCK_CF_FAIL_QUICK:-0}}" = "1" ]; then
    echo "quick boot failed" >&2
    exit 2
  fi
  echo "2026-12-13T00:00:00Z INF +-----------------------------------+" >&2
  echo "2026-12-13T00:00:00Z INF |  https://mock-peer-123.trycloudflare.com  |" >&2
  exec sleep 30
elif [ "${{1:-}}" = "tunnel" ] && [ "${{2:-}}" = "--no-autoupdate" ] && [ "${{3:-}}" = "run" ]; then
  if [ "${{MOCK_CF_FAIL_NAMED:-0}}" = "1" ]; then
    echo "named error for token ${{TUNNEL_TOKEN:-}}" >&2
    exit 3
  fi
  exec sleep 30
fi
exit 1
"#,
            args_log = args_log.display(),
            env_tok_log = env_tok_log.display(),
        ),
    );

    let _env = EnvReset::set(&[
        (
            "PEERPACT_CLOUDFLARED_BIN",
            Some(mock_cf.to_str().expect("utf8")),
        ),
        ("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE", Some("1")),
        ("PEERPACT_TUNNEL_START_TIMEOUT_MS", Some("3000")),
        ("PEERPACT_TUNNEL_NAMED_SETTLE_MS", Some("1000")),
    ]);

    let tok = "ctrl-tok-cf";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // 1. Enable Quick Tunnel.
    let (st, res) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/enable",
        Some(tok),
        Some(r#"{"mode":"quick"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "quick enable failed: {res}");
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["enabled"], true);
    assert_eq!(res["data"]["provider"], "cloudflare");
    assert_eq!(res["data"]["mode"], "quick");
    assert_eq!(res["data"]["status"], "active");
    assert_eq!(res["data"]["healthy"], true);
    assert_eq!(res["data"]["ingress_port"], ingress_port);
    assert_eq!(
        res["data"]["public_url"],
        "https://mock-peer-123.trycloudflare.com"
    );
    assert_eq!(
        res["data"]["effective_url"],
        "https://mock-peer-123.trycloudflare.com"
    );
    assert!(res["data"]["pid"].as_u64().is_some());
    assert!(dir.path().join("tunnel/cloudflared.pid").is_file());

    // 2. Disable Quick Tunnel.
    let (st, dis) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/disable",
        Some(tok),
        Some("{}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dis["data"]["enabled"], false);
    assert_eq!(dis["data"]["status"], "stopped");
    assert!(!dir.path().join("tunnel/cloudflared.pid").exists());

    // 3. Enable Named Tunnel -> token passed via TUNNEL_TOKEN env, NEVER argv, 0600 file, redacted everywhere.
    let secret_cf_tok = "cf-secret-token-99887766";
    let (st, named) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/enable",
        Some(tok),
        Some(&format!(
            r#"{{"mode":"named","token":"{secret_cf_tok}","static_url":"https://peer.example.test"}}"#
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "named enable failed: {named}");
    assert_eq!(named["data"]["mode"], "named");
    assert_eq!(named["data"]["has_token"], true);
    assert_eq!(named["data"]["effective_url"], "https://peer.example.test");
    assert!(!named.to_string().contains(secret_cf_tok));

    let argv_recorded = std::fs::read_to_string(&args_log).expect("args log");
    assert!(!argv_recorded.contains(secret_cf_tok));
    assert!(!argv_recorded.contains("--token"));
    let env_recorded = std::fs::read_to_string(&env_tok_log).expect("env log");
    assert_eq!(env_recorded.trim(), secret_cf_tok);

    let cf_token_file = dir.path().join("tunnel/cf_token");
    assert!(cf_token_file.is_file());
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cf_token_file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Verify GET /v1/tunnel/status and SQLite local_device never expose cf_token.
    let (st, st_resp) = http_req(app.clone(), "GET", "/v1/tunnel/status", Some(tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(st_resp["data"]["has_token"], true);
    assert!(!st_resp.to_string().contains(secret_cf_tok));
    let kv_cfg = node
        .store
        .get_local("tunnel.config")
        .await
        .unwrap()
        .unwrap_or_default();
    assert!(!kv_cfg.contains(secret_cf_tok));

    let _ = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/disable",
        Some(tok),
        Some("{}"),
    )
    .await;

    // 4. Premature named exit redacts token from error response.
    std::env::set_var("MOCK_CF_FAIL_NAMED", "1");
    let (st, fail_named) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/enable",
        Some(tok),
        Some(&format!(
            r#"{{"mode":"named","token":"{secret_cf_tok}","static_url":"https://peer.example.test"}}"#
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);
    assert_eq!(fail_named["ok"], false);
    assert!(!fail_named.to_string().contains(secret_cf_tok));
    assert!(fail_named.to_string().contains("[REDACTED]"));
    std::env::remove_var("MOCK_CF_FAIL_NAMED");

    // 5. Invalid named request without static_url fails with 400.
    let (st, bad_named) = http_req(
        app,
        "POST",
        "/v1/tunnel/enable",
        Some(tok),
        Some(r#"{"mode":"named","static_url":"http://insecure.example"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        mcp::error_code(&bad_named),
        Some(ErrorCode::ConsentRequired)
    );

    ingress_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn tailscale_check_enable_and_disable_with_mock_binary() {
    let _guard = ENV_LOCK.lock().await;
    let (node, _id, dir) = make_node(None, "TailscaleHost").await;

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

    let ts_calls = dir.path().join("ts_calls.log");
    let mock_ts = write_exec_script(
        dir.path(),
        "mock-tailscale.sh",
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
echo "$@" >> "{ts_calls}"
if [[ "${{1:-}}" == "status" && "${{2:-}}" == "--json" ]]; then
  if [[ "${{MOCK_TS_LOGGED_OUT:-0}}" == "1" ]]; then
    echo '{{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/mock123","Self":{{"DNSName":""}}}}'
  else
    echo '{{"BackendState":"Running","Self":{{"DNSName":"peer-a.tailnet.ts.net."}}}}'
  fi
  exit 0
elif [[ "${{1:-}}" == "funnel" && "${{2:-}}" == "status" ]]; then
  echo '{{"AllowFunnel":{{"peer-a.tailnet.ts.net:443":true}}}}'
  exit 0
elif [[ "${{1:-}}" == "funnel" || "${{1:-}}" == "serve" ]]; then
  exit 0
fi
exit 1
"#,
            ts_calls = ts_calls.display(),
        ),
    );

    let _env = EnvReset::set(&[
        (
            "PEERPACT_TAILSCALE_BIN",
            Some(mock_ts.to_str().expect("utf8")),
        ),
        ("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE", Some("1")),
    ]);

    let tok = "ctrl-tok-ts";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // 1. NeedsLogin -> check reports logged_in=false + auth_url; enable returns 409 Conflict.
    std::env::set_var("MOCK_TS_LOGGED_OUT", "1");
    let (st, chk) = http_req(
        app.clone(),
        "GET",
        "/v1/tunnel/tailscale-check",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(chk["data"]["installed"], true);
    assert_eq!(chk["data"]["running"], false);
    assert_eq!(chk["data"]["logged_in"], false);
    assert_eq!(
        chk["data"]["auth_url"],
        "https://login.tailscale.com/a/mock123"
    );

    let (st, en_err) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/tailscale-enable",
        Some(tok),
        Some(r#"{"tailscale_mode":"funnel"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(en_err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("https://login.tailscale.com/a/mock123"));
    std::env::remove_var("MOCK_TS_LOGGED_OUT");

    // 2. Logged in -> check & enable succeed.
    let (st, chk2) = http_req(
        app.clone(),
        "GET",
        "/v1/tunnel/tailscale-check",
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(chk2["data"]["running"], true);
    assert_eq!(chk2["data"]["logged_in"], true);
    assert_eq!(chk2["data"]["funnel_ready"], true);
    assert_eq!(chk2["data"]["public_url"], "https://peer-a.tailnet.ts.net");

    let (st, en_ok) = http_req(
        app.clone(),
        "POST",
        "/v1/tunnel/tailscale-enable",
        Some(tok),
        Some(r#"{"tailscale_mode":"funnel"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "tailscale enable failed: {en_ok}");
    assert_eq!(en_ok["data"]["enabled"], true);
    assert_eq!(en_ok["data"]["provider"], "tailscale");
    assert_eq!(en_ok["data"]["tailscale_mode"], "funnel");
    assert_eq!(
        en_ok["data"]["effective_url"],
        "https://peer-a.tailnet.ts.net"
    );

    // 3. Disable invokes funnel --bg off.
    let (st, dis) = http_req(app, "POST", "/v1/tunnel/disable", Some(tok), Some("{}")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dis["data"]["enabled"], false);
    assert_eq!(dis["data"]["status"], "stopped");

    let calls = std::fs::read_to_string(&ts_calls).expect("ts calls");
    assert!(calls.contains(&format!("funnel --bg {ingress_port}")));
    assert!(calls.contains("funnel --bg off"));

    ingress_task.abort();
}

#[tokio::test]
async fn node_profile_validation_sync_and_extended_graph_deck_contract() {
    let relay = Relay::new();
    let project_id = "proj-r3-swarm";
    let (node_a, id_a, _dir_a) = make_node(Some((&relay, project_id)), "Alice").await;
    let (node_b, id_b, _dir_b) = make_node(Some((&relay, project_id)), "Bob").await;

    // Pair A and B directly using session establishment.
    let (sess_a, sess_b) = {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        let init = InitiatorHandshake::start(&id_a, &id_b.fingerprint());
        let resp =
            ResponderHandshake::answer(&id_b, &id_a.fingerprint(), init.public_key()).unwrap();
        (
            init.finish(resp.public_key()).unwrap(),
            resp.finish().unwrap(),
        )
    };
    node_a
        .install_persisted_session(&id_b.public(), project_id, "collaborator", sess_a)
        .await;
    node_b
        .install_persisted_session(&id_a.public(), project_id, "collaborator", sess_b)
        .await;
    node_a
        .store
        .upsert_project(project_id, project_id, None)
        .await
        .unwrap();
    node_b
        .store
        .upsert_project(project_id, project_id, None)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO peers (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, last_seen_at, trust_state)
         VALUES (?, ?, 'Bob', 'linux/x86_64', 'collaborator', ?, 1000, 1000, 'pinned')",
    )
    .bind(project_id)
    .bind(&node_b.device_fp)
    .bind(hex::decode(&id_b.public().signing_key).unwrap())
    .execute(node_a.store.pool())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO peers (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, last_seen_at, trust_state)
         VALUES (?, ?, 'Alice', 'linux/x86_64', 'collaborator', ?, 1000, 1000, 'pinned')",
    )
    .bind(project_id)
    .bind(&node_a.device_fp)
    .bind(hex::decode(&id_a.public().signing_key).unwrap())
    .execute(node_b.store.pool())
    .await
    .unwrap();

    let tok = "ctrl-tok-r3";
    let app_a = control_router(ApiState::with_control_token(
        Arc::clone(&node_a),
        Some(tok.to_owned()),
    ));
    let app_b = control_router(ApiState::with_control_token(
        Arc::clone(&node_b),
        Some(tok.to_owned()),
    ));

    // 1. Validation checks on POST /v1/node/profile.
    let (st, _) = http_req(
        app_a.clone(),
        "POST",
        "/v1/node/profile",
        Some(tok),
        Some(r#"{"ai_model":"   "}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = http_req(
        app_a.clone(),
        "POST",
        "/v1/node/profile",
        Some(tok),
        Some(r#"{"ai_model":"model\nbad"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = http_req(
        app_a.clone(),
        "POST",
        "/v1/node/profile",
        Some(tok),
        Some(r#"{"ai_model":"sk-secret12345678"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Valid profile updates on A and B.
    let (st, prof_a) = http_req(
        app_a.clone(),
        "POST",
        "/v1/node/profile",
        Some(tok),
        Some(r#"{"ai_model":"claude-sonnet-4","ai_provider":"anthropic","adapter":"antigravity"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "profile A: {prof_a}");
    assert_eq!(prof_a["data"]["ai_model"], "claude-sonnet-4");

    let (st, prof_b) = http_req(
        app_b.clone(),
        "POST",
        "/v1/node/profile",
        Some(tok),
        Some(r#"{"ai_model":"gpt-5","ai_provider":"openai","adapter":"codex"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "profile B: {prof_b}");

    // Deliver B's PeerFrame::NodeProfile to A.
    let frames_for_a = relay.drain_in(project_id, &node_a.device_fp).unwrap();
    assert_eq!(frames_for_a.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&frames_for_a[0].ciphertext).unwrap();
    node_a
        .handle_inbound_frame(&sealed)
        .await
        .expect("A applies B NodeProfile");

    // 3. Verify sender-binding enforcement (spoofed fingerprint rejected).
    let spoof = PeerFrame::NodeProfile {
        project_id: project_id.to_owned(),
        fingerprint: "deadbeef".to_owned(),
        ai_model: "spoofed-model".to_owned(),
        ai_provider: None,
        adapter: None,
        updated_at_ms: 9_999_999_999_999,
        proto_caps: Vec::new(),
        role_callsign: None,
        mesh_vouchers: Vec::new(),
        session_capsule: None,
    };
    let err = peerpact_node::peer::sync::apply(&node_a, &node_b.device_fp, &spoof)
        .await
        .unwrap_err();
    assert_eq!(err, ErrorCode::ConsentRequired);

    // Verify stale timestamp does not overwrite newer profile.
    let stale = PeerFrame::NodeProfile {
        project_id: project_id.to_owned(),
        fingerprint: node_b.device_fp.clone(),
        ai_model: "old-model".to_owned(),
        ai_provider: None,
        adapter: None,
        updated_at_ms: 1,
        proto_caps: Vec::new(),
        role_callsign: None,
        mesh_vouchers: Vec::new(),
        session_capsule: None,
    };
    let stale_out = peerpact_node::peer::sync::apply(&node_a, &node_b.device_fp, &stale)
        .await
        .expect("stale ignored");
    assert_eq!(stale_out.written, 0);

    // 4. Create a goal & board post so GraphSnapshot sections are populated.
    let g_res = node_a
        .call(
            "peerpact_goal_create",
            &json!({
                "project_id": project_id,
                "title": "Ship Swarm UI",
                "workflow_mode": "swarm"
            }),
        )
        .await;
    assert!(mcp::is_ok(&g_res));
    let b_res = node_a
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": project_id,
                "channel": "general",
                "text": "Hello @all from Alice"
            }),
        )
        .await;
    assert!(mcp::is_ok(&b_res));

    // 5. Inspect GET /v1/graph and GET /v1/deck contracts.
    let (st, graph_resp) = http_req(
        app_a.clone(),
        "GET",
        &format!("/v1/graph?project_id={project_id}"),
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let g = &graph_resp["data"];
    assert_eq!(g["nodes"].as_array().unwrap().len(), 2);
    let self_gn = g["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == node_a.device_fp)
        .unwrap();
    assert_eq!(self_gn["ai_model"], "claude-sonnet-4");
    assert_eq!(self_gn["ai_provider"], "anthropic");
    assert_eq!(self_gn["adapter"], "antigravity");

    let peer_gn = g["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == node_b.device_fp)
        .unwrap();
    assert_eq!(peer_gn["ai_model"], "gpt-5");
    assert_eq!(peer_gn["adapter"], "codex");

    assert!(g["members"].as_array().unwrap().len() == 2);
    assert!(!g["projects"].as_array().unwrap().is_empty());
    assert_eq!(g["plan"]["total_goals"], 1);
    assert!(!g["conversations"].as_array().unwrap().is_empty());
    assert_eq!(g["overview"]["total_members"], 2);
    assert_eq!(g["overview"]["active_goals"], 1);
    assert!(g["tunnel"].is_object());
    assert!(g["flows"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["from_model"] == "claude-sonnet-4"));

    // Verify GET /v1/deck keeps build_deck_overview on data.overview (B4) and GraphOverviewSummary on data.graph.overview!
    let (st, deck_resp) = http_req(
        app_a,
        "GET",
        &format!("/v1/deck?project_id={project_id}"),
        Some(tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let d = &deck_resp["data"];
    assert_eq!(d["local_node"]["ai_model"], "claude-sonnet-4");
    assert!(d["overview"]["attention"].is_array());
    assert!(d["overview"]["counts"].is_object());
    assert_eq!(d["graph"]["overview"]["total_members"], 2);
    assert!(d["tunnel"].is_object());
}

#[tokio::test]
async fn tunnel_rejects_unsafe_static_url_quick_control_token_and_bad_tailscale_dns() {
    let _guard = ENV_LOCK.lock().await;
    let fake_dir = tempfile::tempdir().expect("fake bin dir");
    let ts_log = fake_dir.path().join("ts_bad.json");
    let ts_bin = fake_dir.path().join("tailscale");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"status\" ]; then\n  cat \"{}\"\n  exit 0\nfi\nexit 0\n",
            ts_log.display()
        );
        std::fs::write(&ts_bin, script).expect("write fake ts");
        std::fs::set_permissions(&ts_bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let _env = EnvReset::set(&[
        ("PEERPACT_TAILSCALE_BIN", Some(ts_bin.to_str().unwrap())),
        ("PEERPACT_TUNNEL_STATIC_URL", None),
        ("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE", Some("1")),
    ]);

    let (node, _id, _dir) = make_node(None, "hygiene-node").await;
    let tok = "ctrl-hygiene";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&node),
        Some(tok.to_owned()),
    ));

    // 4a. static_url must be a clean https://host[:port] origin without userinfo, query, fragment, or path.
    for bad_url in [
        "https://user:pass@tunnel.example.com",
        "https://@tunnel.example.com",
        "https://tunnel.example.com?foo=bar",
        "https://tunnel.example.com?",
        "https://tunnel.example.com#frag",
        "https://tunnel.example.com#",
        "https://tunnel.example.com/subpath",
    ] {
        let body = json!({
            "provider": "cloudflare",
            "mode": "quick",
            "static_url": bad_url
        })
        .to_string();
        let (st, resp) = http_req(
            app.clone(),
            "POST",
            "/v1/tunnel/enable",
            Some(tok),
            Some(&body),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_url}");
        assert_eq!(resp["ok"], false);
    }

    // 4b. cloudflare quick mode must reject control characters in token.
    for bad_tok in ["tok\u{0000}evil", "tok\nevil"] {
        let body = json!({
            "provider": "cloudflare",
            "mode": "quick",
            "token": bad_tok
        })
        .to_string();
        let (st, resp) = http_req(
            app.clone(),
            "POST",
            "/v1/tunnel/enable",
            Some(tok),
            Some(&body),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for bad quick token"
        );
        assert_eq!(resp["ok"], false);
    }

    // 4c. tailscale Self.DNSName with whitespace, control chars, or invalid host chars must be rejected.
    for bad_dns in [
        "bad host.tail1234.ts.net.",
        "bad\nhost.tail1234.ts.net.",
        "evil.tail1234.ts.net/path",
        "-bad.tail1234.ts.net.",
        "bad..tail1234.ts.net.",
    ] {
        std::fs::write(
            &ts_log,
            json!({
                "BackendState": "Running",
                "Self": { "DNSName": bad_dns }
            })
            .to_string(),
        )
        .expect("write ts status");
        let (st, resp) = http_req(
            app.clone(),
            "GET",
            "/v1/tunnel/tailscale-check",
            Some(tok),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            resp["data"]["logged_in"], false,
            "bad DNSName {bad_dns:?} must not be accepted as logged_in"
        );
        assert!(
            resp["data"]["dns_name"].is_null(),
            "bad DNSName {bad_dns:?} must be null"
        );
        assert!(
            resp["data"]["public_url"].is_null(),
            "bad DNSName {bad_dns:?} must produce null public_url"
        );
    }
}

#[tokio::test]
async fn composite_sink_preserves_default_relay_token_and_skips_cooldown_without_fallback() {
    use peerpact_node::peer::server::{CompositeSink, RelayHttpSink};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    // 1. Authenticated relay + matching peer_relay.<fp> must reuse default_relay bearer token.
    let auth_relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: false,
        bearer_token: Some("relay-secret-token".to_owned()),
    });
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind relay");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let relay_router = peerpact_relay::relay_router(auth_relay.clone());
    let relay_task = tokio::spawn(async move {
        let _srv = axum::serve(relay_listener, relay_router).await;
    });
    let relay_url = format!("http://{relay_addr}");

    let (node_a, _id_a, _dir_a) = make_node(Some((&auth_relay, "proj-comp")), "comp-a").await;
    let peer_fp = "1122334455667788";
    auth_relay
        .register_in("proj-comp", peer_fp)
        .expect("register peer");
    node_a
        .store
        .set_local(&format!("peer_relay.{peer_fp}"), &format!("{relay_url}/"))
        .await
        .expect("persist peer_relay");

    let default_sink = RelayHttpSink::new(relay_url.clone(), "proj-comp", node_a.device_fp.clone())
        .expect("relay sink")
        .with_signing_key(node_a.signing_secret_bytes())
        .with_bearer_token(Some("relay-secret-token".to_owned()));
    let composite_auth = CompositeSink::for_node(node_a.direct_sink(), Some(default_sink), &node_a);
    composite_auth
        .submit("proj-comp", peer_fp, b"sealed-auth-relay-frame")
        .await
        .expect("matching peer_relay must preserve default_relay bearer_token (no 401)");
    assert_eq!(
        composite_auth.peer_transport_path(peer_fp),
        Some("relay_ws_http")
    );
    relay_task.abort();

    // 2. Without a working relay fallback, direct TCP failure must NOT put peer into 30s cooldown.
    let (node_c, _id_c, _dir_c) = make_node(None, "comp-c").await;
    let tcp_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&tcp_attempts);
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dummy tcp");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_listener.accept().await {
            attempts_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let offline_fp = "ffeeddccbbaa9988";
    node_c
        .direct_sink()
        .register_endpoint(offline_fp, &tcp_addr.to_string())
        .expect("register direct endpoint");
    let composite_no_relay = CompositeSink::for_node(node_c.direct_sink(), None, &node_c);

    // First submit attempts direct TCP and fails (stream closed), no relay fallback exists.
    let err1 = composite_no_relay
        .submit("proj-comp", offline_fp, b"msg-1")
        .await
        .expect_err("offline direct endpoint without relay must fail");
    assert_ne!(err1, ErrorCode::Killed);
    let first_attempts = tcp_attempts.load(Ordering::SeqCst);
    assert!(first_attempts >= 1, "first submit must try direct TCP");

    // Immediate second submit (well inside 30s) MUST retry direct TCP instead of cooldown-suppressing it.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _err2 = composite_no_relay
        .submit("proj-comp", offline_fp, b"msg-2")
        .await
        .expect_err("still offline");
    assert!(
        tcp_attempts.load(Ordering::SeqCst) > first_attempts,
        "second submit without relay fallback must NOT be suppressed by 30s cooldown"
    );
    tcp_task.abort();
}

#[tokio::test]
async fn composite_sink_offline_peer_with_failing_local_ingress_does_not_cooldown_direct_tcp() {
    use peerpact_node::peer::server::CompositeSink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (node, _id, _dir) = make_node(None, "comp-local-ingress").await;

    // Keep the local-ingress URL active, then release the port so its request
    // fails with NotPaired just like an offline embedded ingress relay.
    let ingress_probe = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ingress probe");
    let ingress_port = ingress_probe
        .local_addr()
        .expect("ingress probe addr")
        .port();
    drop(ingress_probe);
    node.set_tunnel_ingress_port(ingress_port)
        .expect("set local ingress port");

    let tcp_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&tcp_attempts);
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dummy tcp");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
    let tcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = tcp_listener.accept().await {
            attempts_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let offline_fp = "0011223344556677";
    node.direct_sink()
        .register_endpoint(offline_fp, &tcp_addr.to_string())
        .expect("register direct endpoint");
    let composite = CompositeSink::for_node(node.direct_sink(), None, &node);

    let err1 = composite
        .submit("proj-comp", offline_fp, b"msg-1")
        .await
        .expect_err("offline peer and local ingress must fail");
    assert_eq!(err1, ErrorCode::NotPaired);
    let first_attempts = tcp_attempts.load(Ordering::SeqCst);
    assert!(first_attempts >= 1, "first submit must try direct TCP");
    assert!(!composite
        .active_cooldowns()
        .iter()
        .any(|(_, route, _, _)| { route == "direct_tcp" }));

    let _err2 = composite
        .submit("proj-comp", offline_fp, b"msg-2")
        .await
        .expect_err("still offline");
    assert!(
        tcp_attempts.load(Ordering::SeqCst) > first_attempts,
        "failing local ingress must not suppress the immediate direct retry"
    );

    tcp_task.abort();
}
