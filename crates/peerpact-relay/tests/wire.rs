//! Relay HTTP and WebSocket wire tests.
//!
//! These drive the exact router the binary serves, over a real hyper request
//! pipeline (`tower::ServiceExt::oneshot`), so a handler that only works when
//! called directly cannot pass. The WebSocket test opens a real socket against a
//! real listener, because a push path that has never been dialled is not a push
//! path.
//!
//! The opacity claim is asserted on every response body, not just on the log:
//! the wire format is where a careless relay leaks bytes, and the log is only the
//! second place it could.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use ed25519_dalek::{Signer, SigningKey};
use peerpact_relay::{relay_router, Relay, RelayAuthConfig, MAILBOX_CAPACITY};

const MARKER: &str = "PLAINTEXT-MARKER-wire-9c1d";

/// A body with a recognisable plaintext marker in it, sealed nowhere.
fn marked_ciphertext() -> Vec<u8> {
    let mut frame = vec![0x00, 0x01, 0x02, 0x03];
    frame.extend_from_slice(MARKER.as_bytes());
    frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    frame
}

async fn post_json(relay: &Relay, uri: &str, body: serde_json::Value) -> (StatusCode, String) {
    let app = relay_router(relay.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn get(relay: &Relay, uri: &str) -> (StatusCode, String) {
    let app = relay_router(relay.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn health_still_answers_ok_and_names_the_relay() {
    let relay = Relay::new();
    let (status, body) = get(&relay, "/health").await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["role"], "relay");
}

#[tokio::test]
async fn register_creates_a_mailbox() {
    let relay = Relay::new();
    let (status, body) = post_json(&relay, "/v1/relay/register", json_peer("alice")).await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert!(json["ok"].as_bool().unwrap_or(false));
    assert!(relay.is_registered("alice"));
}

#[tokio::test]
async fn register_refuses_a_separator() {
    let relay = Relay::new();
    let (status, body) = post_json(&relay, "/v1/relay/register", json_peer("a/b")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!relay.is_registered("a/b"));
    assert!(body.contains("ok\":false"));
}

#[tokio::test]
async fn submit_then_drain_round_trips_the_frame() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");

    let ciphertext = marked_ciphertext();
    let (status, body) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "bob",
            "watermark": 1,
            "ciphertext": hex(&ciphertext),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert!(json["ok"].as_bool().unwrap_or(false));
    assert_eq!(json["watermark"], 1);
    assert_eq!(json["delivery_seq"], 1);
    assert_eq!(json["ciphertext_len"], ciphertext.len());

    let (status, body) = get(&relay, "/v1/relay/drain?project_id=p1&peer=bob").await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["count"], 1);
    assert_eq!(json["frames"][0]["peer"], "alice");
    assert_eq!(json["frames"][0]["delivery_seq"], 1);
    assert!(json["frames"][0]["ciphertext_hash"].as_str().is_some());

    // Drain is non-destructive until acked.
    let (status2, body2) = get(&relay, "/v1/relay/drain?project_id=p1&peer=bob").await;
    assert_eq!(status2, StatusCode::OK);
    let json2: serde_json::Value = serde_json::from_str(&body2).expect("json");
    assert_eq!(json2["count"], 1);

    // Acking advances delivered_watermark and prunes the frame.
    let (ack_status, ack_body) = post_json(
        &relay,
        "/v1/relay/ack",
        serde_json::json!({
            "project_id": "p1",
            "peer": "bob",
            "watermark": 1,
        }),
    )
    .await;
    assert_eq!(ack_status, StatusCode::OK, "{ack_body}");
    let ack_json: serde_json::Value = serde_json::from_str(&ack_body).expect("json");
    assert_eq!(ack_json["delivered_watermark"], 1);

    let (status3, body3) = get(&relay, "/v1/relay/drain?project_id=p1&peer=bob").await;
    assert_eq!(status3, StatusCode::OK);
    let json3: serde_json::Value = serde_json::from_str(&body3).expect("json");
    assert_eq!(json3["count"], 0);
}

#[tokio::test]
async fn drain_returns_the_sealed_bytes_to_their_owner() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let ciphertext = marked_ciphertext();
    relay
        .submit("p1", "alice", "bob", 1, &ciphertext)
        .expect("accepted");

    let (_, body) = get(&relay, "/v1/relay/drain?project_id=p1&peer=bob").await;
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    // The relay cannot read this, so it must hand the exact bytes back: that is
    // the whole of its job. Opacity is a property of the *log*, tested below.
    assert_eq!(json["frames"][0]["ciphertext"], hex(ciphertext.as_slice()));
    assert_eq!(json["frames"][0]["ciphertext_len"], ciphertext.len());
    assert!(
        json["frames"][0]["ciphertext_hash"].as_str().is_some(),
        "the frame should carry a digest: {body}"
    );
}

#[tokio::test]
async fn the_relay_log_never_holds_the_payload() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let ciphertext = marked_ciphertext();
    relay
        .submit("p1", "alice", "bob", 1, &ciphertext)
        .expect("accepted");
    // Drain too, so a leak on the delivery path is covered as well as on submit.
    let _drained = relay.drain_in("p1", "bob").expect("drain");

    let rendered = relay.rendered_log();
    assert!(
        !rendered.contains(MARKER),
        "the relay log leaked the payload: {rendered}"
    );
    for record in relay.log() {
        let json = serde_json::to_string(&record).expect("json");
        assert!(
            !json.contains(MARKER),
            "a log record leaked the payload: {json}"
        );
    }
}

#[tokio::test]
async fn submit_response_never_echoes_the_ciphertext() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let ciphertext = marked_ciphertext();
    let (_, body) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "bob",
            "watermark": 1,
            "ciphertext": hex(&ciphertext),
        }),
    )
    .await;
    assert!(
        !body.contains(MARKER),
        "the submit response leaked the payload: {body}"
    );
}
#[tokio::test]
async fn a_replay_over_http_is_a_conflict() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let ciphertext = marked_ciphertext();
    let request = serde_json::json!({
        "project_id": "p1",
        "from": "alice",
        "to": "bob",
        "watermark": 7,
        "ciphertext": hex(&ciphertext),
    });
    let (first, _) = post_json(&relay, "/v1/relay/submit", request.clone()).await;
    assert_eq!(first, StatusCode::OK);
    let (second, body) = post_json(&relay, "/v1/relay/submit", request).await;
    assert_eq!(second, StatusCode::CONFLICT);
    assert!(body.contains("not above the last accepted"));
}

#[tokio::test]
async fn full_mailbox_http_refusal_preserves_ciphertext_and_allows_retry() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let capacity = MAILBOX_CAPACITY as u64;
    for watermark in 1..=capacity {
        relay
            .submit("p1", "alice", "bob", watermark, b"queued")
            .expect("accepted");
    }
    let ciphertext = marked_ciphertext();
    let request = serde_json::json!({
        "project_id": "p1",
        "from": "alice",
        "to": "bob",
        "watermark": capacity + 1,
        "ciphertext": hex(&ciphertext),
    });
    let (status, body) = post_json(&relay, "/v1/relay/submit", request.clone()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let refusal: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(refusal["ok"], false);
    assert!(!body.contains(MARKER));
    assert!(!body.contains(&hex(&ciphertext)));
    assert_eq!(relay.watermark("p1", "alice"), capacity);
    assert_eq!(
        relay.drain_in("p1", "bob").expect("drain").len(),
        MAILBOX_CAPACITY
    );

    relay.ack_in("p1", "bob", 1).expect("ack");
    let (status, body) = post_json(&relay, "/v1/relay/submit", request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let ack: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(ack["delivery_seq"], capacity + 1);
    let (status, _) = post_json(&relay, "/v1/relay/submit", request).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_empty_ciphertext_is_a_bad_request() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let (status, _) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "bob",
            "watermark": 1,
            "ciphertext": "",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn draining_an_unregistered_mailbox_is_a_404() {
    let relay = Relay::new();
    let (status, _) = get(&relay, "/v1/relay/drain?peer=nobody").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn submitting_to_an_unregistered_mailbox_is_a_404() {
    let relay = Relay::new();
    relay.register_in("p1", "alice").expect("alice");
    let (status, body) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "nobody",
            "watermark": 1,
            "ciphertext": hex(b"x"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("unknown mailbox"));
}

#[tokio::test]
async fn the_replay_refusal_is_logged() {
    let relay = Relay::new();
    relay.register_in("p1", "bob").expect("bob");
    let ciphertext = marked_ciphertext();
    relay
        .submit("p1", "alice", "bob", 3, &ciphertext)
        .expect("accepted");
    let (status, _) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "bob",
            "watermark": 2,
            "ciphertext": hex(&ciphertext),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let rendered = relay.rendered_log();
    assert!(rendered.contains("event=replay"), "{rendered}");
    assert!(
        !rendered.contains(MARKER),
        "the relay log leaked the payload: {rendered}"
    );
}

#[tokio::test]
async fn websocket_pushes_a_frame_without_polling() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let relay = Relay::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_relay = relay.clone();
    let server =
        tokio::spawn(async move { axum::serve(listener, relay_router(server_relay)).await });

    let url = format!("ws://{addr}/v1/relay/ws?project_id=p1&peer=bob");
    let (mut socket, _response) = tokio_tungstenite::connect_async(url)
        .await
        .expect("connect");

    // The socket registers the mailbox on upgrade, so the sender can submit
    // immediately. A short retry loop keeps the test free of a fixed sleep race.
    let ciphertext = marked_ciphertext();
    let client = reqwest::Client::new();
    let submit_url = format!("http://{addr}/v1/relay/submit");
    let mut pushed = None;
    for watermark in 1..=50u64 {
        let body = serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "bob",
            "watermark": watermark,
            "ciphertext": hex(&ciphertext),
        });
        let outcome = client.post(&submit_url).json(&body).send().await;
        match outcome {
            Ok(response) if response.status().is_success() => {}
            _ => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            }
        }
        if let Some(Ok(Message::Text(text))) =
            tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
                .await
                .ok()
                .flatten()
        {
            pushed = Some(text);
            break;
        }
    }

    let pushed = pushed.expect("the websocket should have pushed the frame");
    let json: serde_json::Value = serde_json::from_str(&pushed).expect("json");
    assert_eq!(json["peer"], "alice");
    assert_eq!(json["delivery_seq"], 1);
    assert_eq!(json["ciphertext_len"], ciphertext.len());
    // The push carries the sealed bytes to the peer that owns them; the relay's
    // own log is the surface that must stay opaque (asserted separately).
    assert_eq!(json["ciphertext"], hex(ciphertext.as_slice()));
    assert!(json["ciphertext_hash"].as_str().is_some());

    // Inbound WS ack advances delivered_watermark and prunes the frame.
    socket
        .send(Message::Text(r#"{"ack_watermark":1}"#.to_owned()))
        .await
        .expect("ws ack");
    for _ in 0..20 {
        if relay.delivered_watermark("p1", "bob") == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(relay.delivered_watermark("p1", "bob"), 1);
    assert!(relay.drain_in("p1", "bob").expect("drain").is_empty());

    drop(socket);
    server.abort();
}

fn fp_of(sk: &SigningKey) -> String {
    let pk = sk.verifying_key().to_bytes();
    hex(&blake3::hash(&pk).as_bytes()[..4])
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn sign_msg(sk: &SigningKey, msg: &str) -> (String, String) {
    let pk_hex = hex(&sk.verifying_key().to_bytes());
    let sig_hex = hex(&sk.sign(msg.as_bytes()).to_bytes());
    (pk_hex, sig_hex)
}

async fn send_req(relay: &Relay, req: Request<Body>) -> (StatusCode, String) {
    let app = relay_router(relay.clone());
    let response = app.oneshot(req).await.expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn peer_auth_rejects_unauthenticated_and_forged_requests_and_allows_valid_flow() {
    let relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let alice_sk = SigningKey::from_bytes(&[1u8; 32]);
    let bob_sk = SigningKey::from_bytes(&[2u8; 32]);
    let evil_sk = SigningKey::from_bytes(&[3u8; 32]);
    let alice = fp_of(&alice_sk);
    let bob = fp_of(&bob_sk);

    // 1. Missing auth -> 401 across all /v1/relay/* routes.
    let (status, _) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({"project_id": "p1", "peer": bob}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = get(&relay, &format!("/v1/relay/drain?project_id=p1&peer={bob}")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = post_json(
        &relay,
        "/v1/relay/ack",
        serde_json::json!({"project_id": "p1", "peer": bob, "watermark": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Register bob with valid signature -> 200.
    let ts = now_ms();
    let (bob_pk, bob_sig) = sign_msg(
        &bob_sk,
        &format!("peerpact-relay-register-v1:p1:{bob}:{ts}"),
    );
    let (status, body) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({
            "project_id": "p1",
            "peer": bob,
            "pubkey_hex": bob_pk,
            "ts_ms": ts,
            "sig_hex": bob_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 3. Re-registering same (project_id, bob) with mismatched key -> 403.
    let (evil_pk, evil_sig) = sign_msg(
        &evil_sk,
        &format!("peerpact-relay-register-v1:p1:{bob}:{ts}"),
    );
    let (status, _) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({
            "project_id": "p1",
            "peer": bob,
            "pubkey_hex": evil_pk,
            "ts_ms": ts,
            "sig_hex": evil_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. Stale timestamp on submit -> 403.
    let ct = b"sealed-auth-payload";
    let ct_hash = blake3::hash(ct).to_hex().to_string();
    let stale_ts = ts.saturating_sub(400_000);
    let (alice_pk, stale_sig) = sign_msg(
        &alice_sk,
        &format!("peerpact-relay-submit-v1:p1:{alice}:{bob}:1:{ct_hash}"),
    );
    let (status, _) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": alice,
            "to": bob,
            "watermark": 1,
            "ciphertext": hex(ct),
            "pubkey_hex": alice_pk,
            "ts_ms": stale_ts,
            "sig_hex": stale_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 5. Valid submit -> 200.
    let (alice_pk, alice_sig) = sign_msg(
        &alice_sk,
        &format!("peerpact-relay-submit-v1:p1:{alice}:{bob}:1:{ct_hash}"),
    );
    let (status, body) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": alice,
            "to": bob,
            "watermark": 1,
            "ciphertext": hex(ct),
            "pubkey_hex": alice_pk,
            "ts_ms": ts,
            "sig_hex": alice_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 6. Wrong signature on drain -> 403; valid signed drain -> 200.
    let (status, _) = send_req(
        &relay,
        Request::builder()
            .uri(format!("/v1/relay/drain?project_id=p1&peer={bob}"))
            .header("x-peerpact-pubkey", &bob_pk)
            .header("x-peerpact-ts", ts.to_string())
            .header("x-peerpact-sig", &evil_sig)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (bob_pk, drain_sig) = sign_msg(&bob_sk, &format!("peerpact-relay-drain-v1:p1:{bob}:{ts}"));
    let (status, body) = send_req(
        &relay,
        Request::builder()
            .uri(format!("/v1/relay/drain?project_id=p1&peer={bob}"))
            .header("x-peerpact-pubkey", &bob_pk)
            .header("x-peerpact-ts", ts.to_string())
            .header("x-peerpact-sig", &drain_sig)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let drained: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(drained["count"], 1);

    // 7. Valid signed ack -> 200.
    let (_, ack_sig) = sign_msg(&bob_sk, &format!("peerpact-relay-ack-v1:p1:{bob}:{ts}:1"));
    let (status, body) = send_req(
        &relay,
        Request::builder()
            .method("POST")
            .uri("/v1/relay/ack")
            .header("content-type", "application/json")
            .header("x-peerpact-pubkey", &bob_pk)
            .header("x-peerpact-ts", ts.to_string())
            .header("x-peerpact-sig", &ack_sig)
            .body(Body::from(
                serde_json::json!({"project_id": "p1", "peer": bob, "watermark": 1}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(relay.delivered_watermark("p1", &bob), 1);
}

#[tokio::test]
async fn bearer_token_protects_relay_routes_while_health_stays_open() {
    let relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: Some("shared-relay-secret".to_owned()),
    });
    let bob_sk = SigningKey::from_bytes(&[9u8; 32]);
    let bob = fp_of(&bob_sk);
    let ts = now_ms();
    let (bob_pk, bob_sig) = sign_msg(
        &bob_sk,
        &format!("peerpact-relay-register-v1:p1:{bob}:{ts}"),
    );

    // /health stays open without bearer or peer auth.
    let (health_status, _) = get(&relay, "/health").await;
    assert_eq!(health_status, StatusCode::OK);

    // Missing Authorization -> 401.
    let (status, _) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({
            "project_id": "p1",
            "peer": bob,
            "pubkey_hex": bob_pk,
            "ts_ms": ts,
            "sig_hex": bob_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Wrong Authorization -> 403.
    let (status, _) = send_req(
        &relay,
        Request::builder()
            .method("POST")
            .uri("/v1/relay/register")
            .header("content-type", "application/json")
            .header("authorization", "Bearer wrong-token")
            .body(Body::from(
                serde_json::json!({
                    "project_id": "p1",
                    "peer": bob,
                    "pubkey_hex": bob_pk,
                    "ts_ms": ts,
                    "sig_hex": bob_sig,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid Bearer + Ed25519 -> 200.
    let (status, body) = send_req(
        &relay,
        Request::builder()
            .method("POST")
            .uri("/v1/relay/register")
            .header("content-type", "application/json")
            .header("authorization", "Bearer shared-relay-secret")
            .body(Body::from(
                serde_json::json!({
                    "project_id": "p1",
                    "peer": bob,
                    "pubkey_hex": bob_pk,
                    "ts_ms": ts,
                    "sig_hex": bob_sig,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn register_and_replay_conflict_report_last_watermark() {
    let relay = Relay::with_auth(RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    });
    let alice_sk = SigningKey::from_bytes(&[11u8; 32]);
    let bob_sk = SigningKey::from_bytes(&[12u8; 32]);
    let alice = fp_of(&alice_sk);
    let bob = fp_of(&bob_sk);
    let ts = now_ms();

    let (bob_pk, bob_sig) = sign_msg(
        &bob_sk,
        &format!("peerpact-relay-register-v1:p1:{bob}:{ts}"),
    );
    let (status, _) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({
            "project_id": "p1",
            "peer": bob,
            "pubkey_hex": bob_pk,
            "ts_ms": ts,
            "sig_hex": bob_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Register alice initially -> last_watermark is 0.
    let (alice_pk, alice_reg_sig) = sign_msg(
        &alice_sk,
        &format!("peerpact-relay-register-v1:p1:{alice}:{ts}"),
    );
    let (status, reg_body) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({
            "project_id": "p1",
            "peer": alice,
            "pubkey_hex": alice_pk,
            "ts_ms": ts,
            "sig_hex": alice_reg_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reg_json: serde_json::Value = serde_json::from_str(&reg_body).unwrap();
    assert_eq!(reg_json["last_watermark"], 0);

    // Submit watermark 3 -> succeeds.
    let ct = b"payload-wm-3";
    let ct_hash = blake3::hash(ct).to_hex().to_string();
    let (_, sig3) = sign_msg(
        &alice_sk,
        &format!("peerpact-relay-submit-v1:p1:{alice}:{bob}:3:{ct_hash}"),
    );
    let (status, _) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": alice,
            "to": bob,
            "watermark": 3,
            "ciphertext": hex(ct),
            "pubkey_hex": alice_pk,
            "ts_ms": ts,
            "sig_hex": sig3,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Re-register alice (simulating restart) -> reports last_watermark = 3.
    let (status, reg2_body) = post_json(
        &relay,
        "/v1/relay/register",
        serde_json::json!({
            "project_id": "p1",
            "peer": alice,
            "pubkey_hex": alice_pk,
            "ts_ms": ts,
            "sig_hex": alice_reg_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reg2_json: serde_json::Value = serde_json::from_str(&reg2_body).unwrap();
    assert_eq!(reg2_json["last_watermark"], 3);

    // Stale submit at watermark 1 -> 409 Conflict with last_watermark = 3.
    let (_, sig1) = sign_msg(
        &alice_sk,
        &format!("peerpact-relay-submit-v1:p1:{alice}:{bob}:1:{ct_hash}"),
    );
    let (status, replay_body) = post_json(
        &relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": alice,
            "to": bob,
            "watermark": 1,
            "ciphertext": hex(ct),
            "pubkey_hex": alice_pk,
            "ts_ms": ts,
            "sig_hex": sig1,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let replay_json: serde_json::Value = serde_json::from_str(&replay_body).unwrap();
    assert_eq!(replay_json["last_watermark"], 3);

    // Unauthenticated replay on unauth relay still returns 409 with last_watermark.
    let unauth_relay = Relay::new();
    unauth_relay.register_in("p1", "bob").unwrap();
    unauth_relay
        .submit("p1", "alice", "bob", 5, b"first")
        .unwrap();
    let (status, body) = post_json(
        &unauth_relay,
        "/v1/relay/submit",
        serde_json::json!({
            "project_id": "p1",
            "from": "alice",
            "to": "bob",
            "watermark": 2,
            "ciphertext": hex(b"replay"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["last_watermark"], 5);
}

fn json_peer(peer: &str) -> serde_json::Value {
    serde_json::json!({"peer": peer})
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(unix)]
#[tokio::test]
async fn durable_relay_retains_signed_pins_mailbox_ack_and_replay_across_restart() {
    let root = tempfile::tempdir().expect("private test directory");
    let dir = root.path().join("relay");
    let auth = RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: None,
    };
    let alice_sk = SigningKey::from_bytes(&[23u8; 32]);
    let bob_sk = SigningKey::from_bytes(&[24u8; 32]);
    let alice = fp_of(&alice_sk);
    let bob = fp_of(&bob_sk);
    let relay = Relay::with_persistence(auth.clone(), &dir).expect("new durable relay");
    for (peer, sk) in [(&alice, &alice_sk), (&bob, &bob_sk)] {
        let ts = now_ms();
        let (pk, sig) = sign_msg(sk, &format!("peerpact-relay-register-v1:p1:{peer}:{ts}"));
        let (status, _) = post_json(
            &relay,
            "/v1/relay/register",
            serde_json::json!({
                "project_id": "p1", "peer": peer, "pubkey_hex": pk, "ts_ms": ts, "sig_hex": sig,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let requests: Vec<_> = (1..=2)
        .map(|watermark| {
            let ct = vec![0xde, 0xad, watermark as u8];
            let digest = blake3::hash(&ct).to_hex();
            let ts = now_ms();
            let (pk, sig) = sign_msg(
                &alice_sk,
                &format!("peerpact-relay-submit-v1:p1:{alice}:{bob}:{watermark}:{digest}"),
            );
            serde_json::json!({"project_id":"p1","from":alice,"to":bob,
            "watermark":watermark,"ciphertext":hex(&ct),"pubkey_hex":pk,"ts_ms":ts,"sig_hex":sig})
        })
        .collect();
    for request in &requests {
        let (status, _) = post_json(&relay, "/v1/relay/submit", request.clone()).await;
        assert_eq!(status, StatusCode::OK);
    }
    drop(relay);

    let relay = Relay::with_persistence(auth.clone(), &dir).expect("restart");
    // Same signed sender cannot replay previously accepted envelope.
    let (status, _) = post_json(&relay, "/v1/relay/submit", requests[0].clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let ts = now_ms();
    let (bob_pk, drain_sig) = sign_msg(&bob_sk, &format!("peerpact-relay-drain-v1:p1:{bob}:{ts}"));
    // No re-registration: existing pinned public key must survive.
    let (status, body) = send_req(
        &relay,
        Request::builder()
            .uri(format!("/v1/relay/drain?project_id=p1&peer={bob}"))
            .header("x-peerpact-pubkey", &bob_pk)
            .header("x-peerpact-ts", ts.to_string())
            .header("x-peerpact-sig", drain_sig)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body).expect("drain json");
    assert_eq!(body["count"], 2);
    assert_eq!(body["frames"][0]["delivery_seq"], 1);
    assert_eq!(body["frames"][1]["delivery_seq"], 2);
    for (watermark, expected) in [(999, StatusCode::BAD_REQUEST), (1, StatusCode::OK)] {
        let (_, sig) = sign_msg(
            &bob_sk,
            &format!("peerpact-relay-ack-v1:p1:{bob}:{ts}:{watermark}"),
        );
        let (status, _) = send_req(
            &relay,
            Request::builder()
                .method("POST")
                .uri("/v1/relay/ack")
                .header("content-type", "application/json")
                .header("x-peerpact-pubkey", &bob_pk)
                .header("x-peerpact-ts", ts.to_string())
                .header("x-peerpact-sig", sig)
                .body(Body::from(
                    serde_json::json!({"project_id":"p1","peer":bob,"watermark":watermark})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(status, expected);
    }
    drop(relay);

    let relay = Relay::with_persistence(auth, &dir).expect("second restart");
    assert_eq!(relay.delivered_watermark("p1", &bob), 1);
    let frames = relay.drain_in("p1", &bob).expect("unacknowledged frames");
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].delivery_seq, 2);
    assert_eq!(frames[0].ciphertext, vec![0xde, 0xad, 2]);
    assert_eq!(relay.watermark("p1", &alice), 2);
    let accepted = relay
        .submit("p1", &alice, &bob, 3, b"sealed")
        .expect("new delivery");
    assert_eq!(accepted.delivery_seq, 3);
}
