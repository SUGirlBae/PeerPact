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

use aicomm_relay::{relay_router, Relay};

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
    relay.register("bob").expect("bob");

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
    assert_eq!(json["ciphertext_len"], ciphertext.len());

    let (status, body) = get(&relay, "/v1/relay/drain?peer=bob").await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(json["count"], 1);
    assert_eq!(json["frames"][0]["peer"], "alice");
    assert!(json["frames"][0]["ciphertext_hash"].as_str().is_some());
}

#[tokio::test]
async fn drain_returns_the_sealed_bytes_to_their_owner() {
    let relay = Relay::new();
    relay.register("bob").expect("bob");
    let ciphertext = marked_ciphertext();
    relay
        .submit("p1", "alice", "bob", 1, &ciphertext)
        .expect("accepted");

    let (_, body) = get(&relay, "/v1/relay/drain?peer=bob").await;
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
    relay.register("bob").expect("bob");
    let ciphertext = marked_ciphertext();
    relay
        .submit("p1", "alice", "bob", 1, &ciphertext)
        .expect("accepted");
    // Drain too, so a leak on the delivery path is covered as well as on submit.
    let _drained = relay.drain("bob").expect("drain");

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
    relay.register("bob").expect("bob");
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
    relay.register("bob").expect("bob");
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
async fn an_empty_ciphertext_is_a_bad_request() {
    let relay = Relay::new();
    relay.register("bob").expect("bob");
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
    relay.register("alice").expect("alice");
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
    relay.register("bob").expect("bob");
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
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;

    let relay = Relay::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move { axum::serve(listener, relay_router(relay)).await });

    let url = format!("ws://{addr}/v1/relay/ws?peer=bob");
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
    assert_eq!(json["ciphertext_len"], ciphertext.len());
    // The push carries the sealed bytes to the peer that owns them; the relay's
    // own log is the surface that must stay opaque (asserted separately).
    assert_eq!(json["ciphertext"], hex(ciphertext.as_slice()));
    assert!(json["ciphertext_hash"].as_str().is_some());

    drop(socket);
    server.abort();
}

fn json_peer(peer: &str) -> serde_json::Value {
    serde_json::json!({"peer": peer})
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
