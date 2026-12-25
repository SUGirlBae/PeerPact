//! M1-B integration tests: durable event publish-after-commit, P0 UI long-poll,
//! and P1 loopback read-only UI WebSocket (`/ui/events/ws`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::events::UiEvent;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::{Event, EventQueue, Node, Ports};
use peerpact_store::event_store::{
    DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
};
use peerpact_store::{Store, StoreError};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;

fn make_test_node(store: Store) -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = Identity::generate();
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
    (node, dir)
}

fn sample_local_event(
    device_fp: &str,
    stream_id: &str,
    expected_version: i64,
    event_type: &str,
    idem: &str,
) -> NewLocalDomainEvent {
    NewLocalDomainEvent {
        event_id: String::new(),
        schema_version: 1,
        event_type: event_type.to_owned(),
        occurred_at: peerpact_store::now_ms(),
        origin_device_fp: device_fp.to_owned(),
        actor_fp: device_fp.to_owned(),
        team_session_id: String::new(),
        stream_kind: "thread".to_owned(),
        stream_id: stream_id.to_owned(),
        expected_stream_version: expected_version,
        causation_id: String::new(),
        correlation_id: String::new(),
        idempotency_key: idem.to_owned(),
        policy_epoch: 0,
        lifecycle_generation: 0,
        data_classification: DataClassification::PublicLocal,
        provenance: EventProvenance::Native,
        durability: EventDurability::Durable,
        payload: json!({"thread_id": stream_id, "project_id": "proj-1", "title": "Thread"}),
        metadata: json!({}),
        raw_hash: None,
    }
}

async fn spawn_control_server(state: ApiState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let router = control_router(state);
    let handle = tokio::spawn(async move {
        let _serve_res = axum::serve(listener, router).await;
    });
    (addr, handle)
}

async fn read_ws_text(
    socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Value {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .expect("ws recv timeout")
            .expect("ws closed")
            .expect("ws frame");
        match msg {
            WsMessage::Text(text) => {
                return serde_json::from_str(&text).expect("json frame");
            }
            WsMessage::Ping(p) => {
                let _sent = socket.send(WsMessage::Pong(p)).await;
            }
            WsMessage::Pong(_) => continue,
            other => panic!("unexpected ws frame: {other:?}"),
        }
    }
}

async fn mint_event_ticket(state: &ApiState) -> String {
    let app = control_router(state.clone());
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ui/events-ticket")
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let val: Value = serde_json::from_slice(&bytes).expect("json");
    val["data"]["ticket"]
        .as_str()
        .expect("ticket string")
        .to_owned()
}

#[tokio::test]
async fn publish_after_commit_and_crash_recovery_replays_without_loss() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);

    // Invalid event must not commit and must not publish to ui_events.
    let mut invalid = sample_local_event(&node.device_fp, "thr-bad", 0, "thread.opened", "bad-1");
    invalid.schema_version = 99;
    let err = node
        .record_and_publish_local_event(&invalid, "workflow", "proj-1", None)
        .await
        .expect_err("invalid schema rejected");
    assert!(matches!(err, StoreError::EventValidation(_)));
    assert_eq!(node.ui_events.head_seq(), 0);

    // Crash simulation: commit directly to store without notifying ui_events.
    let ev = sample_local_event(&node.device_fp, "thr-1", 0, "thread.opened", "ev-1");
    let committed = node
        .store
        .append_event_and_project(&ev)
        .await
        .expect("commit");
    assert_eq!(committed.event.sequence, 1);
    // ui_events has not seen the committed event yet.
    assert_eq!(node.ui_events.head_seq(), 0);

    // Recovery replays durable committed events deterministically into ui_events.
    let replayed = node
        .replay_durable_events_to_ui(0, 32)
        .await
        .expect("replay");
    assert_eq!(replayed, 1);
    assert_eq!(node.ui_events.head_seq(), 1);
    let pending = node.ui_events.pending_after(0, 16);
    assert_eq!(pending.len(), 1);
    assert!(pending[0].durable);
    assert_eq!(pending[0].durable_seq, Some(1));
    assert_eq!(pending[0].project_id, "proj-1");

    // Normal record_and_publish publishes only after commit.
    let ev2 = sample_local_event(&node.device_fp, "thr-1", 1, "thread.updated", "ev-2");
    let out2 = node
        .record_and_publish_local_event(&ev2, "workflow", "proj-1", Some("thr-1".to_owned()))
        .await
        .expect("ev2");
    assert_eq!(out2.event.sequence, 2);
    assert_eq!(node.ui_events.head_seq(), 2);
}

#[tokio::test]
async fn p0_ui_long_poll_wakes_immediately_times_out_cleanly_and_detects_drops() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state = ApiState::new(node.clone());

    // Short-timeout long-poll returns null cleanly without touching local_device.
    let t0 = tokio::time::Instant::now();
    let res = control_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/v1/events/next?audience=ui&since=0&timeout=1")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.expect("b").to_bytes()).unwrap();
    assert!(body["event"].is_null());
    assert_eq!(body["resync_required"], json!(false));
    assert!(t0.elapsed() >= Duration::from_millis(900));
    assert!(node
        .store
        .get_local("coldstart.cursor")
        .await
        .expect("get_local")
        .is_none());

    // Immediate wakeup when an event is pushed concurrently.
    let node_push = node.clone();
    let waiter = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _pushed = node_push.notify_ui("proj-1", "board", "board.posted", None, false, None);
    });
    let wake = control_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/v1/events/next?audience=ui&since=0&timeout=5")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    let wake_body: Value =
        serde_json::from_slice(&wake.into_body().collect().await.expect("b").to_bytes()).unwrap();
    waiter.await.expect("join");
    assert_eq!(wake_body["event"]["ui_event_seq"], json!(1));
    assert_eq!(wake_body["event"]["panel"], json!("board"));

    // 513+ pushes must evict oldest events and signal resync_required.
    for i in 0..515 {
        let _e = node.notify_ui(
            "proj-1",
            "tasks",
            "task.updated",
            Some(format!("t-{i}")),
            false,
            None,
        );
    }
    let res2 = control_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/v1/events/next?audience=ui&since=1&timeout=1")
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    let body2: Value =
        serde_json::from_slice(&res2.into_body().collect().await.expect("b").to_bytes()).unwrap();
    assert_eq!(body2["resync_required"], json!(true));
    assert!(body2["dropped_events"].as_u64().unwrap() >= 4);
    // Verify event mirroring from EventQueue -> UiEventStream (zero peer prose).
    let eq_with_ui = EventQueue::with_ui_mirror(node.ui_events.clone(), node.device_fp.clone());
    eq_with_ui.push(Event {
        seq: 1,
        project_id: "proj-1".into(),
        channel_id: "general".into(),
        kind: "board.post".into(),
        author_fp: "peer-fp".into(),
        author_name: "Peer".into(),
        body: "SECRET TELEMETRY SHOULD NEVER BE MIRRORED".into(),
        received_at: peerpact_store::now_ms(),
        mentions: vec![],
        tags: vec![],
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    });
    let latest = node
        .ui_events
        .pending_after(body2["event_head_seq"].as_i64().unwrap(), 4);
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].panel, "board");
    assert_eq!(latest[0].kind, "event.board");
}

#[tokio::test]
async fn p1_ws_upgrade_auth_negatives_all_fail_closed() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state =
        ApiState::new(node.clone()).with_ws_timings(Duration::from_secs(5), Duration::from_secs(2));
    let (addr, _srv) = spawn_control_server(state.clone()).await;

    // Helper for raw upgrade HTTP check.
    let app = control_router(state.clone());
    let base_req = |uri: &str| {
        Request::builder()
            .method("GET")
            .uri(uri)
            .header("host", "127.0.0.1:8787")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
    };

    // 1. Non-loopback Host rejected (403).
    let r = app
        .clone()
        .oneshot(
            base_req("/ui/events/ws")
                .header("host", "evil.example:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 2. Evil Origin rejected (403).
    let r = app
        .clone()
        .oneshot(
            base_req("/ui/events/ws")
                .header("origin", "http://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 3. Evil Referer rejected (403).
    let r = app
        .clone()
        .oneshot(
            base_req("/ui/events/ws")
                .header("referer", "http://evil.example/page")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 4. Credential/ticket in query string rejected before upgrade (400).
    for bad in [
        "/ui/events/ws?token=abc",
        "/ui/events/ws?control_token=abc",
        "/ui/events/ws?ticket=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "/ui/events/ws?authorization=Bearer+x",
    ] {
        let r = app
            .clone()
            .oneshot(base_req(bad).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad}"
        );
    }

    // 5. Invalid ticket in first-frame hello -> close 4401.
    let url = format!("ws://{addr}/ui/events/ws");
    let (mut sock, _resp) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("ws connect");
    sock.send(WsMessage::Text(
        json!({"type":"hello","protocol_version":1,"ticket":"not-a-valid-ticket"}).to_string(),
    ))
    .await
    .unwrap();
    let close = tokio::time::timeout(Duration::from_secs(3), sock.next())
        .await
        .expect("timeout")
        .expect("closed")
        .expect("frame");
    assert!(
        matches!(close, WsMessage::Close(Some(ref frame)) if u16::from(frame.code) == 4401),
        "expected close 4401, got {close:?}"
    );

    // 6. Unsupported protocol_version -> close 4400.
    let (mut sock2, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("ws connect 2");
    sock2
        .send(WsMessage::Text(
            json!({"type":"hello","protocol_version":99}).to_string(),
        ))
        .await
        .unwrap();
    let close2 = tokio::time::timeout(Duration::from_secs(3), sock2.next())
        .await
        .expect("timeout")
        .expect("closed")
        .expect("frame");
    assert!(
        matches!(close2, WsMessage::Close(Some(ref frame)) if u16::from(frame.code) == 4400),
        "expected close 4400, got {close2:?}"
    );

    // 7. Single-use ticket succeeds once and is rejected on reuse.
    let ticket = mint_event_ticket(&state).await;
    let (mut sock3, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("ws connect 3");
    sock3
        .send(WsMessage::Text(
            json!({"type":"hello","protocol_version":1,"ticket":ticket,"since_seq":0,"projection_epoch":0})
                .to_string(),
        ))
        .await
        .unwrap();
    let meta = read_ws_text(&mut sock3).await;
    assert_eq!(meta["type"], json!("snapshot-meta"));
    let sync = read_ws_text(&mut sock3).await;
    assert_eq!(sync["type"], json!("synchronized"));
    let _closed = sock3.close(None).await;

    // Reusing the same ticket fails with 4401.
    let (mut sock4, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("ws connect 4");
    sock4
        .send(WsMessage::Text(
            json!({"type":"hello","protocol_version":1,"ticket":ticket}).to_string(),
        ))
        .await
        .unwrap();
    let close4 = tokio::time::timeout(Duration::from_secs(3), sock4.next())
        .await
        .expect("timeout")
        .expect("closed")
        .expect("frame");
    assert!(
        matches!(close4, WsMessage::Close(Some(ref frame)) if u16::from(frame.code) == 4401),
        "expected close 4401 on ticket reuse, got {close4:?}"
    );
}

#[tokio::test]
async fn p1_ws_snapshot_replay_live_race_stale_cursor_resubscribe_and_ack_safety() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state = ApiState::new(node.clone())
        .with_ws_timings(Duration::from_secs(30), Duration::from_secs(3));
    let (addr, _srv) = spawn_control_server(state.clone()).await;

    // Seed 2 events before subscribe.
    let _e1 = node.notify_ui(
        "proj-1",
        "board",
        "board.posted",
        Some("m1".into()),
        true,
        Some(1),
    );
    let _e2 = node.notify_ui(
        "proj-1",
        "tasks",
        "task.updated",
        Some("t1".into()),
        true,
        Some(2),
    );

    let ticket = mint_event_ticket(&state).await;
    let url = format!("ws://{addr}/ui/events/ws");
    let mut req = url.into_client_request().expect("req");
    req.headers_mut()
        .insert("origin", "http://127.0.0.1:8787".parse().unwrap());
    let (mut sock, _) = tokio_tungstenite::connect_async(req)
        .await
        .expect("connect ws");

    sock.send(WsMessage::Text(
        json!({"type":"hello","protocol_version":1,"ticket":ticket,"since_seq":0,"projection_epoch":0}).to_string(),
    ))
    .await
    .unwrap();

    let meta = read_ws_text(&mut sock).await;
    assert_eq!(meta["type"], json!("snapshot-meta"));
    assert_eq!(meta["event_head_seq"], json!(2));

    let replay1 = read_ws_text(&mut sock).await;
    assert_eq!(replay1["type"], json!("invalidate"));
    assert_eq!(replay1["replay"], json!(true));
    assert_eq!(replay1["event"]["ui_event_seq"], json!(1));

    let replay2 = read_ws_text(&mut sock).await;
    assert_eq!(replay2["type"], json!("invalidate"));
    assert_eq!(replay2["replay"], json!(true));
    assert_eq!(replay2["event"]["ui_event_seq"], json!(2));

    let synced = read_ws_text(&mut sock).await;
    assert_eq!(synced["type"], json!("synchronized"));
    assert_eq!(synced["event_head_seq"], json!(2));

    // Live invalidation after synchronized (must be seq 3 exactly once, no duplicate of 2).
    let node_push = node.clone();
    let pusher = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _e3 = node_push.notify_ui(
            "proj-1",
            "workflow",
            "workflow.started",
            None,
            true,
            Some(3),
        );
    });
    let live = read_ws_text(&mut sock).await;
    pusher.await.expect("join");
    assert_eq!(live["type"], json!("invalidate"));
    assert_eq!(live["replay"], json!(false));
    assert_eq!(live["event"]["ui_event_seq"], json!(3));

    // UI ACK and resubscribe with stale cursor (> head) must NOT write local_device/outbox.
    sock.send(WsMessage::Text(
        json!({"type":"ack","ui_event_seq":3}).to_string(),
    ))
    .await
    .unwrap();
    sock.send(WsMessage::Text(
        json!({"type":"resubscribe","since_seq":999,"projection_epoch":0}).to_string(),
    ))
    .await
    .unwrap();
    let snap_req = read_ws_text(&mut sock).await;
    assert_eq!(snap_req["type"], json!("snapshot-required"));
    assert_eq!(
        node.store.get_local("coldstart.cursor").await.unwrap(),
        None,
        "UI ack/resubscribe must never write hook/coldstart cursor"
    );
    let outbox_count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM outbox")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(outbox_count, 0, "UI stream must never enqueue peer outbox");

    // Stale projection epoch triggers snapshot-required.
    let head_now = node.ui_events.head_seq();
    sock.send(WsMessage::Text(
        json!({"type":"resubscribe","since_seq":head_now,"projection_epoch":42}).to_string(),
    ))
    .await
    .unwrap();
    let snap_epoch = read_ws_text(&mut sock).await;
    assert_eq!(snap_epoch["type"], json!("snapshot-required"));

    // Resubscribe with valid cursor recovers cleanly to synchronized.
    let current_epoch = node.ui_events.projection_epoch();
    sock.send(WsMessage::Text(
        json!({"type":"resubscribe","since_seq":head_now,"projection_epoch":current_epoch})
            .to_string(),
    ))
    .await
    .unwrap();
    let meta2 = read_ws_text(&mut sock).await;
    assert_eq!(meta2["type"], json!("snapshot-meta"));
    let sync2 = read_ws_text(&mut sock).await;
    assert_eq!(sync2["type"], json!("synchronized"));
    let _closed = sock.close(None).await;
}

#[tokio::test]
async fn p1_ws_slow_consumer_bounded_and_non_blocking() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state = ApiState::new(node.clone())
        .with_ws_timings(Duration::from_secs(30), Duration::from_secs(3));
    let (addr, _srv) = spawn_control_server(state.clone()).await;
    let url = format!("ws://{addr}/ui/events/ws");

    // Open 2 WS clients: slow client stops reading while bursts > 256 events occur.
    let t1 = mint_event_ticket(&state).await;
    let t2 = mint_event_ticket(&state).await;
    let (mut slow_sock, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("connect slow");
    let (mut healthy_sock, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("connect healthy");
    slow_sock
        .send(WsMessage::Text(
            json!({"type":"hello","protocol_version":1,"ticket":t1}).to_string(),
        ))
        .await
        .unwrap();
    healthy_sock
        .send(WsMessage::Text(
            json!({"type":"hello","protocol_version":1,"ticket":t2}).to_string(),
        ))
        .await
        .unwrap();
    // Drain initial snapshot-meta + synchronized on both.
    let _ = read_ws_text(&mut slow_sock).await;
    let _ = read_ws_text(&mut slow_sock).await;
    let _ = read_ws_text(&mut healthy_sock).await;
    let _ = read_ws_text(&mut healthy_sock).await;

    // Phase A: healthy viewer streams live invalidations while slow viewer does not read.
    let healthy_task = tokio::spawn(async move {
        let mut count = 0usize;
        while count < 5 {
            let frame = read_ws_text(&mut healthy_sock).await;
            if frame["type"] == "invalidate" {
                count += 1;
            }
            if frame["type"] == "snapshot-required" {
                break;
            }
        }
        count
    });

    for i in 0..10 {
        let _ev: UiEvent = node.notify_ui(
            "proj-1",
            "tasks",
            "task.updated",
            Some(format!("t-a-{i}")),
            false,
            None,
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let healthy_seen = healthy_task.await.expect("healthy task");
    assert!(
        healthy_seen >= 5,
        "healthy viewer must keep receiving invalidations"
    );

    // Phase B: burst of 600 events (> 512 capacity and > 256 outbox frame cap) must never block
    // ui_events.push and must force the slow consumer onto bounded snapshot-required.
    let push_start = tokio::time::Instant::now();
    for i in 0..600 {
        let _ev: UiEvent = node.notify_ui(
            "proj-1",
            "tasks",
            "task.updated",
            Some(format!("t-{i}")),
            false,
            None,
        );
    }
    assert!(
        push_start.elapsed() < Duration::from_millis(500),
        "ui_events.push must never block on slow WS consumers"
    );

    let mut saw_snapshot_required = false;
    for _ in 0..32 {
        let frame = read_ws_text(&mut slow_sock).await;
        if frame["type"] == "snapshot-required" {
            saw_snapshot_required = true;
            break;
        }
    }
    assert!(
        saw_snapshot_required,
        "slow consumer must hit bounded snapshot-required"
    );
    use std::sync::atomic::Ordering;
    assert!(
        state
            .metrics
            .ui_ws_slow_consumers_total
            .load(Ordering::Relaxed)
            >= 1
    );
    assert!(state.metrics.ui_ws_resyncs_total.load(Ordering::Relaxed) >= 1);
    let _closed = slow_sock.close(None).await;
}

#[tokio::test]
async fn p1_ws_kill_switch_revocation_and_shutdown_close_active_streams_and_drop_gauge() {
    use std::sync::atomic::Ordering;

    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state = ApiState::new(node.clone())
        .with_ws_timings(Duration::from_secs(30), Duration::from_secs(3));
    let (addr, _srv) = spawn_control_server(state.clone()).await;
    let url = format!("ws://{addr}/ui/events/ws");

    // 1. Revocation closes active socket with 4401, then gauge returns to 0.
    let t1 = mint_event_ticket(&state).await;
    let (mut s1, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("connect 1");
    s1.send(WsMessage::Text(
        json!({"type":"hello","protocol_version":1,"ticket":t1}).to_string(),
    ))
    .await
    .unwrap();
    let _ = read_ws_text(&mut s1).await;
    let _ = read_ws_text(&mut s1).await;
    assert_eq!(
        state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        1
    );
    let _new_gen = state.revoke_ui_auth();
    let close1 = tokio::time::timeout(Duration::from_secs(3), s1.next())
        .await
        .expect("timeout")
        .expect("closed")
        .expect("frame");
    assert!(matches!(close1, WsMessage::Close(Some(frame)) if u16::from(frame.code) == 4401));
    for _ in 0..40 {
        if state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed)
            == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        0
    );

    // 2. Shutdown closes active socket with 1001 (mint fresh ticket after revocation).
    let t2 = mint_event_ticket(&state).await;
    let (mut s2, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .expect("connect 2");
    s2.send(WsMessage::Text(
        json!({"type":"hello","protocol_version":1,"ticket":t2}).to_string(),
    ))
    .await
    .unwrap();
    let _ = read_ws_text(&mut s2).await;
    let _ = read_ws_text(&mut s2).await;
    assert_eq!(
        state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        1
    );
    state.trigger_ws_shutdown();
    let close2 = tokio::time::timeout(Duration::from_secs(3), s2.next())
        .await
        .expect("timeout")
        .expect("closed")
        .expect("frame");
    assert!(matches!(close2, WsMessage::Close(Some(frame)) if u16::from(frame.code) == 1001));
    for _ in 0..40 {
        if state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed)
            == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        0
    );

    // 3. Kill switch closes active socket with 4403 and blocks new upgrades with 503.
    let state2 = ApiState::new(node.clone())
        .with_ws_timings(Duration::from_secs(30), Duration::from_secs(3));
    let (addr2, _srv2) = spawn_control_server(state2.clone()).await;
    let url2 = format!("ws://{addr2}/ui/events/ws");
    let t3 = mint_event_ticket(&state2).await;
    let (mut s3, _) = tokio_tungstenite::connect_async(url2.as_str())
        .await
        .expect("connect 3");
    s3.send(WsMessage::Text(
        json!({"type":"hello","protocol_version":1,"ticket":t3}).to_string(),
    ))
    .await
    .unwrap();
    let _ = read_ws_text(&mut s3).await;
    let _ = read_ws_text(&mut s3).await;
    assert_eq!(
        state2
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        1
    );
    node.kill_switch.engage();
    let close3 = tokio::time::timeout(Duration::from_secs(3), s3.next())
        .await
        .expect("timeout")
        .expect("closed")
        .expect("frame");
    assert!(matches!(close3, WsMessage::Close(Some(frame)) if u16::from(frame.code) == 4403));

    // New upgrade refused with 503 when kill switch engaged.
    let app = control_router(state2.clone());
    let r = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/ui/events/ws")
                .header("host", "127.0.0.1:8787")
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Active gauge returns to 0 after all connections close/drop.
    for _ in 0..40 {
        if state2
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed)
            == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        state
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        0,
        "active WS gauge must return to 0 after revoke/shutdown"
    );
    assert_eq!(
        state2
            .metrics
            .ui_ws_connections_active
            .load(Ordering::Relaxed),
        0,
        "active WS gauge must return to 0 after kill switch"
    );
    let rendered = state2.metrics.render();
    assert!(rendered.contains("peerpact_ui_ws_connections_active 0"));
    assert!(rendered.contains("peerpact_ui_ws_resyncs_total"));
    assert!(rendered.contains("peerpact_ui_ws_slow_consumers_total"));
}

#[tokio::test]
async fn p0_ui_long_poll_next_returns_immediate_resync_required_for_stale_cursor() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state = ApiState::new(node.clone())
        .with_ws_timings(Duration::from_secs(30), Duration::from_secs(3));
    let app = control_router(state.clone());

    let _ev = node.notify_ui(
        "proj-1",
        "board",
        "board.posted",
        Some("m1".into()),
        true,
        Some(1),
    );
    let fut = app.oneshot(
        Request::builder()
            .method("GET")
            .uri("/v1/events/next?audience=ui&since=999&timeout=30")
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap(),
    );
    // Poll once with a no-op waker instead of checking wall-clock elapsed time
    // (`tokio`'s `test-util` feature for `time::pause()` is not enabled in this
    // workspace). The stale-cursor fast path must resolve synchronously without
    // parking on `wait_for` or any timer, so single-poll readiness is strictly
    // stronger than `<500ms` and immune to CPU scheduling jitter.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let resp = match std::future::Future::poll(std::pin::pin!(fut), &mut cx) {
        std::task::Poll::Ready(result) => result.unwrap(),
        std::task::Poll::Pending => {
            panic!("must return immediately on stale cursor instead of blocking")
        }
    };
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["resync_required"], json!(true));
    assert!(body["event"].is_null());
    assert_eq!(body["event_head_seq"], json!(1));
}

#[tokio::test]
async fn p0_ui_long_poll_resyncs_immediately_for_stale_boot_epoch_even_with_valid_cursor() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("store");
    let (node, _dir) = make_test_node(store);
    let state = ApiState::new(node.clone());
    let stale = node.ui_events.projection_epoch().saturating_add(1);
    let uri = format!(
        "/v1/events/next?audience=ui&project_id=proj-1&since=0&timeout=30&projection_epoch={stale}"
    );
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        control_router(state).oneshot(
            Request::builder()
                .uri(uri)
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .expect("request"),
        ),
    )
    .await
    .expect("stale epoch must not long-poll")
    .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("JSON");
    assert_eq!(value["resync_required"], true);
    assert_eq!(value["projection_epoch"], node.ui_events.projection_epoch());
    assert!(value["event"].is_null());
}
