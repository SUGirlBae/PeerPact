//! Loopback read-only UI WebSocket event stream.
//!
//! The endpoint is separate from the peer relay WebSocket. Browser sessions are
//! authenticated with the existing HttpOnly UI cookie or a single-use first-frame
//! event ticket; frames contain metadata-only invalidations.

use std::time::Duration;

use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::time::MissedTickBehavior;

use crate::events::UiEvent;
use crate::server::{ApiState, Metrics};

/// UI WebSocket protocol version.
pub const UI_EVENTS_PROTOCOL_VERSION: u32 = 1;
const MAX_CLIENT_FRAME_BYTES: usize = 16 * 1024;
const MAX_WS_OUTBOX_FRAMES: usize = 256;
const MAX_WS_OUTBOX_BYTES: usize = 256 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// Query parameters accepted by the local UI WebSocket upgrade endpoint.
#[derive(Debug, Deserialize)]
pub struct WsQuery {
    #[serde(default)]
    since_seq: Option<i64>,
    #[serde(default)]
    projection_epoch: Option<u64>,
    #[serde(default)]
    project_id: Option<String>,
}

/// Upgrade the read-only UI event WebSocket after strict loopback validation.
pub async fn ws_upgrade_handler(
    State(state): State<ApiState>,
    uri: Uri,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    if state.node.kill_switch.is_engaged() {
        return (StatusCode::SERVICE_UNAVAILABLE, "kill_switch_engaged").into_response();
    }
    if crate::server::has_forbidden_ws_query(&uri) {
        return (StatusCode::BAD_REQUEST, "forbidden_ws_query_credential").into_response();
    }
    if let Some(response) = crate::server::validate_ws_upgrade_headers(&headers) {
        return response;
    }
    let ws = match ws {
        Ok(ws) => ws,
        Err(rej) => return rej.into_response(),
    };
    let cookie_generation = state.verify_ui_cookie_with_gen(&headers);
    let since = query.since_seq.unwrap_or(0).max(0);
    let epoch = query.projection_epoch.unwrap_or(0);
    let project_id = query.project_id.unwrap_or_default();
    ws.max_message_size(MAX_CLIENT_FRAME_BYTES)
        .max_frame_size(MAX_CLIENT_FRAME_BYTES)
        .on_upgrade(move |socket| {
            ws_session(socket, state, cookie_generation, since, epoch, project_id)
        })
        .into_response()
}

async fn ws_session(
    mut socket: WebSocket,
    state: ApiState,
    cookie_generation: Option<u64>,
    initial_since: i64,
    initial_epoch: u64,
    initial_project: String,
) {
    use std::sync::atomic::Ordering;
    state
        .metrics
        .ui_ws_connections_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .ui_ws_connections_active
        .fetch_add(1, Ordering::Relaxed);
    let _active = ActiveGauge(&state.metrics);

    let mut kill_rx = state.node.kill_switch.subscribe();
    let mut revoke_rx = state.subscribe_ui_revocation();
    let mut shutdown_rx = state.ws_shutdown.subscribe();

    let hello = match tokio::time::timeout(AUTH_TIMEOUT, socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) if text.len() <= MAX_CLIENT_FRAME_BYTES => text,
        _ => {
            close_socket(&mut socket, 4401, "authentication required").await;
            return;
        }
    };
    let Ok(hello) = serde_json::from_str::<Value>(&hello) else {
        close_socket(&mut socket, 4400, "invalid hello").await;
        return;
    };
    if hello.get("type").and_then(Value::as_str) != Some("hello")
        || hello.get("protocol_version").and_then(Value::as_u64)
            != Some(u64::from(UI_EVENTS_PROTOCOL_VERSION))
    {
        close_socket(&mut socket, 4400, "unsupported protocol").await;
        return;
    }
    let initial_revoke_gen = if let Some(generation) = cookie_generation {
        generation
    } else {
        let ticket = hello
            .get("ticket")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(generation) = state.consume_ui_event_ticket(ticket) else {
            close_socket(&mut socket, 4401, "invalid ticket").await;
            return;
        };
        generation
    };

    let requested_since = hello
        .get("since_seq")
        .and_then(Value::as_i64)
        .unwrap_or(initial_since)
        .max(0);
    let requested_epoch = hello
        .get("projection_epoch")
        .and_then(Value::as_u64)
        .unwrap_or(initial_epoch);
    let project_id = hello
        .get("project_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or(initial_project);

    let notify = state.node.ui_events.subscribe_notify();
    let mut notified = Box::pin(notify.notified());
    notified.as_mut().enable();
    let (mut last_sent, mut subscribed_epoch, mut awaiting_resubscribe) = match sync_stream(
        &mut socket,
        &state,
        requested_since,
        requested_epoch,
        &project_id,
    )
    .await
    {
        Ok(sync) => sync,
        Err(()) => return,
    };

    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + state.ws_heartbeat_interval,
        state.ws_heartbeat_interval,
    );
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = notified.as_mut() => {
                notified = Box::pin(notify.notified());
                notified.as_mut().enable();
                if awaiting_resubscribe { continue; }
                let head_now = state.node.ui_events.head_seq();
                let oldest_now = state.node.ui_events.oldest_retained_seq();
                let epoch_now = state.node.ui_events.projection_epoch();
                if epoch_now != subscribed_epoch || last_sent.saturating_add(1) < oldest_now {
                    state.metrics.ui_ws_dropped_total.fetch_add(1, Ordering::Relaxed);
                    state.metrics.ui_ws_resyncs_total.fetch_add(1, Ordering::Relaxed);
                    state.metrics.ui_ws_slow_consumers_total.fetch_add(1, Ordering::Relaxed);
                    if send_json(&mut socket, &json!({
                        "type": "snapshot-required",
                        "reason": "slow_consumer_or_gap",
                        "event_head_seq": head_now,
                        "oldest_retained_seq": oldest_now,
                        "projection_epoch": epoch_now,
                        "origin_device_fp": state.node.device_fp,
                    }), state.ws_send_timeout).await.is_err() { return; }
                    awaiting_resubscribe = true;
                    continue;
                }
                let events = state.node.ui_events.pending_after(last_sent, MAX_WS_OUTBOX_FRAMES + 1);
                let mut bytes = 0usize;
                let over_limit = events.len() > MAX_WS_OUTBOX_FRAMES || events.iter().any(|event| {
                    bytes = bytes.saturating_add(serde_json::to_string(event).map_or(0, |text| text.len()));
                    bytes > MAX_WS_OUTBOX_BYTES
                });
                if over_limit {
                    state.metrics.ui_ws_dropped_total.fetch_add(events.len() as u64, Ordering::Relaxed);
                    state.metrics.ui_ws_resyncs_total.fetch_add(1, Ordering::Relaxed);
                    state.metrics.ui_ws_slow_consumers_total.fetch_add(1, Ordering::Relaxed);
                    if send_json(&mut socket, &json!({
                        "type": "snapshot-required",
                        "reason": "outbox_overflow",
                        "event_head_seq": head_now,
                        "oldest_retained_seq": oldest_now,
                        "projection_epoch": epoch_now,
                        "origin_device_fp": state.node.device_fp,
                    }), state.ws_send_timeout).await.is_err() { return; }
                    awaiting_resubscribe = true;
                    continue;
                }
                for event in events {
                    let seq = event.ui_event_seq;
                    if !project_id.is_empty() && event.project_id != project_id {
                        last_sent = last_sent.max(seq);
                        continue;
                    }
                    let age = peerpact_store::now_ms().saturating_sub(event.occurred_at).max(0);
                    if send_json(&mut socket, &json!({"type":"invalidate","replay":false,"event":event}), state.ws_send_timeout).await.is_err() {
                        state.metrics.ui_ws_slow_consumers_total.fetch_add(1, Ordering::Relaxed);
                        state.metrics.ui_ws_dropped_total.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    last_sent = seq;
                    state.metrics.ui_ws_last_event_age_ms.store(age as u64, Ordering::Relaxed);
                }
            }
            _ = heartbeat.tick() => {
                if send_json(&mut socket, &json!({
                    "type": "heartbeat",
                    "event_head_seq": state.node.ui_events.head_seq(),
                    "projection_epoch": state.node.ui_events.projection_epoch(),
                }), state.ws_send_timeout).await.is_err() { return; }
            }
            kill_changed = kill_rx.changed() => {
                if kill_changed.is_err() || *kill_rx.borrow() {
                    close_socket(&mut socket, 4403, "kill switch engaged").await;
                    return;
                }
            }
            revoke_changed = revoke_rx.changed() => {
                if revoke_changed.is_err() || *revoke_rx.borrow() != initial_revoke_gen {
                    close_socket(&mut socket, 4401, "ui session revoked").await;
                    return;
                }
            }
            shutdown_changed = shutdown_rx.changed() => {
                if shutdown_changed.is_err() || *shutdown_rx.borrow() {
                    close_socket(&mut socket, 1001, "server shutdown").await;
                    return;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) if text.len() <= MAX_CLIENT_FRAME_BYTES => {
                        let Ok(frame) = serde_json::from_str::<Value>(&text) else {
                            close_socket(&mut socket, 4400, "invalid frame").await;
                            return;
                        };
                        match frame.get("type").and_then(Value::as_str) {
                            Some("ack") => {},
                            Some("resubscribe") => {
                                notified = Box::pin(notify.notified());
                                notified.as_mut().enable();
                                let since = frame.get("since_seq").and_then(Value::as_i64).unwrap_or(last_sent).max(0);
                                let epoch = frame.get("projection_epoch").and_then(Value::as_u64).unwrap_or(subscribed_epoch);
                                match sync_stream(&mut socket, &state, since, epoch, &project_id).await {
                                    Ok(sync) => {
                                        last_sent = sync.0;
                                        subscribed_epoch = sync.1;
                                        awaiting_resubscribe = sync.2;
                                    }
                                    Err(()) => return,
                                }
                            }
                            _ => {
                                close_socket(&mut socket, 4400, "unsupported frame").await;
                                return;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() { return; }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(_)) => {
                        close_socket(&mut socket, 4400, "unsupported frame").await;
                        return;
                    }
                }
            }
        }
    }
}

async fn sync_stream(
    socket: &mut WebSocket,
    state: &ApiState,
    since: i64,
    requested_epoch: u64,
    project_id: &str,
) -> Result<(i64, u64, bool), ()> {
    let head = state.node.ui_events.head_seq();
    let oldest = state.node.ui_events.oldest_retained_seq();
    let current_epoch = state.node.ui_events.projection_epoch();
    if (requested_epoch != 0 && requested_epoch != current_epoch)
        || state.node.ui_events.needs_resync(since)
    {
        state
            .metrics
            .ui_ws_resyncs_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        send_json(
            socket,
            &json!({
                "type": "snapshot-required",
                "reason": "stale_cursor_or_epoch",
                "event_head_seq": head,
                "oldest_retained_seq": oldest,
                "projection_epoch": current_epoch,
                "origin_device_fp": state.node.device_fp,
            }),
            state.ws_send_timeout,
        )
        .await?;
        return Ok((since, current_epoch, true));
    }
    let replay: Vec<UiEvent> = state
        .node
        .ui_events
        .pending_after(since, MAX_WS_OUTBOX_FRAMES + 1)
        .into_iter()
        .filter(|event| event.ui_event_seq <= head)
        .collect();
    let mut bytes = 0usize;
    let too_large = replay.len() > MAX_WS_OUTBOX_FRAMES
        || replay.iter().any(|event| {
            bytes = bytes.saturating_add(serde_json::to_string(event).map_or(0, |text| text.len()));
            bytes > MAX_WS_OUTBOX_BYTES
        });
    if too_large {
        state
            .metrics
            .ui_ws_resyncs_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        send_json(
            socket,
            &json!({
                "type": "snapshot-required",
                "reason": "replay_budget_exceeded",
                "event_head_seq": head,
                "oldest_retained_seq": oldest,
                "projection_epoch": current_epoch,
                "origin_device_fp": state.node.device_fp,
            }),
            state.ws_send_timeout,
        )
        .await?;
        return Ok((since, current_epoch, true));
    }
    send_json(
        socket,
        &json!({
            "type": "snapshot-meta",
            "event_head_seq": head,
            "oldest_retained_seq": oldest,
            "projection_epoch": current_epoch,
            "origin_device_fp": state.node.device_fp,
        }),
        state.ws_send_timeout,
    )
    .await?;
    let mut last_sent = since;
    for event in replay {
        let seq = event.ui_event_seq;
        if project_id.is_empty() || event.project_id == project_id {
            send_json(
                socket,
                &json!({"type":"invalidate","replay":true,"event":event}),
                state.ws_send_timeout,
            )
            .await?;
        }
        last_sent = seq;
    }
    send_json(
        socket,
        &json!({
            "type": "synchronized",
            "event_head_seq": head,
            "projection_epoch": current_epoch,
        }),
        state.ws_send_timeout,
    )
    .await?;
    Ok((head.max(last_sent), current_epoch, false))
}

struct ActiveGauge<'a>(&'a Metrics);

impl Drop for ActiveGauge<'_> {
    fn drop(&mut self) {
        self.0
            .ui_ws_connections_active
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn send_json(socket: &mut WebSocket, value: &Value, timeout: Duration) -> Result<(), ()> {
    let text = serde_json::to_string(value).map_err(|_| ())?;
    tokio::time::timeout(timeout, socket.send(Message::Text(text)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

async fn close_socket(socket: &mut WebSocket, code: u16, reason: &str) {
    let frame = CloseFrame {
        code,
        reason: reason.to_owned().into(),
    };
    let _sent = socket.send(Message::Close(Some(frame))).await;
}
