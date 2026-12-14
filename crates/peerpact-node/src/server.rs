//! The loopback HTTP surface (spec §4.5, §10.2).
//!
//! Two listeners, two audiences:
//!
//! * `127.0.0.1:8787` — MCP Streamable HTTP at `/mcp`, plus the three hook
//!   endpoints `/v1/events/{arm,pending,next}`. Loopback only, always: there is
//!   no configuration that makes the control surface reachable from another
//!   machine, because every tool behind it can write files.
//! * `127.0.0.1:8790` — `/health` and `/metrics`, for the container healthcheck
//!   and for `peerpact_diagnostics`.
//!
//! The peer listener on `0.0.0.0:8788` is a different surface with its own
//! authentication and is not part of this module.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::mcp;
use crate::tools::{Node, SharedNode};

/// Longest a `/v1/events/next` request may block, matching `peerpact_wait`.
pub const MAX_LONG_POLL_S: u64 = 240;

/// Counters the metrics endpoint reports.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Tool calls served.
    pub tool_calls: AtomicU64,
    /// Hook drains served.
    pub hook_drains: AtomicU64,
    /// Requests refused because the kill switch was engaged.
    pub killed_refusals: AtomicU64,
}

impl Metrics {
    /// A fresh set of counters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Render the counters in Prometheus text format.
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "# HELP peerpact_tool_calls_total Tool calls served.\n\
             # TYPE peerpact_tool_calls_total counter\n\
             peerpact_tool_calls_total {}\n\
             # HELP peerpact_hook_drains_total Hook drains served.\n\
             # TYPE peerpact_hook_drains_total counter\n\
             peerpact_hook_drains_total {}\n\
             # HELP peerpact_killed_refusals_total Requests refused by the kill switch.\n\
             # TYPE peerpact_killed_refusals_total counter\n\
             peerpact_killed_refusals_total {}\n",
            self.tool_calls.load(Ordering::Relaxed),
            self.hook_drains.load(Ordering::Relaxed),
            self.killed_refusals.load(Ordering::Relaxed),
        )
    }
}

/// State shared by every handler.
#[derive(Debug, Clone)]
pub struct ApiState {
    /// The node.
    pub node: SharedNode,
    /// Counters.
    pub metrics: Arc<Metrics>,
    /// Whether the current session's hook has armed itself.
    pub armed: Arc<std::sync::atomic::AtomicBool>,
    /// Optional bearer token required on the loopback control surface.
    pub control_token: Option<String>,
}

impl ApiState {
    /// Wrap a node without control-token enforcement (for in-process tests).
    #[must_use]
    pub fn new(node: SharedNode) -> Self {
        Self::with_control_token(node, None)
    }

    /// Wrap a node with optional loopback control-token enforcement.
    #[must_use]
    pub fn with_control_token(node: SharedNode, control_token: Option<String>) -> Self {
        Self {
            node,
            metrics: Arc::new(Metrics::new()),
            armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            control_token: control_token
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty()),
        }
    }
}

/// Build the loopback control router.
pub fn control_router(state: ApiState) -> Router {
    Router::new()
        .route("/mcp", post(mcp_handler))
        .route("/v1/events/arm", post(arm_handler))
        .route("/v1/events/pending", get(pending_handler))
        .route("/v1/events/next", get(next_handler))
        .route("/v1/events/ack", post(ack_handler))
        .route("/v1/tools", get(tools_list_handler))
        .route("/v1/tools/:name", post(tool_call_handler))
        .route("/v1/deck", get(deck_handler))
        .route(
            "/v1/sync-settings",
            get(get_sync_settings_handler).post(set_sync_settings_handler),
        )
        .route("/v1/graph", get(graph_handler))
        .route("/v1/members/tags", post(members_tags_handler))
        .route(
            "/v1/node/profile",
            get(get_node_profile_handler).post(set_node_profile_handler),
        )
        .route("/v1/probe/status", get(probe_status_handler))
        .route("/v1/probe", post(probe_handler))
        .route("/v1/tunnel/status", get(tunnel_status_handler))
        .route("/v1/tunnel/enable", post(tunnel_enable_handler))
        .route("/v1/tunnel/disable", post(tunnel_disable_handler))
        .route(
            "/v1/tunnel/tailscale-check",
            get(tunnel_tailscale_check_handler),
        )
        .route(
            "/v1/tunnel/tailscale-enable",
            post(tunnel_tailscale_enable_handler),
        )
        .route("/v1/auth/export", post(auth_export_handler))
        .route("/v1/auth/import", post(auth_import_handler))
        .route("/v1/version", get(version_get_handler))
        .route("/v1/version/check", post(version_check_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_control_request,
        ))
        .with_state(state)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_allowed_host_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    if let Some((host, port)) = trimmed.split_once(':') {
        return (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
            && is_valid_port(port);
    }
    trimmed == "127.0.0.1" || trimmed.eq_ignore_ascii_case("localhost")
}

fn is_allowed_origin_value(raw: &str) -> bool {
    let Some(host_port) = raw.trim().strip_prefix("http://") else {
        return false;
    };
    is_allowed_host_value(host_port)
}

fn guard_error(status: StatusCode, error: &'static str) -> Response {
    (status, Json(json!({"ok": false, "error": error}))).into_response()
}

async fn guard_control_request(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    let mut host_headers = req.headers().get_all(header::HOST).iter();
    let Some(first_host) = host_headers.next() else {
        return guard_error(StatusCode::FORBIDDEN, "forbidden_host");
    };
    if host_headers.next().is_some() {
        return guard_error(StatusCode::FORBIDDEN, "forbidden_host");
    }
    let Ok(host_str) = first_host.to_str() else {
        return guard_error(StatusCode::FORBIDDEN, "forbidden_host");
    };
    if !is_allowed_host_value(host_str) {
        return guard_error(StatusCode::FORBIDDEN, "forbidden_host");
    }

    let mut origin_headers = req.headers().get_all(header::ORIGIN).iter();
    if let Some(first_origin) = origin_headers.next() {
        if origin_headers.next().is_some() {
            return guard_error(StatusCode::FORBIDDEN, "forbidden_origin");
        }
        let Ok(origin_str) = first_origin.to_str() else {
            return guard_error(StatusCode::FORBIDDEN, "forbidden_origin");
        };
        if !is_allowed_origin_value(origin_str) {
            return guard_error(StatusCode::FORBIDDEN, "forbidden_origin");
        }
    }

    if let Some(expected) = state.control_token.as_deref() {
        let mut auth_headers = req.headers().get_all(header::AUTHORIZATION).iter();
        let Some(first_auth) = auth_headers.next() else {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        };
        if auth_headers.next().is_some() {
            return guard_error(StatusCode::FORBIDDEN, "invalid_control_token");
        }
        let Ok(auth_str) = first_auth.to_str() else {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        };
        let Some(provided) = auth_str.strip_prefix("Bearer ") else {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        };
        let provided = provided.trim();
        if provided.is_empty() {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        }
        if blake3::hash(provided.as_bytes()) != blake3::hash(expected.as_bytes()) {
            return guard_error(StatusCode::FORBIDDEN, "invalid_control_token");
        }
    }

    if *req.method() == Method::POST {
        let mut ct_headers = req.headers().get_all(header::CONTENT_TYPE).iter();
        let Some(first_ct) = ct_headers.next() else {
            return guard_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
        };
        if ct_headers.next().is_some() {
            return guard_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
        }
        let Ok(ct_str) = first_ct.to_str() else {
            return guard_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
        };
        let essence = ct_str.split(';').next().map(str::trim).unwrap_or("");
        if !essence.eq_ignore_ascii_case("application/json") {
            return guard_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
        }
    }

    next.run(req).await
}

/// Build the loopback metrics router.
pub fn metrics_router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let killed = state.node.kill_switch.is_engaged();
    let body = json!({
        "status": "ok",
        "killed": killed,
        "queue_depth": state.node.events.len(),
        "tools": mcp::TOOLS.len(),
    });
    (StatusCode::OK, Json(body))
}

async fn metrics_handler(State(state): State<ApiState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}

async fn arm_handler(State(state): State<ApiState>) -> impl IntoResponse {
    state.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    (StatusCode::OK, Json(json!({})))
}

#[derive(Debug, Deserialize)]
struct PendingQuery {
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    consumer: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    mentions_only: Option<bool>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
}

fn cursor_key(consumer: Option<&str>) -> String {
    match consumer.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => format!("hook.cursor.{c}"),
        None => "coldstart.cursor".to_owned(),
    }
}

async fn cursor_from_store(store: &peerpact_store::Store, consumer: Option<&str>) -> i64 {
    let key = cursor_key(consumer);
    store
        .get_local(&key)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&n| n >= 0)
        .unwrap_or(0)
}

async fn pending_handler(
    State(state): State<ApiState>,
    Query(query): Query<PendingQuery>,
) -> impl IntoResponse {
    state.metrics.hook_drains.fetch_add(1, Ordering::Relaxed);
    let since = match (query.since, query.cursor.as_deref()) {
        (Some(s), _) => s,
        (None, Some("auto")) => {
            cursor_from_store(&state.node.store, query.consumer.as_deref()).await
        }
        (None, _) => 0,
    };
    let limit = query.limit.unwrap_or(32).clamp(1, 128);
    let filter = crate::tools::EventFilter {
        mentions_only: query.mentions_only.unwrap_or(false),
        project_id: query
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        channel: query
            .channel
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        thread_id: query
            .thread_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        tags: query
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| vec![t.to_owned()]),
        kinds: None,
    };
    let has_filters = filter.mentions_only
        || filter.project_id.is_some()
        || filter.channel.is_some()
        || filter.thread_id.is_some()
        || filter.tags.is_some();
    let mut events = Vec::new();
    for ev in state.node.events.pending(since) {
        if !has_filters || state.node.event_matches_filter(&ev, &filter).await {
            events.push(ev);
            if events.len() >= limit {
                break;
            }
        }
    }
    let dropped_events = state.node.events.dropped_events();
    (
        StatusCode::OK,
        Json(json!({
            "events": events,
            "count": events.len(),
            "dropped_events": dropped_events,
        })),
    )
}

#[derive(Debug, Deserialize)]
struct NextQuery {
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    timeout: Option<u64>,
}

async fn next_handler(
    State(state): State<ApiState>,
    Query(query): Query<NextQuery>,
) -> impl IntoResponse {
    state.metrics.hook_drains.fetch_add(1, Ordering::Relaxed);
    let since = query.since.unwrap_or(0);
    let timeout_s = query
        .timeout
        .unwrap_or(MAX_LONG_POLL_S)
        .min(MAX_LONG_POLL_S);
    let timeout = std::time::Duration::from_secs(timeout_s);
    match state.node.events.wait_for(since, timeout).await {
        Some(event) => (
            StatusCode::OK,
            Json(json!({
                "event": event,
                "dropped_events": state.node.events.dropped_events(),
            })),
        ),
        None => (
            StatusCode::OK,
            Json(json!({
                "event": null,
                "dropped_events": state.node.events.dropped_events(),
            })),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct AckBody {
    seq: i64,
    #[serde(default)]
    consumer: Option<String>,
}

async fn ack_handler(
    State(state): State<ApiState>,
    Json(body): Json<AckBody>,
) -> impl IntoResponse {
    let key = cursor_key(body.consumer.as_deref());
    let sql_res = sqlx::query(
        "INSERT INTO local_device (k, v) VALUES (?, ?)
         ON CONFLICT(k) DO UPDATE
         SET v = CAST(MAX(CAST(local_device.v AS INTEGER), CAST(excluded.v AS INTEGER)) AS TEXT)",
    )
    .bind(&key)
    .bind(body.seq.to_string())
    .execute(state.node.store.pool())
    .await;
    if let Err(err) = sql_res {
        let store_err = peerpact_store::StoreError::Sqlx(err);
        if store_err.is_busy() {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(mcp::err_with_hint(
                    peerpact_proto::ErrorCode::RateLimited,
                    store_err.to_string(),
                    "database is busy; retry shortly",
                )),
            );
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                store_err.to_string(),
            )),
        );
    }
    state.node.events.advance_seq_floor(body.seq);
    (StatusCode::OK, Json(json!({"ok": true, "seq": body.seq})))
}

async fn tools_list_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(mcp::tool_list()))
}

const SYNC_AUTO_HANDOFF_KEY: &str = "sync.auto_handoff_on_stop";

fn parse_bool_setting(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Some(true),
        "off" | "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

async fn read_auto_handoff_on_stop(
    store: &peerpact_store::Store,
    project_id: Option<&str>,
) -> bool {
    if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty()) {
        let scoped_key = format!("{SYNC_AUTO_HANDOFF_KEY}.{pid}");
        match store.get_local(&scoped_key).await {
            Ok(Some(val)) => return parse_bool_setting(&val).unwrap_or(false),
            Ok(None) => {}
            Err(_) => return false,
        }
    }
    match store.get_local(SYNC_AUTO_HANDOFF_KEY).await {
        Ok(Some(val)) => parse_bool_setting(&val).unwrap_or(false),
        Ok(None) => true,
        Err(_) => false,
    }
}

#[derive(Debug, Deserialize)]
struct SyncSettingsQuery {
    #[serde(default)]
    project_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SyncSettingsBody {
    auto_handoff_on_stop: bool,
    #[serde(default)]
    project_id: Option<String>,
}

async fn get_sync_settings_handler(
    State(state): State<ApiState>,
    Query(query): Query<SyncSettingsQuery>,
) -> impl IntoResponse {
    let project_id = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let auto_handoff_on_stop =
        read_auto_handoff_on_stop(&state.node.store, project_id.as_deref()).await;
    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "auto_handoff_on_stop": auto_handoff_on_stop,
            "project_id": project_id,
        }))),
    )
}

async fn set_sync_settings_handler(
    State(state): State<ApiState>,
    Json(body): Json<SyncSettingsBody>,
) -> impl IntoResponse {
    let project_id = body
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let stored_val = if body.auto_handoff_on_stop {
        "on"
    } else {
        "off"
    };

    // The global switch and its legacy default-project alias change together.
    // A single transaction prevents an error response from leaving a partial opt-in.
    let write_res: Result<(), peerpact_store::StoreError> = async {
        let mut tx = state.node.store.pool().begin().await?;
        let default_key = format!("{SYNC_AUTO_HANDOFF_KEY}.default");
        let mut keys = Vec::new();
        match project_id.as_deref() {
            Some(pid) if pid != "default" => {
                keys.push(format!("{SYNC_AUTO_HANDOFF_KEY}.{pid}"));
            }
            Some("default") => {
                keys.push(SYNC_AUTO_HANDOFF_KEY.to_owned());
                keys.push(default_key);
            }
            _ => {
                keys.push(SYNC_AUTO_HANDOFF_KEY.to_owned());
                // Keep a pre-existing legacy alias coherent without creating one
                // merely because a global setting was changed.
                let exists: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM local_device WHERE k = ?")
                        .bind(&default_key)
                        .fetch_one(&mut *tx)
                        .await?;
                if exists > 0 {
                    keys.push(default_key);
                }
            }
        }
        for key in keys {
            sqlx::query(
                "INSERT INTO local_device (k, v) VALUES (?, ?)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            )
            .bind(key)
            .bind(stored_val)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    .await;

    if let Err(err) = write_res {
        if err.is_busy() {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(mcp::err_with_hint(
                    peerpact_proto::ErrorCode::RateLimited,
                    err.to_string(),
                    "database is busy; retry shortly",
                )),
            );
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        );
    }

    let detail = json!({
        "auto_handoff_on_stop": body.auto_handoff_on_stop,
        "project_id": project_id,
    })
    .to_string();
    let _audit_outcome = state
        .node
        .store
        .audit(
            "user",
            "sync.settings.update",
            project_id.as_deref(),
            peerpact_store::AuditResult::Ok,
            Some(&detail),
        )
        .await;

    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "auto_handoff_on_stop": body.auto_handoff_on_stop,
            "project_id": project_id,
        }))),
    )
}

#[derive(Debug, Deserialize)]
struct DeckQuery {
    #[serde(default)]
    project_id: Option<String>,
}

async fn deck_handler(
    State(state): State<ApiState>,
    Query(query): Query<DeckQuery>,
) -> impl IntoResponse {
    let project_filter = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let snapshot = crate::graph::load_deck_and_graph(
        &state.node,
        project_filter,
        None,
        crate::graph::DEFAULT_FLOW_LIMIT,
    )
    .await;
    let project_id = snapshot.project_id.clone();
    let head_event_seq = state.node.events.head_seq();
    let coldstart_cursor = cursor_from_store(&state.node.store, None).await;

    let hook_cursors =
        match sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'hook.cursor.%' ORDER BY k")
            .fetch_all(state.node.store.pool())
            .await
        {
            Ok(rows) => {
                let mut map = serde_json::Map::new();
                for row in rows {
                    let Ok(k) = row.try_get::<String, _>("k") else {
                        continue;
                    };
                    let Ok(v) = row.try_get::<String, _>("v") else {
                        continue;
                    };
                    if let Some(consumer) = k.strip_prefix("hook.cursor.") {
                        if !consumer.is_empty() {
                            let parsed = v.trim().parse::<i64>().unwrap_or(0).max(0);
                            map.insert(consumer.to_owned(), json!(parsed));
                        }
                    }
                }
                Value::Object(map)
            }
            Err(err) => {
                tracing::warn!(error = %err, "deck hook cursor query failed");
                json!({})
            }
        };

    let handoff_channel_id = format!("{project_id}:handoff");
    let capsules = match sqlx::query(
        "SELECT msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
                created_at, received_at
         FROM messages
         WHERE project_id = ?
           AND (channel_id = ? OR CASE WHEN json_valid(body_json) THEN (
                (json_type(body_json, '$.markers') = 'array'
                 AND EXISTS (SELECT 1 FROM json_each(body_json, '$.markers') AS m
                        WHERE m.type = 'object'
                          AND CASE WHEN m.type = 'object'
                                   THEN json_extract(m.value, '$.kind') END = 'context_handoff'))
                OR (json_type(body_json, '$.tags') = 'array'
                    AND EXISTS (SELECT 1 FROM json_each(body_json, '$.tags') AS t
                                WHERE t.type = 'text' AND t.atom = 'auto-stop'))
              ) ELSE 0 END)
         ORDER BY created_at DESC, rowid DESC LIMIT 50",
    )
    .bind(&project_id)
    .bind(&handoff_channel_id)
    .fetch_all(state.node.store.pool())
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|row| {
                let author_fp = row.try_get::<String, _>("author_fp").unwrap_or_default();
                let body_json = row.try_get::<String, _>("body_json").unwrap_or_default();
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "msg_id".to_owned(),
                    json!(row.try_get::<String, _>("msg_id").unwrap_or_default()),
                );
                obj.insert(
                    "project_id".to_owned(),
                    json!(row.try_get::<String, _>("project_id").unwrap_or_default()),
                );
                obj.insert(
                    "channel_id".to_owned(),
                    json!(row.try_get::<String, _>("channel_id").unwrap_or_default()),
                );
                obj.insert(
                    "seq".to_owned(),
                    json!(row.try_get::<Option<i64>, _>("seq").ok().flatten()),
                );
                obj.insert("author_fp".to_owned(), json!(author_fp));
                obj.insert(
                    "kind".to_owned(),
                    json!(row.try_get::<String, _>("kind").unwrap_or_default()),
                );
                obj.insert("body".to_owned(), json!(body_json));
                if author_fp != state.node.device_fp {
                    let text = crate::tools::extract_board_text(&body_json);
                    obj.insert(
                        "framed_body".to_owned(),
                        json!(crate::tools::wrap_peer_content(&author_fp, &text)),
                    );
                }
                obj.insert(
                    "ref_seq".to_owned(),
                    json!(row.try_get::<Option<i64>, _>("ref_seq").ok().flatten()),
                );
                obj.insert(
                    "created_at".to_owned(),
                    json!(row.try_get::<i64, _>("created_at").unwrap_or(0)),
                );
                obj.insert(
                    "received_at".to_owned(),
                    json!(row.try_get::<i64, _>("received_at").unwrap_or(0)),
                );
                Value::Object(obj)
            })
            .collect::<Vec<Value>>(),
        Err(err) => {
            tracing::warn!(error = %err, project_id = %project_id, "deck capsule query failed");
            Vec::new()
        }
    };

    let auto_handoff_on_stop =
        read_auto_handoff_on_stop(&state.node.store, Some(&project_id)).await;

    let overview = build_deck_overview(
        &state.node,
        &project_id,
        &snapshot.workflows,
        &snapshot.tasks,
        &snapshot.board_messages,
    )
    .await;

    let tunnel_snap = snapshot.graph.tunnel.clone();
    let mut data = serde_json::to_value(snapshot).unwrap_or_else(|_| json!({}));
    if let Some(object) = data.as_object_mut() {
        object.insert("head_event_seq".to_owned(), json!(head_event_seq));
        object.insert("hook_cursors".to_owned(), hook_cursors);
        object.insert("coldstart_cursor".to_owned(), json!(coldstart_cursor));
        object.insert("capsules".to_owned(), json!(capsules));
        object.insert("overview".to_owned(), overview);
        object.insert("tunnel".to_owned(), json!(tunnel_snap));
        object.insert(
            "sync_settings".to_owned(),
            json!({"auto_handoff_on_stop": auto_handoff_on_stop}),
        );
    }
    (StatusCode::OK, Json(mcp::ok(data)))
}

#[derive(Debug, Deserialize)]
struct GraphQuery {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    window_ms: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn graph_handler(
    State(state): State<ApiState>,
    Query(query): Query<GraphQuery>,
) -> impl IntoResponse {
    let project_filter = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query
        .limit
        .unwrap_or(crate::graph::DEFAULT_FLOW_LIMIT)
        .clamp(1, crate::graph::MAX_FLOW_LIMIT);
    let snapshot =
        crate::graph::build_graph_snapshot(&state.node, project_filter, query.window_ms, limit)
            .await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(snapshot).unwrap_or_else(|_| json!({})),
        )),
    )
}

async fn members_tags_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let params = if body.is_empty() {
        crate::member_tags::MemberTagsUpdateParams::default()
    } else {
        match serde_json::from_slice::<crate::member_tags::MemberTagsUpdateParams>(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        format!("invalid member tags payload: {err}"),
                    )),
                );
            }
        }
    };
    match state.node.update_member_tags(params).await {
        Ok(outcome) => (
            StatusCode::OK,
            Json(mcp::ok(
                serde_json::to_value(outcome).unwrap_or_else(|_| json!({})),
            )),
        ),
        Err(err) => {
            if err.code == peerpact_proto::ErrorCode::Killed {
                state
                    .metrics
                    .killed_refusals
                    .fetch_add(1, Ordering::Relaxed);
            }
            (StatusCode::OK, Json(mcp::err(err.code, err.detail)))
        }
    }
}

async fn get_node_profile_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let profile = state.node.get_node_profile().await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(profile).unwrap_or_else(|_| json!({})),
        )),
    )
}

async fn set_node_profile_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let params = match serde_json::from_slice::<crate::node_profile::NodeProfileUpdateParams>(&body)
    {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid node profile payload: {err}"),
                )),
            );
        }
    };
    match state.node.update_node_profile(params).await {
        Ok(profile) => (
            StatusCode::OK,
            Json(mcp::ok(
                serde_json::to_value(profile).unwrap_or_else(|_| json!({})),
            )),
        ),
        Err(err) => {
            let status = match err.code {
                peerpact_proto::ErrorCode::ConsentRequired => StatusCode::BAD_REQUEST,
                peerpact_proto::ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, Json(mcp::err(err.code, err.detail)))
        }
    }
}

async fn probe_handler(state: State<ApiState>, body: Bytes) -> impl IntoResponse {
    tool_call_handler(state, Path("peerpact_probe".to_owned()), body).await
}

async fn probe_status_handler(State(state): State<ApiState>) -> impl IntoResponse {
    use crate::ops_log::{OpsLogFilter, OpsSubsystem};

    // The peer list already joins live transport state with the persisted probe.last.* rows.
    let listing = state.node.call("peerpact_peer_list", &json!({})).await;
    let Some(rows) = listing["data"]["peers"].as_array() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(listing));
    };
    let peers: Vec<_> = rows
        .iter()
        .map(|peer| {
            json!({
                "project_id": peer["project_id"],
                "fingerprint": peer["fingerprint"],
                "display_name": peer["display_name"],
                "online": peer["online"],
                "transport_path": peer["transport_path"],
                "last_probe_status": peer["last_probe_status"],
                "last_probe_at_ms": peer["last_probe_at_ms"],
                "last_probe_detail": peer["last_probe_detail"],
                "last_probe_latency_ms": peer["last_probe_latency_ms"],
            })
        })
        .collect();
    let logs = match state.node.ops_logger().await {
        Ok(logger) => logger.recent(&OpsLogFilter {
            subsystem: Some(OpsSubsystem::Probe),
            ..OpsLogFilter::default()
        }),
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    err.to_string(),
                )),
            );
        }
    };
    (
        StatusCode::OK,
        Json(mcp::ok(json!({"peers": peers, "logs": logs}))),
    )
}

fn status_for_tunnel_error(err: &crate::tunnel::TunnelError) -> StatusCode {
    match err {
        crate::tunnel::TunnelError::InvalidInput(_)
        | crate::tunnel::TunnelError::PortRejected(_) => StatusCode::BAD_REQUEST,
        crate::tunnel::TunnelError::NeedsLogin { .. } => StatusCode::CONFLICT,
        crate::tunnel::TunnelError::Offline(_) => StatusCode::SERVICE_UNAVAILABLE,
        crate::tunnel::TunnelError::Unavailable(_)
        | crate::tunnel::TunnelError::ProcessFailed(_) => StatusCode::BAD_GATEWAY,
    }
}

async fn tunnel_status_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let status = state.node.tunnel_manager().status(false).await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(status).unwrap_or_else(|_| json!({})),
        )),
    )
}

async fn tunnel_enable_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let req = if body.is_empty() {
        crate::tunnel::CloudflareEnableRequest::default()
    } else {
        match serde_json::from_slice::<crate::tunnel::CloudflareEnableRequest>(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        format!("invalid tunnel enable payload: {err}"),
                    )),
                );
            }
        }
    };
    match state.node.tunnel_manager().enable_cloudflare(req).await {
        Ok(status) => (
            StatusCode::OK,
            Json(mcp::ok(
                serde_json::to_value(status).unwrap_or_else(|_| json!({})),
            )),
        ),
        Err(err) => (
            status_for_tunnel_error(&err),
            Json(mcp::err(err.code(), err.to_string())),
        ),
    }
}

async fn tunnel_disable_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let status = state.node.tunnel_manager().disable().await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(status).unwrap_or_else(|_| json!({})),
        )),
    )
}

async fn tunnel_tailscale_check_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let check = state.node.tunnel_manager().check_tailscale().await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(check).unwrap_or_else(|_| json!({})),
        )),
    )
}

async fn tunnel_tailscale_enable_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req = if body.is_empty() {
        crate::tunnel::TailscaleEnableRequest::default()
    } else {
        match serde_json::from_slice::<crate::tunnel::TailscaleEnableRequest>(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        format!("invalid tailscale enable payload: {err}"),
                    )),
                );
            }
        }
    };
    match state.node.tunnel_manager().enable_tailscale(req).await {
        Ok(status) => (
            StatusCode::OK,
            Json(mcp::ok(
                serde_json::to_value(status).unwrap_or_else(|_| json!({})),
            )),
        ),
        Err(err) => (
            status_for_tunnel_error(&err),
            Json(mcp::err(err.code(), err.to_string())),
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
struct AuthExportHttpBody {
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    ttl_secs: Option<i64>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    github_username: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    include_pair_code: Option<bool>,
}

async fn auth_export_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let req = if body.is_empty() {
        AuthExportHttpBody::default()
    } else {
        match serde_json::from_slice::<AuthExportHttpBody>(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        format!("invalid auth export payload: {err}"),
                    )),
                );
            }
        }
    };
    let fmt = match crate::manual_auth::AuthFormat::parse(req.format.as_deref().unwrap_or("md")) {
        Ok(f) => f,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err_with_hint(err.code(), err.to_string(), err.hint())),
            );
        }
    };
    let opts = crate::manual_auth::AuthExportOptions {
        format: fmt,
        project_id: req.project_id,
        path: None,
        display_name: req.display_name,
        github_username: req.github_username,
        endpoint: req.endpoint,
        relay_url: req.relay_url,
        include_pair_code: req.include_pair_code.unwrap_or(false),
        ttl_secs: req.ttl_secs,
    };
    match crate::manual_auth::export_peer_auth(&state.node, state.node.identity_ref(), opts).await {
        Ok(outcome) => (
            StatusCode::OK,
            Json(mcp::ok(json!({
                "format": outcome.format,
                "card_text": outcome.content,
                "peer_fp": outcome.card.fingerprint,
                "display_name": outcome.card.display_name,
                "endpoint": outcome.card.peer_endpoint,
                "relay_url": outcome.card.relay_url,
                "tunnel_injected": outcome.tunnel_injected,
                "expires_at_ms": outcome.card.expires_at_ms,
                "project_id": outcome.card.project_id,
            }))),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(mcp::err_with_hint(err.code(), err.to_string(), err.hint())),
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
struct AuthImportHttpBody {
    #[serde(default)]
    content: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    accept_pair: Option<bool>,
    #[serde(default)]
    format: Option<String>,
}

async fn auth_import_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let req = match serde_json::from_slice::<AuthImportHttpBody>(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid auth import payload: {err}"),
                )),
            );
        }
    };
    if req.content.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "content must not be empty",
            )),
        );
    }
    let format = match req.format.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match crate::manual_auth::AuthFormat::parse(raw) {
            Ok(f) => Some(f),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err_with_hint(err.code(), err.to_string(), err.hint())),
                );
            }
        },
        _ => None,
    };
    let accept_pair = req.accept_pair.unwrap_or(false);
    if accept_pair && state.node.kill_switch.guard().is_err() {
        state
            .metrics
            .killed_refusals
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::Killed,
                "kill switch is engaged",
            )),
        );
    }
    let opts = crate::manual_auth::AuthImportOptions {
        content: Some(req.content),
        path: None,
        format,
        role: req.role,
        accept_pair,
    };
    match crate::manual_auth::import_peer_auth(&state.node, state.node.identity_ref(), opts).await {
        Ok(outcome) => (
            StatusCode::OK,
            Json(mcp::ok(json!({
                "imported": true,
                "peer_fp": outcome.fingerprint,
                "display_name": outcome.display_name,
                "role": outcome.role,
                "endpoint": outcome.peer_endpoint,
                "relay_url": outcome.relay_url,
                "pair_queued": outcome.pair_hello_queued,
                "project_id": outcome.project_id,
                "trust_state": outcome.trust_state,
                "session_established": outcome.session_established,
            }))),
        ),
        Err(err) => {
            if err == crate::manual_auth::AuthError::Killed {
                state
                    .metrics
                    .killed_refusals
                    .fetch_add(1, Ordering::Relaxed);
            }
            (
                StatusCode::BAD_REQUEST,
                Json(mcp::err_with_hint(err.code(), err.to_string(), err.hint())),
            )
        }
    }
}

async fn version_get_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let report = state.node.version_checker().check(false).await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(report).unwrap_or_else(|_| json!({})),
        )),
    )
}

async fn version_check_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let report = state.node.version_checker().check(true).await;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(report).unwrap_or_else(|_| json!({})),
        )),
    )
}

fn extract_seq_citations_from_text(text: &str) -> Vec<i64> {
    let mut seqs = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let valid_prev = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if valid_prev {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 {
                    if let Ok(num) = text[i + 1..j].parse::<i64>() {
                        if !seqs.contains(&num) {
                            seqs.push(num);
                        }
                    }
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    seqs
}

async fn build_deck_overview(
    node: &Node,
    project_id: &str,
    reconciled_workflows: &[crate::workflow::WorkflowStatus],
    tasks: &[Value],
    board_messages: &[Value],
) -> Value {
    use sqlx::Row;

    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for state_name in [
        "proposed",
        "accepted",
        "active",
        "blocked",
        "submitted",
        "verified",
        "rejected",
        "declined",
        "cancelled",
    ] {
        counts.insert(state_name.to_owned(), 0);
    }

    let mut attention: Vec<crate::workflow::WorkflowAttentionItem> = Vec::new();
    let mut residual_risks: Vec<crate::workflow::ResidualRisk> = Vec::new();
    let mut seen_task_risks = std::collections::HashSet::<String>::new();
    let mut seen_boost_risks = std::collections::HashSet::<(String, String)>::new();

    for wf in reconciled_workflows {
        if let Some(ref ov) = wf.overview {
            attention.extend(ov.attention.clone());
        }
        for risk in &wf.residual_risks {
            if let Some(ref tid) = risk.task_id {
                seen_task_risks.insert(tid.clone());
            }
            if let Some(ref bid) = risk.boost_id {
                seen_boost_risks.insert((bid.clone(), risk.title.clone()));
            }
            residual_risks.push(risk.clone());
        }
    }

    for task in tasks {
        let task_id = task
            .get("task_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let title = task.get("title").and_then(Value::as_str).unwrap_or(task_id);
        let state = task
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("proposed");
        *counts.entry(state.to_owned()).or_insert(0) += 1;

        let contract_val = task
            .get("contract_json")
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or(Value::Null);
        let reclaim_pass = contract_val
            .get("reclaim")
            .and_then(|r| r.get("pass"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if state == "cancelled" && reclaim_pass >= 3 && !task_id.is_empty() {
            if seen_task_risks.insert(task_id.to_owned()) {
                residual_risks.push(crate::workflow::ResidualRisk {
                    task_id: Some(task_id.to_owned()),
                    boost_id: None,
                    title: title.to_owned(),
                    reason: contract_val
                        .get("reclaim")
                        .and_then(|r| r.get("reason"))
                        .and_then(Value::as_str)
                        .unwrap_or("circuit_breaker")
                        .to_owned(),
                    pass: Some(reclaim_pass),
                    dead_owner_fp: contract_val
                        .get("reclaim")
                        .and_then(|r| r.get("dead_owner_fp"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    ref_seq: None,
                });
            }
            attention.push(crate::workflow::WorkflowAttentionItem {
                id: format!("cb:{task_id}"),
                kind: "failure".to_owned(),
                severity: "high".to_owned(),
                title: format!("Circuit breaker tripped: {title}"),
                detail: format!("Task {task_id} cancelled after reclaim pass {reclaim_pass}"),
                task_id: Some(task_id.to_owned()),
                refs: Vec::new(),
            });
        } else if matches!(state, "blocked" | "rejected" | "declined") && !task_id.is_empty() {
            attention.push(crate::workflow::WorkflowAttentionItem {
                id: format!("fail:{task_id}"),
                kind: "failure".to_owned(),
                severity: "high".to_owned(),
                title: format!("Task {state}: {title}"),
                detail: format!("Task {task_id} requires attention ({state})"),
                task_id: Some(task_id.to_owned()),
                refs: Vec::new(),
            });
        } else if state == "submitted"
            && !task_id.is_empty()
            && contract_val.get("verify_gate").and_then(Value::as_bool) != Some(false)
        {
            attention.push(crate::workflow::WorkflowAttentionItem {
                id: format!("review:{task_id}"),
                kind: "review".to_owned(),
                severity: "high".to_owned(),
                title: format!("Awaiting verification: {title}"),
                detail: format!("Task {task_id} submitted for verification"),
                task_id: Some(task_id.to_owned()),
                refs: Vec::new(),
            });
        }
    }

    if let Ok(risk_rows) =
        sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'boost_risks.%' ORDER BY k")
            .fetch_all(node.store.pool())
            .await
    {
        for row in risk_rows {
            let Ok(k) = row.try_get::<String, _>("k") else {
                continue;
            };
            let Some(boost_id) = k.strip_prefix("boost_risks.") else {
                continue;
            };
            let matches_project = sqlx::query_scalar::<_, i64>(
                "SELECT 1 FROM boost_sessions WHERE boost_id = ? AND project_id = ? LIMIT 1",
            )
            .bind(boost_id)
            .bind(project_id)
            .fetch_optional(node.store.pool())
            .await
            .ok()
            .flatten()
            .is_some();
            if !matches_project {
                continue;
            }
            let Ok(v) = row.try_get::<String, _>("v") else {
                continue;
            };
            if let Ok(items) = serde_json::from_str::<Vec<crate::workflow::ResidualRisk>>(&v) {
                for risk in items {
                    if seen_boost_risks.insert((boost_id.to_owned(), risk.title.clone())) {
                        residual_risks.push(risk);
                    }
                }
            }
        }
    }

    crate::workflow::sort_and_cap_attention(&mut attention, 32);

    let mut mention_edges: Vec<Value> = Vec::new();
    for msg in board_messages {
        let author_fp = msg
            .get("author_fp")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let seq = msg.get("seq").and_then(Value::as_i64);
        let channel_id = msg
            .get("channel_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ref_seq = msg.get("ref_seq").and_then(Value::as_i64);
        let body_val = msg
            .get("body")
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or(Value::Null);
        if let Some(mentions) = body_val.get("mentions").and_then(Value::as_array) {
            for m in mentions.iter().filter_map(Value::as_str) {
                mention_edges.push(json!({
                    "from": author_fp,
                    "to": m,
                    "seq": seq,
                    "channel_id": channel_id,
                    "ref_seq": ref_seq,
                }));
            }
        }
        if let Some(text) = body_val.get("text").and_then(Value::as_str) {
            for cited_seq in extract_seq_citations_from_text(text) {
                mention_edges.push(json!({
                    "from": author_fp,
                    "to": format!("#{cited_seq}"),
                    "seq": seq,
                    "channel_id": channel_id,
                    "ref_seq": cited_seq,
                }));
            }
        }
    }

    json!({
        "attention": attention,
        "residual_risks": residual_risks,
        "counts": counts,
        "mention_edges": mention_edges,
    })
}

async fn tool_call_handler(
    State(state): State<ApiState>,
    Path(name): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let args = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(val) => val,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        format!("invalid JSON body: {err}"),
                    )),
                );
            }
        }
    };
    state.metrics.tool_calls.fetch_add(1, Ordering::Relaxed);
    let result = state.node.call(&name, &args).await;
    if mcp::error_code(&result) == Some(peerpact_proto::ErrorCode::Killed) {
        state
            .metrics
            .killed_refusals
            .fetch_add(1, Ordering::Relaxed);
    }
    (StatusCode::OK, Json(result))
}

async fn mcp_handler(
    State(state): State<ApiState>,
    Json(request): Json<Value>,
) -> impl IntoResponse {
    let response = dispatch(&state, &request).await;
    (StatusCode::OK, Json(response))
}

/// Serve one JSON-RPC request against the tool surface.
///
/// Kept public so the contract test drives exactly the code the transport runs,
/// not a reimplementation of it.
pub async fn dispatch(state: &ApiState, request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "peerpact", "version": "0.1.0"},
                "capabilities": {"tools": {"listChanged": false}},
            }
        }),
        "notifications/initialized" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {},
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": mcp::tool_list(),
        }),
        "tools/call" => {
            state.metrics.tool_calls.fetch_add(1, Ordering::Relaxed);
            let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = state.node.call(&name, &args).await;
            if mcp::error_code(&result) == Some(peerpact_proto::ErrorCode::Killed) {
                state
                    .metrics
                    .killed_refusals
                    .fetch_add(1, Ordering::Relaxed);
            }
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{"type": "text", "text": result.to_string()}],
                    "isError": !mcp::is_ok(&result),
                }
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": format!("unknown method {method}")},
        }),
    }
}

/// Bind the control surface and serve it.
///
/// The bind address is built from [`Node::ports`] and is always loopback. There
/// is no parameter that could widen it.
///
/// # Errors
///
/// Returns the `io::Error` from binding or serving.
pub async fn serve_control(state: ApiState, addr: SocketAddr) -> std::io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to bind the control surface to non-loopback {addr}"),
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, control_router(state)).await
}

/// Bind the metrics surface and serve it.
///
/// # Errors
///
/// Returns the `io::Error` from binding or serving, and an `InvalidInput` error
/// when `addr` is not loopback.
pub async fn serve_metrics(state: ApiState, addr: SocketAddr) -> std::io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to bind the metrics surface to non-loopback {addr}"),
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, metrics_router(state)).await
}

/// A parse failure for a configured address.
#[derive(Debug, thiserror::Error)]
pub enum AddrError {
    /// The configured value is not a socket address.
    #[error("{0} is not a socket address")]
    Bad(String),
}

/// Parse a `127.0.0.1:port` address from a string.
///
/// # Errors
///
/// Returns [`AddrError::Bad`] when the input is not an address.
pub fn parse_loopback(text: &str) -> Result<SocketAddr, AddrError> {
    text.parse::<SocketAddr>()
        .map_err(|_| AddrError::Bad(text.to_owned()))
}

/// A node with a fully initialised API state, for tests.
#[must_use]
pub fn state_for(node: Node) -> ApiState {
    ApiState::new(Arc::new(node))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn review_deck_capsules_require_structured_markers_or_tags() {
        use http_body_util::BodyExt;
        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open(&dir.path().join("replica.db"))
            .await
            .unwrap();
        store
            .upsert_project("review", "review", None)
            .await
            .unwrap();
        store
            .ensure_channel("review:general", "review", "general")
            .await
            .unwrap();
        store
            .ensure_channel("review:handoff", "review", "handoff")
            .await
            .unwrap();
        for (idx, id, channel, body) in [
            (0, "malformed", "general", "{not json context_handoff"),
            (
                1,
                "prose",
                "general",
                r#"{"text":"context_handoff mentioned in prose"}"#,
            ),
            (
                2,
                "scalar-marker",
                "general",
                r#"{"markers":["context_handoff",null,42],"text":"not a capsule"}"#,
            ),
            (
                3,
                "marker",
                "general",
                r#"{"markers":[{"kind":"context_handoff"}],"text":"capsule"}"#,
            ),
            (
                4,
                "tag",
                "general",
                r#"{"tags":["auto-stop"],"text":"capsule"}"#,
            ),
            (
                5,
                "wrong-marker",
                "general",
                r#"{"markers":[{"kind":"other","text":"context_handoff"}]}"#,
            ),
            (6, "handoff-channel", "handoff", "plain channel handoff"),
            (
                7,
                "scalar-fields",
                "general",
                r#"{"markers":"context_handoff","tags":{"kind":"auto-stop"}}"#,
            ),
            (
                8,
                "context-handoff-tag",
                "general",
                r#"{"tags":["context_handoff"],"text":"not a capsule"}"#,
            ),
        ] {
            store
                .insert_message(&peerpact_store::NewMessage {
                    msg_id: id,
                    project_id: "review",
                    channel_id: &format!("review:{channel}"),
                    seq: Some(idx + 1),
                    author_fp: "worker",
                    kind: "board",
                    body_json: body,
                    ref_seq: None,
                    created_at: idx + 1,
                })
                .await
                .unwrap();
        }
        let node = Node::new(
            store,
            crate::tools::Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let response = deck_handler(
            State(state_for(node)),
            Query(DeckQuery {
                project_id: Some("review".into()),
            }),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let mut ids: Vec<&str> = body["data"]["capsules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["msg_id"].as_str().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, ["handoff-channel", "marker", "tag"]);
    }

    #[tokio::test]
    async fn sync_settings_safety_fails_closed_on_invalid_or_unreadable_values() {
        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open(&dir.path().join("replica.db"))
            .await
            .unwrap();
        assert!(read_auto_handoff_on_stop(&store, Some("project")).await);
        store.set_local(SYNC_AUTO_HANDOFF_KEY, "on").await.unwrap();
        store
            .set_local(&format!("{SYNC_AUTO_HANDOFF_KEY}.project"), "invalid")
            .await
            .unwrap();
        assert!(!read_auto_handoff_on_stop(&store, Some("project")).await);
        store
            .set_local(SYNC_AUTO_HANDOFF_KEY, "invalid")
            .await
            .unwrap();
        assert!(!read_auto_handoff_on_stop(&store, None).await);
        store.pool().close().await;
        assert!(!read_auto_handoff_on_stop(&store, Some("project")).await);
    }

    #[tokio::test]
    async fn sync_settings_safety_rolls_back_global_when_default_write_fails() {
        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open(&dir.path().join("replica.db"))
            .await
            .unwrap();
        store.set_local(SYNC_AUTO_HANDOFF_KEY, "off").await.unwrap();
        let default_key = format!("{SYNC_AUTO_HANDOFF_KEY}.default");
        store.set_local(&default_key, "off").await.unwrap();
        sqlx::query(
            "CREATE TRIGGER reject_default_sync_update BEFORE UPDATE ON local_device
             WHEN NEW.k = 'sync.auto_handoff_on_stop.default'
             BEGIN SELECT RAISE(ABORT, 'injected setting write failure'); END",
        )
        .execute(store.pool())
        .await
        .unwrap();
        let node = Node::new(
            store.clone(),
            crate::tools::Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let response = set_sync_settings_handler(
            State(state_for(node)),
            Json(SyncSettingsBody {
                auto_handoff_on_stop: true,
                project_id: Some("default".to_owned()),
            }),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            store
                .get_local(SYNC_AUTO_HANDOFF_KEY)
                .await
                .unwrap()
                .as_deref(),
            Some("off")
        );
        assert_eq!(
            store.get_local(&default_key).await.unwrap().as_deref(),
            Some("off")
        );
    }

    #[test]
    fn metrics_render_prometheus_text() {
        let metrics = Metrics::new();
        metrics.tool_calls.fetch_add(3, Ordering::Relaxed);
        let text = metrics.render();
        assert!(text.contains("peerpact_tool_calls_total 3"));
        assert!(text.contains("# TYPE peerpact_tool_calls_total counter"));
    }

    #[test]
    fn parse_loopback_accepts_an_address() {
        let addr = parse_loopback("127.0.0.1:8787").unwrap();
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn parse_loopback_rejects_garbage() {
        assert!(parse_loopback("not-an-addr").is_err());
    }

    #[test]
    fn control_host_and_origin_allowlist_rules() {
        assert!(is_allowed_host_value("127.0.0.1"));
        assert!(is_allowed_host_value("127.0.0.1:8787"));
        assert!(is_allowed_host_value("localhost"));
        assert!(is_allowed_host_value("LOCALHOST:8787"));
        assert!(is_allowed_host_value("[::1]"));
        assert!(is_allowed_host_value("[::1]:8787"));

        assert!(!is_allowed_host_value("evil.com:8787"));
        assert!(!is_allowed_host_value("localhost.evil.com"));
        assert!(!is_allowed_host_value("127.0.0.1:99999"));
        assert!(!is_allowed_host_value("127.0.0.1:+80"));
        assert!(!is_allowed_host_value("[::1]foo"));

        assert!(is_allowed_origin_value("http://127.0.0.1"));
        assert!(is_allowed_origin_value("http://127.0.0.1:8787"));
        assert!(is_allowed_origin_value("http://localhost:3000"));
        assert!(is_allowed_origin_value("http://[::1]:8787"));

        assert!(!is_allowed_origin_value("https://evil"));
        assert!(!is_allowed_origin_value("http://localhost.evil.com"));
        assert!(!is_allowed_origin_value("http://user@localhost"));
        assert!(!is_allowed_origin_value("http://localhost/path"));
        assert!(!is_allowed_origin_value("null"));
    }

    #[tokio::test]
    async fn probe_routes_require_auth_and_report_persisted_results_without_events() {
        use axum::body::Body;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open_in_memory().await.unwrap();
        store.upsert_project("other", "other", None).await.unwrap();
        sqlx::query(
            "INSERT INTO peers (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, trust_state)
             VALUES ('other', 'AABB', 'Remote', 'linux', 'observer', zeroblob(32), 1, 'pinned')",
        )
        .execute(store.pool())
        .await
        .unwrap();
        store
            .set_local(
                "probe.last.aabb",
                r#"{"status":200,"at_ms":123,"detail":"received","latency_ms":7}"#,
            )
            .await
            .unwrap();
        let node = Arc::new(
            Node::new(
                store,
                crate::tools::Ports::default(),
                "aabbccdd",
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        let app = control_router(ApiState::with_control_token(
            Arc::clone(&node),
            Some("test-token".into()),
        ));
        let mut responses = Vec::new();
        for (method, uri, body) in [
            (
                "POST",
                "/v1/probe",
                r#"{"project_id":"other","to":"deadbeef","timeout_ms":100}"#,
            ),
            ("GET", "/v1/probe/status", ""),
        ] {
            let request = || {
                axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json")
            };
            let unauth = app
                .clone()
                .oneshot(request().body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
            let req = request()
                .header(header::AUTHORIZATION, "Bearer test-token")
                .body(Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let result: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(result["ok"], true);
            responses.push(result);
        }
        let probe = &responses[0]["data"]["probes"][0];
        assert_eq!(probe["to"], "deadbeef");
        assert_eq!(probe["project_id"], "other");
        assert_eq!(probe["status"], 404);
        let data = &responses[1]["data"];
        let peer = &data["peers"][0];
        assert_eq!(peer["fingerprint"], "AABB");
        assert_eq!(peer["last_probe_status"], 200);
        assert_eq!(peer["last_probe_at_ms"], 123);
        assert_eq!(peer["last_probe_detail"], "received");
        assert_eq!(peer["last_probe_latency_ms"], 7);
        assert_eq!(data["logs"].as_array().unwrap().len(), 1);
        assert_eq!(data["logs"][0]["subsystem"], "probe");
        assert_eq!(data["logs"][0]["level"], "WARN");
        assert_eq!(node.events.len(), 0);
    }

    #[tokio::test]
    async fn control_guard_rejects_bad_host_origin_and_content_type() {
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open(&dir.path().join("replica.db"))
            .await
            .unwrap();
        let node = Node::new(
            store,
            crate::tools::Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let app = control_router(state_for(node));

        // 0. Missing Host -> 403
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/tools")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body, json!({"ok": false, "error": "forbidden_host"}));

        // 1. Forbidden Host
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/tools")
                    .header("host", "evil.example:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body, json!({"ok": false, "error": "forbidden_host"}));

        // 2. Forbidden Origin
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/tools")
                    .header("host", "127.0.0.1:8787")
                    .header("origin", "https://evil")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body, json!({"ok": false, "error": "forbidden_origin"}));

        // 3. Missing Content-Type on POST -> 415
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/events/arm")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            body,
            json!({"ok": false, "error": "unsupported_media_type"})
        );

        // 4. text/plain on POST -> 415
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/tools/peerpact_status")
                    .header("host", "127.0.0.1:8787")
                    .header("content-type", "text/plain")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 5. Valid loopback Origin + Host + application/json; charset=utf-8 passes
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/events/arm")
                    .header("host", "localhost:8787")
                    .header("origin", "http://localhost:3000")
                    .header("content-type", "application/json; charset=utf-8")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    #[tokio::test]
    async fn control_token_guard_enforces_order_and_protects_deck() {
        use axum::body::Body;
        use axum::http::Request as HttpRequest;
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open(&dir.path().join("replica.db"))
            .await
            .unwrap();
        let node = Arc::new(
            Node::new(
                store,
                crate::tools::Ports::default(),
                "aabbccdd",
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        let state =
            ApiState::with_control_token(Arc::clone(&node), Some("secret-token-123".into()));
        let app = control_router(state.clone());

        // Missing auth on POST without Content-Type must return 401 (never 415).
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/tools/peerpact_kill_switch")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::from("{\"engage\":true}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body, json!({"ok": false, "error": "missing_control_token"}));
        assert!(!node.kill_switch.is_engaged());

        // Empty Bearer token -> 401.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/deck")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", "Bearer   ")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Wrong Bearer token -> 403.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/tools/peerpact_kill_switch")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", "Bearer wrong-token")
                    .header("content-type", "application/json")
                    .body(Body::from("{\"engage\":true}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body, json!({"ok": false, "error": "invalid_control_token"}));
        assert!(!node.kill_switch.is_engaged());

        // Valid Bearer token -> 200 on /v1/deck.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/deck")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", "Bearer secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["device_fp"], "aabbccdd");
        assert_eq!(body["data"]["killed"], false);
        assert!(body["data"]["peers"].is_array());
        assert!(body["data"]["goals"].is_array());
        assert!(body["data"]["workflows"].is_array());
        assert!(body["data"]["tasks"].is_array());
        assert!(body["data"]["leases"].is_array());
        assert!(body["data"]["board_messages"].is_array());
        assert!(body["data"]["pending_events"].is_array());
        assert!(body["data"]["audit_tail"].is_array());
        assert!(body["data"]["local_node"].is_object());
        assert!(body["data"]["projects"].is_array());
        assert!(body["data"]["channels"].is_array());
        assert!(body["data"]["boost_sessions"].is_array());
        assert!(body["data"]["telemetry_events"].is_array());
        assert!(body["data"]["outbox_pending"].is_u64());
        assert!(body["data"]["graph"].is_object());

        // Guard order on new routes: /v1/graph & /v1/members/tags.
        let unauth_graph = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/graph")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_graph.status(), StatusCode::UNAUTHORIZED);

        let unauth_tags_no_ct = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/members/tags")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::from(r#"{"tags":["rust"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_tags_no_ct.status(), StatusCode::UNAUTHORIZED);

        let bad_ct_tags = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/members/tags")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", "Bearer secret-token-123")
                    .header("content-type", "text/plain")
                    .body(Body::from(r#"{"tags":["rust"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_ct_tags.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let ok_tags = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/v1/members/tags")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", "Bearer secret-token-123")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tags":["Rust","role:lead"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_tags.status(), StatusCode::OK);
        let tags_body: Value =
            serde_json::from_slice(&ok_tags.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(tags_body["ok"], true);
        assert_eq!(tags_body["data"]["tags"], json!(["role:lead", "rust"]));

        let ok_graph = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/v1/graph?limit=50")
                    .header("host", "127.0.0.1:8787")
                    .header("authorization", "Bearer secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_graph.status(), StatusCode::OK);
        let graph_body: Value =
            serde_json::from_slice(&ok_graph.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(graph_body["ok"], true);
        assert_eq!(
            graph_body["data"]["nodes"][0]["tags"],
            json!(["role:lead", "rust"])
        );

        // Health on metrics_router stays unauthenticated.
        let metrics_app = metrics_router(state);
        let resp = metrics_app
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
