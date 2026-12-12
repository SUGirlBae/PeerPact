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
        .route("/v1/graph", get(graph_handler))
        .route("/v1/members/tags", post(members_tags_handler))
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
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(snapshot).unwrap_or_else(|_| json!({})),
        )),
    )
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
