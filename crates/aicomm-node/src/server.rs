//! The loopback HTTP surface (spec §4.5, §10.2).
//!
//! Two listeners, two audiences:
//!
//! * `127.0.0.1:8787` — MCP Streamable HTTP at `/mcp`, plus the three hook
//!   endpoints `/v1/events/{arm,pending,next}`. Loopback only, always: there is
//!   no configuration that makes the control surface reachable from another
//!   machine, because every tool behind it can write files.
//! * `127.0.0.1:8790` — `/health` and `/metrics`, for the container healthcheck
//!   and for `ai_comm_diagnostics`.
//!
//! The peer listener on `0.0.0.0:8788` is a different surface with its own
//! authentication and is not part of this module.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::mcp;
use crate::tools::{Node, SharedNode};

/// Longest a `/v1/events/next` request may block, matching `ai_comm_wait`.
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
            "# HELP aicomm_tool_calls_total Tool calls served.\n\
             # TYPE aicomm_tool_calls_total counter\n\
             aicomm_tool_calls_total {}\n\
             # HELP aicomm_hook_drains_total Hook drains served.\n\
             # TYPE aicomm_hook_drains_total counter\n\
             aicomm_hook_drains_total {}\n\
             # HELP aicomm_killed_refusals_total Requests refused by the kill switch.\n\
             # TYPE aicomm_killed_refusals_total counter\n\
             aicomm_killed_refusals_total {}\n",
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
}

impl ApiState {
    /// Wrap a node.
    #[must_use]
    pub fn new(node: SharedNode) -> Self {
        Self {
            node,
            metrics: Arc::new(Metrics::new()),
            armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
        .with_state(state)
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
}

async fn pending_handler(
    State(state): State<ApiState>,
    Query(query): Query<PendingQuery>,
) -> impl IntoResponse {
    state.metrics.hook_drains.fetch_add(1, Ordering::Relaxed);
    let since = query.since.unwrap_or(0);
    let limit = query.limit.unwrap_or(32).clamp(1, 128);
    let mut events = state.node.events.pending(since);
    events.truncate(limit);
    (
        StatusCode::OK,
        Json(json!({"events": events, "count": events.len()})),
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
        Some(event) => (StatusCode::OK, Json(json!({"event": event}))),
        None => (StatusCode::OK, Json(json!({"event": null}))),
    }
}

#[derive(Debug, Deserialize)]
struct AckBody {
    seq: i64,
}

async fn ack_handler(
    State(state): State<ApiState>,
    Json(body): Json<AckBody>,
) -> impl IntoResponse {
    if let Err(err) = state
        .node
        .store
        .set_local("coldstart.cursor", &body.seq.to_string())
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                aicomm_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        );
    }
    state.node.events.advance_seq_floor(body.seq);
    (StatusCode::OK, Json(json!({"ok": true, "seq": body.seq})))
}

async fn tools_list_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(mcp::tool_list()))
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
                        aicomm_proto::ErrorCode::ConsentRequired,
                        format!("invalid JSON body: {err}"),
                    )),
                );
            }
        }
    };
    state.metrics.tool_calls.fetch_add(1, Ordering::Relaxed);
    let result = state.node.call(&name, &args).await;
    if mcp::error_code(&result) == Some(aicomm_proto::ErrorCode::Killed) {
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
                "serverInfo": {"name": "ai-comm", "version": "0.1.0"},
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
            if mcp::error_code(&result) == Some(aicomm_proto::ErrorCode::Killed) {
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
        assert!(text.contains("aicomm_tool_calls_total 3"));
        assert!(text.contains("# TYPE aicomm_tool_calls_total counter"));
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
}
