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

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use subtle::ConstantTimeEq;

use crate::checkpoint::{CheckpointCapture, CheckpointPhase};
use crate::git_collab::{
    git_harness_integrate_validated, git_harness_review_proposal, IntegrateError,
};
use crate::mcp;
use crate::tools::{Node, SharedNode};
use crate::worktree_lease::{LeaseRegistry, DEFAULT_LEASE_TTL_SECONDS};
use blake3;
use hex;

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
    /// Active local UI WebSocket connections.
    pub ui_ws_connections_active: AtomicU64,
    /// Total local UI WebSocket connections opened.
    pub ui_ws_connections_total: AtomicU64,
    /// Dropped UI WebSocket invalidations.
    pub ui_ws_dropped_total: AtomicU64,
    /// Snapshot-required resyncs sent over UI WebSocket.
    pub ui_ws_resyncs_total: AtomicU64,
    /// Slow UI WebSocket consumers detected/evicted.
    pub ui_ws_slow_consumers_total: AtomicU64,
    /// Age in milliseconds of the last delivered UI event.
    pub ui_ws_last_event_age_ms: AtomicU64,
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
             peerpact_killed_refusals_total {}\n\
             # HELP peerpact_ui_ws_connections_active Active local UI WebSocket connections.\n\
             # TYPE peerpact_ui_ws_connections_active gauge\n\
             peerpact_ui_ws_connections_active {}\n\
             # HELP peerpact_ui_ws_connections_total Total local UI WebSocket connections opened.\n\
             # TYPE peerpact_ui_ws_connections_total counter\n\
             peerpact_ui_ws_connections_total {}\n\
             # HELP peerpact_ui_ws_dropped_total Dropped UI WebSocket invalidations.\n\
             # TYPE peerpact_ui_ws_dropped_total counter\n\
             peerpact_ui_ws_dropped_total {}\n\
             # HELP peerpact_ui_ws_resyncs_total UI WebSocket snapshot-required resyncs.\n\
             # TYPE peerpact_ui_ws_resyncs_total counter\n\
             peerpact_ui_ws_resyncs_total {}\n\
             # HELP peerpact_ui_ws_slow_consumers_total UI WebSocket slow consumers evicted.\n\
             # TYPE peerpact_ui_ws_slow_consumers_total counter\n\
             peerpact_ui_ws_slow_consumers_total {}\n\
             # HELP peerpact_ui_ws_last_event_age_ms Age in milliseconds of last UI event.\n\
             # TYPE peerpact_ui_ws_last_event_age_ms gauge\n\
             peerpact_ui_ws_last_event_age_ms {}\n",
            self.tool_calls.load(Ordering::Relaxed),
            self.hook_drains.load(Ordering::Relaxed),
            self.killed_refusals.load(Ordering::Relaxed),
            self.ui_ws_connections_active.load(Ordering::Relaxed),
            self.ui_ws_connections_total.load(Ordering::Relaxed),
            self.ui_ws_dropped_total.load(Ordering::Relaxed),
            self.ui_ws_resyncs_total.load(Ordering::Relaxed),
            self.ui_ws_slow_consumers_total.load(Ordering::Relaxed),
            self.ui_ws_last_event_age_ms.load(Ordering::Relaxed),
        )
    }
}

const UI_COOKIE_NAME: &str = "peerpact_ui";
const UI_TICKET_TTL_MS: i64 = 60_000;
const UI_EVENT_TICKET_TTL_MS: i64 = 30_000;
const UI_SESSION_TTL_MS: i64 = 12 * 3_600_000;
const UI_AUTH_MAX_ENTRIES: usize = 256;

const PEER_UI_INDEX_HTML: &str = include_str!("../../../plugin/sidecars/peer_ui/index.html");
const PEER_UI_STYLES_CSS: &str = include_str!("../../../plugin/sidecars/peer_ui/styles.css");
const PEER_UI_HIVE_JS: &str = include_str!("../../../plugin/sidecars/peer_ui/hive.js");
const PEER_UI_APP_JS: &str = include_str!("../../../plugin/sidecars/peer_ui/app.js");
const PEER_UI_PRELOAD_JS: &str = r#"(() => {
  window.sidecar = {
    fetch(url, init = {}) {
      const raw = String(url || '');
      const target = raw.startsWith('/api/') ? '/ui' + raw : raw;
      return window.fetch(target, { ...init, credentials: 'same-origin' });
    },
  };
})();
"#;

#[derive(Debug, Default)]
struct UiAuthInner {
    tickets: HashMap<String, i64>,
    sessions: HashMap<String, (i64, u64)>,
    event_tickets: HashMap<String, (i64, u64)>,
    revocation_gen: u64,
}

#[derive(Debug)]
struct UiAuthStore {
    inner: Mutex<UiAuthInner>,
    revoke_tx: tokio::sync::watch::Sender<u64>,
}

impl Default for UiAuthStore {
    fn default() -> Self {
        let (revoke_tx, _rx) = tokio::sync::watch::channel(0u64);
        Self {
            inner: Mutex::new(UiAuthInner::default()),
            revoke_tx,
        }
    }
}

impl UiAuthStore {
    fn random_hex_32() -> String {
        let bytes = peerpact_crypto::Identity::generate().signing_secret_bytes();
        hex::encode(bytes)
    }

    fn is_hex_64(raw: &str) -> bool {
        raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn evict_and_bound(map: &mut HashMap<String, i64>, now_ms: i64) {
        map.retain(|_, exp| *exp > now_ms);
        while map.len() >= UI_AUTH_MAX_ENTRIES {
            let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&oldest_key);
        }
    }

    fn evict_and_bound_sessions(map: &mut HashMap<String, (i64, u64)>, now_ms: i64) {
        map.retain(|_, (exp, _)| *exp > now_ms);
        while map.len() >= UI_AUTH_MAX_ENTRIES {
            let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (exp, _))| *exp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            map.remove(&oldest_key);
        }
    }

    fn mint_ticket(&self, now_ms: i64) -> (String, i64) {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Self::evict_and_bound(&mut inner.tickets, now_ms);
        let ticket = Self::random_hex_32();
        let expires_at = now_ms.saturating_add(UI_TICKET_TTL_MS);
        inner.tickets.insert(ticket.clone(), expires_at);
        (ticket, expires_at)
    }

    fn exchange_ticket(&self, raw_ticket: &str, now_ms: i64) -> Option<String> {
        let trimmed = raw_ticket.trim();
        if !Self::is_hex_64(trimmed) {
            return None;
        }
        let key = trimmed.to_ascii_lowercase();
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let expires_at = inner.tickets.remove(&key)?;
        Self::evict_and_bound(&mut inner.tickets, now_ms);
        if expires_at <= now_ms {
            return None;
        }
        Self::evict_and_bound_sessions(&mut inner.sessions, now_ms);
        let rev_gen = inner.revocation_gen;
        let cookie_tok = Self::random_hex_32();
        inner.sessions.insert(
            cookie_tok.clone(),
            (now_ms.saturating_add(UI_SESSION_TTL_MS), rev_gen),
        );
        Some(cookie_tok)
    }

    fn verify_cookie_headers(&self, headers: &axum::http::HeaderMap, now_ms: i64) -> bool {
        self.verify_cookie_with_gen(headers, now_ms).is_some()
    }

    fn verify_cookie_with_gen(&self, headers: &axum::http::HeaderMap, now_ms: i64) -> Option<u64> {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.sessions.retain(|_, (exp, _)| *exp > now_ms);
        for hv in headers.get_all(header::COOKIE) {
            let Ok(raw) = hv.to_str() else {
                continue;
            };
            for part in raw.split(';') {
                let Some((name, val)) = part.trim().split_once('=') else {
                    continue;
                };
                if name.trim() == UI_COOKIE_NAME {
                    let cand = val.trim().to_ascii_lowercase();
                    if Self::is_hex_64(&cand) {
                        if let Some(&(exp, gen)) = inner.sessions.get(&cand) {
                            if exp > now_ms {
                                return Some(gen);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn mint_event_ticket(&self, now_ms: i64) -> (String, i64, u64) {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.event_tickets.retain(|_, (exp, _)| *exp > now_ms);
        while inner.event_tickets.len() >= UI_AUTH_MAX_ENTRIES {
            let Some(oldest) = inner
                .event_tickets
                .iter()
                .min_by_key(|(_, (exp, _))| *exp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            inner.event_tickets.remove(&oldest);
        }
        let ticket = Self::random_hex_32();
        let expires_at = now_ms.saturating_add(UI_EVENT_TICKET_TTL_MS);
        let gen = inner.revocation_gen;
        inner
            .event_tickets
            .insert(ticket.clone(), (expires_at, gen));
        (ticket, expires_at, gen)
    }

    fn consume_event_ticket(&self, raw_ticket: &str, now_ms: i64) -> Option<u64> {
        let trimmed = raw_ticket.trim();
        if !Self::is_hex_64(trimmed) {
            return None;
        }
        let key = trimmed.to_ascii_lowercase();
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let (expires_at, gen) = inner.event_tickets.remove(&key)?;
        inner.event_tickets.retain(|_, (exp, _)| *exp > now_ms);
        if expires_at <= now_ms || gen != inner.revocation_gen {
            return None;
        }
        Some(gen)
    }

    fn revoke_all(&self) -> u64 {
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.sessions.clear();
        inner.event_tickets.clear();
        inner.revocation_gen = inner.revocation_gen.saturating_add(1);
        let new_gen = inner.revocation_gen;
        let _sent = self.revoke_tx.send(new_gen);
        new_gen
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
    /// Local ACP provider bridge (machine-sovereign, loopback-only).
    pub provider_bridge: Arc<crate::provider_bridge::ProviderBridge>,
    /// Serializes handoff receipt verification and idempotency persistence.
    pub handoff_receive_lock: Arc<tokio::sync::Mutex<()>>,
    /// Single-use browser launch tickets and cookie sessions for `/ui`.
    ui_auth: Arc<UiAuthStore>,
    /// Server-side broadcast flag to close active UI WebSockets on shutdown.
    pub(crate) ws_shutdown: tokio::sync::watch::Sender<bool>,
    /// Heartbeat interval for active UI WebSocket connections.
    pub(crate) ws_heartbeat_interval: Duration,
    /// Per-frame send timeout for bounded slow-consumer eviction.
    pub(crate) ws_send_timeout: Duration,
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
        let (ws_shutdown, _rx) = tokio::sync::watch::channel(false);
        let provider_bridge = Arc::new(crate::provider_bridge::ProviderBridge::new(
            node.store.clone(),
            Arc::new(node.kill_switch.clone()),
            Arc::new(node.ui_events.clone()),
            node.device_fp.clone(),
        ));
        Self {
            node,
            metrics: Arc::new(Metrics::new()),
            armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            control_token: control_token.filter(|t| !t.is_empty()),
            provider_bridge,
            handoff_receive_lock: Arc::new(tokio::sync::Mutex::new(())),
            ui_auth: Arc::new(UiAuthStore::default()),
            ws_shutdown,
            ws_heartbeat_interval: Duration::from_secs(20),
            ws_send_timeout: Duration::from_secs(10),
        }
    }

    /// Wrap a node with a non-empty required loopback control token.
    ///
    /// # Errors
    ///
    /// Returns an error when `token` is empty or contains only whitespace.
    pub fn with_required_control_token(node: SharedNode, token: String) -> Result<Self, String> {
        if token.trim().is_empty() {
            return Err("control token must not be empty or whitespace-only".to_owned());
        }
        Ok(Self::with_control_token(node, Some(token)))
    }

    /// Override UI WebSocket heartbeat and send-timeout timings (for tests).
    #[must_use]
    pub fn with_ws_timings(mut self, heartbeat: Duration, send_timeout: Duration) -> Self {
        self.ws_heartbeat_interval = heartbeat;
        self.ws_send_timeout = send_timeout;
        self
    }

    /// Revoke all active UI sessions and event tickets.
    pub fn revoke_ui_auth(&self) -> u64 {
        self.ui_auth.revoke_all()
    }

    /// Broadcast shutdown to close all active UI WebSocket streams.
    pub fn trigger_ws_shutdown(&self) {
        let _sent = self.ws_shutdown.send(true);
    }

    /// Subscribe to UI session revocation generations.
    #[must_use]
    pub fn subscribe_ui_revocation(&self) -> tokio::sync::watch::Receiver<u64> {
        self.ui_auth.revoke_tx.subscribe()
    }

    /// Verify an HttpOnly UI session cookie header and return its revocation generation.
    #[must_use]
    pub fn verify_ui_cookie_with_gen(&self, headers: &axum::http::HeaderMap) -> Option<u64> {
        self.ui_auth
            .verify_cookie_with_gen(headers, peerpact_store::now_ms())
    }

    /// Consume a single-use `ui-events` ticket and return its revocation generation.
    #[must_use]
    pub fn consume_ui_event_ticket(&self, ticket: &str) -> Option<u64> {
        self.ui_auth
            .consume_event_ticket(ticket, peerpact_store::now_ms())
    }
}

/// Build the loopback control router.
pub fn control_router(state: ApiState) -> Router {
    let protected = Router::new()
        .route("/mcp", post(mcp_handler))
        .route("/v1/events/arm", post(arm_handler))
        .route("/v1/events/pending", get(pending_handler))
        .route("/v1/events/next", get(next_handler))
        .route("/v1/events/ack", post(ack_handler))
        .route("/v1/wake/grant", post(wake_grant_handler))
        .route("/v1/wake/revoke", post(wake_revoke_handler))
        .route("/v1/wake/next", get(wake_next_handler))
        .route("/v1/wake/claim", post(wake_claim_handler))
        .route("/v1/wake/check", post(wake_check_handler))
        .route("/v1/wake/settle", post(wake_settle_handler))
        .route("/v1/wake/register-wait", post(wake_register_wait_handler))
        .route("/v1/wake/wait", post(wake_wait_handler))
        .route("/v1/tools", get(tools_list_handler))
        .route("/v1/tools/:name", post(tool_call_handler))
        .route("/v1/deck", get(deck_handler))
        .route(
            "/v1/sync-settings",
            get(get_sync_settings_handler).post(set_sync_settings_handler),
        )
        .route("/v1/graph", get(graph_handler))
        .route(
            "/v1/graph/observation-policy",
            post(graph_observation_policy_handler),
        )
        .route("/v1/members/tags", post(members_tags_handler))
        .route("/v1/members/authority", post(members_authority_handler))
        .route("/v1/members/record", post(members_record_handler))
        .route("/v1/members/list", get(members_list_handler))
        .route(
            "/v1/members/revoke-local",
            post(members_revoke_local_handler),
        )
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
        .route("/v1/connection/report", get(connection_report_handler))
        .route("/v1/peers/:fp/reconnect", post(peer_reconnect_handler))
        .route("/v1/peers/:fp/route", post(peer_route_handler))
        .route("/ui/api/connection/report", get(connection_report_handler))
        .route("/ui/api/peers/:fp/reconnect", post(peer_reconnect_handler))
        .route("/ui/api/peers/:fp/route", post(peer_route_handler))
        .route(
            "/v1/tunnel/tailscale-enable",
            post(tunnel_tailscale_enable_handler),
        )
        .route("/v1/auth/export", post(auth_export_handler))
        .route("/v1/auth/import", post(auth_import_handler))
        .route("/v1/version", get(version_get_handler))
        .route("/v1/version/check", post(version_check_handler))
        .route("/v1/version/apply", post(version_apply_handler))
        .route("/v1/ops/logs", get(ops_logs_handler))
        .route("/v1/ops/stats", get(ops_stats_handler))
        .route("/v1/ops/debug-bundle", get(ops_debug_bundle_handler))
        .route("/v1/mesh/status", get(mesh_status_handler))
        .route("/v1/mesh/settings", post(mesh_settings_handler))
        .route("/v1/harness/state", get(harness_state_handler))
        .route(
            "/v1/harness/task-status/policy",
            post(task_status_policy_handler),
        )
        .route("/v1/harness/task-status", get(task_status_get_handler))
        .route(
            "/v1/harness/task-ownership",
            post(harness_task_ownership_handler),
        )
        .route("/v1/harness/worktree", post(harness_worktree_handler))
        .route("/v1/harness/integrate", post(harness_integrate_handler))
        .route("/v1/harness/permissions", post(harness_permissions_handler))
        .route(
            "/v1/harness/worktree/action",
            post(harness_worktree_action_handler),
        )
        .route(
            "/v1/harness/integrate/action",
            post(harness_integrate_action_handler),
        )
        .route("/v1/harness/checkpoints", get(harness_checkpoints_handler))
        .route(
            "/v1/harness/checkpoints/capture",
            post(harness_checkpoint_capture_handler),
        )
        .route(
            "/v1/harness/checkpoints/reconcile",
            post(harness_checkpoint_reconcile_handler),
        )
        .route(
            "/v1/harness/checkpoints/diff",
            get(harness_checkpoint_diff_handler),
        )
        .route(
            "/v1/harness/checkpoints/restore",
            post(harness_checkpoint_restore_handler),
        )
        .route("/v1/harness/saga/commit", post(harness_saga_commit_handler))
        .route(
            "/v1/harness/saga/advance",
            post(harness_saga_advance_handler),
        )
        .route("/v1/harness/saga/status", get(harness_saga_status_handler))
        .route("/v1/sessions/tree", get(sessions_tree_handler))
        .route("/v1/conversations", post(conversation_handler))
        .route("/v1/sessions/conversation", post(conversation_handler))
        .route(
            "/v1/sessions/conversation-board",
            get(conversation_board_handler),
        )
        .route("/v1/sessions/sync", post(sessions_sync_handler))
        .route("/v1/sessions/fork", post(sessions_fork_handler))
        .route("/v1/ui/ticket", post(ui_ticket_handler))
        .route("/v1/ui/events-ticket", post(ui_events_ticket_handler))
        .route("/v1/provider/state", get(provider_state_handler))
        .route(
            "/v1/provider/observe-only",
            post(provider_observe_only_handler),
        )
        .route("/v1/handoff/v2/prepare", post(handoff_v2_prepare_handler))
        .route("/v1/handoff/v2/receive", post(handoff_v2_receive_handler))
        .route("/v1/*path", any(not_found_handler))
        .layer(middleware::from_fn(limit_m3_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_control_request,
        ))
        .with_state(state.clone());

    protected.merge(ui_router(state.clone())).merge(
        Router::new()
            .route("/ui/events/ws", get(crate::control_ws::ws_upgrade_handler))
            .with_state(state),
    )
}

fn ui_router(state: ApiState) -> Router {
    Router::new()
        .route("/ui", get(ui_index_handler))
        .route("/ui/", get(ui_index_handler))
        .route("/ui/index.html", get(ui_index_asset_handler))
        .route("/ui/styles.css", get(ui_styles_handler))
        .route("/ui/hive.js", get(ui_hive_handler))
        .route("/ui/app.js", get(ui_app_handler))
        .route("/ui/preload.js", get(ui_preload_handler))
        .route("/ui/api/state", get(deck_handler))
        .route("/ui/api/graph", get(graph_handler))
        .route("/ui/api/sync-settings", get(get_sync_settings_handler))
        .route("/ui/api/tunnel/status", get(tunnel_status_handler))
        .route(
            "/ui/api/tunnel/tailscale-check",
            get(tunnel_tailscale_check_handler),
        )
        .route("/ui/api/node/profile", get(get_node_profile_handler))
        .route("/ui/api/actions/probe-status", get(probe_status_handler))
        .route("/ui/api/version", get(version_get_handler))
        .route("/ui/api/ops/logs", get(ops_logs_handler))
        .route("/ui/api/ops/stats", get(ops_stats_handler))
        .route("/ui/api/ops/debug-bundle", get(ops_debug_bundle_handler))
        .route("/ui/api/mesh/status", get(mesh_status_handler))
        .route("/ui/api/sessions/tree", get(sessions_tree_handler))
        .route("/ui/api/conversations", post(conversation_handler))
        .route("/ui/api/sessions/conversation", post(conversation_handler))
        .route(
            "/ui/api/sessions/conversation-board",
            get(conversation_board_handler),
        )
        .route("/ui/api/harness/state", get(harness_state_handler))
        .route("/ui/api/hot-reload/check", get(ui_hot_reload_check_handler))
        .route("/ui/api/events/pending", get(ui_events_pending_handler))
        .route("/ui/api/events/next", get(ui_events_next_handler))
        .route(
            "/ui/api/actions/events-subscribe",
            post(ui_events_subscribe_handler),
        )
        .route("/ui/api/actions/task-pause", post(ui_task_pause_handler))
        .route("/ui/api/actions/task-resume", post(ui_task_resume_handler))
        .route("/ui/api/actions/probe", post(probe_handler))
        .route("/ui/api/actions/kill-switch", post(ui_kill_switch_handler))
        .route("/ui/api/actions/board-post", post(ui_board_post_handler))
        .route(
            "/ui/api/actions/workflow-run",
            post(ui_workflow_run_handler),
        )
        .route("/ui/api/actions/member-tags", post(members_tags_handler))
        .route(
            "/ui/api/actions/sync-settings",
            post(set_sync_settings_handler),
        )
        .route(
            "/ui/api/actions/tunnel-cloudflare",
            post(tunnel_enable_handler),
        )
        .route(
            "/ui/api/actions/tunnel-tailscale",
            post(tunnel_tailscale_enable_handler),
        )
        .route(
            "/ui/api/actions/tunnel-disable",
            post(tunnel_disable_handler),
        )
        .route(
            "/ui/api/actions/node-profile",
            post(set_node_profile_handler),
        )
        .route("/ui/api/actions/auth-export", post(auth_export_handler))
        .route("/ui/api/actions/auth-import", post(auth_import_handler))
        .route("/ui/api/actions/version-check", post(version_check_handler))
        .route("/ui/api/actions/hot-reload", post(ui_hot_reload_handler))
        .route(
            "/ui/api/actions/update-apply",
            post(ui_update_apply_handler),
        )
        .route("/ui/api/provider/state", get(provider_state_handler))
        .route(
            "/ui/api/provider/observe-only",
            post(provider_observe_only_handler),
        )
        .route(
            "/ui/api/handoff/v2/prepare",
            post(handoff_v2_prepare_handler),
        )
        .route(
            "/ui/api/handoff/v2/receive",
            post(handoff_v2_receive_handler),
        )
        .route(
            "/ui/api/actions/clipboard-copy",
            post(ui_clipboard_copy_handler),
        )
        .route(
            "/ui/api/actions/browser-launch",
            post(ui_browser_launch_handler),
        )
        .route("/ui/api/mesh/settings", post(mesh_settings_handler))
        .route("/ui/api/sessions/sync", post(sessions_sync_handler))
        .route("/ui/api/sessions/fork", post(sessions_fork_handler))
        .route("/ui/api/harness/worktree", post(harness_worktree_handler))
        .route("/ui/api/harness/integrate", post(harness_integrate_handler))
        .route(
            "/ui/api/harness/worktree/action",
            post(harness_worktree_action_handler),
        )
        .route(
            "/ui/api/harness/integrate/action",
            post(harness_integrate_action_handler),
        )
        .route(
            "/ui/api/harness/checkpoints",
            get(harness_checkpoints_handler),
        )
        .route(
            "/ui/api/harness/checkpoints/capture",
            post(harness_checkpoint_capture_handler),
        )
        .route(
            "/ui/api/harness/checkpoints/reconcile",
            post(harness_checkpoint_reconcile_handler),
        )
        .route(
            "/ui/api/harness/checkpoints/diff",
            get(harness_checkpoint_diff_handler),
        )
        .route(
            "/ui/api/harness/checkpoints/restore",
            post(harness_checkpoint_restore_handler),
        )
        .route(
            "/ui/api/harness/saga/commit",
            post(harness_saga_commit_handler),
        )
        .route(
            "/ui/api/harness/saga/advance",
            post(harness_saga_advance_handler),
        )
        .route(
            "/ui/api/harness/saga/status",
            get(harness_saga_status_handler),
        )
        .route(
            "/ui/api/harness/permissions",
            post(harness_permissions_handler),
        )
        .route("/ui/api/*path", any(not_found_handler))
        .layer(middleware::from_fn(limit_m3_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            guard_ui_request,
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
    let Some((scheme, host_port)) = raw.trim().split_once("://") else {
        return false;
    };
    scheme.eq_ignore_ascii_case("http") && is_allowed_host_value(host_port)
}

fn is_allowed_referer_value(raw: &str) -> bool {
    let Some((scheme, rest)) = raw.trim().split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    is_allowed_host_value(authority)
}

pub(crate) fn has_forbidden_ws_query(uri: &axum::http::Uri) -> bool {
    let Some(query) = uri.query() else {
        return false;
    };
    for pair in query.split('&') {
        let key = pair
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "token" | "control_token" | "authorization" | "bearer" | "ticket"
        ) {
            return true;
        }
    }
    false
}

pub(crate) fn validate_ws_upgrade_headers(headers: &axum::http::HeaderMap) -> Option<Response> {
    if let Some(response) = validate_loopback_host_origin(headers) {
        return Some(response);
    }
    let mut referer_headers = headers.get_all(header::REFERER).iter();
    if let Some(first_ref) = referer_headers.next() {
        if referer_headers.next().is_some() {
            return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_referer"));
        }
        let Ok(ref_str) = first_ref.to_str() else {
            return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_referer"));
        };
        if !is_allowed_referer_value(ref_str) {
            return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_referer"));
        }
    }
    None
}

fn validate_loopback_host_origin(headers: &axum::http::HeaderMap) -> Option<Response> {
    let mut host_headers = headers.get_all(header::HOST).iter();
    let Some(first_host) = host_headers.next() else {
        return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_host"));
    };
    if host_headers.next().is_some() {
        return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_host"));
    }
    let Ok(host_str) = first_host.to_str() else {
        return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_host"));
    };
    if !is_allowed_host_value(host_str) {
        return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_host"));
    }

    let mut origin_headers = headers.get_all(header::ORIGIN).iter();
    if let Some(first_origin) = origin_headers.next() {
        if origin_headers.next().is_some() {
            return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_origin"));
        }
        let Ok(origin_str) = first_origin.to_str() else {
            return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_origin"));
        };
        if !is_allowed_origin_value(origin_str) {
            return Some(guard_error(StatusCode::FORBIDDEN, "forbidden_origin"));
        }
    }
    None
}

fn guard_error(status: StatusCode, error: &'static str) -> Response {
    (status, Json(json!({"ok": false, "error": error}))).into_response()
}

fn is_m3_body_limited_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/provider/observe-only"
            | "/v1/handoff/v2/prepare"
            | "/v1/handoff/v2/receive"
            | "/ui/api/provider/observe-only"
            | "/ui/api/handoff/v2/prepare"
            | "/ui/api/handoff/v2/receive"
            | "/v1/conversations"
            | "/v1/sessions/conversation"
            | "/ui/api/conversations"
            | "/ui/api/sessions/conversation"
    )
}

async fn limit_m3_body(req: Request, next: Next) -> Response {
    if *req.method() == Method::POST && is_m3_body_limited_path(req.uri().path()) {
        let (parts, body) = req.into_parts();
        let bytes = match to_bytes(body, crate::tools::MAX_PEER_CONTENT_BYTES + 1).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let is_length_limit = std::error::Error::source(&error)
                    .and_then(|source| {
                        (source.to_string() == "length limit exceeded").then_some(())
                    })
                    .is_some();
                return if is_length_limit {
                    guard_error(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
                } else {
                    guard_error(StatusCode::BAD_REQUEST, "bad_body")
                };
            }
        };
        if bytes.len() > crate::tools::MAX_PEER_CONTENT_BYTES {
            return guard_error(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
        }
        return next
            .run(Request::from_parts(parts, Body::from(bytes)))
            .await;
    }
    next.run(req).await
}

async fn guard_control_request(
    State(state): State<ApiState>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(err_resp) = validate_loopback_host_origin(req.headers()) {
        return err_resp;
    }

    if let Some(expected) = state.control_token.as_deref() {
        let mut auth_headers = req.headers().get_all(header::AUTHORIZATION).iter();
        let Some(first_auth) = auth_headers.next() else {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        };
        if auth_headers.next().is_some() {
            return guard_error(StatusCode::UNAUTHORIZED, "invalid_control_token");
        }
        let Ok(auth_str) = first_auth.to_str() else {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        };
        let Some(provided) = auth_str.strip_prefix("Bearer ") else {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        };
        if provided.is_empty() {
            return guard_error(StatusCode::UNAUTHORIZED, "missing_control_token");
        }
        let provided_digest = blake3::hash(provided.as_bytes());
        let expected_digest = blake3::hash(expected.as_bytes());
        if !bool::from(provided_digest.as_bytes().ct_eq(expected_digest.as_bytes())) {
            return guard_error(StatusCode::UNAUTHORIZED, "invalid_control_token");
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

fn has_ticket_query(uri: &axum::http::Uri) -> bool {
    uri.query().is_some_and(|q| {
        q.split('&')
            .any(|pair| pair == "ticket" || pair.starts_with("ticket="))
    })
}

async fn guard_ui_request(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    if let Some(err_resp) = validate_loopback_host_origin(req.headers()) {
        return err_resp;
    }
    let mut referer_headers = req.headers().get_all(header::REFERER).iter();
    if let Some(first_ref) = referer_headers.next() {
        if referer_headers.next().is_some() {
            return guard_error(StatusCode::FORBIDDEN, "forbidden_referer");
        }
        let Ok(ref_str) = first_ref.to_str() else {
            return guard_error(StatusCode::FORBIDDEN, "forbidden_referer");
        };
        if !is_allowed_referer_value(ref_str) {
            return guard_error(StatusCode::FORBIDDEN, "forbidden_referer");
        }
    }

    let path = req.uri().path();
    if *req.method() == Method::POST
        && matches!(
            path,
            "/ui/api/provider/observe-only"
                | "/ui/api/handoff/v2/prepare"
                | "/ui/api/handoff/v2/receive"
        )
        && !req.headers().contains_key(header::ORIGIN)
    {
        return guard_error(StatusCode::FORBIDDEN, "forbidden_origin");
    }
    let is_ticket_landing = *req.method() == Method::GET
        && (path == "/ui" || path == "/ui/")
        && has_ticket_query(req.uri());

    if !is_ticket_landing {
        let now_ms = peerpact_store::now_ms();
        if !state.ui_auth.verify_cookie_headers(req.headers(), now_ms) {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"ok": false, "error": "unauthorized"})),
            )
                .into_response();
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

// Private local control-only wake endpoints. Production must have a control
// token, even if a test router was created without one. No MCP or UI route.
fn wake_response<T: serde::Serialize>(
    result: Result<T, peerpact_proto::ErrorCode>,
) -> (StatusCode, Json<Value>) {
    match result {
        Ok(v) => (StatusCode::OK, Json(mcp::ok(json!(v)))),
        Err(code) => (
            StatusCode::FORBIDDEN,
            Json(mcp::err(
                code,
                "direct wake unavailable, denied or already reserved",
            )),
        ),
    }
}
async fn wake_grant_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::Grant>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<(), _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(crate::direct_wake::install_grant(&state.node, body).await)
}
async fn wake_revoke_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::GrantScope>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<(), _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(crate::direct_wake::revoke_grant(&state.node, body).await)
}
async fn wake_next_handler(
    State(state): State<ApiState>,
    Query(query): Query<crate::direct_wake::ProjectionQuery>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<Vec<Value>, _>(
            peerpact_proto::ErrorCode::ConsentRequired,
        ));
    }
    wake_response(crate::direct_wake::next(&state.node, query).await)
}
async fn wake_claim_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::Claim>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<Value, _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(
        crate::direct_wake::claim(&state.node, body)
            .await
            .map(|nonce| json!({"claimNonce":nonce})),
    )
}
async fn wake_check_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::ReservedCheck>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<(), _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(crate::direct_wake::check_reserved(&state.node, body).await)
}
async fn wake_register_wait_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::GrantScope>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<Value, _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(
        crate::direct_wake::register_wait(&state.node, body)
            .await
            .map(|capability| json!({"capability":capability})),
    )
}
async fn wake_wait_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::WaitRequest>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<Value, _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(crate::direct_wake::wait_once(&state.node, body).await)
}
async fn wake_settle_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::direct_wake::Settlement>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return wake_response(Err::<(), _>(peerpact_proto::ErrorCode::ConsentRequired));
    }
    wake_response(crate::direct_wake::settle(&state.node, body).await)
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
    audience: Option<String>,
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
    if query.audience.as_deref() == Some("ui") {
        if state.node.ui_events.needs_resync(since) {
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "events": [],
                    "count": 0,
                    "dropped_events": state.node.ui_events.dropped_events(),
                    "event_head_seq": state.node.ui_events.head_seq(),
                    "oldest_retained_seq": state.node.ui_events.oldest_retained_seq(),
                    "projection_epoch": state.node.ui_events.projection_epoch(),
                    "origin_device_fp": state.node.device_fp,
                    "resync_required": true,
                })),
            );
        }
        let project_filter = query
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let events: Vec<_> = state
            .node
            .ui_events
            .pending_after(since, limit)
            .into_iter()
            .filter(|ev| project_filter.is_none_or(|pid| ev.project_id == pid))
            .collect();
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "events": events,
                "count": events.len(),
                "dropped_events": state.node.ui_events.dropped_events(),
                "event_head_seq": state.node.ui_events.head_seq(),
                "oldest_retained_seq": state.node.ui_events.oldest_retained_seq(),
                "projection_epoch": state.node.ui_events.projection_epoch(),
                "origin_device_fp": state.node.device_fp,
                "resync_required": state.node.ui_events.needs_resync(since),
            })),
        );
    }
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
            "event_head_seq": state.node.ui_events.head_seq(),
            "projection_epoch": state.node.ui_events.projection_epoch(),
        })),
    )
}

#[derive(Debug, Deserialize)]
struct NextQuery {
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    projection_epoch: Option<u64>,
}

async fn ui_events_pending_handler(
    State(state): State<ApiState>,
    Query(mut query): Query<PendingQuery>,
) -> impl IntoResponse {
    query.audience = Some("ui".to_owned());
    pending_handler(State(state), Query(query)).await
}

async fn ui_events_next_handler(
    State(state): State<ApiState>,
    Query(mut query): Query<NextQuery>,
) -> impl IntoResponse {
    query.audience = Some("ui".to_owned());
    next_handler(State(state), Query(query)).await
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
    if query.audience.as_deref() == Some("ui") {
        if query
            .projection_epoch
            .is_some_and(|epoch| epoch != 0 && epoch != state.node.ui_events.projection_epoch())
            || state.node.ui_events.needs_resync(since)
        {
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "event": Value::Null,
                    "dropped_events": state.node.ui_events.dropped_events(),
                    "event_head_seq": state.node.ui_events.head_seq(),
                    "oldest_retained_seq": state.node.ui_events.oldest_retained_seq(),
                    "projection_epoch": state.node.ui_events.projection_epoch(),
                    "origin_device_fp": state.node.device_fp,
                    "resync_required": true,
                })),
            );
        }
        let project_filter = query
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let deadline = tokio::time::Instant::now() + timeout;
        let mut cursor = since;
        let mut event = None;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(ev) = state.node.ui_events.wait_for(cursor, remaining).await else {
                break;
            };
            cursor = ev.ui_event_seq;
            if project_filter.is_none_or(|pid| ev.project_id == pid) {
                event = Some(ev);
                break;
            }
        }
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "event": event,
                "dropped_events": state.node.ui_events.dropped_events(),
                "event_head_seq": state.node.ui_events.head_seq(),
                "oldest_retained_seq": state.node.ui_events.oldest_retained_seq(),
                "projection_epoch": state.node.ui_events.projection_epoch(),
                "origin_device_fp": state.node.device_fp,
                "resync_required": state.node.ui_events.needs_resync(cursor),
            })),
        );
    }
    match state.node.events.wait_for(since, timeout).await {
        Some(event) => (
            StatusCode::OK,
            Json(json!({
                "event": event,
                "dropped_events": state.node.events.dropped_events(),
                "event_head_seq": state.node.ui_events.head_seq(),
                "projection_epoch": state.node.ui_events.projection_epoch(),
            })),
        ),
        None => (
            StatusCode::OK,
            Json(json!({
                "event": null,
                "dropped_events": state.node.events.dropped_events(),
                "event_head_seq": state.node.ui_events.head_seq(),
                "projection_epoch": state.node.ui_events.projection_epoch(),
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
    let _ui_event = state.node.notify_ui(
        project_id.as_deref().unwrap_or("default"),
        "tasks",
        "sync.settings.updated",
        None,
        false,
        None,
    );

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
    // Capture the UI cursor before reading data, so a concurrent inbound
    // commit cannot be skipped when the client subscribes from the snapshot.
    let ui_event_seq = state.node.ui_events.head_seq();
    let projection_epoch = state.node.ui_events.projection_epoch();
    let snapshot = crate::graph::load_deck_and_graph(
        &state.node,
        project_filter,
        None,
        crate::graph::DEFAULT_FLOW_LIMIT,
    )
    .await;
    let project_id = snapshot.project_id.clone();
    let head_event_seq = state.node.events.head_seq();
    let ui_dropped_events = state.node.ui_events.dropped_events();
    let ui_oldest_retained_seq = state.node.ui_events.oldest_retained_seq();
    let origin_device_fp = state.node.device_fp.clone();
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

    let (permission_mode, hooks_enabled) =
        read_harness_permissions(&state.node.store, Some(&project_id)).await;
    let tunnel_snap = snapshot.graph.tunnel.clone();
    let mut data = serde_json::to_value(snapshot).unwrap_or_else(|_| json!({}));
    if let Some(object) = data.as_object_mut() {
        object.insert("head_event_seq".to_owned(), json!(head_event_seq));
        object.insert("event_head_seq".to_owned(), json!(ui_event_seq));
        object.insert("ui_event_seq".to_owned(), json!(ui_event_seq));
        object.insert("projection_epoch".to_owned(), json!(projection_epoch));
        object.insert("ui_dropped_events".to_owned(), json!(ui_dropped_events));
        object.insert(
            "ui_oldest_retained_seq".to_owned(),
            json!(ui_oldest_retained_seq),
        );
        object.insert("origin_device_fp".to_owned(), json!(origin_device_fp));
        object.insert("hook_cursors".to_owned(), hook_cursors);
        object.insert("coldstart_cursor".to_owned(), json!(coldstart_cursor));
        object.insert("capsules".to_owned(), json!(capsules));
        object.insert("overview".to_owned(), overview);
        object.insert("permission_mode".to_owned(), json!(permission_mode));
        object.insert("hooks_enabled".to_owned(), json!(hooks_enabled));
        object.insert(
            "capabilities".to_owned(),
            json!({
                "remote_fork": false,
                "plugin_update": false,
                "open_in_browser": false,
                "clipboard_backend": false,
                "bound_auth_v2": true,
                "conversation_v1": true,
            }),
        );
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

async fn graph_observation_policy_handler(
    State(state): State<ApiState>,
    Json(body): Json<crate::graph_observation::Policy>,
) -> impl IntoResponse {
    if state.control_token.is_none() {
        return (
            StatusCode::FORBIDDEN,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "local control token required",
            )),
        );
    }
    match crate::graph_observation::install_policy(&state.node, body).await {
        Ok(()) => (StatusCode::OK, Json(mcp::ok(json!({"updated":true})))),
        Err(code) => (
            StatusCode::FORBIDDEN,
            Json(mcp::err(code, "invalid project-scoped observation policy")),
        ),
    }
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
        Ok(outcome) => {
            let project_id = if outcome.project_id.trim().is_empty() {
                "default"
            } else {
                outcome.project_id.as_str()
            };
            let _ui_event = state.node.notify_ui(
                project_id,
                "peers",
                "member.tags.updated",
                None,
                false,
                None,
            );
            (
                StatusCode::OK,
                Json(mcp::ok(
                    serde_json::to_value(outcome).unwrap_or_else(|_| json!({})),
                )),
            )
        }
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

fn membership_err_status(code: peerpact_proto::ErrorCode) -> StatusCode {
    match code {
        peerpact_proto::ErrorCode::ConsentRequired | peerpact_proto::ErrorCode::PathConflict => {
            StatusCode::BAD_REQUEST
        }
        peerpact_proto::ErrorCode::NotPaired => StatusCode::NOT_FOUND,
        peerpact_proto::ErrorCode::Killed => StatusCode::SERVICE_UNAVAILABLE,
        peerpact_proto::ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn members_authority_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let args: Value = match serde_json::from_slice(&body) {
        Ok(val) => val,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid membership authority payload: {err}"),
                )),
            );
        }
    };
    let res = state.node.pin_project_authority_tool(&args).await;
    if mcp::is_ok(&res) {
        (StatusCode::OK, Json(res))
    } else {
        let code = mcp::error_code(&res).unwrap_or(peerpact_proto::ErrorCode::ConsentRequired);
        (membership_err_status(code), Json(res))
    }
}

async fn members_record_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let args: Value = match serde_json::from_slice(&body) {
        Ok(val) => val,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid membership record payload: {err}"),
                )),
            );
        }
    };
    let res = state.node.apply_membership_record_tool(&args).await;
    if mcp::is_ok(&res) {
        (StatusCode::OK, Json(res))
    } else {
        let code = mcp::error_code(&res).unwrap_or(peerpact_proto::ErrorCode::ConsentRequired);
        (membership_err_status(code), Json(res))
    }
}

#[derive(Debug, Deserialize)]
struct MembersListQuery {
    #[serde(default)]
    project_id: Option<String>,
}

async fn members_list_handler(
    State(state): State<ApiState>,
    Query(query): Query<MembersListQuery>,
) -> impl IntoResponse {
    let project_id = query.project_id.unwrap_or_else(|| "default".to_owned());
    let res = state
        .node
        .list_project_memberships_tool(&json!({"project_id": project_id}))
        .await;
    if mcp::is_ok(&res) {
        (StatusCode::OK, Json(res))
    } else {
        let code = mcp::error_code(&res).unwrap_or(peerpact_proto::ErrorCode::ConsentRequired);
        (membership_err_status(code), Json(res))
    }
}

async fn members_revoke_local_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let args: Value = match serde_json::from_slice(&body) {
        Ok(val) => val,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid revoke-local payload: {err}"),
                )),
            );
        }
    };
    let res = state.node.revoke_local_trust_tool(&args).await;
    if mcp::is_ok(&res) {
        (StatusCode::OK, Json(res))
    } else {
        let code = mcp::error_code(&res).unwrap_or(peerpact_proto::ErrorCode::ConsentRequired);
        (membership_err_status(code), Json(res))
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
        Ok(profile) => {
            let _ui_event = state.node.notify_ui(
                "default",
                "peers",
                "node.profile.updated",
                None,
                false,
                None,
            );
            (
                StatusCode::OK,
                Json(mcp::ok(
                    serde_json::to_value(profile).unwrap_or_else(|_| json!({})),
                )),
            )
        }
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

#[derive(Debug, Deserialize)]
struct ProbeStatusQuery {
    #[serde(default)]
    project_id: Option<String>,
}

async fn probe_status_handler(
    State(state): State<ApiState>,
    Query(query): Query<ProbeStatusQuery>,
) -> impl IntoResponse {
    use crate::ops_log::{OpsLogFilter, OpsSubsystem};

    let project_filter = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let args =
        project_filter.map_or_else(|| json!({}), |project_id| json!({"project_id": project_id}));
    // The peer list joins live transport state with project-scoped probe history.
    let listing = state.node.call("peerpact_peer_list", &args).await;
    let Some(rows) = listing["data"]["peers"].as_array() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(listing));
    };
    let peers: Vec<_> = rows
        .iter()
        .filter(|peer| {
            project_filter.is_none_or(|project_id| peer["project_id"].as_str() == Some(project_id))
        })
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
        Json(mcp::ok(json!({
            "project_id": project_filter,
            "peers": peers,
            "logs": logs,
        }))),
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

async fn tunnel_enable_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    if let Err(code) = state.node.kill_switch.guard() {
        return connection_reply(Err(code));
    }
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
    let manager = state.node.tunnel_manager();
    // A disconnected caller must not leave a partially applied provider change.
    let Ok(outcome) = tokio::spawn(async move { manager.enable_cloudflare(req).await }).await
    else {
        return connection_reply(Err(peerpact_proto::ErrorCode::NotPaired));
    };
    match outcome {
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
    if let Some(error) = status.last_error.as_deref() {
        return (
            StatusCode::BAD_GATEWAY,
            Json(mcp::err(peerpact_proto::ErrorCode::NotPaired, error)),
        );
    }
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
    if let Err(code) = state.node.kill_switch.guard() {
        return connection_reply(Err(code));
    }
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
    let manager = state.node.tunnel_manager();
    let Ok(outcome) = tokio::spawn(async move { manager.enable_tailscale(req).await }).await else {
        return connection_reply(Err(peerpact_proto::ErrorCode::NotPaired));
    };
    match outcome {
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

#[derive(Debug, Deserialize)]
struct TunnelQuery {
    #[serde(default)]
    refresh: bool,
}

async fn tunnel_status_handler(
    State(state): State<ApiState>,
    Query(query): Query<TunnelQuery>,
) -> impl IntoResponse {
    let manager = state.node.tunnel_manager();
    let status = if state.node.kill_switch.is_engaged() {
        manager.cached_status()
    } else {
        manager.status(query.refresh).await
    };
    Json(mcp::ok(json!(status)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportQuery {
    project_id: Option<String>,
}

fn valid_project_id(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value.chars().count() <= 128
        && !value.contains(char::is_control)
}

type ControlReply = (StatusCode, Json<Value>);

fn invalid_connection_request(message: &'static str) -> ControlReply {
    (
        StatusCode::BAD_REQUEST,
        Json(mcp::err(
            peerpact_proto::ErrorCode::ConsentRequired,
            message,
        )),
    )
}

fn connection_reply(result: Result<Value, peerpact_proto::ErrorCode>) -> ControlReply {
    use peerpact_proto::ErrorCode;
    match result {
        Ok(report) => (StatusCode::OK, Json(mcp::ok(report))),
        Err(code) => {
            let status = match code {
                ErrorCode::NotPaired => StatusCode::NOT_FOUND,
                ErrorCode::Killed | ErrorCode::PeerRevoked => StatusCode::FORBIDDEN,
                ErrorCode::ConsentRequired => StatusCode::BAD_REQUEST,
                ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::BAD_GATEWAY,
            };
            (status, Json(mcp::err(code, code.hint())))
        }
    }
}

async fn connection_report_handler(
    State(state): State<ApiState>,
    query: Result<Query<ReportQuery>, axum::extract::rejection::QueryRejection>,
) -> ControlReply {
    let Ok(Query(query)) = query else {
        return invalid_connection_request("invalid report query");
    };
    let project = query.project_id.as_deref();
    if !project.is_none_or(valid_project_id) {
        return invalid_connection_request("invalid project_id");
    }
    connection_reply(Ok(state.node.connection_report(project).await))
}

// With `default`, absent fields stay None; present fields must deserialize
// as T. Only route patches choose T = Option<String> and hence allow null.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconnectRequest {
    #[serde(default, deserialize_with = "present")]
    project_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutePatch {
    #[serde(default, deserialize_with = "present")]
    endpoint: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    relay_url: Option<Option<String>>,
}

fn connection_payload<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    // serde also accepts arrays as positional structs. Authenticated mutations
    // require an object with explicit, unique field names.
    if body.len() > 8192 || !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    serde_json::from_slice(body).ok()
}

async fn peer_reconnect_handler(
    State(state): State<ApiState>,
    Path(fp): Path<String>,
    body: Bytes,
) -> ControlReply {
    let Ok(fp) = peerpact_crypto::Fingerprint::parse(&fp) else {
        return invalid_connection_request("invalid peer fingerprint");
    };
    let Some(request) = connection_payload::<ReconnectRequest>(&body) else {
        return invalid_connection_request("invalid reconnect payload");
    };
    let timeout_ms = request.timeout_ms.unwrap_or(5000);
    let project = request.project_id.as_deref();
    if !(1..=60_000).contains(&timeout_ms) || !project.is_none_or(valid_project_id) {
        return invalid_connection_request("expected valid project_id and timeout_ms in 1..=60000");
    }
    connection_reply(
        state
            .node
            .reconnect_peer(&fp.to_hex(), project, timeout_ms)
            .await,
    )
}

async fn peer_route_handler(
    State(state): State<ApiState>,
    Path(fp): Path<String>,
    body: Bytes,
) -> ControlReply {
    let Ok(fp) = peerpact_crypto::Fingerprint::parse(&fp) else {
        return invalid_connection_request("invalid peer fingerprint");
    };
    let Some(request) = connection_payload::<RoutePatch>(&body) else {
        return invalid_connection_request("invalid route payload");
    };
    let endpoint = request.endpoint.as_ref().map(Option::as_deref);
    let relay = request.relay_url.as_ref().map(Option::as_deref);
    if endpoint.is_none() && relay.is_none() {
        return invalid_connection_request("expected endpoint and/or relay_url");
    }
    if endpoint
        .flatten()
        .is_some_and(|v| !crate::manual_auth::valid_peer_endpoint(v))
    {
        return invalid_connection_request("expected a host:port endpoint or null");
    }
    if relay
        .flatten()
        .is_some_and(|v| crate::manual_auth::validate_relay_url(v).is_err())
    {
        return invalid_connection_request("expected an HTTP(S) relay URL or null");
    }
    connection_reply(
        state
            .node
            .update_peer_route(&fp.to_hex(), endpoint, relay)
            .await,
    )
}

#[derive(Debug, Default, Deserialize)]
struct AuthExportHttpBody {
    #[serde(default)]
    bound_mode: Option<String>,
    #[serde(default)]
    bound_opening: Option<String>,
    #[serde(default)]
    role: Option<String>,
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
    if req.bound_mode.is_some() || req.bound_opening.is_some() {
        let mut result = state
            .node
            .call(
                "peerpact_auth_export",
                &json!({
                    "format":req.format, "bound_mode": req.bound_mode,
                    "bound_opening": req.bound_opening, "role":req.role,
                    "ttl_secs":req.ttl_secs,"endpoint":req.endpoint,"relay_url":req.relay_url,
                    "display_name":req.display_name,"github_username":req.github_username,
                    "project_id":req.project_id,"include_pair_code":req.include_pair_code,
                }),
            )
            .await;
        if mcp::is_ok(&result) {
            let data = &mut result["data"];
            let local_card = if data["bound_mode"] == "open" {
                data["card"]["card"].clone()
            } else {
                data["card"]["responder"].clone()
            };
            data["card_text"] = data["content"].clone();
            for (target, source) in [
                ("peer_fp", "fingerprint"),
                ("display_name", "display_name"),
                ("endpoint", "peer_endpoint"),
                ("relay_url", "relay_url"),
                ("expires_at_ms", "expires_at_ms"),
                ("project_id", "project_id"),
            ] {
                data[target] = local_card[source].clone();
            }
            data["tunnel_injected"] = json!(false);
            return (StatusCode::OK, Json(result));
        }
        return (StatusCode::BAD_REQUEST, Json(result));
    }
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
    bound_mode: Option<String>,
    #[serde(default)]
    content: String,
    #[serde(default)]
    project_id: Option<String>,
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
    if let Some(mode) = req.bound_mode {
        if req.format.as_deref().is_some_and(|f| f != "json") {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "bound reply must be JSON",
                )),
            );
        }
        let result = state
            .node
            .call(
                "peerpact_auth_import",
                &json!({
                    "bound_mode":mode,"content":req.content,"project_id":req.project_id,
                    "role":req.role,"accept_pair":req.accept_pair,
                }),
            )
            .await;
        let status = if mcp::is_ok(&result) {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        return (status, Json(result));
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
    match crate::manual_auth::import_peer_auth_cards(
        &state.node,
        state.node.identity_ref(),
        opts,
        req.project_id.as_deref(),
    )
    .await
    {
        Ok(crate::manual_auth::AuthImportResult::Bulk(outcome)) => (
            StatusCode::OK,
            Json(mcp::ok(
                serde_json::to_value(outcome).unwrap_or(Value::Null),
            )),
        ),
        Ok(crate::manual_auth::AuthImportResult::Single(outcome)) => (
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

async fn refresh_update_activity(
    node: &Node,
) -> Result<crate::version_check::UpdateSnapshot, Response> {
    node.refresh_update_coordinator_activity()
        .await
        .map_err(|err| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ok": false,
                    "error": "activity_check_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response()
        })
}

async fn version_get_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let snapshot = match refresh_update_activity(&state.node).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let mut report = state.node.version_checker().check(false).await;
    report.update_coordinator = snapshot;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(report).unwrap_or_else(|_| json!({})),
        )),
    )
        .into_response()
}

async fn version_check_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let snapshot = match refresh_update_activity(&state.node).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let mut report = state.node.version_checker().check(true).await;
    report.update_coordinator = snapshot;
    (
        StatusCode::OK,
        Json(mcp::ok(
            serde_json::to_value(report).unwrap_or_else(|_| json!({})),
        )),
    )
        .into_response()
}

async fn version_apply_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let payload: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        format!("invalid version apply payload: {err}"),
                    )),
                )
                    .into_response();
            }
        }
    };
    let Some(obj) = payload.as_object() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "invalid_params"})),
        )
            .into_response();
    };
    for forbidden_key in ["source_dir", "sourceDir", "target_dir", "targetDir"] {
        if obj.get(forbidden_key).is_some_and(|v| !v.is_null()) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "forbidden",
                    "message": "Custom update paths are disabled",
                })),
            )
                .into_response();
        }
    }
    let requested_version = obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let _pre_discovery_snapshot = match refresh_update_activity(&state.node).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let data_dir = state.node.data_dir();
    let discovery_coordinator = state.node.version_coordinator();
    match tokio::task::spawn_blocking(move || {
        discovery_coordinator.stage_update_from_disk(&data_dir, None)
    })
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    format!("staged daemon discovery failed: {err}"),
                )),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    format!("staged daemon discovery task failed: {err}"),
                )),
            )
                .into_response();
        }
    }
    let snapshot = match refresh_update_activity(&state.node).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let requested_version = requested_version.map(str::to_owned);
    let apply_coordinator = state.node.version_coordinator();
    let apply_result = match tokio::task::spawn_blocking(move || {
        apply_coordinator.apply_staged_update(requested_version.as_deref())
    })
    .await
    {
        Ok(result) => result,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    format!("staged daemon apply task failed: {err}"),
                )),
            )
                .into_response();
        }
    };
    match apply_result {
        Ok(crate::version_check::ApplyStagedOutcome::NoReadyUpdate) => (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "error": "no_ready_update",
                "message": "No verified staged daemon binary is ready; run get.ps1 or get.sh to upgrade peerpact-node.",
                "update_coordinator": snapshot,
            })),
        )
            .into_response(),
        Ok(crate::version_check::ApplyStagedOutcome::QueuedUntilIdle(snap)) => (
            StatusCode::ACCEPTED,
            Json(mcp::ok(json!({
                "queued": true,
                "state": "queuedUntilIdle",
                "update_coordinator": snap,
            }))),
        )
            .into_response(),
        Ok(crate::version_check::ApplyStagedOutcome::Applied {
            version,
            backup_path,
            snapshot,
        }) => (
            StatusCode::OK,
            Json(mcp::ok(json!({
                "applied": true,
                "version": version,
                "backup_path": backup_path.display().to_string(),
                "update_coordinator": snapshot,
            }))),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                format!("staged daemon update failed: {err}"),
            )),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct OpsLogsQuery {
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    subsystem: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn ops_logs_handler(
    State(state): State<ApiState>,
    Query(query): Query<OpsLogsQuery>,
) -> impl IntoResponse {
    use std::str::FromStr;

    let level = match query
        .level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL"))
    {
        Some(raw) => match crate::ops_log::OpsLogLevel::from_str(raw) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        err.to_string(),
                    )),
                );
            }
        },
        None => None,
    };
    let subsystem = match query
        .subsystem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match crate::ops_log::OpsSubsystem::from_str(raw) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        err.to_string(),
                    )),
                );
            }
        },
        None => None,
    };
    let limit = query
        .limit
        .unwrap_or(200)
        .clamp(1, crate::ops_log::OPS_SQLITE_RETENTION);

    let logger = match state.node.ops_logger().await {
        Ok(l) => l,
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
    match logger
        .query(&crate::ops_log::OpsLogFilter {
            subsystem,
            level,
            limit,
        })
        .await
    {
        Ok(logs) => (StatusCode::OK, Json(mcp::ok(json!({ "logs": logs })))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        ),
    }
}

async fn ops_stats_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let logger = match state.node.ops_logger().await {
        Ok(l) => l,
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
    match logger.stats().await {
        Ok(stats) => (StatusCode::OK, Json(mcp::ok(json!({ "stats": stats })))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        ),
    }
}

async fn ops_debug_bundle_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let logger = match state.node.ops_logger().await {
        Ok(l) => l,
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
    match logger.build_redacted_debug_bundle().await {
        Ok(bundle_raw) => {
            let bundle =
                serde_json::from_str::<Value>(&bundle_raw).unwrap_or(Value::String(bundle_raw));
            (
                StatusCode::OK,
                Json(mcp::ok(json!({
                    "redacted": true,
                    "bundle": bundle,
                }))),
            )
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        ),
    }
}

const MESH_AUTO_MESH_KEY: &str = "mesh.auto_mesh";

async fn read_auto_mesh(store: &peerpact_store::Store, project_id: Option<&str>) -> bool {
    if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty()) {
        let scoped_key = format!("{MESH_AUTO_MESH_KEY}.{pid}");
        match store.get_local(&scoped_key).await {
            Ok(Some(val)) => return parse_bool_setting(&val).unwrap_or(false),
            Ok(None) => {}
            Err(_) => return false,
        }
    }
    match store.get_local(MESH_AUTO_MESH_KEY).await {
        Ok(Some(val)) => parse_bool_setting(&val).unwrap_or(false),
        Ok(None) => true,
        Err(_) => false,
    }
}

#[derive(Debug, Deserialize)]
struct MeshStatusQuery {
    #[serde(default)]
    project_id: Option<String>,
}

async fn mesh_status_handler(
    State(state): State<ApiState>,
    Query(query): Query<MeshStatusQuery>,
) -> impl IntoResponse {
    let project_id = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let auto_mesh = read_auto_mesh(&state.node.store, project_id.as_deref()).await;
    let profile = state.node.get_node_profile().await;
    if !auto_mesh {
        return (
            StatusCode::OK,
            Json(mcp::ok(json!({
                "settings": {
                    "auto_mesh": false,
                    "role_callsign": profile.role_callsign,
                    "project_id": project_id,
                },
                "discovery_paused": true,
                "transitive_peers": [],
            }))),
        );
    }
    let peer_profiles = crate::node_profile::load_all_peer_profiles(&state.node.store)
        .await
        .unwrap_or_default();

    let now_ms = peerpact_store::now_ms();
    let own_fp = state.node.device_fp.to_ascii_lowercase();
    let mut best_by_fp: HashMap<String, Value> = HashMap::new();
    let mut best_ts: HashMap<String, i64> = HashMap::new();
    for (introducer_fp, prof) in peer_profiles {
        for voucher in prof.mesh_vouchers {
            if voucher.fp.trim().eq_ignore_ascii_case(&own_fp) {
                continue;
            }
            if project_id
                .as_deref()
                .is_some_and(|pid| voucher.claims.project_id != pid)
            {
                continue;
            }
            if voucher.verify(now_ms).is_err() {
                continue;
            }
            let fp_low = voucher.fp.trim().to_ascii_lowercase();
            if best_ts
                .get(&fp_low)
                .is_some_and(|prev| *prev >= voucher.ts_ms)
            {
                continue;
            }
            best_ts.insert(fp_low.clone(), voucher.ts_ms);
            best_by_fp.insert(
                fp_low,
                json!({
                    "fingerprint": voucher.fp,
                    "peer_fp": voucher.fp,
                    "display_name": voucher.claims.display_name,
                    "role_callsign": voucher.claims.role_callsign,
                    "project_id": voucher.claims.project_id,
                    "via": introducer_fp,
                    "endpoint": voucher.claims.endpoint,
                    "relay_url": voucher.claims.relay_url,
                    "proto_caps": voucher.claims.proto_caps,
                    "ts_ms": voucher.ts_ms,
                }),
            );
        }
    }
    let mut transitive_peers: Vec<Value> = best_by_fp.into_values().collect();
    transitive_peers.sort_by(|a, b| {
        a.get("fingerprint")
            .and_then(Value::as_str)
            .cmp(&b.get("fingerprint").and_then(Value::as_str))
    });

    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "settings": {
                "auto_mesh": auto_mesh,
                "role_callsign": profile.role_callsign,
                "project_id": project_id,
            },
            "transitive_peers": transitive_peers,
            "discovery_paused": false,
        }))),
    )
}

#[derive(Debug, Deserialize)]
struct MeshSettingsBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    auto_mesh: Option<bool>,
    #[serde(default)]
    role_callsign: Option<String>,
}

async fn mesh_settings_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let req = match serde_json::from_slice::<MeshSettingsBody>(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid mesh settings payload: {err}"),
                )),
            );
        }
    };
    if req.auto_mesh.is_none() && req.role_callsign.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "at least one of auto_mesh or role_callsign must be provided",
            )),
        );
    }
    let project_id = req
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(ref raw_callsign) = req.role_callsign {
        if let Err(err) = state.node.update_role_callsign(raw_callsign).await {
            let status = match err.code {
                peerpact_proto::ErrorCode::ConsentRequired => StatusCode::BAD_REQUEST,
                peerpact_proto::ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            return (status, Json(mcp::err(err.code, err.detail)));
        }
    }

    if let Some(auto_mesh) = req.auto_mesh {
        let key = match project_id.as_deref() {
            Some(pid) if pid != "default" => format!("{MESH_AUTO_MESH_KEY}.{pid}"),
            _ => MESH_AUTO_MESH_KEY.to_owned(),
        };
        let stored_val = if auto_mesh { "on" } else { "off" };
        if let Err(err) = state.node.store.set_local(&key, stored_val).await {
            let status = if err.is_busy() {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return (
                status,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    err.to_string(),
                )),
            );
        }
    }

    let auto_mesh = read_auto_mesh(&state.node.store, project_id.as_deref()).await;
    let profile = state.node.get_node_profile().await;
    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "settings": {
                "auto_mesh": auto_mesh,
                "role_callsign": profile.role_callsign,
                "project_id": project_id,
            }
        }))),
    )
}

const HARNESS_PERMISSIONS_KEY: &str = "harness.permissions";

fn harness_permissions_key(project_id: Option<&str>) -> String {
    match project_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pid) if pid != "default" => format!("{HARNESS_PERMISSIONS_KEY}.{pid}"),
        _ => HARNESS_PERMISSIONS_KEY.to_owned(),
    }
}

async fn read_harness_permissions(
    store: &peerpact_store::Store,
    project_id: Option<&str>,
) -> (String, bool) {
    let candidates = match project_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pid) if pid != "default" => vec![
            format!("{HARNESS_PERMISSIONS_KEY}.{pid}"),
            HARNESS_PERMISSIONS_KEY.to_owned(),
        ],
        _ => vec![HARNESS_PERMISSIONS_KEY.to_owned()],
    };
    for key in candidates {
        if let Ok(Some(raw)) = store.get_local(&key).await {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                let mode = val
                    .get("mode")
                    .and_then(Value::as_str)
                    .filter(|m| {
                        matches!(*m, "auto" | "accept_edits" | "read_only" | "strict_lease")
                    })
                    .unwrap_or("auto")
                    .to_owned();
                let hooks_enabled = val
                    .get("hooks_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                return (mode, hooks_enabled);
            }
        }
    }
    ("auto".to_owned(), true)
}

async fn check_harness_mutation(node: &Node, project_id: Option<&str>) -> Result<(), Response> {
    let project_id = project_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or_else(|| node.active_project(), str::to_owned);
    if let Err(err) = node
        .enforce_git_mutation_permissions(Some(&project_id), &[])
        .await
    {
        let detail = err.to_string();
        let error = if detail.contains("harness_read_only") {
            "harness_read_only"
        } else if detail.contains("strict_lease_required") {
            "strict_lease_required"
        } else {
            "permission_check_failed"
        };
        let status = match err.code {
            peerpact_proto::ErrorCode::ConsentRequired | peerpact_proto::ErrorCode::LeaseHeld => {
                StatusCode::FORBIDDEN
            }
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
        return Err((
            status,
            Json(json!({"ok": false, "error": error, "message": detail})),
        )
            .into_response());
    }
    Ok(())
}

fn normalize_path_cmp(raw: &std::path::Path) -> String {
    let canon = raw.canonicalize().unwrap_or_else(|_| raw.to_path_buf());
    let s = canon.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    }
}

async fn scoped_harness_workspace(
    node: &Node,
    project_id: Option<&str>,
    supplied: Option<&str>,
) -> Result<crate::tools::GitWorkspaceScope, Response> {
    let scope = node.git_scope(project_id).await.map_err(|err| {
        let status = if supplied.is_some() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::CONFLICT
        };
        (status, Json(mcp::err(err.code, err.detail))).into_response()
    })?;
    if let Some(raw) = supplied.map(str::trim).filter(|s| !s.is_empty()) {
        if std::path::Path::new(raw).canonicalize().ok().as_deref() != Some(scope.root.as_path()) {
            return Err((StatusCode::FORBIDDEN, Json(json!({"ok": false, "error": "forbidden", "message": "workspace does not match exact project binding"}))).into_response());
        }
    }
    Ok(scope)
}

fn check_harness_workspace(node: &Node, supplied: Option<&str>) -> Result<(), Response> {
    let Some(raw) = supplied.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(bound) = node.workspace_root() else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": "forbidden",
                "message": "Workspace override is forbidden when no workspace is bound",
            })),
        )
            .into_response());
    };
    if normalize_path_cmp(std::path::Path::new(raw)) != normalize_path_cmp(&bound) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": "forbidden",
                "message": "workspace does not match bound workspace_root",
            })),
        )
            .into_response());
    }
    Ok(())
}

#[derive(Deserialize)]
struct TaskOwnershipBody {
    project_id: String,
    workspace: Option<String>,
    action: String,
    session: Option<crate::team_scope::TaskSession>,
    token: Option<String>,
    claim_id: Option<String>,
    generation: Option<u64>,
    previous_token: Option<String>,
    ttl_seconds: Option<i64>,
}

async fn task_status_policy_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let p: crate::task_status::Policy = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "invalid task status policy",
                )),
            )
                .into_response()
        }
    };
    let project_id = p.project_id.clone();
    match crate::task_status::install_policy(&state.node, p).await {
        Ok(()) => {
            crate::task_status::kick(&state.node);
            (
                StatusCode::OK,
                Json(mcp::ok(json!({"project_id":project_id,"saved":true}))),
            )
                .into_response()
        }
        Err(code) => (
            StatusCode::FORBIDDEN,
            Json(mcp::err(
                code,
                "task status policy requires exact current project pins",
            )),
        )
            .into_response(),
    }
}

async fn task_status_get_handler(
    State(state): State<ApiState>,
    Query(query): Query<HarnessStateQuery>,
) -> impl IntoResponse {
    let scope = match scoped_harness_workspace(
        &state.node,
        query.project_id.as_deref(),
        query.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => Some(scope),
        Err(_response) if query.project_id.is_some() && query.workspace.is_none() => None,
        Err(response) => return response,
    };
    let project = scope
        .as_ref()
        .map(|scope| scope.project_id.as_str())
        .or(query.project_id.as_deref())
        .unwrap_or("");
    match crate::task_status::summary(&state.node, project, scope.as_ref()).await {
        Ok(summary) => (StatusCode::OK, Json(mcp::ok(summary))).into_response(),
        Err(code) => (
            StatusCode::CONFLICT,
            Json(mcp::err(code, "task status unavailable")),
        )
            .into_response(),
    }
}
async fn harness_task_ownership_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: TaskOwnershipBody = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "invalid task ownership request",
                )),
            )
                .into_response()
        }
    };
    let scope = match scoped_harness_workspace(
        &state.node,
        Some(&req.project_id),
        req.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let _guard = state
        .node
        .git_workspace_lock(&scope.root)
        .lock_owned()
        .await;
    if req.action == "list" {
        return match crate::team_scope::list(&state.node, &scope).await {
            Ok(claims) => (
                StatusCode::OK,
                Json(mcp::ok(
                    json!({"project_id":scope.project_id,"claims":claims}),
                )),
            )
                .into_response(),
            Err(err) => {
                (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
            }
        };
    }
    if matches!(req.action.as_str(), "claim" | "handoff") {
        if let Err(response) = check_harness_mutation(&state.node, Some(&scope.project_id)).await {
            return response;
        }
    }
    let Some(token) = req.token.as_deref() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "local task capability required",
            )),
        )
            .into_response();
    };
    let result = match req.action.as_str() {
        "claim" | "handoff" => {
            let Some(session) = req.session else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        "session metadata required",
                    )),
                )
                    .into_response();
            };
            let previous = if req.action == "handoff" {
                match (
                    req.claim_id.as_deref(),
                    req.generation,
                    req.previous_token.as_deref(),
                ) {
                    (Some(id), Some(generation), Some(previous_token)) => {
                        Some((id, generation, previous_token))
                    }
                    _ => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(mcp::err(
                                peerpact_proto::ErrorCode::ConsentRequired,
                                "exact prior claim generation and capability required",
                            )),
                        )
                            .into_response()
                    }
                }
            } else {
                None
            };
            crate::team_scope::claim(
                &state.node,
                &scope,
                session,
                token,
                req.ttl_seconds.unwrap_or(3600),
                previous,
            )
            .await
        }
        "release" => match (req.claim_id.as_deref(), req.generation) {
            (Some(id), Some(generation)) => {
                crate::team_scope::release(&state.node, &scope, id, generation, token).await
            }
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::ConsentRequired,
                        "claim_id and generation required",
                    )),
                )
                    .into_response()
            }
        },
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "action must be list, claim, release, or handoff",
                )),
            )
                .into_response()
        }
    };
    drop(_guard);
    drop(scope);
    match result {
        Ok(claim) => {
            crate::task_status::kick(&state.node);
            (StatusCode::OK, Json(mcp::ok(json!({"claim":claim})))).into_response()
        }
        Err(err) => (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct HarnessStateQuery {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
}

async fn harness_state_handler(
    State(state): State<ApiState>,
    Query(query): Query<HarnessStateQuery>,
) -> impl IntoResponse {
    let scope = match scoped_harness_workspace(
        &state.node,
        query.project_id.as_deref(),
        query.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => Some(scope),
        Err(response) if state.node.workspace_root().is_none() && query.workspace.is_none() => {
            let _ = response;
            None
        }
        Err(response) if query.workspace.is_none() && query.project_id.is_some() => {
            if crate::task_status::configured(
                &state.node,
                query.project_id.as_deref().unwrap_or(""),
            )
            .await
            {
                None
            } else {
                return response;
            }
        }
        Err(response) => return response,
    };
    let project_id = scope
        .as_ref()
        .map(|s| s.project_id.clone())
        .or_else(|| query.project_id.clone());
    let (permission_mode, hooks_enabled) =
        read_harness_permissions(&state.node.store, project_id.as_deref()).await;
    let bound_root = scope.as_ref().map(|s| s.root.clone());
    let workspace_bound = bound_root.is_some();
    let (worktrees, worktree_states, leases, checkpoints) = match bound_root {
        Some(root) => {
            let device_fp = state.node.device_fp.clone();
            let store = state.node.store.clone();
            let root_for_listing = root.clone();
            let worktrees = match tokio::task::spawn_blocking(move || {
                crate::git_collab::git_harness_list_worktrees(&root_for_listing)
            })
            .await
            {
                Ok(Ok(worktrees)) => worktrees,
                Ok(Err(err)) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(mcp::err(
                            peerpact_proto::ErrorCode::HashMismatch,
                            format!("worktree listing failed: {err}"),
                        )),
                    )
                        .into_response();
                }
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(mcp::err(
                            peerpact_proto::ErrorCode::HashMismatch,
                            format!("worktree listing failed: {err}"),
                        )),
                    )
                        .into_response();
                }
            };
            let registry = match LeaseRegistry::new(
                Arc::new(store),
                &device_fp,
                &root,
                DEFAULT_LEASE_TTL_SECONDS,
            )
            .await
            {
                Ok(r) => r
                    .for_project(project_id.as_deref().unwrap_or("default"))
                    .with_ui_events(Arc::new(state.node.ui_events.clone())),
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(mcp::err(
                            peerpact_proto::ErrorCode::HashMismatch,
                            err.to_string(),
                        )),
                    )
                        .into_response();
                }
            };
            let lease_list = match registry.list_leases().await {
                Ok(l) => l,
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(mcp::err(
                            peerpact_proto::ErrorCode::HashMismatch,
                            err.to_string(),
                        )),
                    )
                        .into_response();
                }
            };
            let worktrees = worktrees
                .into_iter()
                .filter(|wt| {
                    normalize_path_cmp(std::path::Path::new(&wt.abs_path))
                        == normalize_path_cmp(&root)
                        || lease_list.iter().any(|lease| lease.abs_path == wt.abs_path)
                })
                .collect::<Vec<_>>();
            let mut wt_states = Vec::new();
            for wt in &worktrees {
                let dirty = tokio::task::spawn_blocking({
                    let worktree_root = std::path::PathBuf::from(&wt.abs_path);
                    move || {
                        let out = crate::git_collab::run_git(
                            &worktree_root,
                            &["status", "--porcelain=v1", "-z"],
                        );
                        match out {
                            Ok(o) if o.status_ok => {
                                let text = String::from_utf8_lossy(&o.stdout);
                                !text.trim().is_empty()
                            }
                            _ => false,
                        }
                    }
                })
                .await
                .unwrap_or(false);
                let (ahead, behind) = tokio::task::spawn_blocking({
                    let root = root.clone();
                    let head = wt.head.clone().unwrap_or_default();
                    move || {
                        let ahead = crate::git_collab::run_git(
                            &root,
                            &["rev-list", "--count", &format!("HEAD..{head}")],
                        );
                        let behind = crate::git_collab::run_git(
                            &root,
                            &["rev-list", "--count", &format!("{head}..HEAD")],
                        );
                        let a = ahead
                            .ok()
                            .and_then(|o| o.status_ok.then_some(o.stdout))
                            .map(|b| {
                                String::from_utf8_lossy(&b[..])
                                    .trim()
                                    .parse::<usize>()
                                    .unwrap_or(0)
                            })
                            .unwrap_or(0);
                        let b = behind
                            .ok()
                            .and_then(|o| o.status_ok.then_some(o.stdout))
                            .map(|b| {
                                String::from_utf8_lossy(&b[..])
                                    .trim()
                                    .parse::<usize>()
                                    .unwrap_or(0)
                            })
                            .unwrap_or(0);
                        (a, b)
                    }
                })
                .await
                .unwrap_or((0, 0));
                let lease = lease_list
                    .iter()
                    .find(|l| l.abs_path == wt.abs_path || l.worktree_id == wt.path);
                wt_states.push(HarnessWorktreeState {
                    path: wt.path.clone(),
                    abs_path: wt.abs_path.clone(),
                    branch: wt.branch.clone(),
                    head: wt.head.clone(),
                    detached: wt.detached,
                    locked: wt.locked,
                    prunable: wt.prunable,
                    status: wt.status.clone(),
                    worktree_id: lease.map(|l| l.worktree_id.clone()),
                    owner_fp: lease.map(|l| l.owner_fp.clone()),
                    base_ref: lease.map(|l| l.base_ref.clone()),
                    base_head: lease.map(|l| l.base_head.clone()),
                    dirty,
                    ahead,
                    behind,
                    lease_epoch: lease.map(|l| l.lease_epoch),
                    lease_state: lease.map(|l| l.state.as_str().to_owned()),
                    lease_expires_at: lease.map(|l| l.lease_expires_at),
                    latest_checkpoint_id: None,
                    latest_checkpoint_status: None,
                });
            }
            let leases_out: Vec<HarnessLeaseSummary> = lease_list
                .iter()
                .map(|l| HarnessLeaseSummary {
                    worktree_id: l.worktree_id.clone(),
                    owner_fp: l.owner_fp.clone(),
                    branch: l.branch.clone(),
                    common_dir: l.common_dir.clone(),
                    abs_path: l.abs_path.clone(),
                    lease_epoch: l.lease_epoch,
                    lease_expires_at: l.lease_expires_at,
                    state: l.state.as_str().to_owned(),
                })
                .collect();
            // Checkpoint IDs now bind the exact project/checkout and live worktree epoch.
            // Do not guess legacy ownership from a thread ID or fabricate a ref.
            let mut checkpoints_out = Vec::<HarnessCheckpointSummary>::new();
            if let Some(scope) = scope.as_ref() {
                let mut contexts = Vec::new();
                if let Ok(ctx) =
                    crate::checkpoint_scope::resolve(&state.node, scope, &Default::default(), false)
                        .await
                {
                    contexts.push(ctx);
                }
                for lease in &lease_list {
                    let target = crate::checkpoint_scope::Target {
                        worktree_id: Some(lease.worktree_id.clone()),
                        lease_epoch: Some(lease.lease_epoch),
                        ..Default::default()
                    };
                    if let Ok(ctx) =
                        crate::checkpoint_scope::resolve(&state.node, scope, &target, false).await
                    {
                        contexts.push(ctx);
                    }
                }
                if let Ok(rows) = state
                    .node
                    .store
                    .list_checkpoint_projections(&device_fp)
                    .await
                {
                    for row in rows {
                        if checkpoints_out.len() >= 32 {
                            break;
                        }
                        let Some(ctx) = contexts
                            .iter()
                            .find(|ctx| ctx.checkpoint_ref(&row.checkpoint_id).is_ok())
                        else {
                            continue;
                        };
                        let Ok(ref_name) = ctx.checkpoint_ref(&row.checkpoint_id) else {
                            continue;
                        };
                        let Some((scope_id, ordinal)) = row.checkpoint_id.rsplit_once('-') else {
                            continue;
                        };
                        let proof = ctx.proof(&state.node, &row.checkpoint_id).await.ok();
                        checkpoints_out.push(HarnessCheckpointSummary {
                            checkpoint_id: row.checkpoint_id.clone(),
                            scope_id: scope_id.to_owned(),
                            ordinal: ordinal.parse::<u64>().unwrap_or(0),
                            phase: proof
                                .as_ref()
                                .map(|p| p.phase.to_string())
                                .unwrap_or_else(|| "unknown".to_owned()),
                            status: if proof.is_some() {
                                row.state
                            } else {
                                "degraded".to_owned()
                            },
                            ref_name,
                        });
                    }
                }
            }
            (worktrees, wt_states, leases_out, checkpoints_out)
        }
        None => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };
    let task_claims = match scope.as_ref() {
        Some(scope) => match crate::team_scope::list(&state.node, scope).await {
            Ok(claims) => claims,
            Err(err) => {
                return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
            }
        },
        None => Vec::new(),
    };
    let task_remote_status = match project_id.as_deref() {
        Some(project) => crate::task_status::summary(&state.node, project, scope.as_ref())
            .await
            .unwrap_or_else(
                |_| json!({"enabled":true,"coordination":"unknown","peers":[],"conflicts":[]}),
            ),
        None => json!({"enabled":false,"coordination":"disabled","peers":[],"conflicts":[]}),
    };
    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "task_claims": task_claims,
            "task_remote_status": task_remote_status,
            "project_id": project_id,
            "workspace_bound": workspace_bound,
            "worktrees": worktrees,
            "worktree_states": worktree_states,
            "worktree_id": worktree_states.first().and_then(|w| w.worktree_id.as_ref()),
            "owner_fp": worktree_states.first().and_then(|w| w.owner_fp.as_ref()),
            "base_ref": worktree_states.first().and_then(|w| w.base_ref.as_ref()),
            "base_head": worktree_states.first().and_then(|w| w.base_head.as_ref()),
            "dirty": worktree_states.first().map(|w| w.dirty),
            "ahead": worktree_states.first().map(|w| w.ahead),
            "behind": worktree_states.first().map(|w| w.behind),
            "lease_epoch": worktree_states.first().and_then(|w| w.lease_epoch),
            "lease_state": worktree_states.first().and_then(|w| w.lease_state.as_ref()),
            "lease_expires_at": worktree_states.first().and_then(|w| w.lease_expires_at),
            "latest_checkpoint_id": checkpoints.first().map(|c| c.checkpoint_id.as_str()),
            "latest_checkpoint_status": checkpoints.first().map(|c| c.status.as_str()),
            "leases": leases,
            "checkpoints": checkpoints,
            "checkpoint_preview_limit": 32,
            "permission_mode": permission_mode,
            "hooks_enabled": hooks_enabled,
            "permissions": {
                "mode": permission_mode,
                "hooks_enabled": hooks_enabled,
            },
        }))),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct HarnessPermissionsBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    mode: String,
    #[serde(default)]
    hooks_enabled: Option<bool>,
}

async fn harness_permissions_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req = match serde_json::from_slice::<HarnessPermissionsBody>(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid harness permissions payload: {err}"),
                )),
            )
                .into_response();
        }
    };
    if let Err(err_resp) = check_harness_workspace(&state.node, req.workspace.as_deref()) {
        return err_resp;
    }
    let mode = req.mode.trim();
    if !matches!(mode, "auto" | "accept_edits" | "read_only" | "strict_lease") {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "mode must be one of: auto, accept_edits, read_only, strict_lease",
            )),
        )
            .into_response();
    }
    let hooks_enabled = req.hooks_enabled.unwrap_or(true);
    let project_id = req
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let key = harness_permissions_key(project_id.as_deref());
    let encoded = json!({
        "mode": mode,
        "hooks_enabled": hooks_enabled,
    })
    .to_string();
    if let Err(err) = state.node.store.set_local(&key, &encoded).await {
        let status = if err.is_busy() {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return (
            status,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "project_id": project_id,
            "mode": mode,
            "hooks_enabled": hooks_enabled,
            "permission_mode": mode,
            "permissions": {
                "mode": mode,
                "hooks_enabled": hooks_enabled,
            },
        }))),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct HarnessWorktreeBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    base: Option<String>,
}

#[allow(dead_code)]
async fn harness_worktree_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    let req = match serde_json::from_slice::<HarnessWorktreeBody>(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid worktree payload: {err}"),
                )),
            )
                .into_response();
        }
    };
    let scope = match scoped_harness_workspace(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let root = scope.root.clone();
    let rel_path = req
        .path
        .as_deref()
        .or(req.worktree_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(rel_path) = rel_path else {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::PathConflict,
                "worktree path is required",
            )),
        )
            .into_response();
    };
    let branch = req.branch.as_deref().unwrap_or("peerpact/main");
    let workspace_guard = state.node.git_workspace_lock(&root).lock_owned().await;
    if let Err(err_resp) = check_harness_mutation(&state.node, Some(&scope.project_id)).await {
        return err_resp;
    }
    let registry = match LeaseRegistry::new(
        Arc::new(state.node.store.clone()),
        &state.node.device_fp,
        &root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    {
        Ok(reg) => reg
            .for_project(&scope.project_id)
            .with_ui_events(Arc::new(state.node.ui_events.clone())),
        Err(err) => {
            return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
        }
    };
    let result = registry
        .provision(&scope.project_id, branch, rel_path, req.base.as_deref())
        .await;
    drop(workspace_guard);
    match result {
        Ok(info) => (
            StatusCode::OK,
            Json(mcp::ok(json!({
                "project_id": scope.project_id,
                "worktree": {"path": rel_path, "abs_path": info.cwd, "branch": info.lease.branch, "head": info.lease.base_head, "worktree_id": info.lease.worktree_id, "lease_epoch": info.lease.lease_epoch},
                "worktree_id": info.lease.worktree_id,
                "lease_epoch": info.lease.lease_epoch,
            }))),
        )
            .into_response(),
        Err(err) => {
            let status = match err.code {
                peerpact_proto::ErrorCode::PathEscape
                | peerpact_proto::ErrorCode::PathConflict
                | peerpact_proto::ErrorCode::SymlinkRefused
                | peerpact_proto::ErrorCode::ConsentRequired => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, Json(mcp::err(err.code, err.detail))).into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct HarnessIntegrateBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    strategy: Option<String>,
}

#[allow(dead_code)]
async fn harness_integrate_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req = match serde_json::from_slice::<HarnessIntegrateBody>(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid harness integrate payload: {err}"),
                )),
            )
                .into_response();
        }
    };
    let scope = match scoped_harness_workspace(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let root = scope.root.clone();
    let rel_path = req
        .worktree_path
        .as_deref()
        .or(req.path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(rel_path) = rel_path else {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::PathConflict,
                "worktree_path is required",
            )),
        )
            .into_response();
    };
    let action = req.action.as_deref().unwrap_or("review");
    if action != "review" {
        return (StatusCode::BAD_REQUEST, Json(mcp::err(peerpact_proto::ErrorCode::ConsentRequired, "legacy integration is read-only; use /v1/harness/integrate/action with complete review evidence"))).into_response();
    }
    let action = action.to_owned();
    let project_id = Some(scope.project_id.clone());
    let rel_owned = rel_path.to_owned();
    let branch = req.branch.clone();
    let strategy = req.strategy.clone();
    let workspace_lock = state.node.git_workspace_lock(&root);
    let workspace_guard = workspace_lock.lock_owned().await;
    let abs_path = match crate::git_collab::validate_harness_worktree_path(&root, &rel_owned) {
        Ok((_, path)) => path,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(err.code, err.detail)),
            )
                .into_response()
        }
    };
    let registry = match LeaseRegistry::new(
        Arc::new(state.node.store.clone()),
        &state.node.device_fp,
        &root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    {
        Ok(reg) => reg.for_project(&scope.project_id),
        Err(err) => {
            return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
        }
    };
    let id = LeaseRegistry::worktree_id_for(&abs_path.to_string_lossy());
    match registry.get_lease(&id).await {
        Ok(Some(_)) => (),
        _ => {
            return (
                StatusCode::CONFLICT,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::LeaseHeld,
                    "a scoped worktree lease is required for review",
                )),
            )
                .into_response()
        }
    }
    let res = tokio::task::spawn_blocking(move || {
        let _workspace_guard = workspace_guard;
        crate::git_collab::git_harness_review_or_integrate(
            &root,
            &action,
            &rel_owned,
            branch.as_deref(),
            strategy.as_deref(),
        )
    })
    .await;
    match res {
        Ok(Ok(outcome)) => {
            let mut val = serde_json::to_value(outcome).unwrap_or_else(|_| json!({}));
            if let (Some(pid), Some(obj)) = (project_id, val.as_object_mut()) {
                obj.insert("project_id".to_owned(), json!(pid));
            }
            (StatusCode::OK, Json(mcp::ok(val))).into_response()
        }
        Ok(Err(err)) => {
            let status = match err.code {
                peerpact_proto::ErrorCode::PathEscape
                | peerpact_proto::ErrorCode::PathConflict
                | peerpact_proto::ErrorCode::SymlinkRefused
                | peerpact_proto::ErrorCode::ConsentRequired => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, Json(mcp::err(err.code, err.detail))).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(mcp::err(
                peerpact_proto::ErrorCode::HashMismatch,
                err.to_string(),
            )),
        )
            .into_response(),
    }
}

/// Summary of a worktree lease for the harness state endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessLeaseSummary {
    /// Worktree identifier.
    pub worktree_id: String,
    /// Owning device fingerprint.
    pub owner_fp: String,
    /// Git branch name.
    pub branch: String,
    /// Lock scope common directory.
    pub common_dir: String,
    /// Absolute worktree path.
    pub abs_path: String,
    /// Monotonic lease epoch.
    pub lease_epoch: u64,
    /// Lease expiry timestamp.
    pub lease_expires_at: i64,
    /// Lifecycle state.
    pub state: String,
}

/// Summary of a checkpoint for the harness state endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessCheckpointSummary {
    /// Checkpoint identifier.
    pub checkpoint_id: String,
    /// Scope identifier.
    pub scope_id: String,
    /// Monotonic ordinal within the scope.
    pub ordinal: u64,
    /// Capture phase.
    pub phase: String,
    /// Lifecycle status.
    pub status: String,
    /// Private ref holding the checkpoint commit.
    pub ref_name: String,
}

/// Additive worktree state reported by `/v1/harness/state`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessWorktreeState {
    /// Workspace-relative worktree path.
    pub path: String,
    /// Absolute filesystem path reported by Git.
    pub abs_path: String,
    /// Short branch name (`refs/heads/` stripped), if attached to a branch.
    pub branch: Option<String>,
    /// Worktree `HEAD` commit OID, if any.
    pub head: Option<String>,
    /// Whether the worktree is in detached-HEAD state.
    pub detached: bool,
    /// Whether the worktree is locked.
    pub locked: bool,
    /// Whether the worktree is prunable.
    pub prunable: bool,
    /// Human-readable status label.
    pub status: String,
    /// Durable worktree lease identifier, when leased.
    pub worktree_id: Option<String>,
    /// Owning device fingerprint of the lease, when leased.
    pub owner_fp: Option<String>,
    /// Base reference the worktree was created from.
    pub base_ref: Option<String>,
    /// Base HEAD commit OID at provision time.
    pub base_head: Option<String>,
    /// Whether the worktree working tree has uncommitted changes.
    pub dirty: bool,
    /// Commits the worktree is ahead of the destination.
    pub ahead: usize,
    /// Commits the worktree is behind the destination.
    pub behind: usize,
    /// Monotonic lease epoch.
    pub lease_epoch: Option<u64>,
    /// Lease lifecycle state.
    pub lease_state: Option<String>,
    /// Lease expiry timestamp.
    pub lease_expires_at: Option<i64>,
    /// Latest checkpoint identifier, when any.
    pub latest_checkpoint_id: Option<String>,
    /// Latest checkpoint lifecycle status, when any.
    pub latest_checkpoint_status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SessionsTreeQuery {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    before_updated_at: Option<i64>,
    #[serde(default)]
    before_thread_id: Option<String>,
}

/// Worktree action request body (additive M2 actions).
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HarnessWorktreeActionBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    worktree_id: Option<String>,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    lease_epoch: Option<u64>,
    #[serde(default)]
    force: Option<bool>,
}

/// `POST /v1/harness/worktree` — create / reconcile / release / reap / renew.
async fn harness_worktree_action_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessWorktreeActionBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid worktree action payload: {err}"),
                )),
            )
                .into_response();
        }
    };
    let scope = match scoped_harness_workspace(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let root = scope.root.clone();
    let _workspace_guard = state.node.git_workspace_lock(&root).lock_owned().await;
    let action = req
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("create");
    let project_id = scope.project_id.as_str();
    if let Err(response) = check_harness_mutation(&state.node, Some(project_id)).await {
        return response;
    }
    let device_fp = state.node.device_fp.as_str();
    let registry = match LeaseRegistry::new(
        Arc::new(state.node.store.clone()),
        device_fp,
        &root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    {
        Ok(r) => r
            .for_project(project_id)
            .with_ui_events(Arc::new(state.node.ui_events.clone())),
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    err.to_string(),
                )),
            )
                .into_response();
        }
    };

    match action {
        "create" => {
            let branch = req.branch.as_deref().unwrap_or("peerpact/main");
            let path = req
                .path
                .as_deref()
                .or(req.worktree_path.as_deref())
                .unwrap_or("worktrees/default");
            let base = req.base.as_deref();
            let res = registry.provision(project_id, branch, path, base).await;
            match res {
                Ok(result) => (
                    StatusCode::OK,
                    Json(mcp::ok(json!({
                        "project_id": project_id,
                        "action": "create",
                        "worktree_id": result.lease.worktree_id,
                        "owner_fp": result.lease.owner_fp,
                        "base_ref": result.lease.base_ref,
                        "base_head": result.lease.base_head,
                        "cwd": result.cwd,
                        "lease_epoch": result.lease.lease_epoch,
                        "lease_state": result.lease.state.as_str(),
                        "lease_expires_at": result.lease.lease_expires_at,
                    }))),
                )
                    .into_response(),
                Err(err) => {
                    let status = match err.code {
                        peerpact_proto::ErrorCode::PathEscape
                        | peerpact_proto::ErrorCode::PathConflict
                        | peerpact_proto::ErrorCode::SymlinkRefused => StatusCode::BAD_REQUEST,
                        _ => StatusCode::INTERNAL_SERVER_ERROR,
                    };
                    (status, Json(mcp::err(err.code, err.detail))).into_response()
                }
            }
        }
        "reconcile" => {
            let changed = match registry.reconcile().await {
                Ok(c) => c,
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(mcp::err(
                            peerpact_proto::ErrorCode::HashMismatch,
                            err.to_string(),
                        )),
                    )
                        .into_response();
                }
            };
            (
                StatusCode::OK,
                Json(mcp::ok(json!({
                    "project_id": project_id,
                    "action": "reconcile",
                    "quarantined": changed.iter().map(|l| json!({
                        "worktree_id": l.worktree_id,
                        "abs_path": l.abs_path,
                        "state": l.state.as_str(),
                    })).collect::<Vec<_>>(),
                }))),
            )
                .into_response()
        }
        "release" | "reap" => {
            let worktree_id = req
                .worktree_id
                .as_deref()
                .or(req.worktree_path.as_deref())
                .unwrap_or(req.path.as_deref().unwrap_or(""));
            if worktree_id.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::PathConflict,
                        "worktree_id is required",
                    )),
                )
                    .into_response();
            }
            if let Err(err) =
                crate::team_scope::deny_generic_mutation(&state.node, &root, Some(worktree_id))
                    .await
            {
                return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail)))
                    .into_response();
            }
            let lease_epoch = req.lease_epoch.unwrap_or(0);
            let force = req.force.unwrap_or(false);
            match action {
                "reap" => match registry.reap(worktree_id, lease_epoch, force).await {
                    Ok(lease) => (
                        StatusCode::OK,
                        Json(mcp::ok(json!({
                            "project_id": project_id,
                            "action": action,
                            "worktree_id": lease.worktree_id,
                            "state": lease.state.as_str(),
                        }))),
                    )
                        .into_response(),
                    Err(err) => {
                        let status = match err.code {
                            peerpact_proto::ErrorCode::LeaseHeld => StatusCode::CONFLICT,
                            _ => StatusCode::INTERNAL_SERVER_ERROR,
                        };
                        (status, Json(mcp::err(err.code, err.detail))).into_response()
                    }
                },
                "release" => match registry.release(worktree_id, lease_epoch).await {
                    Ok(lease) => (
                        StatusCode::OK,
                        Json(mcp::ok(json!({
                            "project_id": project_id,
                            "action": action,
                            "worktree_id": lease.worktree_id,
                            "state": lease.state.as_str(),
                        }))),
                    )
                        .into_response(),
                    Err(err) => {
                        let status = match err.code {
                            peerpact_proto::ErrorCode::LeaseHeld => StatusCode::CONFLICT,
                            _ => StatusCode::INTERNAL_SERVER_ERROR,
                        };
                        (status, Json(mcp::err(err.code, err.detail))).into_response()
                    }
                },
                _ => unreachable!(),
            }
        }
        "renew" => {
            let worktree_id = req
                .worktree_id
                .as_deref()
                .or(req.worktree_path.as_deref())
                .unwrap_or(req.path.as_deref().unwrap_or(""));
            if worktree_id.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::PathConflict,
                        "worktree_id is required",
                    )),
                )
                    .into_response();
            }
            if let Err(err) =
                crate::team_scope::deny_generic_mutation(&state.node, &root, Some(worktree_id))
                    .await
            {
                return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail)))
                    .into_response();
            }
            let lease_epoch = req.lease_epoch.unwrap_or(0);
            match registry.renew(worktree_id, lease_epoch).await {
                Ok(result) => (
                    StatusCode::OK,
                    Json(mcp::ok(json!({
                        "project_id": project_id,
                        "action": "renew",
                        "worktree_id": result.lease.worktree_id,
                        "lease_epoch": result.lease.lease_epoch,
                        "lease_expires_at": result.lease.lease_expires_at,
                        "epoch_bumped": result.epoch_bumped,
                    }))),
                )
                    .into_response(),
                Err(err) => {
                    let status = match err.code {
                        peerpact_proto::ErrorCode::LeaseHeld => StatusCode::CONFLICT,
                        _ => StatusCode::INTERNAL_SERVER_ERROR,
                    };
                    (status, Json(mcp::err(err.code, err.detail))).into_response()
                }
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "unknown worktree action",
            )),
        )
            .into_response(),
    }
}

/// `POST /v1/harness/integrate` — structured review or precondition-validated integrate.
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HarnessIntegrateActionBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    worktree_id: Option<String>,
    #[serde(default)]
    strategy: Option<String>,
    #[serde(default)]
    review_id: Option<String>,
    #[serde(default)]
    expected_head_sha: Option<String>,
    #[serde(default)]
    expected_diff_sha256: Option<String>,
    #[serde(default)]
    expected_destination_head: Option<String>,
    #[serde(default)]
    lease_epoch: Option<u64>,
    #[serde(default)]
    verifier_fp: Option<String>,
}

/// `POST /v1/harness/integrate` — review returns a structured ReviewProposal;
/// `integrate` validates preconditions right before `git merge`, returning HTTP
/// `409` with `conflict_required` and zero Git mutation on any stale/dirty
/// precondition.
async fn harness_integrate_action_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessIntegrateActionBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    format!("invalid integrate payload: {err}"),
                )),
            )
                .into_response();
        }
    };
    let scope = match scoped_harness_workspace(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(response) => return response,
    };
    let root = scope.root.clone();
    let _workspace_guard = state.node.git_workspace_lock(&root).lock_owned().await;
    let action = req
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("review");
    let project_id = scope.project_id.as_str();
    if action != "review" && action != "integrate" {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "action must be review or integrate",
            )),
        )
            .into_response();
    }
    if action == "integrate" {
        if let Err(response) = check_harness_mutation(&state.node, Some(project_id)).await {
            return response;
        }
    }
    let device_fp = state.node.device_fp.as_str();
    let rel_path = req
        .worktree_path
        .as_deref()
        .or(req.path.as_deref())
        .unwrap_or("worktrees/default");

    if action == "review" {
        // M1: R8 requires independent verifier (verifier_fp != assignee_fp).
        // Fail closed when no verifier_fp is supplied or it equals device_fp.
        let Some(verifier_fp) = req
            .verifier_fp
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .filter(|v| *v != device_fp)
        else {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "independent verifier_fp required (verifier_fp must differ from assignee_fp)",
                )),
            )
                .into_response();
        };
        let abs_wt = match crate::git_collab::validate_harness_worktree_path(&root, rel_path) {
            Ok((_, path)) => path.to_string_lossy().into_owned(),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(mcp::err(err.code, err.detail)),
                )
                    .into_response()
            }
        };
        let wt_id = LeaseRegistry::worktree_id_for(&abs_wt);
        let registry = match LeaseRegistry::new(
            Arc::new(state.node.store.clone()),
            device_fp,
            &root,
            DEFAULT_LEASE_TTL_SECONDS,
        )
        .await
        {
            Ok(reg) => reg.for_project(project_id),
            Err(err) => {
                return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
            }
        };
        let lease = match registry.get_lease(&wt_id).await {
            Ok(Some(lease))
                if lease.state.as_str() == "claimed"
                    && lease.lease_expires_at > peerpact_store::now_ms() =>
            {
                lease
            }
            _ => {
                return (
                    StatusCode::CONFLICT,
                    Json(mcp::err(
                        peerpact_proto::ErrorCode::LeaseHeld,
                        "an exact live project worktree lease is required for review",
                    )),
                )
                    .into_response()
            }
        };
        if req
            .branch
            .as_deref()
            .is_some_and(|branch| branch != lease.branch)
        {
            return (
                StatusCode::CONFLICT,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::PathConflict,
                    "requested branch differs from the scoped lease",
                )),
            )
                .into_response();
        }
        let proposal = match git_harness_review_proposal(
            &root,
            rel_path,
            Some(&lease.branch),
            device_fp,
            verifier_fp,
        ) {
            Ok(p) => p,
            Err(err) => {
                let status = match err.code {
                    peerpact_proto::ErrorCode::PathEscape
                    | peerpact_proto::ErrorCode::PathConflict
                    | peerpact_proto::ErrorCode::SymlinkRefused => StatusCode::BAD_REQUEST,
                    _ => StatusCode::INTERNAL_SERVER_ERROR,
                };
                return (status, Json(mcp::err(err.code, err.detail))).into_response();
            }
        };
        let lease_epoch = lease.lease_epoch;
        let mut value = serde_json::to_value(&proposal).unwrap_or_else(|_| json!({}));
        if let Some(obj) = value.as_object_mut() {
            obj.insert("project_id".to_owned(), json!(project_id));
            obj.insert("base_ref".to_owned(), json!(lease.base_ref));
            obj.insert("base_head".to_owned(), json!(lease.base_head));
            obj.insert("worktree_id".to_owned(), json!(wt_id));
            obj.insert("lease_epoch".to_owned(), json!(lease_epoch));
        }
        return (StatusCode::OK, Json(mcp::ok(value))).into_response();
    }

    // An explicit local integration request must carry complete review evidence.
    let (
        Some(worktree_id),
        Some(lease_epoch),
        Some(head),
        Some(diff),
        Some(destination),
        Some(review_id),
    ) = (
        req.worktree_id.as_deref(),
        req.lease_epoch,
        req.expected_head_sha.as_deref(),
        req.expected_diff_sha256.as_deref(),
        req.expected_destination_head.as_deref(),
        req.review_id.as_deref(),
    )
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "complete worktree lease and review evidence is required",
            )),
        )
            .into_response();
    };
    if worktree_id.is_empty()
        || lease_epoch == 0
        || head.is_empty()
        || diff.is_empty()
        || destination.is_empty()
        || review_id.is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "empty review evidence is forbidden",
            )),
        )
            .into_response();
    }
    let registry = match LeaseRegistry::new(
        Arc::new(state.node.store.clone()),
        device_fp,
        &root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    {
        Ok(reg) => reg.for_project(project_id),
        Err(err) => {
            return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
        }
    };
    let lease = match registry.get_lease(worktree_id).await {
        Ok(Some(lease))
            if lease.state.as_str() == "claimed"
                && lease.lease_expires_at > peerpact_store::now_ms()
                && lease.lease_epoch == lease_epoch =>
        {
            lease
        }
        _ => {
            return (
                StatusCode::CONFLICT,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::LeaseHeld,
                    "stale or unowned scoped worktree lease",
                )),
            )
                .into_response()
        }
    };
    let actual_path = match crate::git_collab::validate_harness_worktree_path(&root, rel_path) {
        Ok((_, path)) => path,
        Err(err) => {
            return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
        }
    };
    if actual_path.to_str() != Some(lease.abs_path.as_str()) {
        return (
            StatusCode::CONFLICT,
            Json(mcp::err(
                peerpact_proto::ErrorCode::LeaseHeld,
                "review and lease refer to different worktrees",
            )),
        )
            .into_response();
    }

    if let Err(err) = crate::team_scope::deny_generic_mutation(&state.node, &root, None).await {
        return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response();
    }
    if let Err(err) = crate::task_status::check_integration(&state.node, &scope).await {
        return (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response();
    }
    let result = git_harness_integrate_validated(
        &root,
        rel_path,
        head,
        diff,
        destination,
        review_id,
        lease_epoch,
        &state.node.store,
        req.strategy.as_deref(),
    )
    .await;
    match result {
        Ok(outcome) => {
            let mut value = serde_json::to_value(&outcome).unwrap_or_else(|_| json!({}));
            if let Some(obj) = value.as_object_mut() {
                obj.insert("project_id".to_owned(), json!(project_id));
            }
            (StatusCode::OK, Json(mcp::ok(value))).into_response()
        }
        Err(IntegrateError { code: _, conflict }) => (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "error": "conflict_required",
                "code": "path_conflict",
                "conflict": conflict,
            })),
        )
            .into_response(),
    }
}

/// Checkpoint capture request body.
#[derive(Deserialize)]
struct HarnessCheckpointCaptureBody {
    project_id: Option<String>,
    workspace: Option<String>,
    scope_id: Option<String>,
    phase: Option<String>,
    ordinal: Option<u64>,
    thread_id: Option<String>,
    turn_id: Option<String>,
    #[serde(flatten)]
    target: crate::checkpoint_scope::Target,
}

fn scoped_checkpoint_error(err: peerpact_proto::ProtoError) -> Response {
    (StatusCode::CONFLICT, Json(mcp::err(err.code, err.detail))).into_response()
}
fn invalid_checkpoint_request() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(mcp::err(
            peerpact_proto::ErrorCode::ConsentRequired,
            "invalid scoped checkpoint/saga request",
        )),
    )
        .into_response()
}

async fn scoped_checkpoint_operation(
    node: &Node,
    project: Option<&str>,
    workspace: Option<&str>,
    target: &crate::checkpoint_scope::Target,
    writer: bool,
) -> Result<
    (
        crate::tools::GitWorkspaceScope,
        crate::checkpoint_scope::Context,
        tokio::sync::OwnedMutexGuard<()>,
    ),
    Response,
> {
    let scope = scoped_harness_workspace(node, project, workspace).await?;
    let guard = node.git_workspace_lock(&scope.root).lock_owned().await;
    if writer {
        check_harness_mutation(node, Some(&scope.project_id)).await?;
    }
    let ctx = crate::checkpoint_scope::resolve(node, &scope, target, writer)
        .await
        .map_err(scoped_checkpoint_error)?;
    Ok((scope, ctx, guard))
}

#[derive(Deserialize)]
struct HarnessCheckpointQuery {
    project_id: Option<String>,
    workspace: Option<String>,
    worktree_id: Option<String>,
    lease_epoch: Option<u64>,
    from: Option<String>,
    to: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
}

impl HarnessCheckpointQuery {
    fn target(&self) -> crate::checkpoint_scope::Target {
        crate::checkpoint_scope::Target {
            worktree_id: self.worktree_id.clone(),
            lease_epoch: self.lease_epoch,
            ..Default::default()
        }
    }
}

/// `GET /v1/harness/checkpoints` — list only checkpoints in the exact local scope.
async fn harness_checkpoints_handler(
    State(state): State<ApiState>,
    Query(query): Query<HarnessCheckpointQuery>,
) -> impl IntoResponse {
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        query.project_id.as_deref(),
        query.workspace.as_deref(),
        &query.target(),
        false,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let rows = match state
        .node
        .store
        .list_checkpoint_projections(&state.node.device_fp)
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    err.to_string(),
                )),
            )
                .into_response()
        }
    };
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(32).clamp(1, 64);
    let mut checkpoints = Vec::new();
    let mut matching = rows
        .into_iter()
        .filter(|row| ctx.checkpoint_ref(&row.checkpoint_id).is_ok())
        .skip(page.saturating_sub(1).saturating_mul(page_size));
    for row in matching.by_ref().take(page_size) {
        let Ok(reference) = ctx.checkpoint_ref(&row.checkpoint_id) else {
            continue;
        };
        let proven = ctx.proof(&state.node, &row.checkpoint_id).await.ok();
        let Some((scope_id, ordinal)) = row.checkpoint_id.rsplit_once('-') else {
            continue;
        };
        checkpoints.push(json!({
            "checkpoint_id": row.checkpoint_id,
            "scope_id": scope_id,
            "ordinal": ordinal.parse::<u64>().unwrap_or(0),
            "phase": proven.as_ref().map(|p|p.phase.to_string()).unwrap_or_else(||"unknown".to_owned()),
            "status": if proven.is_some() {row.state.as_str()} else {"degraded"},
            "ref_name": reference,
            "commit_oid": proven.map(|p|p.oid),
        }));
    }
    (
        StatusCode::OK,
        Json(mcp::ok(
            json!({"project_id":scope.project_id,"checkpoints":checkpoints,"page":page,"page_size":page_size,"has_more":matching.next().is_some()}),
        )),
    )
        .into_response()
}

/// `POST /v1/harness/checkpoints/capture` — scoped immutable checkpoint.
async fn harness_checkpoint_capture_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessCheckpointCaptureBody = match serde_json::from_slice(&body) {
        Ok(x) => x,
        Err(_) => return invalid_checkpoint_request(),
    };
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
        &req.target,
        true,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let label = req.scope_id.as_deref().unwrap_or(&scope.project_id);
    let namespace = match ctx.checkpoint_scope(label) {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let phase = match req.phase.as_deref().unwrap_or("baseline") {
        "final" => CheckpointPhase::Final,
        "manual" => CheckpointPhase::Manual,
        "baseline" => CheckpointPhase::Baseline,
        _ => return invalid_checkpoint_request(),
    };
    let capture = CheckpointCapture::new(
        Arc::new(state.node.store.clone()),
        &state.node.device_fp,
        &ctx.root,
    );
    match capture
        .capture(
            &namespace,
            phase,
            req.ordinal,
            req.thread_id.as_deref().unwrap_or("default"),
            req.turn_id.as_deref().unwrap_or("default"),
        )
        .await
    {
        Ok(result) => {
            if !result.index_untouched
                || ctx
                    .proof(&state.node, &result.checkpoint.checkpoint_id)
                    .await
                    .is_err()
            {
                return scoped_checkpoint_error(peerpact_proto::ProtoError::new(
                    peerpact_proto::ErrorCode::PathConflict,
                    "capture is degraded; not authorized for restore",
                ));
            }
            state.node.notify_ui(
                &scope.project_id,
                "workflow",
                "checkpoint.captured",
                Some(result.checkpoint.checkpoint_id.clone()),
                true,
                None,
            );
            (StatusCode::OK,Json(mcp::ok(json!({"project_id":scope.project_id,"scope_label":label,"checkpoint":result.checkpoint,"index_untouched":result.index_untouched})))).into_response()
        }
        Err(e) => scoped_checkpoint_error(e),
    }
}

/// Reconcile only the chosen scoped namespace; never promote an unproven ref.
async fn harness_checkpoint_reconcile_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessCheckpointCaptureBody = match serde_json::from_slice(&body) {
        Ok(x) => x,
        Err(_) => return invalid_checkpoint_request(),
    };
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
        &req.target,
        false,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let namespace = match ctx.checkpoint_scope(req.scope_id.as_deref().unwrap_or(&scope.project_id))
    {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let capture = CheckpointCapture::new(
        Arc::new(state.node.store.clone()),
        &state.node.device_fp,
        &ctx.root,
    );
    match capture.reconcile(&namespace).await {
        Ok(mut recovered) => {
            for record in &mut recovered {
                match ctx.proof(&state.node, &record.checkpoint_id).await {
                    Ok(proof) => {
                        record.phase = proof.phase;
                        record.base_head = proof.base_head;
                        record.commit_oid = proof.oid;
                    }
                    Err(_) => {
                        record.status = crate::checkpoint::CheckpointStatus::Degraded;
                        record.commit_oid.clear();
                    }
                }
            }
            (StatusCode::OK,Json(mcp::ok(json!({"project_id":scope.project_id,"scope_id":namespace,"recovered":recovered.iter().map(|r| json!({"checkpoint_id":r.checkpoint_id,"scope_id":r.scope_id,"ordinal":r.ordinal,"phase":if r.status==crate::checkpoint::CheckpointStatus::Degraded {"unknown".to_owned()}else{r.phase.to_string()},"status":r.status.to_string(),"commit_oid":r.commit_oid,"ref_name":r.ref_name})).collect::<Vec<_>>()})))).into_response()
        }
        Err(e) => scoped_checkpoint_error(e),
    }
}

async fn scoped_diff_oid(
    node: &Node,
    ctx: &crate::checkpoint_scope::Context,
    r: &str,
) -> Result<String, peerpact_proto::ProtoError> {
    if r == "HEAD" {
        return Ok(ctx.head.clone());
    }
    let id = if r.starts_with("refs/") {
        ctx.ref_checkpoint(r)?
    } else {
        r.to_owned()
    };
    ctx.proof(node, &id).await.map(|proof| proof.oid)
}

/// `GET /v1/harness/checkpoints/diff` — verified scoped refs or checkout HEAD.
async fn harness_checkpoint_diff_handler(
    State(state): State<ApiState>,
    Query(query): Query<HarnessCheckpointQuery>,
) -> impl IntoResponse {
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        query.project_id.as_deref(),
        query.workspace.as_deref(),
        &query.target(),
        false,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let from = query.from.as_deref().unwrap_or("HEAD");
    let to = query.to.as_deref().unwrap_or("HEAD");
    let from_oid = match scoped_diff_oid(&state.node, &ctx, from).await {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let to_oid = match scoped_diff_oid(&state.node, &ctx, to).await {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let capture = CheckpointCapture::new(
        Arc::new(state.node.store.clone()),
        &state.node.device_fp,
        &ctx.root,
    );
    match capture.diff(&from_oid,&to_oid,query.page.unwrap_or(1),query.page_size.unwrap_or(50)){
        Ok(diff)=>(StatusCode::OK,Json(mcp::ok(json!({"project_id":scope.project_id,"from_ref":from,"to_ref":to,"from_oid":from_oid,"to_oid":to_oid,"numstat":diff.numstat,"hunks":diff.hunks,"total_files":diff.total_files,"total_bytes":diff.total_bytes,"truncated":diff.truncated,"page":diff.page,"page_size":diff.page_size,"has_more":diff.has_more})))).into_response(),
        Err(e)=>scoped_checkpoint_error(e),
    }
}

#[derive(Deserialize)]
struct HarnessCheckpointRestoreBody {
    project_id: Option<String>,
    workspace: Option<String>,
    checkpoint_id: String,
    materialize_temp: Option<bool>,
    #[serde(flatten)]
    target: crate::checkpoint_scope::Target,
}

/// `POST /v1/harness/checkpoints/restore` — explicit isolated review materialization only.
async fn harness_checkpoint_restore_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessCheckpointRestoreBody = match serde_json::from_slice(&body) {
        Ok(x) => x,
        Err(_) => return invalid_checkpoint_request(),
    };
    if req.materialize_temp != Some(true) {
        return invalid_checkpoint_request();
    }
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
        &req.target,
        true,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let oid = match ctx.proof(&state.node, &req.checkpoint_id).await {
        Ok(x) => x.oid,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let capture = CheckpointCapture::new(
        Arc::new(state.node.store.clone()),
        &state.node.device_fp,
        &ctx.root,
    );
    match capture.restore_verified(&req.checkpoint_id,Some(true),Some(&oid)).await{
        Ok(result)=>(StatusCode::OK,Json(mcp::ok(json!({"project_id":scope.project_id,"worktree_path":result.worktree_path,"commit_oid":result.commit_oid})))).into_response(),
        Err(e)=>scoped_checkpoint_error(e),
    }
}

/// Saga preparation records local evidence; it never creates/pushes a branch.
#[derive(Deserialize)]
struct HarnessSagaCommitBody {
    project_id: Option<String>,
    workspace: Option<String>,
    branch: Option<String>,
    head: Option<String>,
    idempotency_key: Option<String>,
    #[serde(default)]
    request_ids: Vec<String>,
    #[serde(flatten)]
    target: crate::checkpoint_scope::Target,
}

/// Scoped local saga record. Historical unscoped KV records are never guessed.
#[derive(Serialize, Deserialize)]
struct ScopedSaga {
    status: SagaStatus,
}

/// Saga state machine (local evidence only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SagaStatus {
    /// Saga identifier.
    pub saga_id: String,
    /// Current state.
    pub state: String,
    /// Branch being prepared/committed.
    pub branch: Option<String>,
    /// Head commit OID at preparation.
    pub head: Option<String>,
    /// Commit SHA produced by the commit side effect.
    pub commit_sha: Option<String>,
    /// Source ref being integrated.
    pub source_ref: Option<String>,
    /// Whether push was confirmed by a trusted provider.
    pub push_confirmed: bool,
    /// Remote ref pushed to.
    pub remote_ref: Option<String>,
    /// Remote commit SHA pushed.
    pub remote_sha: Option<String>,
    /// Whether a PR was opened.
    pub pr_opened: bool,
    /// PR identity (number/URL) when a PR was opened.
    pub pr_identity: Option<String>,
    /// Request IDs associated with the side effects.
    pub request_ids: Vec<String>,
    /// Hook digest recorded at commit time.
    pub hook_digest: Option<String>,
    /// Terminal outcome when failed/compensated.
    pub outcome: Option<String>,
}

async fn load_scoped_saga(
    node: &Node,
    key: &str,
    id: &str,
) -> Result<Option<ScopedSaga>, peerpact_proto::ProtoError> {
    let raw = node.store.get_local(key).await.map_err(|e| {
        peerpact_proto::ProtoError::new(peerpact_proto::ErrorCode::HashMismatch, e.to_string())
    })?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let saga: ScopedSaga = serde_json::from_str(&raw).map_err(|_| {
        peerpact_proto::ProtoError::new(
            peerpact_proto::ErrorCode::HashMismatch,
            "invalid scoped saga record",
        )
    })?;
    if saga.status.saga_id != id {
        return Err(peerpact_proto::ProtoError::new(
            peerpact_proto::ErrorCode::HashMismatch,
            "saga provenance mismatch",
        ));
    }
    Ok(Some(saga))
}
async fn save_scoped_saga(node: &Node, key: &str, saga: &ScopedSaga) -> Result<(), Response> {
    let value = serde_json::to_string(saga).map_err(|_| invalid_checkpoint_request())?;
    node.store.set_local(key, &value).await.map_err(|e| {
        scoped_checkpoint_error(peerpact_proto::ProtoError::new(
            peerpact_proto::ErrorCode::HashMismatch,
            e.to_string(),
        ))
    })
}
fn saga_base_matches(ctx: &crate::checkpoint_scope::Context, saga: &ScopedSaga) -> bool {
    let Some(base) = saga.status.head.as_deref() else {
        return false;
    };
    if saga.status.branch.as_deref() != Some(ctx.branch.as_str())
        || !matches!(base.len(), 40 | 64)
        || !base.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    crate::git_collab::run_git(&ctx.root, &["merge-base", "--is-ancestor", base, &ctx.head])
        .is_ok_and(|o| o.status_ok)
}

fn saga_response(scope: &crate::tools::GitWorkspaceScope, saga: &ScopedSaga) -> Response {
    (StatusCode::OK,Json(mcp::ok(json!({"project_id":scope.project_id,"saga_id":saga.status.saga_id,"state":saga.status.state,"branch":saga.status.branch,"head":saga.status.head,"commit_sha":saga.status.commit_sha,"push_confirmed":saga.status.push_confirmed,"pr_opened":saga.status.pr_opened,"outcome":saga.status.outcome})))).into_response()
}
fn saga_refused(detail: &str) -> Response {
    scoped_checkpoint_error(peerpact_proto::ProtoError::new(
        peerpact_proto::ErrorCode::ConsentRequired,
        detail,
    ))
}

/// Prepare a local saga only against the actual current scoped branch and HEAD.
async fn harness_saga_commit_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessSagaCommitBody = match serde_json::from_slice(&body) {
        Ok(x) => x,
        Err(_) => return invalid_checkpoint_request(),
    };
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
        &req.target,
        true,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    if ctx.branch.is_empty()
        || req.branch.as_deref() != Some(ctx.branch.as_str())
        || req.head.as_deref() != Some(ctx.head.as_str())
    {
        return saga_refused("saga preparation requires the exact current branch and HEAD");
    }
    let id = match ctx.saga_new_id(req.idempotency_key.as_deref().unwrap_or("")) {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let key = match ctx.saga_key(&id) {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    match load_scoped_saga(&state.node, &key, &id).await {
        Ok(Some(saga)) => {
            if saga.status.branch != req.branch || saga.status.head != req.head {
                return saga_refused("saga idempotency key already bound to different evidence");
            }
            return saga_response(&scope, &saga);
        }
        Ok(None) => (),
        Err(e) => return scoped_checkpoint_error(e),
    }
    let saga = ScopedSaga {
        status: SagaStatus {
            saga_id: id,
            state: "Prepared".to_owned(),
            branch: req.branch,
            head: req.head,
            commit_sha: None,
            source_ref: None,
            push_confirmed: false,
            remote_ref: None,
            remote_sha: None,
            pr_opened: false,
            pr_identity: None,
            request_ids: req.request_ids,
            hook_digest: None,
            outcome: None,
        },
    };
    if let Err(response) = save_scoped_saga(&state.node, &key, &saga).await {
        return response;
    }
    saga_response(&scope, &saga)
}

#[derive(Deserialize)]
struct HarnessSagaAdvanceBody {
    project_id: Option<String>,
    workspace: Option<String>,
    saga_id: String,
    to: String,
    commit_sha: Option<String>,
    source_ref: Option<String>,
    #[serde(default)]
    request_ids: Vec<String>,
    hook_digest: Option<String>,
    #[serde(flatten)]
    target: crate::checkpoint_scope::Target,
}

/// Advance only verified local evidence. Push/PR cannot be invented by callers.
async fn harness_saga_advance_handler(
    State(state): State<ApiState>,
    body: Bytes,
) -> impl IntoResponse {
    let req: HarnessSagaAdvanceBody = match serde_json::from_slice(&body) {
        Ok(x) => x,
        Err(_) => return invalid_checkpoint_request(),
    };
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        req.project_id.as_deref(),
        req.workspace.as_deref(),
        &req.target,
        true,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let key = match ctx.saga_key(&req.saga_id) {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    let mut saga = match load_scoped_saga(&state.node, &key, &req.saga_id).await {
        Ok(Some(x)) => x,
        Ok(None) => return saga_refused("scoped saga not found; prepare explicitly"),
        Err(e) => return scoped_checkpoint_error(e),
    };
    let next = match req.to.as_str() {
        "branch" => "BranchPrepared",
        "commit" => "CommitCreated",
        "fail" => "Failed",
        "compensate" => "Compensating",
        "rollback" => "RolledBack",
        "push" | "pr" => {
            return saga_refused(
                "trusted provider push/PR evidence is not supported by this local saga route",
            )
        }
        _ => return invalid_checkpoint_request(),
    };
    if !saga_base_matches(&ctx, &saga) {
        return saga_refused("saga branch or base lineage changed");
    }
    let current = saga.status.state.as_str();
    if current == next {
        if next == "CommitCreated"
            && (req.commit_sha != saga.status.commit_sha
                || req.commit_sha.as_deref() != Some(ctx.head.as_str()))
        {
            return saga_refused("saga commit retry has different or stale evidence");
        }
        return saga_response(&scope, &saga);
    }
    let valid = match current {
        "Prepared" => matches!(
            next,
            "BranchPrepared" | "Failed" | "Compensating" | "RolledBack"
        ),
        "BranchPrepared" => matches!(
            next,
            "CommitCreated" | "Failed" | "Compensating" | "RolledBack"
        ),
        "CommitCreated" => matches!(next, "Failed" | "Compensating" | "RolledBack"),
        "Compensating" => next == "RolledBack",
        _ => false,
    };
    if !valid {
        return saga_refused("invalid saga transition");
    }
    if next == "BranchPrepared" && saga.status.head.as_deref() != Some(ctx.head.as_str()) {
        return saga_refused("checkout HEAD changed since saga preparation");
    }
    if next == "CommitCreated" {
        let Some(base) = saga.status.head.as_deref() else {
            return saga_refused("missing saga base HEAD");
        };
        if req.commit_sha.as_deref() != Some(ctx.head.as_str()) || base == ctx.head {
            return saga_refused("commit evidence must be the new actual checkout HEAD");
        }
        let anc = crate::git_collab::run_git(
            &ctx.root,
            &["merge-base", "--is-ancestor", base, &ctx.head],
        );
        if !anc.is_ok_and(|o| o.status_ok) {
            return saga_refused("commit does not descend from prepared base");
        }
        saga.status.commit_sha = Some(ctx.head);
        saga.status.source_ref = req.source_ref;
        saga.status.hook_digest = req.hook_digest;
    }
    saga.status.state = next.to_owned();
    if matches!(next, "Failed" | "Compensating" | "RolledBack") {
        saga.status.outcome =
            Some("local_metadata_only_no_git_reset_or_external_action".to_owned());
    }
    if !req.request_ids.is_empty() {
        saga.status.request_ids = req.request_ids;
    }
    if let Err(response) = save_scoped_saga(&state.node, &key, &saga).await {
        return response;
    }
    saga_response(&scope, &saga)
}

#[derive(Deserialize)]
struct HarnessSagaStatusQuery {
    project_id: Option<String>,
    workspace: Option<String>,
    saga_id: String,
    worktree_id: Option<String>,
    lease_epoch: Option<u64>,
}
async fn harness_saga_status_handler(
    State(state): State<ApiState>,
    Query(query): Query<HarnessSagaStatusQuery>,
) -> impl IntoResponse {
    let target = crate::checkpoint_scope::Target {
        worktree_id: query.worktree_id,
        lease_epoch: query.lease_epoch,
        ..Default::default()
    };
    let (scope, ctx, _guard) = match scoped_checkpoint_operation(
        &state.node,
        query.project_id.as_deref(),
        query.workspace.as_deref(),
        &target,
        false,
    )
    .await
    {
        Ok(x) => x,
        Err(response) => return response,
    };
    let key = match ctx.saga_key(&query.saga_id) {
        Ok(x) => x,
        Err(e) => return scoped_checkpoint_error(e),
    };
    match load_scoped_saga(&state.node, &key, &query.saga_id).await {
        Ok(Some(saga)) if saga_base_matches(&ctx, &saga) => saga_response(&scope, &saga),
        Ok(Some(_)) => saga_refused("saga branch or base lineage changed"),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "scoped saga not found",
            )),
        )
            .into_response(),
        Err(e) => scoped_checkpoint_error(e),
    }
}

// The shared Sessions UI is a read model of PeerPact-owned local projections,
// never a fallback scanner of provider-native history or arbitrary imported JSON.
async fn sessions_tree_handler(
    State(state): State<ApiState>,
    Query(query): Query<SessionsTreeQuery>,
) -> impl IntoResponse {
    let project_id = query.project_id.as_deref().unwrap_or_default();
    if project_id.is_empty()
        || project_id.len() > 128
        || project_id.trim() != project_id
        || project_id.chars().any(char::is_control)
        || query.before_updated_at.is_some() != query.before_thread_id.is_some()
        || query
            .before_thread_id
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 256)
        || query.limit.is_some_and(|v| v == 0 || v > 100)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "explicit project and valid bounded catalog cursor required",
            )),
        )
            .into_response();
    }
    let owner = &state.node.device_fp;
    // Resolve the exact project binding, not the mutable active workspace.
    let project =
        sqlx::query_scalar::<_, String>("SELECT project_id FROM projects WHERE project_id = ?")
            .bind(project_id)
            .fetch_optional(state.node.store.pool())
            .await;
    match project {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "unknown project",
                )),
            )
                .into_response()
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "catalog storage unavailable",
                )),
            )
                .into_response()
        }
    }
    let binding = sqlx::query_scalar::<_, String>(
        "SELECT abs_root FROM workspace_bindings WHERE project_id = ? AND device_fp = ? AND is_default = 1 LIMIT 2"
    ).bind(project_id).bind(owner).fetch_all(state.node.store.pool()).await;
    let binding = match binding {
        Ok(rows) if rows.len() <= 1 => rows.into_iter().next(),
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "ambiguous or unavailable workspace binding",
                )),
            )
                .into_response()
        }
    };
    if let Some(requested) = query.workspace.as_deref() {
        // Caller cannot choose an arbitrary directory or use an unbound project
        // to discover native sessions. Canonicalization failure is a refusal.
        let expected = binding
            .as_deref()
            .and_then(|path| std::fs::canonicalize(path).ok());
        let supplied = std::fs::canonicalize(requested).ok();
        if expected.is_none() || supplied.is_none() || expected != supplied {
            return (
                StatusCode::FORBIDDEN,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "workspace does not match project binding",
                )),
            )
                .into_response();
        }
    }
    let limit = query.limit.unwrap_or(50);
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "SELECT thread_id, title, state, worktree_id, active_turn_id, created_at, updated_at FROM thread_projections WHERE owner_fp = "
    );
    qb.push_bind(owner)
        .push(" AND project_id = ")
        .push_bind(project_id);
    if let (Some(updated), Some(thread)) =
        (query.before_updated_at, query.before_thread_id.as_deref())
    {
        qb.push(" AND (updated_at < ")
            .push_bind(updated)
            .push(" OR (updated_at = ")
            .push_bind(updated)
            .push(" AND thread_id > ")
            .push_bind(thread)
            .push("))");
    }
    qb.push(" ORDER BY updated_at DESC, thread_id ASC LIMIT ")
        .push_bind(i64::from(limit) + 1);
    let mut rows = match qb.build().fetch_all(state.node.store.pool()).await {
        Ok(rows) => rows,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "catalog storage unavailable",
                )),
            )
                .into_response()
        }
    };
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.pop();
    }
    let next_cursor = if has_more {
        rows.last().map(|row| {
            json!({
                "before_updated_at": row.get::<i64, _>("updated_at"),
                "before_thread_id": row.get::<String, _>("thread_id"),
            })
        })
    } else {
        None
    };
    let mut sessions = Vec::with_capacity(rows.len());
    for row in rows {
        let thread = row.get::<String, _>("thread_id");
        let scoped = json!([owner, project_id, thread]);
        let id = format!(
            "local-thread-{}",
            blake3::hash(scoped.to_string().as_bytes()).to_hex()
        );
        let mut item = json!({
            "id": id, "thread_id": thread, "project_id": project_id, "owner_fp": owner,
            "title": row.get::<String, _>("title"), "state": row.get::<String, _>("state"),
            "kind": "local_thread", "source": "durable_projection",
            "has_worktree": row.get::<Option<String>, _>("worktree_id").is_some(),
            "active": row.get::<Option<String>, _>("active_turn_id").is_some(),
            "created_at": row.get::<i64, _>("created_at"), "updated_at": row.get::<i64, _>("updated_at"),
        });
        if thread.starts_with("conversation-thread-") {
            match crate::conversation::catalog_conversation(&state.node, project_id, &thread).await
            {
                Ok(Some(mapping)) => item["shared_conversation"] = mapping,
                Ok(None) => {}
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(mcp::err(
                            peerpact_proto::ErrorCode::HashMismatch,
                            "conversation mapping unavailable",
                        )),
                    )
                        .into_response()
                }
            }
        }
        sessions.push(item);
    }
    (
        StatusCode::OK,
        Json(mcp::ok(json!({
            "project_id": project_id,
            "owner_fp": owner,
            "sessions": sessions,
            "next_cursor": next_cursor,
            "workspace_bound": binding.is_some(),
            "scope": "local_durable_catalog",
            "shared_conversation_supported": true,
        }))),
    )
        .into_response()
}

async fn conversation_handler(State(state): State<ApiState>, body: Bytes) -> impl IntoResponse {
    if body.len() > 16 * 1024 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(mcp::err(
                peerpact_proto::ErrorCode::ConsentRequired,
                "conversation request too large",
            )),
        );
    }
    let req = match serde_json::from_slice::<crate::conversation::Request>(&body) {
        Ok(req) => req,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(mcp::err(
                    peerpact_proto::ErrorCode::ConsentRequired,
                    "invalid conversation request",
                )),
            )
        }
    };
    match crate::conversation::execute(&state.node, req).await {
        Ok(value) => (StatusCode::OK, Json(mcp::ok(value))),
        Err(code) => (
            StatusCode::FORBIDDEN,
            Json(mcp::err(code, "conversation request refused")),
        ),
    }
}

#[derive(Deserialize)]
struct ConversationBoardQuery {
    project_id: String,
    conversation_id: String,
    #[serde(default)]
    since_seq: i64,
    #[serde(default)]
    limit: Option<u32>,
}
async fn conversation_board_handler(
    State(state): State<ApiState>,
    Query(q): Query<ConversationBoardQuery>,
) -> impl IntoResponse {
    match crate::conversation::read_board(
        &state.node,
        &q.project_id,
        &q.conversation_id,
        q.since_seq,
        q.limit.unwrap_or(50),
    )
    .await
    {
        Ok(value) => (StatusCode::OK, Json(value)),
        Err(code) => (
            StatusCode::FORBIDDEN,
            Json(mcp::err(code, "conversation history unavailable")),
        ),
    }
}

async fn sessions_sync_handler() -> impl IntoResponse {
    // Preserve old data untouched. A legacy raw-session upload was only a local
    // KV write, not P2P sync, and is not a safe conversation membership API.
    (
        StatusCode::GONE,
        Json(json!({
            "ok": false,
            "error": "raw_session_sync_disabled",
            "message": "Raw session sync is disabled. Use explicit signed DATA-only handoff capsules.",
        })),
    )
}

async fn sessions_fork_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "ok": false,
            "error": "remote_fork_unsupported",
            "message": "Cross-peer remote session fork/spawn is not implemented in peerpact-node; use explicit signed DATA-only handoff capsules instead.",
        })),
    )
}

const CAPSULE_JSON_FIELDS: &[&str] = &[
    "capsule_version",
    "capsule_id",
    "team_session_id",
    "task_id",
    "source_machine_fp",
    "source_teammate",
    "sanitized_local_session_ref",
    "destination_intent",
    "policy_generation",
    "lifecycle_generation",
    "summary",
    "evidence_refs",
    "delta_ref",
    "omission_report",
    "idempotency_key",
    "created_at_ms",
    "expires_at_ms",
    "sender_signature_hex",
];
const EVIDENCE_REF_JSON_FIELDS: &[&str] = &["ref_id", "digest_sha256_hex", "size_bytes", "mime"];
const DELTA_REF_JSON_FIELDS: &[&str] = &["digest_sha256_hex", "size_bytes"];
const OMISSION_REPORT_JSON_FIELDS: &[&str] = &[
    "no_native_resume",
    "missing_tool_outputs",
    "truncated_items",
    "redacted_items",
    "unknown_items",
    "unverified_steps",
    "residual_process_state",
    "residual_worktree_state",
    "entries",
];
const OMISSION_ENTRY_JSON_FIELDS: &[&str] = &["category", "detail"];

fn json_response(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

async fn not_found_handler() -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        json!({"ok": false, "error": "not_found"}),
    )
}

fn object_has_only_keys(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
}

fn capsule_json_is_strict(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if !object_has_only_keys(value, CAPSULE_JSON_FIELDS) {
        return false;
    }
    if let Some(evidence_refs) = object.get("evidence_refs").and_then(Value::as_array) {
        if !evidence_refs
            .iter()
            .all(|item| object_has_only_keys(item, EVIDENCE_REF_JSON_FIELDS))
        {
            return false;
        }
    }
    if let Some(delta_ref) = object.get("delta_ref") {
        if !delta_ref.is_null() && !object_has_only_keys(delta_ref, DELTA_REF_JSON_FIELDS) {
            return false;
        }
    }
    if let Some(omission_report) = object.get("omission_report") {
        if !object_has_only_keys(omission_report, OMISSION_REPORT_JSON_FIELDS) {
            return false;
        }
        if let Some(entries) = omission_report.get("entries").and_then(Value::as_array) {
            if !entries
                .iter()
                .all(|entry| object_has_only_keys(entry, OMISSION_ENTRY_JSON_FIELDS))
            {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveOnlyHttpBody {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffReceiveHttpBody {
    capsule: Value,
    #[serde(default)]
    sender_public_identity: Option<Value>,
    #[serde(default)]
    sender_public_key_hex: Option<Value>,
    #[serde(default)]
    policy_allowed: Option<Value>,
    #[serde(default)]
    capability_supported: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SenderPublicIdentityHttp {
    signing_key: String,
    static_key: String,
    fingerprint: peerpact_crypto::Fingerprint,
}

fn parse_32_byte_hex(value: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

fn parse_sender_identity(value: &Value) -> Result<(peerpact_crypto::PublicIdentity, [u8; 32]), ()> {
    let input: SenderPublicIdentityHttp = serde_json::from_value(value.clone()).map_err(|_| ())?;
    let signing_key = parse_32_byte_hex(input.signing_key.trim()).ok_or(())?;
    let derived_fp = peerpact_crypto::fingerprint_of(&signing_key);
    if derived_fp != input.fingerprint {
        return Err(());
    }
    if !input.static_key.is_empty() && parse_32_byte_hex(input.static_key.trim()).is_none() {
        return Err(());
    }
    Ok((
        peerpact_crypto::PublicIdentity {
            signing_key: hex::encode(signing_key),
            static_key: input.static_key,
            fingerprint: input.fingerprint,
        },
        signing_key,
    ))
}

fn parse_optional_bool(value: Option<&Value>) -> Result<bool, ()> {
    match value {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or(()),
    }
}

fn capsule_within_size_limit(capsule: &peerpact_proto::HandoffCapsuleV2) -> bool {
    serde_json::to_vec(capsule)
        .is_ok_and(|encoded| encoded.len() <= peerpact_proto::MAX_CAPSULE_BYTES)
}

fn key_matches_identity(identity: &peerpact_crypto::PublicIdentity, key: &[u8; 32]) -> bool {
    parse_32_byte_hex(&identity.signing_key).is_some_and(|candidate| candidate == *key)
}

fn key_mismatch_response() -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        json!({"ok": false, "error": "key_mismatch"}),
    )
}

fn killed_response(state: &ApiState) -> Response {
    state
        .metrics
        .killed_refusals
        .fetch_add(1, Ordering::Relaxed);
    json_response(
        StatusCode::FORBIDDEN,
        json!({"ok": false, "error": peerpact_proto::ErrorCode::Killed.as_str()}),
    )
}

/// Read-only snapshot of local ACP provider bridge state.
pub async fn provider_state_handler(State(state): State<ApiState>) -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "observe_only": state.provider_bridge.is_observe_only(),
            "policy_generation": state.provider_bridge.policy_generation(),
            "kill_switch_engaged": state.node.kill_switch.is_engaged(),
        }),
    )
}

/// Toggle observe-only rollback mode on the provider bridge.
pub async fn provider_observe_only_handler(State(state): State<ApiState>, body: Bytes) -> Response {
    if state.node.kill_switch.is_engaged() {
        return killed_response(&state);
    }
    let parsed: ObserveOnlyHttpBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_observe_only"}),
            )
        }
    };
    state.provider_bridge.set_observe_only(parsed.enabled);
    json_response(
        StatusCode::OK,
        json!({"ok": true, "observe_only": state.provider_bridge.is_observe_only()}),
    )
}

/// Sign an inbound Handoff Capsule v2 with this node's Ed25519 identity.
pub async fn handoff_v2_prepare_handler(State(state): State<ApiState>, body: Bytes) -> Response {
    if state.node.kill_switch.is_engaged() {
        return killed_response(&state);
    }
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_capsule"}),
            )
        }
    };
    if !capsule_json_is_strict(&value) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "invalid_capsule"}),
        );
    }
    let mut capsule: peerpact_proto::HandoffCapsuleV2 = match serde_json::from_value(value) {
        Ok(capsule) => capsule,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_capsule"}),
            )
        }
    };
    if !capsule_within_size_limit(&capsule) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "capsule_too_large"}),
        );
    }
    let now_ms = peerpact_store::now_ms();
    match crate::handoff_capsule::sign_handoff_capsule(state.node.identity(), &mut capsule, now_ms)
    {
        Ok(()) if !capsule_within_size_limit(&capsule) => json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "capsule_too_large"}),
        ),
        Ok(()) => json_response(StatusCode::OK, json!({"ok": true, "capsule": capsule})),
        Err(_) => json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "invalid_capsule"}),
        ),
    }
}

async fn resolve_remote_sender(
    state: &ApiState,
    source_machine_fp: &str,
) -> Result<peerpact_crypto::PublicIdentity, Response> {
    let rows = sqlx::query(
        "SELECT fingerprint, pubkey, trust_state FROM peers WHERE LOWER(fingerprint) = LOWER(?)",
    )
    .bind(source_machine_fp)
    .fetch_all(state.node.store.pool())
    .await
    .map_err(|_| {
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok": false, "error": "peer_lookup_unavailable"}),
        )
    })?;
    if rows.is_empty() {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({"ok": false, "error": peerpact_proto::ErrorCode::NotPaired.as_str()}),
        ));
    }
    let mut trusted_key: Option<[u8; 32]> = None;
    let mut pinned_rows = 0usize;
    for row in rows {
        let trust_state: String = row.try_get("trust_state").map_err(|_| {
            json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "not_paired"}),
            )
        })?;
        if trust_state == "revoked" {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": peerpact_proto::ErrorCode::PeerRevoked.as_str()}),
            ));
        }
        if trust_state != "pinned" {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": peerpact_proto::ErrorCode::NotPaired.as_str()}),
            ));
        }
        pinned_rows = pinned_rows.saturating_add(1);
        if pinned_rows > 1 {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "ambiguous_peer_pin"}),
            ));
        }
        let stored_fp: String = row.try_get("fingerprint").map_err(|_| {
            json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "not_paired"}),
            )
        })?;
        let pubkey: Vec<u8> = row.try_get("pubkey").map_err(|_| {
            json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "not_paired"}),
            )
        })?;
        let key: [u8; 32] = pubkey.try_into().map_err(|_| {
            json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "not_paired"}),
            )
        })?;
        if !stored_fp.eq_ignore_ascii_case(source_machine_fp)
            || peerpact_crypto::fingerprint_of(&key).to_hex()
                != source_machine_fp.to_ascii_lowercase()
        {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "key_mismatch"}),
            ));
        }
        if let Some(existing) = trusted_key {
            if existing != key {
                return Err(json_response(
                    StatusCode::FORBIDDEN,
                    json!({"ok": false, "error": "key_mismatch"}),
                ));
            }
        } else {
            trusted_key = Some(key);
        }
    }
    let key = trusted_key.ok_or_else(|| {
        json_response(
            StatusCode::FORBIDDEN,
            json!({"ok": false, "error": "not_paired"}),
        )
    })?;
    Ok(peerpact_crypto::PublicIdentity {
        signing_key: hex::encode(key),
        static_key: String::new(),
        fingerprint: peerpact_crypto::fingerprint_of(&key),
    })
}

/// Verify and record an inbound Handoff Capsule v2 with durable idempotent receipt.
pub async fn handoff_v2_receive_handler(State(state): State<ApiState>, body: Bytes) -> Response {
    if state.node.kill_switch.is_engaged() {
        return killed_response(&state);
    }
    let raw_request: Value = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_handoff_request"}),
            )
        }
    };
    let Some(raw_object) = raw_request.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "invalid_handoff_request"}),
        );
    };
    const RECEIVE_JSON_FIELDS: &[&str] = &[
        "capsule",
        "sender_public_identity",
        "sender_public_key_hex",
        "policy_allowed",
        "capability_supported",
    ];
    if !raw_object
        .keys()
        .all(|key| RECEIVE_JSON_FIELDS.contains(&key.as_str()))
        || raw_object.get("capsule").is_none()
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "invalid_handoff_request"}),
        );
    }
    for key in [
        "sender_public_identity",
        "sender_public_key_hex",
        "policy_allowed",
        "capability_supported",
    ] {
        if raw_object.get(key).is_some_and(Value::is_null) {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_handoff_request"}),
            );
        }
    }
    let request: HandoffReceiveHttpBody = match serde_json::from_value(raw_request) {
        Ok(request) => request,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_handoff_request"}),
            )
        }
    };
    if !capsule_json_is_strict(&request.capsule) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "invalid_capsule"}),
        );
    }
    let capsule: peerpact_proto::HandoffCapsuleV2 = match serde_json::from_value(request.capsule) {
        Ok(capsule) => capsule,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_capsule"}),
            )
        }
    };
    if !capsule_within_size_limit(&capsule) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "capsule_too_large"}),
        );
    }
    let policy_allowed = match parse_optional_bool(request.policy_allowed.as_ref()) {
        Ok(value) => value,
        Err(()) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_policy_allowed"}),
            );
        }
    };
    let capability_supported = match parse_optional_bool(request.capability_supported.as_ref()) {
        Ok(value) => value,
        Err(()) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "invalid_capability_supported"}),
            );
        }
    };
    let caller_identity = match request.sender_public_identity.as_ref() {
        Some(value) => match parse_sender_identity(value) {
            Ok((identity, key)) => Some((identity, key)),
            Err(()) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"ok": false, "error": "invalid_sender_identity"}),
                );
            }
        },
        None => None,
    };
    let caller_key = match request.sender_public_key_hex.as_ref() {
        Some(value) => {
            let Some(key_text) = value.as_str() else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"ok": false, "error": "invalid_sender_key"}),
                );
            };
            match parse_32_byte_hex(key_text.trim()) {
                Some(key) => Some(key),
                None => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({"ok": false, "error": "invalid_sender_key"}),
                    )
                }
            }
        }
        None => None,
    };
    if let (Some((_, identity_key)), Some(key)) = (&caller_identity, caller_key.as_ref()) {
        if identity_key != key {
            return key_mismatch_response();
        }
    }
    let trusted = if capsule.source_machine_fp == state.node.device_fp {
        let local = state.node.identity().public();
        if state.node.device_fp != local.fingerprint.to_hex() {
            return json_response(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": "device_fp_mismatch"}),
            );
        }
        if let Some((identity, _)) = caller_identity.as_ref() {
            if identity.signing_key != local.signing_key
                || identity.fingerprint != local.fingerprint
            {
                return key_mismatch_response();
            }
            if !identity.static_key.is_empty() && identity.static_key != local.static_key {
                return key_mismatch_response();
            }
        }
        if caller_key.is_some_and(|key| !key_matches_identity(&local, &key)) {
            return key_mismatch_response();
        }
        local
    } else {
        let trusted = match resolve_remote_sender(&state, &capsule.source_machine_fp).await {
            Ok(identity) => identity,
            Err(response) => return response,
        };
        if let Some((identity, _)) = caller_identity.as_ref() {
            if identity.signing_key != trusted.signing_key
                || identity.fingerprint != trusted.fingerprint
            {
                return key_mismatch_response();
            }
        }
        if caller_key.is_some_and(|key| !key_matches_identity(&trusted, &key)) {
            return key_mismatch_response();
        }
        trusted
    };
    let _guard = state.handoff_receive_lock.lock().await;
    let now_ms = peerpact_store::now_ms();
    match crate::handoff_capsule::receive_handoff_capsule(
        &state.node.store,
        &trusted,
        &state.node.device_fp,
        &capsule,
        policy_allowed,
        capability_supported,
        now_ms,
    )
    .await
    {
        Ok(outcome) if outcome.duplicate => json_response(
            StatusCode::CONFLICT,
            json!({"ok": false, "error": "duplicate_receipt", "outcome": outcome}),
        ),
        Ok(outcome) => json_response(StatusCode::OK, json!({"ok": true, "outcome": outcome})),
        Err(crate::handoff_capsule::CapsuleError::Identity(_))
        | Err(crate::handoff_capsule::CapsuleError::Hex(_)) => json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "signature_rejected"}),
        ),
        Err(crate::handoff_capsule::CapsuleError::Rejected(reason))
            if reason.contains("signature") || reason.starts_with("source_machine_fp") =>
        {
            json_response(
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "error": "signature_rejected"}),
            )
        }
        Err(crate::handoff_capsule::CapsuleError::Store(_)) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"ok": false, "error": "receipt_unavailable"}),
        ),
        Err(crate::handoff_capsule::CapsuleError::Duplicate) => json_response(
            StatusCode::CONFLICT,
            json!({
                "ok": false,
                "error": "duplicate_receipt",
                "outcome": {
                    "decision": {"Reject": {"reason": "duplicate receipt"}},
                    "state": "Received",
                    "duplicate": true,
                },
            }),
        ),
        Err(_) => json_response(
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "error": "invalid_handoff_capsule"}),
        ),
    }
}

fn port_from_host_header(headers: &axum::http::HeaderMap, fallback_port: u16) -> u16 {
    if let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let trimmed = host_val.trim();
        let port_str = if let Some(rest) = trimmed.strip_prefix("[::1]") {
            rest.strip_prefix(':')
        } else {
            trimmed.split_once(':').map(|(_, p)| p)
        };
        if let Some(Ok(p)) = port_str.map(str::parse::<u16>) {
            if p > 0 {
                return p;
            }
        }
    }
    if fallback_port > 0 {
        fallback_port
    } else {
        8787
    }
}

async fn ui_ticket_handler(
    State(state): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let port = port_from_host_header(&headers, state.node.ports.mcp);
    let now_ms = peerpact_store::now_ms();
    let (ticket, expires_at) = state.ui_auth.mint_ticket(now_ms);
    let url = format!("http://127.0.0.1:{port}/ui?ticket={ticket}");
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(mcp::ok(json!({
            "expires_at": expires_at,
            "url": url,
        }))),
    )
}

async fn ui_events_ticket_handler(
    State(state): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let port = port_from_host_header(&headers, state.node.ports.mcp);
    let now_ms = peerpact_store::now_ms();
    let (ticket, expires_at, _gen) = state.ui_auth.mint_event_ticket(now_ms);
    let ws_url = format!("ws://127.0.0.1:{port}/ui/events/ws");
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(mcp::ok(json!({
            "ticket": ticket,
            "expires_at": expires_at,
            "ws_url": ws_url,
            "auth_mode": "ticket",
            "protocol_version": crate::control_ws::UI_EVENTS_PROTOCOL_VERSION,
            "projection_epoch": state.node.ui_events.projection_epoch(),
            "event_head_seq": state.node.ui_events.head_seq(),
            "origin_device_fp": state.node.device_fp,
        }))),
    )
}

async fn ui_events_subscribe_handler(
    State(state): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let port = port_from_host_header(&headers, state.node.ports.mcp);
    let ws_url = format!("ws://127.0.0.1:{port}/ui/events/ws");
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(mcp::ok(json!({
            "ws_url": ws_url,
            "auth_mode": "cookie",
            "protocol_version": crate::control_ws::UI_EVENTS_PROTOCOL_VERSION,
            "projection_epoch": state.node.ui_events.projection_epoch(),
            "event_head_seq": state.node.ui_events.head_seq(),
            "origin_device_fp": state.node.device_fp,
        }))),
    )
}

#[derive(Debug, Deserialize)]
struct UiTicketQuery {
    #[serde(default)]
    ticket: Option<String>,
}

fn render_ui_index_html() -> String {
    PEER_UI_INDEX_HTML
        .replace("src=\"/preload.js\"", "src=\"/ui/preload.js\"")
        .replace("href=\"/styles.css\"", "href=\"/ui/styles.css\"")
        .replace("src=\"/hive.js\"", "src=\"/ui/hive.js\"")
        .replace("src=\"/app.js\"", "src=\"/ui/app.js\"")
}

async fn ui_index_handler(
    State(state): State<ApiState>,
    Query(query): Query<UiTicketQuery>,
) -> Response {
    if let Some(raw_ticket) = query.ticket.as_deref() {
        let now_ms = peerpact_store::now_ms();
        let Some(cookie_tok) = state.ui_auth.exchange_ticket(raw_ticket, now_ms) else {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"ok": false, "error": "invalid_ui_ticket"})),
            )
                .into_response();
        };
        let cookie_header =
            format!("{UI_COOKIE_NAME}={cookie_tok}; HttpOnly; SameSite=Strict; Path=/ui");
        return (
            StatusCode::SEE_OTHER,
            [
                (header::LOCATION, "/ui".to_owned()),
                (header::SET_COOKIE, cookie_header),
                (header::CACHE_CONTROL, "no-store".to_owned()),
            ],
            (),
        )
            .into_response();
    }
    ui_index_asset_handler().await.into_response()
}

async fn ui_index_asset_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        render_ui_index_html(),
    )
}

async fn ui_styles_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        PEER_UI_STYLES_CSS,
    )
}

async fn ui_hive_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        PEER_UI_HIVE_JS,
    )
}

async fn ui_app_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        PEER_UI_APP_JS,
    )
}

async fn ui_preload_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        PEER_UI_PRELOAD_JS,
    )
}

fn coordinator_status_json(snap: &crate::version_check::UpdateSnapshot) -> Value {
    let state_str = snap.pending_update.as_ref().map(|p| match p.state {
        crate::version_check::PendingUpdateState::ReadyToApply => "readyToApply",
        crate::version_check::PendingUpdateState::QueuedUntilIdle => "queuedUntilIdle",
    });
    let busy = snap.active_tasks > 0 || snap.active_leases > 0 || snap.outbox_pending > 0;
    let ready = state_str == Some("readyToApply") && !busy;
    let queued = state_str == Some("queuedUntilIdle") || (snap.pending_update.is_some() && !ready);
    json!({
        "ok": true,
        "ui_changed": false,
        "sidecar_changed": false,
        "changed_assets": [],
        "changed_sidecar_modules": [],
        "daemon_update_pending": snap.pending_update.is_some(),
        "queued": queued,
        "ready": ready,
        "update_coordinator": snap,
    })
}

async fn ui_hot_reload_check_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let snap = match refresh_update_activity(&state.node).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    (StatusCode::OK, Json(coordinator_status_json(&snap))).into_response()
}

async fn ui_hot_reload_handler(state: State<ApiState>, body: Bytes) -> Response {
    let payload: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "invalid_json"})),
                )
                    .into_response();
            }
        }
    };
    if payload.get("apply_daemon_update").and_then(Value::as_bool) == Some(true) {
        return version_apply_handler(state, body).await.into_response();
    }
    let snap = match refresh_update_activity(&state.node).await {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let mut out = coordinator_status_json(&snap);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("restarting".to_owned(), json!(false));
    }
    (StatusCode::OK, Json(out)).into_response()
}

async fn ui_task_pause_handler(state: State<ApiState>, body: Bytes) -> Response {
    let mut payload: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "invalid_json"})),
                )
                    .into_response();
            }
        }
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("state".to_owned(), json!("blocked"));
    }
    let rewritten = Bytes::from(payload.to_string());
    tool_call_handler(state, Path("peerpact_task_update".to_owned()), rewritten)
        .await
        .into_response()
}

async fn ui_task_resume_handler(state: State<ApiState>, body: Bytes) -> Response {
    let mut payload: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "invalid_json"})),
                )
                    .into_response();
            }
        }
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("state".to_owned(), json!("active"));
    }
    let rewritten = Bytes::from(payload.to_string());
    tool_call_handler(state, Path("peerpact_task_update".to_owned()), rewritten)
        .await
        .into_response()
}

async fn ui_kill_switch_handler(state: State<ApiState>, body: Bytes) -> impl IntoResponse {
    tool_call_handler(state, Path("peerpact_kill_switch".to_owned()), body).await
}

async fn ui_board_post_handler(state: State<ApiState>, body: Bytes) -> impl IntoResponse {
    tool_call_handler(state, Path("peerpact_board_post".to_owned()), body).await
}

async fn ui_workflow_run_handler(state: State<ApiState>, body: Bytes) -> impl IntoResponse {
    tool_call_handler(state, Path("peerpact_workflow_run".to_owned()), body).await
}

async fn ui_update_apply_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "ok": false,
            "error": {
                "code": "unavailable",
                "message": "Plugin file updates require the PeerUI sidecar or get.ps1 / get.sh.",
            }
        })),
    )
}

async fn ui_clipboard_copy_handler() -> impl IntoResponse {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"ok": false, "error": "clipboard_unavailable"})),
    )
}

async fn ui_browser_launch_handler() -> impl IntoResponse {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"ok": false, "error": "already_in_browser"})),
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

async fn mcp_handler(State(state): State<ApiState>, Json(request): Json<Value>) -> Response {
    // Notifications never produce a response body or execute as requests.
    if request.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let response = dispatch(&state, &request).await;
    (StatusCode::OK, Json(response)).into_response()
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
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {},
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
    async fn connection_aliases_require_control_bearer_and_strict_inputs() {
        use axum::body::Body;
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let node = Node::new(
            peerpact_store::Store::open_in_memory().await.unwrap(),
            crate::Ports::default(),
            "aabbccdd",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let app = control_router(ApiState::with_control_token(
            Arc::new(node),
            Some("test-token".into()),
        ));
        for prefix in ["/v1", "/ui/api"] {
            let send = |path: &str, auth: bool, payload: Option<&'static str>| {
                let mut request = axum::http::Request::builder()
                    .method(if payload.is_some() { "POST" } else { "GET" })
                    .uri(format!("{prefix}/{path}"))
                    .header(header::HOST, "localhost")
                    .header(header::CONTENT_TYPE, "application/json");
                if auth {
                    request = request.header(header::AUTHORIZATION, "Bearer test-token");
                }
                app.clone().oneshot(
                    request
                        .body(Body::from(payload.unwrap_or_default()))
                        .unwrap(),
                )
            };
            let reconnect = "peers/DEADBEEF/reconnect";
            let route = "peers/deadbeef/route";
            for (path, payload) in [
                ("connection/report", None),
                (reconnect, Some("{}")),
                (route, Some("{}")),
            ] {
                assert_eq!(
                    send(path, false, payload).await.unwrap().status(),
                    StatusCode::UNAUTHORIZED
                );
            }
            assert_eq!(
                send("connection/report?project_id=alpha", true, None)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            assert_eq!(
                send("connection/report?project_id=", true, None)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                send("peers/xyz/reconnect", true, Some("{}"))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::BAD_REQUEST
            );
            for body in [
                "",
                "[]",
                "null",
                "false",
                r#"{"timeout_ms":60001}"#,
                r#"{"timeout_ms":0}"#,
                r#"{"timeout_ms":null}"#,
                r#"{"project_id":null}"#,
                r#"{"project_id":" "}"#,
                r#"{"other":true}"#,
                r#"{"timeout_ms":1,"timeout_ms":2}"#,
            ] {
                assert_eq!(
                    send(reconnect, true, Some(body)).await.unwrap().status(),
                    StatusCode::BAD_REQUEST,
                    "{body}"
                );
            }
            for body in [
                "",
                "{}",
                "[null]",
                r#"{"endpoint":" "}"#,
                r#"{"endpoint":123}"#,
                r#"{"relay_url":false}"#,
                r#"{"endpoint":null,"extra":1}"#,
                r#"{"relay_url":"https://user@relay.example"}"#,
                r#"{"endpoint":"http://peer:80"}"#,
            ] {
                assert_eq!(
                    send(route, true, Some(body)).await.unwrap().status(),
                    StatusCode::BAD_REQUEST,
                    "{body}"
                );
            }
        }
    }

    #[test]
    fn route_body_preserves_missing_null_and_value() {
        let patch: RoutePatch = serde_json::from_str(r#"{"relay_url":null}"#).unwrap();
        assert_eq!(patch.relay_url, Some(None));
        assert_eq!(patch.endpoint, None);
        let patch: RoutePatch = serde_json::from_str(r#"{"endpoint":"peer:8788"}"#).unwrap();
        assert_eq!(patch.endpoint, Some(Some("peer:8788".to_owned())));
        assert_eq!(patch.relay_url, None);
    }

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
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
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
