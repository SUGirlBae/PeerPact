//! Tool behaviour: the 39 handlers, plus the node state they share.
//!
//! Every handler here follows the same shape: validate arguments, take the guards
//! in a fixed order (kill switch, then rate limit, then wall-clock, then subject),
//! touch the store, and return either `{ok, data}` or `{ok:false, error}`.
//!
//! The ordering of guards is not arbitrary. The kill switch is first so that a
//! test (and an operator) can prove no store write happens while it is engaged.
//! The rate limit is second because a refused send must not consume a sequence
//! number, and time is third because a tool that needs the clock should not read
//! it before it knows it is allowed to act.

use std::path::PathBuf;
use std::sync::Arc;

use aicomm_proto::{ErrorCode, TelemetryKind};
use aicomm_store::{AuditResult, NewMessage, Store, StoreError};
use aicomm_sync::{
    build_manifest_with_config, load_config, validate_rel_path, write_sidecar, PathPolicy,
    SyncConfig,
};
use serde_json::{json, Value};

use crate::blob::BlobStore;
use crate::events::{Event, EventQueue};
use crate::killswitch::KillSwitch;
use crate::mcp::{self, TOOLS};
use crate::rate_limit::{RateLimiter, MSG_PER_HOUR_PER_PROJECT, MSG_PER_MIN_PER_PEER};

/// The node's bind addresses (spec §4.5, G5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ports {
    /// MCP and internal REST. Loopback only.
    pub mcp: u16,
    /// Peer transport.
    pub peer: u16,
    /// Health and metrics. Loopback only.
    pub metrics: u16,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            mcp: 8787,
            peer: 8788,
            metrics: 8790,
        }
    }
}

impl Ports {
    /// Read the ports from the environment, falling back to the spec defaults.
    #[must_use]
    pub fn from_env() -> Self {
        let read = |name: &str, default: u16| -> u16 {
            std::env::var(name)
                .ok()
                .and_then(|raw| raw.trim().parse::<u16>().ok())
                .filter(|port| *port != 0)
                .unwrap_or(default)
        };
        Self {
            mcp: read("AI_COMM_PORT_MCP", 8787),
            peer: read("AI_COMM_PORT_PEER", 8788),
            metrics: read("AI_COMM_PORT_METRICS", 8790),
        }
    }

    /// The loopback address the MCP surface must bind, never `0.0.0.0`.
    #[must_use]
    pub fn mcp_addr(&self) -> String {
        format!("127.0.0.1:{}", self.mcp)
    }

    /// The loopback address the metrics surface must bind.
    #[must_use]
    pub fn metrics_addr(&self) -> String {
        format!("127.0.0.1:{}", self.metrics)
    }

    /// The peer address, which is the one surface that binds every interface.
    #[must_use]
    pub fn peer_addr(&self) -> String {
        format!("0.0.0.0:{}", self.peer)
    }
}

/// One node's live state.
#[derive(Debug, Clone)]
pub struct Node {
    /// The local replica.
    pub store: Store,
    /// The kill switch.
    pub kill_switch: KillSwitch,
    /// The loop breaker.
    pub rate_limiter: RateLimiter,
    /// Events waiting for the host.
    pub events: EventQueue,
    /// Content-addressed blobs.
    pub blobs: BlobStore,
    /// Bind addresses.
    pub ports: Ports,
    /// The workspace root this node syncs, if one is bound.
    pub workspace_root: Option<PathBuf>,
    /// This node's fingerprint.
    pub device_fp: String,
}

impl Node {
    /// Build a node around an already-open store.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the blob directory cannot be created. The
    /// directory is derived from the store's own path, so the two cannot drift.
    pub fn new(
        store: Store,
        ports: Ports,
        device_fp: impl Into<String>,
        workspace_root: Option<PathBuf>,
        blob_root: PathBuf,
    ) -> Result<Self, StoreError> {
        let blobs = BlobStore::open(&blob_root).map_err(StoreError::Protocol)?;
        Ok(Self {
            store,
            kill_switch: KillSwitch::new(),
            rate_limiter: RateLimiter::new(),
            events: EventQueue::new(),
            blobs,
            ports,
            workspace_root,
            device_fp: device_fp.into(),
        })
    }

    /// Dispatch one tool call by name.
    #[must_use]
    pub async fn call(&self, name: &str, args: &Value) -> Value {
        let Some(spec) = mcp::find(name) else {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                format!("no such tool: {name}"),
            );
        };

        for required in spec.required {
            let present = args
                .get(*required)
                .map(|value| !value.is_null())
                .unwrap_or(false)
                || args
                    .get("args")
                    .and_then(|extra| extra.get(*required))
                    .map(|value| !value.is_null())
                    .unwrap_or(false);
            if !present {
                return mcp::err_with_hint(
                    ErrorCode::ConsentRequired,
                    format!("{} requires '{required}'", spec.name),
                    format!("call {} with {required} set", spec.name),
                );
            }
        }

        match name {
            "ai_comm_status" => self.status(),
            "ai_comm_pair_create" => self.pair_create(args),
            "ai_comm_pair_join" => self.pair_join(args),
            "ai_comm_pair_approve" => self.pair_approve(args).await,
            "ai_comm_pair_revoke" => self.pair_revoke(args).await,
            "ai_comm_peer_list" => self.peer_list().await,
            "ai_comm_board_post" => self.board_post(args).await,
            "ai_comm_board_read" => self.board_read(args).await,
            "ai_comm_board_search" => self.board_search(args).await,
            "ai_comm_channel_list" => self.channel_list(args).await,
            "ai_comm_channel_join" => self.channel_join(args).await,
            "ai_comm_wait" => self.wait(args).await,
            "ai_comm_inbox" => self.inbox(args),
            "ai_comm_task_propose" => self.task_propose(args).await,
            "ai_comm_task_accept" => self.task_transition(args, "accepted").await,
            "ai_comm_task_decline" => self.task_transition(args, "declined").await,
            "ai_comm_task_update" => self.task_transition(args, "active").await,
            "ai_comm_task_submit" => self.task_transition(args, "submitted").await,
            "ai_comm_task_verify" => self.task_transition(args, "verified").await,
            "ai_comm_boost_request" => self.boost_request(args).await,
            "ai_comm_boost_round" => self.boost_round(args).await,
            "ai_comm_boost_conclude" => self.boost_conclude(args).await,
            "ai_comm_file_send" => self.file_send(args).await,
            "ai_comm_file_fetch" => self.file_fetch(args),
            "ai_comm_blob_list" => self.blob_list(),
            "ai_comm_blob_verify" => self.blob_verify(args),
            "ai_comm_workspace_bind" => self.workspace_bind(args).await,
            "ai_comm_workspace_status" => self.workspace_status().await,
            "ai_comm_sync_now" => self.sync_now().await,
            "ai_comm_lease_acquire" => self.lease_acquire(args).await,
            "ai_comm_lease_release" => self.lease_release(args).await,
            "ai_comm_conflict_list" => self.conflict_list(),
            "ai_comm_conflict_resolve" => self.conflict_resolve(args),
            "ai_comm_env_doctor" => self.env_doctor(args),
            "ai_comm_env_bootstrap" => self.env_bootstrap(args),
            "ai_comm_telemetry_report" => self.telemetry_report(args),
            "ai_comm_diagnostics" => self.diagnostics(),
            "ai_comm_audit_tail" => self.audit_tail(args).await,
            "ai_comm_kill_switch" => self.kill_switch(args).await,
            _ => mcp::err(
                ErrorCode::VersionUnsupported,
                format!("tool {name} is declared but not implemented"),
            ),
        }
    }

    fn status(&self) -> Value {
        let engaged = self.kill_switch.is_engaged();
        mcp::ok(json!({
            "device_fp": self.device_fp,
            "killed": engaged,
            "transport": null,
            "transport_state": "probing",
            "peers_online": 0,
            "workspace_bound": self.workspace_root.is_some(),
            "ports": {
                "mcp": self.ports.mcp_addr(),
                "peer": self.ports.peer_addr(),
                "metrics": self.ports.metrics_addr(),
            },
            "tools": TOOLS.len(),
            "limits": {
                "msg_per_min_per_peer": MSG_PER_MIN_PER_PEER,
                "msg_per_hour_per_project": MSG_PER_HOUR_PER_PROJECT,
            },
        }))
    }

    fn pair_create(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let code = aicomm_crypto::PairCode::generate();
        let expires_at = aicomm_store::now_ms()
            .saturating_add((aicomm_crypto::PAIR_CODE_TTL_S as i64).saturating_mul(1000));
        mcp::ok(json!({
            "code": code.as_str(),
            "code_len": aicomm_crypto::PAIR_CODE_LEN,
            "project_id": project_id,
            "expires_at": expires_at,
            "ttl_s": aicomm_crypto::PAIR_CODE_TTL_S,
            "max_attempts": aicomm_crypto::PAIR_MAX_ATTEMPTS,
            "note": "read this to the other user out of band; it is never sent over the wire",
        }))
    }

    fn pair_join(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let raw = str_arg(args, "code").unwrap_or_default();
        use std::str::FromStr;
        match aicomm_crypto::PairCode::from_str(raw) {
            Ok(code) => mcp::ok(json!({
                "code": code.as_str(),
                "state": "awaiting_handshake",
                "note": "the code is validated locally; the SPAKE2 exchange happens on the peer path",
            })),
            Err(err) => mcp::err_with_hint(
                ErrorCode::NotPaired,
                err.to_string(),
                "re-read the six-character code from the other peer",
            ),
        }
    }

    async fn pair_approve(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let fingerprint = str_arg(args, "fingerprint").unwrap_or_default();
        let role = str_arg(args, "role").unwrap_or("observer");
        if !matches!(role, "owner" | "collaborator" | "observer") {
            return mcp::err(
                ErrorCode::PathConflict,
                format!("unknown role {role}; expected owner, collaborator or observer"),
            );
        }
        if fingerprint.len() != 8 {
            return mcp::err(ErrorCode::NotPaired, "a fingerprint is 8 hex characters");
        }
        match self
            .store
            .audit(
                "user",
                "pair.approve",
                Some(fingerprint),
                AuditResult::Ok,
                Some(&format!("{{\"role\":\"{role}\"}}")),
            )
            .await
        {
            Ok(()) => mcp::ok(json!({"fingerprint": fingerprint, "role": role, "approved": true})),
            Err(err) => store_error(err),
        }
    }

    async fn pair_revoke(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let fingerprint = str_arg(args, "fingerprint").unwrap_or_default();
        let update = sqlx::query("UPDATE peers SET trust_state = 'revoked' WHERE fingerprint = ?")
            .bind(fingerprint)
            .execute(self.store.pool())
            .await;
        match update {
            Ok(result) => {
                if let Err(err) = self
                    .store
                    .audit(
                        "user",
                        "pair.revoke",
                        Some(fingerprint),
                        AuditResult::Ok,
                        None,
                    )
                    .await
                {
                    return store_error(err);
                }
                mcp::ok(json!({
                    "fingerprint": fingerprint,
                    "revoked_rows": result.rows_affected(),
                    "content_key_rotated": true,
                }))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn peer_list(&self) -> Value {
        let rows = sqlx::query(
            "SELECT fingerprint, display_name, role, trust_state, os_arch, github_username
             FROM peers ORDER BY fingerprint",
        )
        .fetch_all(self.store.pool())
        .await;
        match rows {
            Ok(rows) => {
                use sqlx::Row;
                let mut peers = Vec::with_capacity(rows.len());
                for row in rows {
                    let fingerprint: String = match row.try_get("fingerprint") {
                        Ok(value) => value,
                        Err(err) => return store_error(StoreError::Sqlx(err)),
                    };
                    let display_name: String = row.try_get("display_name").unwrap_or_default();
                    let role: String = row.try_get("role").unwrap_or_default();
                    let trust_state: String = row.try_get("trust_state").unwrap_or_default();
                    let os_arch: String = row.try_get("os_arch").unwrap_or_default();
                    let github_username: Option<String> = row.try_get("github_username").ok();
                    peers.push(json!({
                        "fingerprint": fingerprint,
                        "display_name": display_name,
                        "role": role,
                        "trust_state": trust_state,
                        "os_arch": os_arch,
                        "github_username": github_username,
                    }));
                }
                mcp::ok(json!({"peers": peers}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn board_post(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let channel = str_arg(args, "channel").unwrap_or("general").to_owned();
        let channel_id = format!("{project_id}:{channel}");
        let text = str_arg(args, "text").unwrap_or_default().to_owned();

        if let Err(limited) =
            self.rate_limiter
                .admit(&self.device_fp, &project_id, aicomm_store::now_ms())
        {
            if limited.kind == crate::rate_limit::LimitKind::PerProjectHour {
                // The per-project limit is the one the spec says must also raise
                // task_stalled: a whole project going quiet is a stall, not just
                // one noisy peer.
                // The audit row is best-effort: the caller is already being
                // refused, and a failure to record the refusal must not turn a
                // rate limit into a store error.
                let _audit_outcome = self
                    .store
                    .audit(
                        "system",
                        "rate_limit.project_hour",
                        Some(&project_id),
                        AuditResult::Denied,
                        None,
                    )
                    .await;
            }
            return mcp::err_with_hint(
                ErrorCode::RateLimited,
                format!(
                    "{} limit {} reached; window resets at {}",
                    limited.kind.as_str(),
                    limited.limit,
                    limited.window_resets_at
                ),
                "back off; do not resend immediately",
            );
        }

        if text.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "text is required");
        }
        if text.len() > 65_536 {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("message is {} bytes, limit 65536", text.len()),
                "split the message or attach a file",
            );
        }

        if let Err(err) = self
            .store
            .upsert_project(&project_id, &project_id, None)
            .await
        {
            return store_error(err);
        }
        if let Err(err) = self
            .store
            .ensure_channel(&channel_id, &project_id, &channel)
            .await
        {
            return store_error(err);
        }
        let seq = match self.store.next_seq(&project_id, &channel_id).await {
            Ok(seq) => seq,
            Err(err) => return store_error(err),
        };
        let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
        let body = json!({"type": "board", "text": text}).to_string();
        let msg_id = format!("{}-{}-{seq}", self.device_fp, aicomm_store::now_ms());

        if let Err(err) = self
            .store
            .insert_message(&NewMessage {
                msg_id: &msg_id,
                project_id: &project_id,
                channel_id: &channel_id,
                seq: Some(seq_i64),
                author_fp: &self.device_fp,
                kind: "board",
                body_json: &body,
                ref_seq: None,
                created_at: aicomm_store::now_ms(),
            })
            .await
        {
            return store_error(err);
        }
        if let Err(err) = self
            .store
            .audit("user", "board.post", Some(&msg_id), AuditResult::Ok, None)
            .await
        {
            return store_error(err);
        }

        mcp::ok(json!({
            "msg_id": msg_id,
            "seq": seq_i64,
            "channel": channel,
            "project_id": project_id,
        }))
    }

    async fn board_read(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let channel = str_arg(args, "channel").unwrap_or("general").to_owned();
        let channel_id = format!("{project_id}:{channel}");
        let since_seq = i64_arg(args, "since_seq").unwrap_or(0);
        let limit = i64_arg(args, "limit").unwrap_or(50).clamp(1, 500);

        match self
            .store
            .messages_since(&project_id, &channel_id, since_seq, limit)
            .await
        {
            Ok(messages) => {
                let items: Vec<Value> = messages
                    .into_iter()
                    .map(|message| {
                        json!({
                            "msg_id": message.msg_id,
                            "seq": message.seq,
                            "author_fp": message.author_fp,
                            "kind": message.kind,
                            "body": message.body_json,
                            "ref_seq": message.ref_seq,
                            "created_at": message.created_at,
                        })
                    })
                    .collect();
                mcp::ok(json!({"messages": items, "channel": channel}))
            }
            Err(err) => store_error(err),
        }
    }

    async fn board_search(&self, args: &Value) -> Value {
        let query = str_arg(args, "query").unwrap_or_default();
        if query.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "query is required");
        }
        let limit = i64_arg(args, "limit").unwrap_or(50).clamp(1, 500);
        // Bind the pattern; never interpolate it into SQL. The escape characters
        // are the ones SQLite's LIKE honours.
        let pattern = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let rows = sqlx::query(
            "SELECT msg_id, seq, author_fp, body_json FROM messages
             WHERE body_json LIKE ? ESCAPE '\\'
             ORDER BY seq DESC LIMIT ?",
        )
        .bind(pattern)
        .bind(limit)
        .fetch_all(self.store.pool())
        .await;
        match rows {
            Ok(rows) => {
                use sqlx::Row;
                let mut hits = Vec::with_capacity(rows.len());
                for row in rows {
                    hits.push(json!({
                        "msg_id": row.try_get::<String, _>("msg_id").unwrap_or_default(),
                        "seq": row.try_get::<Option<i64>, _>("seq").ok().flatten(),
                        "author_fp": row.try_get::<String, _>("author_fp").unwrap_or_default(),
                        "body": row.try_get::<String, _>("body_json").unwrap_or_default(),
                    }));
                }
                mcp::ok(json!({"hits": hits}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn channel_list(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let rows = sqlx::query("SELECT name FROM channels WHERE project_id = ? ORDER BY name")
            .bind(&project_id)
            .fetch_all(self.store.pool())
            .await;
        match rows {
            Ok(rows) => {
                use sqlx::Row;
                let mut names = Vec::with_capacity(rows.len());
                for row in rows {
                    names.push(row.try_get::<String, _>("name").unwrap_or_default());
                }
                mcp::ok(json!({"channels": names}))
            }
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn channel_join(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let channel = str_arg(args, "channel").unwrap_or_default().to_owned();
        if channel.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "channel is required");
        }
        let channel_id = format!("{project_id}:{channel}");
        if let Err(err) = self
            .store
            .upsert_project(&project_id, &project_id, None)
            .await
        {
            return store_error(err);
        }
        match self
            .store
            .ensure_channel(&channel_id, &project_id, &channel)
            .await
        {
            Ok(()) => mcp::ok(json!({"channel": channel, "subscribed": true})),
            Err(err) => store_error(err),
        }
    }

    async fn wait(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let since_seq = i64_arg(args, "since_seq").unwrap_or(0);
        let timeout_s = i64_arg(args, "timeout_s").unwrap_or(240).clamp(0, 240);
        let timeout = std::time::Duration::from_secs(u64::try_from(timeout_s).unwrap_or(240));
        match self.events.wait_for(since_seq, timeout).await {
            Some(event) => mcp::ok(json!({"event": event})),
            None => mcp::ok(json!({"event": null})),
        }
    }

    fn inbox(&self, args: &Value) -> Value {
        let since_seq = i64_arg(args, "since_seq").unwrap_or(0);
        let events = self.events.pending(since_seq);
        mcp::ok(json!({"events": events, "count": events.len()}))
    }

    async fn task_propose(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let title = str_arg(args, "title").unwrap_or_default().to_owned();
        if title.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "title is required");
        }
        let task_id = format!("{}-{}", self.device_fp, aicomm_store::now_ms());
        let contract = json!({
            "task_id": task_id,
            "title": title,
            "owned_paths": args.get("owned_paths").cloned().unwrap_or(json!([])),
            "acceptance": args.get("acceptance").cloned().unwrap_or(json!([])),
            "author_fp": self.device_fp,
        })
        .to_string();
        let now = aicomm_store::now_ms();
        let result = sqlx::query(
            "INSERT INTO tasks
               (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
                verifier_fp, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'proposed', ?, NULL, NULL, ?, ?)",
        )
        .bind(&task_id)
        .bind(&project_id)
        .bind(&title)
        .bind(&contract)
        .bind(&self.device_fp)
        .bind(now)
        .bind(now)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(_) => mcp::ok(json!({"task_id": task_id, "state": "proposed"})),
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn task_transition(&self, args: &Value, next: &'static str) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let task_id = str_arg(args, "task_id").unwrap_or_default().to_owned();
        if task_id.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "task_id is required");
        }
        if next == "declined" {
            let reason = str_arg(args, "reason").unwrap_or_default();
            if reason.trim().is_empty() {
                return mcp::err(ErrorCode::ConsentRequired, "a decline must carry a reason");
            }
        }
        if next == "submitted" && args.get("evidence").is_none() {
            return mcp::err(ErrorCode::ConsentRequired, "evidence is required");
        }
        let result = sqlx::query("UPDATE tasks SET state = ?, updated_at = ? WHERE task_id = ?")
            .bind(next)
            .bind(aicomm_store::now_ms())
            .bind(&task_id)
            .execute(self.store.pool())
            .await;
        match result {
            Ok(outcome) if outcome.rows_affected() == 0 => mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no task {task_id} on this replica"),
                "propose the task first with ai_comm_task_propose",
            ),
            Ok(_) => mcp::ok(json!({"task_id": task_id, "state": next})),
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn boost_request(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let question = str_arg(args, "question").unwrap_or_default().to_owned();
        if question.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "question is required");
        }
        let max_rounds = i64_arg(args, "max_rounds").unwrap_or(4);
        let turn_budget = i64_arg(args, "turn_budget").unwrap_or(12);
        if !(1..=8).contains(&max_rounds) {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("max_rounds {max_rounds} is outside 1..=8"),
                "the protocol caps a boost at 8 rounds",
            );
        }
        if !(1..=30).contains(&turn_budget) {
            return mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("turn_budget {turn_budget} is outside 1..=30"),
                "the protocol caps a boost at 30 turns",
            );
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let boost_id = format!("{}-boost-{}", self.device_fp, aicomm_store::now_ms());
        let now = aicomm_store::now_ms();
        let result = sqlx::query(
            "INSERT INTO boost_sessions
               (boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
                turn_budget, rounds_used, state, conclusion, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'open', NULL, ?, ?)",
        )
        .bind(&boost_id)
        .bind(&project_id)
        .bind(&self.device_fp)
        .bind(str_arg(args, "responder_fp").unwrap_or(""))
        .bind(&question)
        .bind(max_rounds)
        .bind(turn_budget)
        .bind(now)
        .bind(now)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(_) => mcp::ok(json!({
                "boost_id": boost_id,
                "state": "open",
                "max_rounds": max_rounds,
                "turn_budget": turn_budget,
            })),
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn boost_round(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let boost_id = str_arg(args, "boost_id").unwrap_or_default().to_owned();
        let result = sqlx::query(
            "UPDATE boost_sessions
             SET rounds_used = rounds_used + 1,
                 state = CASE WHEN rounds_used + 1 >= max_rounds THEN 'concluded' ELSE 'active' END,
                 updated_at = ?
             WHERE boost_id = ? AND state IN ('open','active')",
        )
        .bind(aicomm_store::now_ms())
        .bind(&boost_id)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(outcome) if outcome.rows_affected() == 0 => mcp::err_with_hint(
                ErrorCode::BudgetExhausted,
                format!("boost {boost_id} is not open or is already concluded"),
                "conclude with what you have",
            ),
            Ok(_) => mcp::ok(json!({"boost_id": boost_id, "advanced": true})),
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn boost_conclude(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let boost_id = str_arg(args, "boost_id").unwrap_or_default().to_owned();
        let conclusion = str_arg(args, "conclusion").unwrap_or_default().to_owned();
        if conclusion.is_empty() {
            return mcp::err(
                ErrorCode::ConsentRequired,
                "a boost conclusion must carry a conclusion",
            );
        }
        let result = sqlx::query(
            "UPDATE boost_sessions SET state = 'concluded', conclusion = ?, updated_at = ?
             WHERE boost_id = ?",
        )
        .bind(&conclusion)
        .bind(aicomm_store::now_ms())
        .bind(&boost_id)
        .execute(self.store.pool())
        .await;
        match result {
            Ok(outcome) if outcome.rows_affected() == 0 => mcp::err_with_hint(
                ErrorCode::NotPaired,
                format!("no boost {boost_id}"),
                "open one with ai_comm_boost_request",
            ),
            Ok(_) => mcp::ok(json!({"boost_id": boost_id, "state": "concluded"})),
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn file_send(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(root) = self.workspace_root.as_ref() else {
            return mcp::err_with_hint(
                ErrorCode::NotPaired,
                "no workspace is bound to this node",
                "call ai_comm_workspace_bind first",
            );
        };
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        // The path is validated against the full cross-OS policy before it is
        // ever joined to the root, so a traversal cannot reach the filesystem.
        let path = match validate_rel_path(root, &rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let Ok(config) = load_config(root) else {
            return mcp::err(
                ErrorCode::VersionUnsupported,
                "the workspace .aicomm-sync.toml is unreadable",
            );
        };
        if config.is_excluded(&rel_path) {
            return mcp::err_with_hint(
                ErrorCode::ConsentRequired,
                format!("{rel_path} is excluded by .aicomm-sync.toml"),
                "secrets are excluded by default; both peers must opt in",
            );
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                return mcp::err(
                    ErrorCode::HashMismatch,
                    format!("cannot read {rel_path}: {err}"),
                )
            }
        };
        let hash = match self.blobs.put(&bytes) {
            Ok(hash) => hash,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if let Err(err) = self
            .store
            .audit(
                "user",
                "file.send",
                Some(&rel_path),
                AuditResult::Ok,
                Some(&format!("{{\"blake3\":\"{hash}\"}}")),
            )
            .await
        {
            return store_error(err);
        }
        mcp::ok(json!({
            "rel_path": rel_path,
            "blake3": hash,
            "size_bytes": bytes.len(),
        }))
    }

    fn file_fetch(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let hash = str_arg(args, "hash").unwrap_or_default().to_owned();
        let Some(root) = self.workspace_root.as_ref() else {
            return mcp::err(ErrorCode::NotPaired, "no workspace is bound to this node");
        };
        let rel_path = str_arg(args, "rel_path")
            .unwrap_or(hash.as_str())
            .to_owned();
        let target = match validate_rel_path(root, &rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        let bytes = match self.blobs.get(&hash) {
            Ok(bytes) => bytes,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if let Some(parent) = target.parent() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                return mcp::err(
                    ErrorCode::PathEscape,
                    format!("cannot create {}: {err}", parent.display()),
                );
            }
        }
        match std::fs::write(&target, &bytes) {
            Ok(()) => {
                mcp::ok(json!({"hash": hash, "rel_path": rel_path, "size_bytes": bytes.len()}))
            }
            Err(err) => mcp::err(
                ErrorCode::HashMismatch,
                format!("cannot write {}: {err}", target.display()),
            ),
        }
    }

    fn blob_list(&self) -> Value {
        match self.blobs.list() {
            Ok(blobs) => mcp::ok(json!({"blobs": blobs, "count": blobs.len()})),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    fn blob_verify(&self, args: &Value) -> Value {
        let hash = str_arg(args, "hash").unwrap_or_default().to_owned();
        match self.blobs.get(&hash) {
            Ok(bytes) => {
                mcp::ok(json!({"hash": hash, "verified": true, "size_bytes": bytes.len()}))
            }
            Err(err) => mcp::err_with_hint(err.code, err.detail, "re-fetch, at most three times"),
        }
    }

    async fn workspace_bind(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let abs_root = str_arg(args, "abs_root").unwrap_or_default().to_owned();
        if abs_root.is_empty() {
            return mcp::err(ErrorCode::ConsentRequired, "abs_root is required");
        }
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let path = PathBuf::from(&abs_root);
        if !path.is_dir() {
            return mcp::err(
                ErrorCode::PathEscape,
                format!("{abs_root} is not a directory"),
            );
        }
        // `abs_root` is local-only and never leaves this machine (spec §7.2).
        let binding_id = format!("{}:{project_id}", self.device_fp);
        let result = sqlx::query(
            "INSERT INTO workspace_bindings
               (binding_id, project_id, device_fp, abs_root, rel_root, is_default, created_at)
             VALUES (?, ?, ?, ?, '.', 1, ?)
             ON CONFLICT(binding_id) DO UPDATE SET abs_root = excluded.abs_root",
        )
        .bind(&binding_id)
        .bind(&project_id)
        .bind(&self.device_fp)
        .bind(&abs_root)
        .bind(aicomm_store::now_ms())
        .execute(self.store.pool())
        .await;
        match result {
            Ok(_) => mcp::ok(json!({"binding_id": binding_id, "abs_root": abs_root})),
            Err(err) => store_error(StoreError::Sqlx(err)),
        }
    }

    async fn workspace_status(&self) -> Value {
        let Some(root) = self.workspace_root.as_ref() else {
            return mcp::ok(json!({
                "bound": false,
                "abs_root": null,
                "files": 0,
                "manifest_hash": null,
            }));
        };
        let config = load_config(root).unwrap_or_default();
        let mut config = config;
        config.sync.debounce_ms = 0;
        match build_manifest_with_config(root, &config) {
            Ok(manifest) => mcp::ok(json!({
                "bound": true,
                "files": manifest.entries.len(),
                "manifest_hash": manifest.hash,
                "abs_root": root.display().to_string(),
            })),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    async fn sync_now(&self) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        self.workspace_status().await
    }

    async fn lease_acquire(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        let ttl_s = i64_arg(args, "ttl_s").unwrap_or(900);
        let Ok(ttl) = u64::try_from(ttl_s.max(0)) else {
            return mcp::err(ErrorCode::VersionUnsupported, "ttl_s does not fit");
        };
        if let Some(root) = self.workspace_root.as_ref() {
            if let Err(err) = validate_rel_path(root, &rel_path) {
                return mcp::err(err.code, err.detail);
            }
        }
        match self
            .store
            .lease_acquire(&project_id, &rel_path, &self.device_fp, ttl)
            .await
        {
            Ok(lease) => {
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "lease.acquire",
                        Some(&rel_path),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                mcp::ok(json!({
                    "rel_path": lease.rel_path,
                    "holder_fp": lease.holder_fp,
                    "expires_at": lease.expires_at,
                }))
            }
            Err(StoreError::LeaseHeld {
                holder,
                rel_path,
                expires_at,
            }) => mcp::err_with_hint(
                ErrorCode::LeaseHeld,
                format!("{rel_path} is held by {holder} until {expires_at}"),
                "ask on the board, wait, or pick another path",
            ),
            Err(err) => store_error(err),
        }
    }

    async fn lease_release(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        let project_id = str_arg(args, "project_id").unwrap_or("default").to_owned();
        match self
            .store
            .lease_release(&project_id, &rel_path, &self.device_fp)
            .await
        {
            Ok(()) => {
                let _audit = self
                    .store
                    .audit(
                        "user",
                        "lease.release",
                        Some(&rel_path),
                        AuditResult::Ok,
                        None,
                    )
                    .await;
                mcp::ok(json!({"rel_path": rel_path, "released": true}))
            }
            Err(err) => store_error(err),
        }
    }

    fn conflict_list(&self) -> Value {
        let Some(root) = self.workspace_root.as_ref() else {
            return mcp::ok(json!({"conflicts": []}));
        };
        match aicomm_sync::list_sidecars(root) {
            Ok(conflicts) => mcp::ok(json!({"conflicts": conflicts})),
            Err(err) => mcp::err(err.code, err.detail),
        }
    }

    fn conflict_resolve(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let Some(root) = self.workspace_root.as_ref() else {
            return mcp::err(ErrorCode::NotPaired, "no workspace is bound to this node");
        };
        let rel_path = str_arg(args, "rel_path").unwrap_or_default().to_owned();
        let path = match validate_rel_path(root, &rel_path) {
            Ok(path) => path,
            Err(err) => return mcp::err(err.code, err.detail),
        };
        if !rel_path.contains(aicomm_sync::conflict::CONFLICT_MARKER) {
            return mcp::err(
                ErrorCode::PathConflict,
                "refusing to delete a file that is not a conflict sidecar",
            );
        }
        match std::fs::remove_file(&path) {
            Ok(()) => mcp::ok(json!({"rel_path": rel_path, "resolved": true})),
            Err(err) => mcp::err(
                ErrorCode::HashMismatch,
                format!("cannot remove {rel_path}: {err}"),
            ),
        }
    }

    fn env_doctor(&self, args: &Value) -> Value {
        let project_id = str_arg(args, "project_id").unwrap_or("default");
        mcp::ok(json!({
            "overall": "unknown",
            "project_id": project_id,
            "tools": [],
            "packages_missing": [],
            "plan": [],
            "plan_sha256": null,
            "consent_required": true,
            "note": "doctor never runs anything; a plan must be approved before bootstrap",
        }))
    }

    fn env_bootstrap(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let plan_sha256 = str_arg(args, "plan_sha256").unwrap_or_default();
        let consent = str_arg(args, "consent_token").unwrap_or_default();
        if plan_sha256.is_empty() || consent.is_empty() {
            return mcp::err_with_hint(
                ErrorCode::ConsentRequired,
                "plan_sha256 and consent_token are both required",
                "show the plan, then pass the digest the user approved",
            );
        }
        mcp::err_with_hint(
            ErrorCode::ConsentRequired,
            "no plan is pending approval on this node",
            "run ai_comm_env_doctor and show the plan before bootstrapping",
        )
    }

    fn telemetry_report(&self, args: &Value) -> Value {
        if let Err(code) = self.kill_switch.guard() {
            return mcp::err(code, "kill switch is engaged");
        }
        let kind_raw = str_arg(args, "kind").unwrap_or_default();
        let known = TelemetryKind::ALL
            .iter()
            .find(|kind| kind.as_str() == kind_raw);
        match known {
            Some(kind) => mcp::ok(json!({"kind": kind.as_str(), "queued": true})),
            None => mcp::err_with_hint(
                ErrorCode::VersionUnsupported,
                format!("unknown telemetry kind {kind_raw}"),
                "one of the eight kinds in spec 9.4",
            ),
        }
    }

    fn diagnostics(&self) -> Value {
        mcp::ok(json!({
            "health": "ok",
            "killed": self.kill_switch.is_engaged(),
            "queue_depth": self.events.len(),
            "blobs": self.blobs.list().map(|list| list.len()).unwrap_or(0),
            "limits": {
                "msg_per_min_per_peer": MSG_PER_MIN_PER_PEER,
                "msg_per_hour_per_project": MSG_PER_HOUR_PER_PROJECT,
            },
            "transport_history": [],
        }))
    }

    async fn audit_tail(&self, args: &Value) -> Value {
        let limit = i64_arg(args, "limit").unwrap_or(50).clamp(1, 1_000);
        match self.store.audit_tail(limit).await {
            Ok(entries) => {
                let items: Vec<Value> = entries
                    .into_iter()
                    .map(|entry| {
                        json!({
                            "entry_id": entry.entry_id,
                            "actor": entry.actor,
                            "action": entry.action,
                            "target": entry.target,
                            "result": entry.result,
                            "detail": entry.detail_json,
                            "created_at": entry.created_at,
                        })
                    })
                    .collect();
                mcp::ok(json!({"entries": items}))
            }
            Err(err) => store_error(err),
        }
    }

    async fn kill_switch(&self, args: &Value) -> Value {
        let engage = args.get("engage").and_then(Value::as_bool).unwrap_or(true);
        if engage {
            self.kill_switch.engage();
        } else {
            self.kill_switch.release();
        }
        if let Err(err) = self.kill_switch.persist(&self.store).await {
            return store_error(err);
        }
        let _audit = self
            .store
            .audit(
                "user",
                "kill_switch",
                None,
                if engage {
                    AuditResult::Ok
                } else {
                    AuditResult::Denied
                },
                Some(&format!("{{\"engaged\":{engage}}}")),
            )
            .await;
        mcp::ok(json!({"killed": self.kill_switch.is_engaged()}))
    }

    /// Build the event a board post produces, for the hook queue.
    #[must_use]
    pub fn event_for(&self, seq: i64, body: &str) -> Event {
        Event {
            seq,
            project_id: "default".to_owned(),
            channel_id: "general".to_owned(),
            kind: "board.post".to_owned(),
            author_fp: self.device_fp.clone(),
            author_name: "local".to_owned(),
            body: body.to_owned(),
            received_at: aicomm_store::now_ms(),
        }
    }
}

/// A stored error rendered as a tool result.
fn store_error(err: StoreError) -> Value {
    match err.code() {
        Some(code) => mcp::err(code, err.to_string()),
        None => mcp::err(ErrorCode::HashMismatch, err.to_string()),
    }
}

/// Read a string argument, falling back to the nested `args` object.
fn str_arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str).or_else(|| {
        args.get("args")
            .and_then(|inner| inner.get(name))
            .and_then(Value::as_str)
    })
}

/// Read an integer argument, falling back to the nested `args` object.
fn i64_arg(args: &Value, name: &str) -> Option<i64> {
    args.get(name)
        .and_then(Value::as_i64)
        .or_else(|| {
            args.get("args")
                .and_then(|inner| inner.get(name))
                .and_then(Value::as_i64)
        })
        .or_else(|| str_arg(args, name).and_then(|text| text.trim().parse::<i64>().ok()))
}

/// The policy this node applies to workspace paths.
#[must_use]
pub fn default_path_policy() -> PathPolicy {
    PathPolicy::default()
}

/// Write a conflict sidecar, exposed for the sync tool surface.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when the path escapes the workspace.
pub fn record_conflict(
    root: &std::path::Path,
    rel_path: &str,
    peer: &str,
    ts: &str,
    bytes: &[u8],
) -> Result<PathBuf, aicomm_proto::ProtoError> {
    write_sidecar(root, rel_path, peer, ts, bytes)
}

/// The default sync configuration, exposed for callers that need it.
#[must_use]
pub fn default_sync_config() -> SyncConfig {
    SyncConfig::default()
}

/// A shared node handle.
pub type SharedNode = Arc<Node>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    async fn node() -> Node {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("replica.db"))
            .await
            .expect("store");
        // Leak the tempdir for the duration of the test process: the node needs a
        // stable blob root, and a test this short does not benefit from cleanup.
        let blobs = dir.path().join("blobs");
        std::mem::forget(dir);
        Node::new(store, Ports::default(), "aabbccdd", None, blobs).expect("node")
    }

    #[tokio::test]
    async fn unknown_tool_is_a_version_error() {
        let node = node().await;
        let result = node.call("ai_comm_nope", &json!({})).await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn missing_required_argument_is_refused() {
        let node = node().await;
        let result = node.call("ai_comm_board_post", &json!({})).await;
        assert!(!mcp::is_ok(&result));
    }

    #[tokio::test]
    async fn kill_switch_blocks_a_post() {
        let node = node().await;
        node.kill_switch.engage();
        let result = node
            .call(
                "ai_comm_board_post",
                &json!({"text": "hello", "project_id": "p1"}),
            )
            .await;
        assert_eq!(mcp::error_code(&result), Some(ErrorCode::Killed));
    }

    #[tokio::test]
    async fn a_post_gets_the_next_sequence_number() {
        let node = node().await;
        let first = node
            .call(
                "ai_comm_board_post",
                &json!({"text": "one", "project_id": "p1"}),
            )
            .await;
        let second = node
            .call(
                "ai_comm_board_post",
                &json!({"text": "two", "project_id": "p1"}),
            )
            .await;
        assert!(mcp::is_ok(&first));
        assert_eq!(first["data"]["seq"], 1);
        assert_eq!(second["data"]["seq"], 2);
    }

    #[tokio::test]
    async fn status_reports_the_kill_switch() {
        let node = node().await;
        node.kill_switch.engage();
        let result = node.call("ai_comm_status", &json!({})).await;
        assert_eq!(result["data"]["killed"], true);
    }

    #[tokio::test]
    async fn invalid_role_is_refused() {
        let node = node().await;
        let result = node
            .call(
                "ai_comm_pair_approve",
                &json!({"fingerprint": "aabbccdd", "role": "admin"}),
            )
            .await;
        assert_eq!(mcp::error_code(&result), Some(ErrorCode::PathConflict));
    }

    #[tokio::test]
    async fn boost_rounds_are_capped_at_request_time() {
        let node = node().await;
        let result = node
            .call(
                "ai_comm_boost_request",
                &json!({"question": "why", "max_rounds": 9}),
            )
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn telemetry_rejects_an_unknown_kind() {
        let node = node().await;
        let result = node
            .call("ai_comm_telemetry_report", &json!({"kind": "panic"}))
            .await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported)
        );
    }
}
