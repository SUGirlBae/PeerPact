//! Per-node AI model, provider, and agent adapter profile persistence and validation.
//!
//! Profiles are stored in the closed 13-table SQLite schema's `local_device` KV
//! table (`local_node_profile` for self, `peer_profile.<fp_lower>` for peers)
//! and synchronized over `PeerFrame::NodeProfile` (`FrameKind::Telemetry`).

use std::collections::HashMap;

use peerpact_proto::{ErrorCode, ProtoError};
use peerpact_store::{AuditResult, Store, StoreError};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::manual_auth::scan_secrets;
use crate::peer::frame::PeerFrame;
use crate::tools::Node;

/// Maximum length (in Unicode scalar values) permitted for any profile string field.
pub const MAX_PROFILE_FIELD_LEN: usize = 128;

/// KV key storing the local node's AI model/provider/adapter profile.
pub const LOCAL_NODE_PROFILE_KEY: &str = "local_node_profile";

/// KV prefix storing a peer's synchronized AI model/provider/adapter profile.
pub const PEER_PROFILE_PREFIX: &str = "peer_profile.";

/// Self-reported AI model, provider, and adapter metadata for a node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProfile {
    /// Canonical lowercase 8-hex fingerprint of the node owning this profile.
    pub fingerprint: String,
    /// Active AI model identifier (e.g. `"claude-sonnet-4"`).
    #[serde(default)]
    pub ai_model: String,
    /// Optional AI provider label (e.g. `"anthropic"`, `"openai"`).
    #[serde(default)]
    pub ai_provider: Option<String>,
    /// Optional host agent adapter label (e.g. `"antigravity"`, `"qoder"`, `"codex"`).
    #[serde(default)]
    pub adapter: Option<String>,
    /// Monotonic update timestamp (milliseconds since Unix epoch).
    #[serde(default)]
    pub updated_at_ms: i64,
    /// Protocol capabilities advertised by this node.
    #[serde(default)]
    pub proto_caps: Vec<String>,
    /// Optional dynamic `@role(Agent)` callsign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_callsign: Option<String>,
    /// Signed introductions carried in the NodeProfile extension.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mesh_vouchers: Vec<crate::mesh::MeshPeerVoucher>,
    /// Optional handoff/continuation capsule for capable peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_capsule: Option<crate::mesh::MeshSessionCapsule>,
}

fn default_proto_caps() -> Vec<String> {
    vec![crate::mesh::PROTO_CAP_V02.to_owned()]
}

/// Request payload for `POST /v1/node/profile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProfileUpdateParams {
    /// Active AI model identifier (required, non-empty, `<= 128` chars).
    pub ai_model: String,
    /// Optional AI provider label (`<= 128` chars).
    #[serde(default)]
    pub ai_provider: Option<String>,
    /// Optional host agent adapter label (`<= 128` chars).
    #[serde(default)]
    pub adapter: Option<String>,
}

/// Canonical `local_device` key for a peer's profile.
#[must_use]
pub fn peer_profile_key(fp: &str) -> String {
    format!("{PEER_PROFILE_PREFIX}{}", fp.trim().to_ascii_lowercase())
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn validate_single_field(name: &str, value: &str) -> Result<String, ProtoError> {
    let trimmed = value.trim();
    if trimmed.chars().count() > MAX_PROFILE_FIELD_LEN {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("{name} exceeds maximum length of {MAX_PROFILE_FIELD_LEN} characters"),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("{name} contains control characters"),
        ));
    }
    if let Err(err) = scan_secrets(trimmed) {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("{name} rejected by secret scanner: {err}"),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validate and normalize `ai_model`, `ai_provider`, and `adapter`.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] when `ai_model` is empty, any field
/// exceeds 128 characters, contains control characters, or trips [`scan_secrets`].
pub fn validate_profile_fields(
    ai_model: &str,
    ai_provider: Option<&str>,
    adapter: Option<&str>,
) -> Result<(String, Option<String>, Option<String>), ProtoError> {
    let model = validate_single_field("ai_model", ai_model)?;
    if model.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            "ai_model must not be empty",
        ));
    }
    let provider = match clean_opt(ai_provider) {
        Some(val) => Some(validate_single_field("ai_provider", &val)?),
        None => None,
    };
    let adapter_clean = match clean_opt(adapter) {
        Some(val) => Some(validate_single_field("adapter", &val)?),
        None => None,
    };
    Ok((model, provider, adapter_clean))
}

/// Build an optional default [`NodeProfile`] from environment variables
/// (`PEERPACT_AI_MODEL`, `PEERPACT_AI_PROVIDER`, `PEERPACT_AGENT_ADAPTER`).
#[must_use]
pub fn env_default_profile(local_fp: &str) -> Option<NodeProfile> {
    let raw_model = std::env::var("PEERPACT_AI_MODEL").ok();
    let raw_provider = std::env::var("PEERPACT_AI_PROVIDER").ok();
    let raw_adapter = std::env::var("PEERPACT_AGENT_ADAPTER").ok();

    let model_opt = clean_opt(raw_model.as_deref());
    let provider_opt = clean_opt(raw_provider.as_deref());
    let adapter_opt = clean_opt(raw_adapter.as_deref());

    if model_opt.is_none() && provider_opt.is_none() && adapter_opt.is_none() {
        return None;
    }

    let model = model_opt
        .and_then(|m| validate_single_field("ai_model", &m).ok())
        .unwrap_or_default();
    let provider = provider_opt.and_then(|v| validate_single_field("ai_provider", &v).ok());
    let adapter = adapter_opt.and_then(|v| validate_single_field("adapter", &v).ok());

    if model.is_empty() && provider.is_none() && adapter.is_none() {
        return None;
    }

    Some(NodeProfile {
        fingerprint: local_fp.to_owned(),
        ai_model: model,
        ai_provider: provider,
        adapter,
        updated_at_ms: 1,
        proto_caps: default_proto_caps(),
        role_callsign: None,
        mesh_vouchers: Vec::new(),
        session_capsule: None,
    })
}

/// Load the local node's persisted [`NodeProfile`], falling back to env defaults.
///
/// # Errors
///
/// Returns [`StoreError`] when reading `local_device` fails.
pub async fn load_local_node_profile(
    store: &Store,
    local_fp: &str,
) -> Result<NodeProfile, StoreError> {
    if let Some(raw) = store.get_local(LOCAL_NODE_PROFILE_KEY).await? {
        if let Ok(mut parsed) = serde_json::from_str::<NodeProfile>(&raw) {
            parsed.fingerprint = local_fp.to_owned();
            if parsed.proto_caps.is_empty() {
                parsed.proto_caps = default_proto_caps();
            }
            return Ok(parsed);
        }
    }
    Ok(
        env_default_profile(local_fp).unwrap_or_else(|| NodeProfile {
            fingerprint: local_fp.to_owned(),
            ai_model: String::new(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: 0,
            proto_caps: default_proto_caps(),
            role_callsign: None,
            mesh_vouchers: Vec::new(),
            session_capsule: None,
        }),
    )
}

/// Load all persisted peer [`NodeProfile`] entries keyed by lowercase fingerprint.
///
/// # Errors
///
/// Returns [`StoreError`] when querying `local_device` fails.
pub async fn load_all_peer_profiles(
    store: &Store,
) -> Result<HashMap<String, NodeProfile>, StoreError> {
    let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'peer_profile.%'")
        .fetch_all(store.pool())
        .await?;
    let mut out = HashMap::new();
    for row in rows {
        let Ok(k) = row.try_get::<String, _>("k") else {
            continue;
        };
        let Ok(v) = row.try_get::<String, _>("v") else {
            continue;
        };
        let Some(fp_raw) = k.strip_prefix(PEER_PROFILE_PREFIX) else {
            continue;
        };
        let fp_low = fp_raw.trim().to_ascii_lowercase();
        if fp_low.is_empty() {
            continue;
        }
        if let Ok(mut parsed) = serde_json::from_str::<NodeProfile>(&v) {
            parsed.fingerprint = fp_low.clone();
            out.insert(fp_low, parsed);
        }
    }
    Ok(out)
}

fn store_to_proto(err: StoreError) -> ProtoError {
    if err.is_busy() {
        return ProtoError::new(ErrorCode::RateLimited, err.to_string());
    }
    match err.code() {
        Some(code) => ProtoError::new(code, err.to_string()),
        None => ProtoError::new(ErrorCode::HashMismatch, err.to_string()),
    }
}

impl Node {
    /// Load this node's active [`NodeProfile`] (persisted or environment-default).
    pub async fn get_node_profile(&self) -> NodeProfile {
        load_local_node_profile(&self.store, &self.device_fp)
            .await
            .unwrap_or_else(|_| {
                env_default_profile(&self.device_fp).unwrap_or_else(|| NodeProfile {
                    fingerprint: self.device_fp.clone(),
                    ai_model: String::new(),
                    ai_provider: None,
                    adapter: None,
                    updated_at_ms: 0,
                    proto_caps: default_proto_caps(),
                    role_callsign: None,
                    mesh_vouchers: Vec::new(),
                    session_capsule: None,
                })
            })
    }

    /// Validate, persist, and broadcast the local node's [`NodeProfile`] across all
    /// established peer sessions and projects.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ConsentRequired`] on invalid or secret-leaking fields,
    /// or [`ErrorCode::RateLimited`] / [`ErrorCode::HashMismatch`] on storage failures.
    pub async fn update_node_profile(
        &self,
        params: NodeProfileUpdateParams,
    ) -> Result<NodeProfile, ProtoError> {
        let (ai_model, ai_provider, adapter) = validate_profile_fields(
            &params.ai_model,
            params.ai_provider.as_deref(),
            params.adapter.as_deref(),
        )?;

        let mut conn = self
            .store
            .pool()
            .acquire()
            .await
            .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;

        let tx_res: Result<NodeProfile, ProtoError> = async {
            let existing_raw: Option<String> =
                sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                    .bind(LOCAL_NODE_PROFILE_KEY)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
            let previous = existing_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str::<NodeProfile>(raw).ok());
            let prev_ts = previous.as_ref().map_or(0, |profile| profile.updated_at_ms);
            let updated_at_ms = peerpact_store::now_ms()
                .max(prev_ts.saturating_add(1))
                .max(1);
            let profile = NodeProfile {
                fingerprint: self.device_fp.clone(),
                ai_model,
                ai_provider,
                adapter,
                updated_at_ms,
                proto_caps: previous
                    .as_ref()
                    .map(|profile| profile.proto_caps.clone())
                    .filter(|caps| !caps.is_empty())
                    .unwrap_or_else(default_proto_caps),
                role_callsign: previous
                    .as_ref()
                    .and_then(|profile| profile.role_callsign.clone()),
                mesh_vouchers: previous
                    .as_ref()
                    .map_or_else(Vec::new, |profile| profile.mesh_vouchers.clone()),
                session_capsule: previous.and_then(|profile| profile.session_capsule),
            };
            let encoded = serde_json::to_string(&profile)
                .map_err(|e| ProtoError::new(ErrorCode::HashMismatch, e.to_string()))?;
            sqlx::query(
                "INSERT INTO local_device (k, v) VALUES (?, ?)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            )
            .bind(LOCAL_NODE_PROFILE_KEY)
            .bind(&encoded)
            .execute(&mut *conn)
            .await
            .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
            Ok(profile)
        }
        .await;

        let profile = match tx_res {
            Ok(profile) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
                profile
            }
            Err(err) => {
                let _rb = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(err);
            }
        };

        let detail = serde_json::to_string(&profile).unwrap_or_default();
        let _audit = self
            .store
            .audit(
                "user",
                "node.profile_update",
                Some(&self.device_fp),
                AuditResult::Ok,
                Some(&detail),
            )
            .await;

        if !self.kill_switch.is_engaged() {
            let targets = self.established_sessions_summary();
            let mut any_queued = false;
            for (peer_fp, project_id) in targets {
                let frame = PeerFrame::NodeProfile {
                    project_id: project_id.clone(),
                    fingerprint: self.device_fp.clone(),
                    ai_model: profile.ai_model.clone(),
                    ai_provider: profile.ai_provider.clone(),
                    adapter: profile.adapter.clone(),
                    updated_at_ms: profile.updated_at_ms,
                    proto_caps: profile.proto_caps.clone(),
                    role_callsign: profile.role_callsign.clone(),
                    mesh_vouchers: profile.mesh_vouchers.clone(),
                    session_capsule: profile.session_capsule.clone(),
                };
                if let Ok(true) = self.enqueue_frame_to(&project_id, &peer_fp, &frame).await {
                    any_queued = true;
                }
            }
            if any_queued {
                let _flushed = self.flush_outbox().await;
            }
        }

        Ok(profile)
    }

    /// Validate and persist the local node's `@role(Agent)` callsign inside
    /// `LOCAL_NODE_PROFILE_KEY`, broadcasting `PeerFrame::NodeProfile` when
    /// `ai_model` is already configured (since wire `NodeProfile` validation
    /// requires a non-empty `ai_model`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ConsentRequired`] on malformed or secret-leaking
    /// callsigns, or [`ErrorCode::RateLimited`] / [`ErrorCode::HashMismatch`] on
    /// storage failures.
    pub async fn update_role_callsign(
        &self,
        raw_callsign: &str,
    ) -> Result<NodeProfile, ProtoError> {
        let parsed = crate::mesh::RoleCallsign::parse(raw_callsign)
            .map_err(|code| ProtoError::new(code, "role_callsign must match @role(Agent)"))?;
        let callsign_str = validate_single_field("role_callsign", &parsed.to_string())?;

        let mut conn = self
            .store
            .pool()
            .acquire()
            .await
            .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *conn)
            .await
            .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;

        let tx_res: Result<NodeProfile, ProtoError> = async {
            let existing_raw: Option<String> =
                sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                    .bind(LOCAL_NODE_PROFILE_KEY)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
            let previous = existing_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str::<NodeProfile>(raw).ok())
                .or_else(|| env_default_profile(&self.device_fp));
            let prev_ts = previous.as_ref().map_or(0, |profile| profile.updated_at_ms);
            let updated_at_ms = peerpact_store::now_ms()
                .max(prev_ts.saturating_add(1))
                .max(1);
            let mut profile = previous.unwrap_or_else(|| NodeProfile {
                fingerprint: self.device_fp.clone(),
                ai_model: String::new(),
                ai_provider: None,
                adapter: None,
                updated_at_ms,
                proto_caps: default_proto_caps(),
                role_callsign: None,
                mesh_vouchers: Vec::new(),
                session_capsule: None,
            });
            profile.fingerprint.clone_from(&self.device_fp);
            profile.updated_at_ms = updated_at_ms;
            if profile.proto_caps.is_empty() {
                profile.proto_caps = default_proto_caps();
            }
            profile.role_callsign = Some(callsign_str);

            let encoded = serde_json::to_string(&profile)
                .map_err(|e| ProtoError::new(ErrorCode::HashMismatch, e.to_string()))?;
            sqlx::query(
                "INSERT INTO local_device (k, v) VALUES (?, ?)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            )
            .bind(LOCAL_NODE_PROFILE_KEY)
            .bind(&encoded)
            .execute(&mut *conn)
            .await
            .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
            Ok(profile)
        }
        .await;

        let profile = match tx_res {
            Ok(profile) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
                profile
            }
            Err(err) => {
                let _rb = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(err);
            }
        };

        let detail = serde_json::to_string(&profile).unwrap_or_default();
        let _audit = self
            .store
            .audit(
                "user",
                "node.role_callsign_update",
                Some(&self.device_fp),
                AuditResult::Ok,
                Some(&detail),
            )
            .await;

        // Wire `PeerFrame::NodeProfile` validation (`peer::sync::apply_node_profile`)
        // requires non-empty `ai_model`; local persistence always succeeds even
        // when `ai_model` is not yet configured.
        if !self.kill_switch.is_engaged() && !profile.ai_model.trim().is_empty() {
            let targets = self.established_sessions_summary();
            let mut any_queued = false;
            for (peer_fp, project_id) in targets {
                let frame = PeerFrame::NodeProfile {
                    project_id: project_id.clone(),
                    fingerprint: self.device_fp.clone(),
                    ai_model: profile.ai_model.clone(),
                    ai_provider: profile.ai_provider.clone(),
                    adapter: profile.adapter.clone(),
                    updated_at_ms: profile.updated_at_ms,
                    proto_caps: profile.proto_caps.clone(),
                    role_callsign: profile.role_callsign.clone(),
                    mesh_vouchers: profile.mesh_vouchers.clone(),
                    session_capsule: profile.session_capsule.clone(),
                };
                if let Ok(true) = self.enqueue_frame_to(&project_id, &peer_fp, &frame).await {
                    any_queued = true;
                }
            }
            if any_queued {
                let _flushed = self.flush_outbox().await;
            }
        }

        Ok(profile)
    }

    pub(crate) async fn enqueue_local_node_profile_to_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let profile = self.get_node_profile().await;
        if profile.ai_model.trim().is_empty() {
            return Ok(false);
        }
        let frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: self.device_fp.clone(),
            ai_model: profile.ai_model,
            ai_provider: profile.ai_provider,
            adapter: profile.adapter,
            updated_at_ms: profile.updated_at_ms.max(1),
            proto_caps: profile.proto_caps,
            role_callsign: profile.role_callsign,
            mesh_vouchers: profile.mesh_vouchers,
            session_capsule: profile.session_capsule,
        };
        self.enqueue_frame_to_locked(enqueue_guard, project_id, peer_fp, &frame)
            .await
            .map(|msg_id| msg_id.is_some())
    }

    /// Seal and enqueue the local node's [`NodeProfile`] for `(project_id, peer_fp)`
    /// when `ai_model` is configured, without flushing the outbox.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged, or the
    /// underlying session/store [`ErrorCode`].
    pub async fn enqueue_local_node_profile_to(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let profile = self.get_node_profile().await;
        if profile.ai_model.trim().is_empty() {
            return Ok(false);
        }
        let frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: self.device_fp.clone(),
            ai_model: profile.ai_model,
            ai_provider: profile.ai_provider,
            adapter: profile.adapter,
            updated_at_ms: profile.updated_at_ms.max(1),
            proto_caps: profile.proto_caps,
            role_callsign: profile.role_callsign,
            mesh_vouchers: profile.mesh_vouchers,
            session_capsule: profile.session_capsule,
        };
        self.enqueue_frame_to(project_id, peer_fp, &frame).await
    }
}
