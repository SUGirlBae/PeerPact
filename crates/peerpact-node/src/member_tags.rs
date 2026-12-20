//! Member tag validation, KV persistence, merging, and sync helpers (M1 F1/F2).
//!
//! Member tags are stored inside the `local_device` KV store so the closed
//! 13-table SQLite schema (`SCHEMA_VERSION = "1"`) remains unchanged:
//!
//! * Self-authoritative tags: `local_member_tags.<project_id>` ->
//!   [`LocalMemberTagsRecord`] (with read tolerance for legacy bare `Vec<String>`).
//! * Paired peer tags: `member_tags.<project_id>.<fp_lower>` ->
//!   [`PeerMemberTagsRecord`], keeping peer-authoritative `self_tags` separate
//!   from coordinator-local `local_tags`.

use std::collections::{BTreeSet, HashMap};

use peerpact_proto::{ErrorCode, ProtoError};
use peerpact_store::{AuditResult, Store, StoreError};
use sqlx::Row;

use crate::peer::frame::PeerFrame;
use crate::tools::Node;

/// Maximum number of tags permitted per `(project_id, fingerprint)` tag bucket.
pub const MAX_MEMBER_TAGS: usize = 16;

/// Self-declared member tags persisted under `local_member_tags.<project_id>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalMemberTagsRecord {
    /// Sorted, deduplicated lowercase tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Monotonic update timestamp (milliseconds since Unix epoch).
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// Per-peer member tags persisted under `member_tags.<project_id>.<fp_lower>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerMemberTagsRecord {
    /// Authoritative self-declared tags received via `PeerFrame::MemberTags`.
    #[serde(default)]
    pub self_tags: Vec<String>,
    /// Coordinator-local annotations for this peer (never overwritten by remote frames).
    #[serde(default)]
    pub local_tags: Vec<String>,
    /// Sender timestamp of the last accepted `PeerFrame::MemberTags` (`None` if never synced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_updated_at_ms: Option<i64>,
    /// Local timestamp of the last coordinator annotation edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_updated_at_ms: Option<i64>,
}

/// Input parameters for updating self or peer member tags.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct MemberTagsUpdateParams {
    /// Target project identifier (defaults to `Node::active_project()` when omitted).
    #[serde(default)]
    pub project_id: Option<String>,
    /// Target fingerprint (omit or pass local fingerprint to edit self tags).
    /// Accepted under the MCP alias `target_fp` as well as `fingerprint`.
    #[serde(default, alias = "target_fp")]
    pub fingerprint: Option<String>,
    /// Replace the target tag bucket with these tags.
    /// Accepted under the MCP alias `set_tags` as well as `tags`.
    #[serde(default, alias = "set_tags")]
    pub tags: Option<Vec<String>>,
    /// Add these tags to the target tag bucket.
    #[serde(default)]
    pub add: Option<Vec<String>>,
    /// Remove these tags from the target tag bucket.
    #[serde(default)]
    pub remove: Option<Vec<String>>,
    /// When `true` (default) and targeting self, broadcast `PeerFrame::MemberTags`.
    #[serde(default)]
    pub sync: Option<bool>,
}

/// Result returned after updating or syncing member tags.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberTagsOutcome {
    /// Project identifier the tag update was applied to.
    pub project_id: String,
    /// Canonical fingerprint whose tags were updated.
    pub fingerprint: String,
    /// Whether the target was the local self node.
    pub is_self: bool,
    /// Effective merged, sorted, deduplicated tags (`self_tags ∪ local_tags`).
    pub tags: Vec<String>,
    /// Authoritative self-declared tags.
    pub self_tags: Vec<String>,
    /// Coordinator-local tags.
    pub local_tags: Vec<String>,
    /// Monotonic timestamp written for this update.
    pub updated_at_ms: i64,
    /// Number of established peers queued/synced when broadcasting self tags.
    pub synced_peers: usize,
}

/// Canonical `local_device` key for self-node tags in `project_id`.
#[must_use]
pub fn local_member_tags_key(project_id: &str) -> String {
    format!("local_member_tags.{}", project_id.trim())
}

/// Canonical `local_device` key for a paired peer's tags in `project_id`.
#[must_use]
pub fn peer_member_tags_key(project_id: &str, fp: &str) -> String {
    format!(
        "member_tags.{}.{}",
        project_id.trim(),
        fp.trim().to_ascii_lowercase()
    )
}

/// Parse a `local_member_tags.<project_id>` key into `project_id`.
#[must_use]
pub fn parse_local_member_tags_key(key: &str) -> Option<String> {
    let pid = key.strip_prefix("local_member_tags.")?.trim();
    if pid.is_empty() {
        None
    } else {
        Some(pid.to_owned())
    }
}

/// Parse a `member_tags.<project_id>.<fp_lower>` key into `(project_id, fp_lower)`.
#[must_use]
pub fn parse_peer_member_tags_key(key: &str) -> Option<(String, String)> {
    let rest = key.strip_prefix("member_tags.")?;
    let (project_id, fp) = rest.rsplit_once('.')?;
    let project_trimmed = project_id.trim();
    let fp_trimmed = fp.trim();
    if project_trimmed.is_empty() || fp_trimmed.is_empty() {
        None
    } else {
        Some((project_trimmed.to_owned(), fp_trimmed.to_ascii_lowercase()))
    }
}

/// Trim, lowercase ASCII, and validate one member tag against `^[a-z0-9][a-z0-9_:-]{0,31}$`.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] when `raw` is empty, exceeds 32 bytes,
/// starts with a non-alphanumeric character, or contains invalid characters.
pub fn normalize_member_tag(raw: &str) -> Result<String, ProtoError> {
    let norm = raw.trim().to_ascii_lowercase();
    let bytes = norm.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("invalid member tag '{raw}'; must match ^[a-z0-9][a-z0-9_:-]{{0,31}}$"),
        ));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("invalid member tag '{raw}'; must start with [a-z0-9]"),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'-'))
    {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("invalid member tag '{raw}'; allowed characters are [a-z0-9_:-]"),
        ));
    }
    Ok(norm)
}

/// Normalize, deduplicate, sort, and enforce `<= MAX_MEMBER_TAGS` (16).
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] when any element is invalid or the
/// deduplicated set exceeds [`MAX_MEMBER_TAGS`].
pub fn normalize_member_tags(raw: &[String]) -> Result<Vec<String>, ProtoError> {
    let mut set = BTreeSet::new();
    for item in raw {
        set.insert(normalize_member_tag(item)?);
    }
    if set.len() > MAX_MEMBER_TAGS {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!(
                "too many member tags ({}, maximum {MAX_MEMBER_TAGS})",
                set.len()
            ),
        ));
    }
    Ok(set.into_iter().collect())
}

/// Merge authoritative `self_tags` and coordinator `local_tags` into a sorted,
/// deduplicated tag list.
#[must_use]
pub fn merge_member_tags(self_tags: &[String], local_tags: &[String]) -> Vec<String> {
    let mut merged = BTreeSet::new();
    for tag in self_tags.iter().chain(local_tags.iter()) {
        if let Ok(norm) = normalize_member_tag(tag) {
            merged.insert(norm);
        }
    }
    merged.into_iter().collect()
}

/// Deserialize [`LocalMemberTagsRecord`], tolerating legacy bare `Vec<String>`.
#[must_use]
pub fn parse_local_member_tags_json(raw: &str) -> LocalMemberTagsRecord {
    if let Ok(mut rec) = serde_json::from_str::<LocalMemberTagsRecord>(raw) {
        let mut set = BTreeSet::new();
        for tag in &rec.tags {
            if let Ok(norm) = normalize_member_tag(tag) {
                set.insert(norm);
            }
        }
        rec.tags = set.into_iter().collect();
        return rec;
    }
    if let Ok(arr) = serde_json::from_str::<Vec<String>>(raw) {
        let mut set = BTreeSet::new();
        for tag in &arr {
            if let Ok(norm) = normalize_member_tag(tag) {
                set.insert(norm);
            }
        }
        return LocalMemberTagsRecord {
            tags: set.into_iter().collect(),
            updated_at_ms: 0,
        };
    }
    LocalMemberTagsRecord::default()
}

/// Deserialize [`PeerMemberTagsRecord`] safely, defaulting on corrupt values.
#[must_use]
pub fn parse_peer_member_tags_json(raw: &str) -> PeerMemberTagsRecord {
    if let Ok(mut rec) = serde_json::from_str::<PeerMemberTagsRecord>(raw) {
        let normalize_bucket = |items: &[String]| -> Vec<String> {
            let mut set = BTreeSet::new();
            for item in items {
                if let Ok(norm) = normalize_member_tag(item) {
                    set.insert(norm);
                }
            }
            set.into_iter().collect()
        };
        rec.self_tags = normalize_bucket(&rec.self_tags);
        rec.local_tags = normalize_bucket(&rec.local_tags);
        return rec;
    }
    PeerMemberTagsRecord::default()
}

/// Load self-declared tags for `project_id` from `local_device`.
///
/// # Errors
///
/// Returns [`StoreError`] when querying `local_device` fails.
pub async fn load_local_member_tags(
    store: &Store,
    project_id: &str,
) -> Result<LocalMemberTagsRecord, StoreError> {
    let key = local_member_tags_key(project_id);
    let raw = store.get_local(&key).await?;
    Ok(raw
        .as_deref()
        .map(parse_local_member_tags_json)
        .unwrap_or_default())
}

/// Load a paired peer's tags for `(project_id, fp)` from `local_device`.
///
/// # Errors
///
/// Returns [`StoreError`] when querying `local_device` fails.
pub async fn load_peer_member_tags(
    store: &Store,
    project_id: &str,
    fp: &str,
) -> Result<PeerMemberTagsRecord, StoreError> {
    let key = peer_member_tags_key(project_id, fp);
    let raw = store.get_local(&key).await?;
    Ok(raw
        .as_deref()
        .map(parse_peer_member_tags_json)
        .unwrap_or_default())
}

/// Load all peer tag records for `project_id`, keyed by lowercase fingerprint.
///
/// # Errors
///
/// Returns [`StoreError`] when querying `local_device` fails.
pub async fn load_project_peer_tags(
    store: &Store,
    project_id: &str,
) -> Result<HashMap<String, PeerMemberTagsRecord>, StoreError> {
    let target_pid = project_id.trim();
    let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'member_tags.%'")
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
        if let Some((pid, fp_lower)) = parse_peer_member_tags_key(&k) {
            if pid == target_pid {
                out.insert(fp_lower, parse_peer_member_tags_json(&v));
            }
        }
    }
    Ok(out)
}

/// Load all `member_tags.*` entries across all projects, keyed by `(project_id, fp_lower)`.
///
/// # Errors
///
/// Returns [`StoreError`] when querying `local_device` fails.
pub async fn load_all_peer_member_tags(
    store: &Store,
) -> Result<HashMap<(String, String), PeerMemberTagsRecord>, StoreError> {
    let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'member_tags.%'")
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
        if let Some((pid, fp_lower)) = parse_peer_member_tags_key(&k) {
            out.insert((pid, fp_lower), parse_peer_member_tags_json(&v));
        }
    }
    Ok(out)
}

/// Load all `local_member_tags.*` entries across all projects, keyed by `project_id`.
///
/// # Errors
///
/// Returns [`StoreError`] when querying `local_device` fails.
pub async fn load_all_local_member_tags(
    store: &Store,
) -> Result<HashMap<String, LocalMemberTagsRecord>, StoreError> {
    let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'local_member_tags.%'")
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
        if let Some(pid) = parse_local_member_tags_key(&k) {
            out.insert(pid, parse_local_member_tags_json(&v));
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
    /// Update self-declared tags (`local_member_tags.<project_id>`) or coordinator-local
    /// peer annotations (`member_tags.<project_id>.<fp_lower>`) atomically.
    ///
    /// # Errors
    ///
    /// * [`ErrorCode::Killed`] when `is_self && sync` is true and the kill switch is engaged.
    /// * [`ErrorCode::ConsentRequired`] when any tag is invalid or resulting count exceeds `16`.
    /// * [`ErrorCode::NotPaired`] when targeting an unknown peer fingerprint.
    /// * [`ErrorCode::PeerRevoked`] when targeting a revoked peer.
    /// * [`ErrorCode::RateLimited`] when SQLite is busy (`SQLITE_BUSY` / `SQLITE_LOCKED`).
    pub async fn update_member_tags(
        &self,
        params: MemberTagsUpdateParams,
    ) -> Result<MemberTagsOutcome, ProtoError> {
        let explicit_project = params
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let requested_fp = params
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let is_self = match requested_fp.as_deref() {
            None => true,
            Some(fp) => fp.eq_ignore_ascii_case(&self.device_fp),
        };

        let mut project_id = explicit_project
            .clone()
            .unwrap_or_else(|| self.active_project());

        let target_fp = if is_self {
            self.device_fp.clone()
        } else {
            let raw_fp = requested_fp.unwrap_or_default();
            let found: Option<(String, String, String)> = if explicit_project.is_some() {
                sqlx::query_as(
                    "SELECT project_id, fingerprint, trust_state FROM peers
                     WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?)
                     LIMIT 1",
                )
                .bind(&project_id)
                .bind(&raw_fp)
                .fetch_optional(self.store.pool())
                .await
                .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?
            } else {
                let in_active: Option<(String, String, String)> = sqlx::query_as(
                    "SELECT project_id, fingerprint, trust_state FROM peers
                     WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?)
                     LIMIT 1",
                )
                .bind(&project_id)
                .bind(&raw_fp)
                .fetch_optional(self.store.pool())
                .await
                .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
                if in_active.is_some() {
                    in_active
                } else {
                    sqlx::query_as(
                        "SELECT project_id, fingerprint, trust_state FROM peers
                         WHERE LOWER(fingerprint) = LOWER(?)
                         ORDER BY CASE trust_state
                             WHEN 'pinned' THEN 0
                             WHEN 'pending' THEN 1
                             ELSE 2
                         END, last_seen_at DESC
                         LIMIT 1",
                    )
                    .bind(&raw_fp)
                    .fetch_optional(self.store.pool())
                    .await
                    .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?
                }
            };
            let Some((matched_project, canonical_fp, trust_state)) = found else {
                return Err(ProtoError::new(
                    ErrorCode::NotPaired,
                    format!("peer {raw_fp} is not paired for project {project_id}"),
                ));
            };
            project_id = matched_project;
            if trust_state == "revoked" {
                return Err(ProtoError::new(
                    ErrorCode::PeerRevoked,
                    format!("peer {canonical_fp} is revoked for project {project_id}"),
                ));
            }
            canonical_fp
        };

        let wants_sync = is_self && params.sync.unwrap_or(true);
        if wants_sync && self.kill_switch.guard().is_err() {
            return Err(ProtoError::new(ErrorCode::Killed, "kill switch is engaged"));
        }

        // Validate every supplied tag before opening any write transaction.
        let set_norm = match params.tags {
            Some(ref list) => Some(normalize_member_tags(list)?),
            None => None,
        };
        let add_norm = match params.add {
            Some(ref list) => normalize_member_tags(list)?,
            None => Vec::new(),
        };
        let remove_norm = match params.remove {
            Some(ref list) => normalize_member_tags(list)?,
            None => Vec::new(),
        };
        let has_mutation = set_norm.is_some() || !add_norm.is_empty() || !remove_norm.is_empty();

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

        let tx_res: Result<(Vec<String>, Vec<String>, i64), ProtoError> = async {
            if is_self {
                let key = local_member_tags_key(&project_id);
                let current_raw: Option<String> =
                    sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                        .bind(&key)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
                let existing = current_raw
                    .as_deref()
                    .map(parse_local_member_tags_json)
                    .unwrap_or_default();

                let mut next_set: BTreeSet<String> = match set_norm {
                    Some(list) => list.into_iter().collect(),
                    None => existing.tags.iter().cloned().collect(),
                };
                for r in &remove_norm {
                    next_set.remove(r);
                }
                for a in &add_norm {
                    next_set.insert(a.clone());
                }
                if next_set.len() > MAX_MEMBER_TAGS {
                    return Err(ProtoError::new(
                        ErrorCode::ConsentRequired,
                        format!(
                            "too many member tags ({}, maximum {MAX_MEMBER_TAGS})",
                            next_set.len()
                        ),
                    ));
                }
                let proj_now = peerpact_store::now_ms();
                sqlx::query(
                    "INSERT INTO projects (project_id, name, repo_url, last_seq, created_at, updated_at)
                     VALUES (?, ?, NULL, 0, ?, ?)
                     ON CONFLICT(project_id) DO UPDATE SET
                       updated_at = excluded.updated_at",
                )
                .bind(&project_id)
                .bind(&project_id)
                .bind(proj_now)
                .bind(proj_now)
                .execute(&mut *conn)
                .await
                .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;

                let next_tags: Vec<String> = next_set.into_iter().collect();
                let updated_at_ms = if has_mutation {
                    peerpact_store::now_ms().max(existing.updated_at_ms.saturating_add(1))
                } else if existing.updated_at_ms <= 0 {
                    peerpact_store::now_ms().max(1)
                } else {
                    existing.updated_at_ms
                };
                let record = LocalMemberTagsRecord {
                    tags: next_tags.clone(),
                    updated_at_ms,
                };
                let encoded = serde_json::to_string(&record)
                    .map_err(|e| ProtoError::new(ErrorCode::HashMismatch, e.to_string()))?;
                sqlx::query(
                    "INSERT INTO local_device (k, v) VALUES (?, ?)
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                )
                .bind(&key)
                .bind(&encoded)
                .execute(&mut *conn)
                .await
                .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;

                Ok((next_tags, Vec::new(), updated_at_ms))
            } else {
                let key = peer_member_tags_key(&project_id, &target_fp);
                let current_raw: Option<String> =
                    sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                        .bind(&key)
                        .fetch_optional(&mut *conn)
                        .await
                        .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
                let mut record = current_raw
                    .as_deref()
                    .map(parse_peer_member_tags_json)
                    .unwrap_or_default();

                let mut next_set: BTreeSet<String> = match set_norm {
                    Some(list) => list.into_iter().collect(),
                    None => record.local_tags.iter().cloned().collect(),
                };
                for r in &remove_norm {
                    next_set.remove(r);
                }
                for a in &add_norm {
                    next_set.insert(a.clone());
                }
                if next_set.len() > MAX_MEMBER_TAGS {
                    return Err(ProtoError::new(
                        ErrorCode::ConsentRequired,
                        format!(
                            "too many member tags ({}, maximum {MAX_MEMBER_TAGS})",
                            next_set.len()
                        ),
                    ));
                }
                let next_local: Vec<String> = next_set.into_iter().collect();
                let updated_at_ms = if has_mutation {
                    peerpact_store::now_ms()
                        .max(record.local_updated_at_ms.unwrap_or(0).saturating_add(1))
                } else {
                    record
                        .local_updated_at_ms
                        .unwrap_or_else(peerpact_store::now_ms)
                };
                record.local_tags = next_local.clone();
                record.local_updated_at_ms = Some(updated_at_ms);

                let encoded = serde_json::to_string(&record)
                    .map_err(|e| ProtoError::new(ErrorCode::HashMismatch, e.to_string()))?;
                sqlx::query(
                    "INSERT INTO local_device (k, v) VALUES (?, ?)
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                )
                .bind(&key)
                .bind(&encoded)
                .execute(&mut *conn)
                .await
                .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;

                Ok((record.self_tags, next_local, updated_at_ms))
            }
        }
        .await;

        let (self_tags, local_tags, updated_at_ms) = match tx_res {
            Ok(res) => {
                sqlx::query("COMMIT")
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| store_to_proto(StoreError::Sqlx(e)))?;
                res
            }
            Err(err) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                return Err(err);
            }
        };

        let merged_tags = merge_member_tags(&self_tags, &local_tags);
        let detail = serde_json::json!({
            "project_id": project_id,
            "fingerprint": target_fp,
            "is_self": is_self,
            "tags": merged_tags,
            "self_tags": self_tags,
            "local_tags": local_tags,
            "updated_at_ms": updated_at_ms,
        })
        .to_string();
        let _audit = self
            .store
            .audit(
                "user",
                "member.tags_update",
                Some(&target_fp),
                AuditResult::Ok,
                Some(&detail),
            )
            .await;

        let mut synced_peers = 0usize;
        if wants_sync && (has_mutation || params.sync == Some(true)) {
            let frame = PeerFrame::MemberTags {
                project_id: project_id.clone(),
                fingerprint: self.device_fp.clone(),
                tags: self_tags.clone(),
                updated_at_ms,
            };
            match self.send_frame(&project_id, &frame).await {
                Ok(n) => synced_peers = n,
                Err(ErrorCode::Killed) => {
                    return Err(ProtoError::new(ErrorCode::Killed, "kill switch is engaged"));
                }
                Err(ErrorCode::PeerRevoked) => synced_peers = 0,
                Err(code) => {
                    tracing::debug!(code = code.as_str(), "member tags sync queued/deferred");
                }
            }
        }

        self.record_flow_event(
            &project_id,
            "member_tags",
            &self.device_fp,
            Some(&target_fp),
            Some("peers"),
            &format!("member tags updated ({} effective)", merged_tags.len()),
            Some(&target_fp),
            if wants_sync && synced_peers > 0 {
                self.peer_transport_path(&project_id, &target_fp)
            } else {
                "local"
            },
            merged_tags.clone(),
        );

        Ok(MemberTagsOutcome {
            project_id,
            fingerprint: target_fp,
            is_self,
            tags: merged_tags,
            self_tags,
            local_tags,
            updated_at_ms,
            synced_peers,
        })
    }

    pub(crate) async fn enqueue_local_member_tags_to_locked(
        &self,
        enqueue_guard: &tokio::sync::MutexGuard<'_, ()>,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let record = load_local_member_tags(&self.store, project_id)
            .await
            .map_err(|err| err.code().unwrap_or(ErrorCode::HashMismatch))?;
        if record.tags.is_empty() {
            return Ok(false);
        }
        let frame = PeerFrame::MemberTags {
            project_id: project_id.to_owned(),
            fingerprint: self.device_fp.clone(),
            tags: record.tags,
            updated_at_ms: record.updated_at_ms.max(0),
        };
        self.enqueue_frame_to_locked(enqueue_guard, project_id, peer_fp, &frame)
            .await
            .map(|msg_id| msg_id.is_some())
    }

    /// Seal and enqueue non-empty self-declared member tags for `project_id` to
    /// `peer_fp` without blocking on [`Node::flush_outbox`].
    ///
    /// Returns `Ok(false)` without touching session counters or the outbox when
    /// `local_member_tags.<project_id>` is empty so handshake frame counts stay clean.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged, or the
    /// underlying session/store [`ErrorCode`] if sealing or enqueuing fails.
    pub async fn enqueue_local_member_tags_to(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        if self.kill_switch.is_engaged() {
            return Err(ErrorCode::Killed);
        }
        let record = load_local_member_tags(&self.store, project_id)
            .await
            .map_err(|err| err.code().unwrap_or(ErrorCode::HashMismatch))?;
        if record.tags.is_empty() {
            return Ok(false);
        }
        let frame = PeerFrame::MemberTags {
            project_id: project_id.to_owned(),
            fingerprint: self.device_fp.clone(),
            tags: record.tags,
            updated_at_ms: record.updated_at_ms.max(0),
        };
        self.enqueue_frame_to(project_id, peer_fp, &frame).await
    }

    /// Broadcast non-empty self-declared member tags for `project_id` to `peer_fp`
    /// and flush the outbox immediately.
    ///
    /// Returns `Ok(false)` without touching session counters or the outbox when
    /// `local_member_tags.<project_id>` is empty so handshake frame counts stay clean.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is engaged, or the
    /// underlying session/store [`ErrorCode`] if sending fails.
    pub async fn sync_local_member_tags_to(
        &self,
        project_id: &str,
        peer_fp: &str,
    ) -> Result<bool, ErrorCode> {
        let queued = self
            .enqueue_local_member_tags_to(project_id, peer_fp)
            .await?;
        if queued {
            let _flushed = self.flush_outbox().await;
        }
        Ok(queued)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn normalize_member_tag_accepts_valid_shapes_and_lowercases() {
        assert_eq!(normalize_member_tag("  Rust  ").unwrap(), "rust");
        assert_eq!(
            normalize_member_tag("Team:Backend_v2-a").unwrap(),
            "team:backend_v2-a"
        );
        assert_eq!(normalize_member_tag("a").unwrap(), "a");
        assert_eq!(normalize_member_tag("0_1:2-3").unwrap(), "0_1:2-3");
        let max_len = "a".repeat(32);
        assert_eq!(normalize_member_tag(&max_len).unwrap(), max_len);
    }

    #[test]
    fn normalize_member_tag_rejects_invalid_shapes() {
        let too_long = "a".repeat(33);
        for bad in [
            "",
            "   ",
            ":lead",
            "-lead",
            "_lead",
            "bad.tag",
            "bad tag",
            "bad/tag",
            "rust@home",
            too_long.as_str(),
        ] {
            let err = normalize_member_tag(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ConsentRequired,
                "expected ConsentRequired for '{bad}'"
            );
        }
    }

    #[test]
    fn normalize_member_tags_deduplicates_sorts_and_caps_at_16() {
        let input = vec![
            "Rust".to_owned(),
            "team:core".to_owned(),
            "rust".to_owned(),
            "  alpha ".to_owned(),
        ];
        assert_eq!(
            normalize_member_tags(&input).unwrap(),
            vec!["alpha", "rust", "team:core"]
        );

        let exact_16: Vec<String> = (0..16).map(|i| format!("tag-{i:02}")).collect();
        assert_eq!(normalize_member_tags(&exact_16).unwrap().len(), 16);

        let mut dup_17 = exact_16.clone();
        dup_17.push("TAG-00".to_owned());
        assert_eq!(normalize_member_tags(&dup_17).unwrap().len(), 16);

        let mut too_many = exact_16;
        too_many.push("tag-16".to_owned());
        let err = normalize_member_tags(&too_many).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConsentRequired);
    }

    #[test]
    fn merge_member_tags_returns_sorted_union() {
        let self_tags = vec!["rust".to_owned(), "team:core".to_owned()];
        let local_tags = vec!["reviewer".to_owned(), "rust".to_owned()];
        assert_eq!(
            merge_member_tags(&self_tags, &local_tags),
            vec!["reviewer", "rust", "team:core"]
        );
    }

    #[test]
    fn parse_local_member_tags_tolerates_bare_array_fallback() {
        let parsed = parse_local_member_tags_json(r#"["Rust","role:lead","rust"]"#);
        assert_eq!(parsed.tags, vec!["role:lead", "rust"]);
        assert_eq!(parsed.updated_at_ms, 0);
    }

    #[test]
    fn parse_peer_member_tags_key_handles_dots_in_project_id() {
        assert_eq!(
            parse_peer_member_tags_key("member_tags.org.proj-1.AaBbCcDd"),
            Some(("org.proj-1".to_owned(), "aabbccdd".to_owned()))
        );
        assert_eq!(parse_peer_member_tags_key("member_tags.onlyone"), None);
    }

    #[test]
    fn member_tags_update_params_accepts_mcp_aliases() {
        // MCP-style payload uses `set_tags` and `target_fp` instead of `tags`/`fingerprint`.
        let params: MemberTagsUpdateParams = serde_json::from_str(
            r#"{"project_id":"mesh-3node","set_tags":["rust","team:core"],"target_fp":"aabbccdd"}"#,
        )
        .unwrap();
        assert_eq!(params.project_id.as_deref(), Some("mesh-3node"));
        assert_eq!(params.fingerprint.as_deref(), Some("aabbccdd"));
        assert_eq!(
            params.tags,
            Some(vec!["rust".to_owned(), "team:core".to_owned()])
        );

        // Canonical field names still work.
        let params2: MemberTagsUpdateParams = serde_json::from_str(
            r#"{"project_id":"mesh-3node","tags":["alpha"],"fingerprint":"11223344"}"#,
        )
        .unwrap();
        assert_eq!(params2.tags, Some(vec!["alpha".to_owned()]));
        assert_eq!(params2.fingerprint.as_deref(), Some("11223344"));

        // Missing fields default to None.
        let params3: MemberTagsUpdateParams =
            serde_json::from_str(r#"{"project_id":"mesh-3node"}"#).unwrap();
        assert_eq!(params3.fingerprint, None);
        assert_eq!(params3.tags, None);
    }
}
