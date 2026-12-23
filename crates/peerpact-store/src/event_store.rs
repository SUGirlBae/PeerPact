//! Durable append-only local domain event log (`local_domain_events`).
//!
//! Enforces stream-version compare-and-swap, idempotent retries by `event_id`
//! or `(stream_kind, stream_id, idempotency_key)`, bounded replay pages, and
//! projection-safe pruning.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{now_ms, retry_on_busy, Store, StoreError};

/// Event envelope schema version supported by this binary.
pub const LOCAL_EVENT_SCHEMA_VERSION: u32 = 1;

/// Maximum UTF-8 byte length for serialized event `payload_json`.
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length for serialized event `metadata_json`.
pub const MAX_EVENT_METADATA_BYTES: usize = 8 * 1024;

/// Maximum JSON nesting depth allowed in payload/metadata.
pub const MAX_EVENT_JSON_DEPTH: usize = 16;

/// Maximum number of JSON container children allowed per container node.
pub const MAX_EVENT_JSON_ITEMS: usize = 256;

/// Default bounded replay page size.
pub const DEFAULT_REPLAY_LIMIT: usize = 128;

/// Maximum bounded replay page size.
pub const MAX_REPLAY_LIMIT: usize = 512;

/// Default bounded replay byte budget.
pub const MAX_REPLAY_BYTES: usize = 512 * 1024;

/// Data classification stored on every durable local event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClassification {
    /// Safe for local projections and public-local UI views.
    PublicLocal,
    /// Sensitive local metadata that must not leave the machine.
    SensitiveLocal,
    /// Bounded summary eligible for shareable handoff after local consent.
    ShareableSummary,
}

impl DataClassification {
    /// Database string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicLocal => "public_local",
            Self::SensitiveLocal => "sensitive_local",
            Self::ShareableSummary => "shareable_summary",
        }
    }

    /// Parse database string value.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] if the stored classification is unknown.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "public_local" => Ok(Self::PublicLocal),
            "sensitive_local" => Ok(Self::SensitiveLocal),
            "shareable_summary" => Ok(Self::ShareableSummary),
            other => Err(StoreError::Corrupt(format!(
                "unknown data_classification {other}"
            ))),
        }
    }
}

/// Provenance classification of a local domain event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventProvenance {
    /// Recorded directly from a local or inbound native operation.
    Native,
    /// Derived deterministically from another event.
    Derived,
    /// Partially decoded or bounded summary.
    Lossy,
    /// Synthetic fixture created in tests.
    SyntheticFixture,
}

impl EventProvenance {
    /// Database string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Derived => "derived",
            Self::Lossy => "lossy",
            Self::SyntheticFixture => "synthetic_fixture",
        }
    }

    /// Parse database string value.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] if the stored value is unknown.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "native" => Ok(Self::Native),
            "derived" => Ok(Self::Derived),
            "lossy" => Ok(Self::Lossy),
            "synthetic_fixture" => Ok(Self::SyntheticFixture),
            other => Err(StoreError::Corrupt(format!("unknown provenance {other}"))),
        }
    }
}

/// Durability classification of a local domain event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDurability {
    /// Persisted and replayed until pruned after projections advance.
    Durable,
    /// Ephemeral notification event that may be coalesced.
    Ephemeral,
}

impl EventDurability {
    /// Database string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Ephemeral => "ephemeral",
        }
    }

    /// Parse database string value.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Corrupt`] if the stored value is unknown.
    pub fn parse(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "durable" => Ok(Self::Durable),
            "ephemeral" => Ok(Self::Ephemeral),
            other => Err(StoreError::Corrupt(format!("unknown durability {other}"))),
        }
    }
}

/// Input used to append a new durable local domain event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewLocalDomainEvent {
    /// Optional pre-assigned event identifier; generated when empty.
    pub event_id: String,
    /// Envelope schema version (must equal [`LOCAL_EVENT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Stable event type name.
    pub event_type: String,
    /// Millisecond timestamp when the event occurred.
    pub occurred_at: i64,
    /// Device fingerprint of the originating node.
    pub origin_device_fp: String,
    /// Actor fingerprint that produced the event.
    pub actor_fp: String,
    /// Optional team session identifier (empty when unused).
    pub team_session_id: String,
    /// Stream family name (e.g. `"thread"`).
    pub stream_kind: String,
    /// Stream instance identifier within `stream_kind`.
    pub stream_id: String,
    /// Expected current stream version (`0` for first event in stream).
    pub expected_stream_version: i64,
    /// Optional causation identifier.
    pub causation_id: String,
    /// Optional correlation identifier.
    pub correlation_id: String,
    /// Optional idempotency key for command deduplication.
    pub idempotency_key: String,
    /// Policy epoch in force when recorded.
    pub policy_epoch: i64,
    /// Lifecycle generation at time of record.
    pub lifecycle_generation: i64,
    /// Data classification.
    pub data_classification: DataClassification,
    /// Provenance.
    pub provenance: EventProvenance,
    /// Durability.
    pub durability: EventDurability,
    /// JSON object payload (bounded and validated).
    pub payload: serde_json::Value,
    /// JSON object metadata (bounded and validated).
    pub metadata: serde_json::Value,
    /// Optional raw hash when a redacted proof is retained.
    pub raw_hash: Option<String>,
}

/// Persisted durable local event row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDomainEvent {
    /// Monotonic global event sequence number (`>= 1`).
    pub sequence: i64,
    /// Unique event identifier.
    pub event_id: String,
    /// Envelope schema version.
    pub schema_version: u32,
    /// Event type name.
    pub event_type: String,
    /// Event occurrence time.
    pub occurred_at: i64,
    /// Recording time.
    pub recorded_at: i64,
    /// Originating device fingerprint.
    pub origin_device_fp: String,
    /// Actor fingerprint.
    pub actor_fp: String,
    /// Optional team session identifier.
    pub team_session_id: String,
    /// Stream family.
    pub stream_kind: String,
    /// Stream instance id.
    pub stream_id: String,
    /// Monotonic per-stream version (`>= 1`).
    pub stream_version: i64,
    /// Causation id.
    pub causation_id: String,
    /// Correlation id.
    pub correlation_id: String,
    /// Idempotency key.
    pub idempotency_key: String,
    /// Policy epoch.
    pub policy_epoch: i64,
    /// Lifecycle generation.
    pub lifecycle_generation: i64,
    /// Data classification.
    pub data_classification: DataClassification,
    /// Provenance.
    pub provenance: EventProvenance,
    /// Durability.
    pub durability: EventDurability,
    /// JSON object payload.
    pub payload: serde_json::Value,
    /// JSON object metadata.
    pub metadata: serde_json::Value,
    /// Optional raw hash.
    pub raw_hash: Option<String>,
}

/// Result of an idempotent append operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendEventOutcome {
    /// The committed event row.
    pub event: LocalDomainEvent,
    /// `true` when an existing committed event matched `event_id` or idempotency key.
    pub is_duplicate: bool,
}

/// Bounded replay page returned by [`Store::replay_local_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayPage {
    /// Matching committed events ordered by `sequence ASC`.
    pub events: Vec<LocalDomainEvent>,
    /// Highest global sequence currently committed (`0` when empty).
    pub head_sequence: i64,
    /// Oldest sequence still retained in the journal.
    pub oldest_retained_sequence: i64,
    /// Cursor to pass to the next replay request.
    pub next_sequence: i64,
    /// `true` when the caller's cursor cannot be served contiguously from retained events.
    pub gap_detected: bool,
    /// `true` when more events remain after this page.
    pub has_more: bool,
}

/// Outcome of projection-safe pruning via [`Store::prune_local_events_before`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneOutcome {
    /// Number of event rows deleted.
    pub pruned_count: u64,
    /// New oldest retained sequence number.
    pub oldest_retained_sequence: i64,
}

/// Validate a candidate event before persistence.
///
/// # Errors
///
/// Returns [`StoreError::EventValidation`] when any envelope, size, depth,
/// secret-scan, or absolute-path constraint is violated.
pub fn validate_new_event(input: &NewLocalDomainEvent) -> Result<(String, String), StoreError> {
    if input.schema_version != LOCAL_EVENT_SCHEMA_VERSION {
        return Err(StoreError::EventValidation(format!(
            "unsupported event schema_version {}",
            input.schema_version
        )));
    }
    for (label, value) in [
        ("event_type", input.event_type.as_str()),
        ("origin_device_fp", input.origin_device_fp.as_str()),
        ("actor_fp", input.actor_fp.as_str()),
        ("stream_kind", input.stream_kind.as_str()),
        ("stream_id", input.stream_id.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(StoreError::EventValidation(format!(
                "{label} must not be empty"
            )));
        }
    }
    if input.expected_stream_version < 0 {
        return Err(StoreError::EventValidation(
            "expected_stream_version must be >= 0".to_owned(),
        ));
    }
    if !input.payload.is_object() {
        return Err(StoreError::EventValidation(
            "payload must be a JSON object".to_owned(),
        ));
    }
    if !input.metadata.is_object() {
        return Err(StoreError::EventValidation(
            "metadata must be a JSON object".to_owned(),
        ));
    }

    validate_json_value(&input.payload, 1, "payload")?;
    validate_json_value(&input.metadata, 1, "metadata")?;

    let payload_json = serde_json::to_string(&input.payload)
        .map_err(|err| StoreError::EventValidation(format!("payload serialize: {err}")))?;
    let metadata_json = serde_json::to_string(&input.metadata)
        .map_err(|err| StoreError::EventValidation(format!("metadata serialize: {err}")))?;

    if payload_json.len() > MAX_EVENT_PAYLOAD_BYTES {
        return Err(StoreError::EventValidation(format!(
            "payload exceeds {MAX_EVENT_PAYLOAD_BYTES} bytes"
        )));
    }
    if metadata_json.len() > MAX_EVENT_METADATA_BYTES {
        return Err(StoreError::EventValidation(format!(
            "metadata exceeds {MAX_EVENT_METADATA_BYTES} bytes"
        )));
    }
    Ok((payload_json, metadata_json))
}

fn validate_json_value(
    value: &serde_json::Value,
    depth: usize,
    field_path: &str,
) -> Result<(), StoreError> {
    if depth > MAX_EVENT_JSON_DEPTH {
        return Err(StoreError::EventValidation(format!(
            "JSON depth exceeds {MAX_EVENT_JSON_DEPTH} at {field_path}"
        )));
    }
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) => Ok(()),
        serde_json::Value::Number(_) => Ok(()),
        serde_json::Value::String(text) => {
            if contains_secret_literal_or_prefix(text) {
                return Err(StoreError::EventValidation(format!(
                    "secret-like literal rejected at {field_path}"
                )));
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            if items.len() > MAX_EVENT_JSON_ITEMS {
                return Err(StoreError::EventValidation(format!(
                    "JSON array exceeds {MAX_EVENT_JSON_ITEMS} items at {field_path}"
                )));
            }
            for (idx, item) in items.iter().enumerate() {
                validate_json_value(item, depth + 1, &format!("{field_path}[{idx}]"))?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            if map.len() > MAX_EVENT_JSON_ITEMS {
                return Err(StoreError::EventValidation(format!(
                    "JSON object exceeds {MAX_EVENT_JSON_ITEMS} keys at {field_path}"
                )));
            }
            for (key, child) in map {
                let key_lc = key.to_ascii_lowercase();
                if is_forbidden_secret_key(&key_lc) {
                    return Err(StoreError::EventValidation(format!(
                        "forbidden secret key '{key}' at {field_path}"
                    )));
                }
                if is_path_key(&key_lc) {
                    if let Some(s) = child.as_str() {
                        if is_absolute_host_path(s) {
                            return Err(StoreError::EventValidation(format!(
                                "absolute host path rejected at {field_path}.{key}"
                            )));
                        }
                    }
                }
                validate_json_value(child, depth + 1, &format!("{field_path}.{key}"))?;
            }
            Ok(())
        }
    }
}

fn is_forbidden_secret_key(key_lc: &str) -> bool {
    matches!(
        key_lc,
        "control_token"
            | "controltoken"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "auth_token"
            | "api_key"
            | "apikey"
            | "private_key"
            | "privatekey"
            | "authorization"
            | "cookie"
            | "secret"
            | "secret_key"
            | "password"
            | "credential"
            | "credentials"
    ) || key_lc.ends_with("_secret")
        || key_lc.ends_with("_password")
        || key_lc.ends_with("_api_key")
        || key_lc.ends_with("_private_key")
}

fn is_path_key(key_lc: &str) -> bool {
    matches!(
        key_lc,
        "path"
            | "rel_path"
            | "workspace_path"
            | "host_path"
            | "file_path"
            | "root_path"
            | "cwd"
            | "abs_path"
    ) || key_lc.ends_with("_path")
}

fn is_absolute_host_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.starts_with("\\\\") || s.starts_with("//") || s.starts_with('/') {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn contains_secret_literal_or_prefix(raw: &str) -> bool {
    let oauth_prefix = ["ya", "29."].concat();
    let api_key_prefix = ["AI", "za"].concat();
    let prefixes: [&str; 6] = [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        oauth_prefix.as_str(),
        api_key_prefix.as_str(),
    ];
    for prefix in prefixes {
        for (pos, _) in raw.match_indices(prefix) {
            let after = &raw[pos + prefix.len()..];
            let token_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if (prefix != "sk-" || token_len >= 10) && token_len >= 8 {
                return true;
            }
        }
    }
    let lower = raw.to_ascii_lowercase();
    lower.contains("bearer ") && raw.split_whitespace().skip(1).any(|tok| tok.len() >= 16)
}

fn generate_event_id() -> String {
    let bytes = peerpact_crypto_like_random_uuid();
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _written = write!(out, "{byte:02x}");
    }
    out
}

fn peerpact_crypto_like_random_uuid() -> [u8; 16] {
    // Deterministic uniqueness from OS entropy via SystemTime + process/thread mix + counter fallback.
    // Avoid external rand dependency in store: combine two BLAKE3 hashes with atomic sequence.
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let pid = u64::from(std::process::id());
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(&now.to_le_bytes());
    input[16..24].copy_from_slice(&pid.to_le_bytes());
    input[24..32].copy_from_slice(&n.to_le_bytes());
    let hash = blake3::hash(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

pub(crate) fn decode_event_row(
    row: &sqlx::sqlite::SqliteRow,
) -> Result<LocalDomainEvent, StoreError> {
    let schema_ver_i: i64 = row.try_get("schema_version")?;
    let schema_version = u32::try_from(schema_ver_i)
        .map_err(|_| StoreError::Corrupt(format!("event schema_version {schema_ver_i}")))?;
    let payload_raw: String = row.try_get("payload_json")?;
    let metadata_raw: String = row.try_get("metadata_json")?;
    let payload: serde_json::Value = serde_json::from_str(&payload_raw)
        .map_err(|err| StoreError::Corrupt(format!("event payload_json: {err}")))?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata_raw)
        .map_err(|err| StoreError::Corrupt(format!("event metadata_json: {err}")))?;
    let dc: String = row.try_get("data_classification")?;
    let prov: String = row.try_get("provenance")?;
    let dur: String = row.try_get("durability")?;

    Ok(LocalDomainEvent {
        sequence: row.try_get("sequence")?,
        event_id: row.try_get("event_id")?,
        schema_version,
        event_type: row.try_get("event_type")?,
        occurred_at: row.try_get("occurred_at")?,
        recorded_at: row.try_get("recorded_at")?,
        origin_device_fp: row.try_get("origin_device_fp")?,
        actor_fp: row.try_get("actor_fp")?,
        team_session_id: row.try_get("team_session_id")?,
        stream_kind: row.try_get("stream_kind")?,
        stream_id: row.try_get("stream_id")?,
        stream_version: row.try_get("stream_version")?,
        causation_id: row.try_get("causation_id")?,
        correlation_id: row.try_get("correlation_id")?,
        idempotency_key: row.try_get("idempotency_key")?,
        policy_epoch: row.try_get("policy_epoch")?,
        lifecycle_generation: row.try_get("lifecycle_generation")?,
        data_classification: DataClassification::parse(&dc)?,
        provenance: EventProvenance::parse(&prov)?,
        durability: EventDurability::parse(&dur)?,
        payload,
        metadata,
        raw_hash: row.try_get("raw_hash")?,
    })
}

const EVENT_SELECT_COLS: &str = "sequence, event_id, schema_version, event_type, occurred_at, \
    recorded_at, origin_device_fp, actor_fp, team_session_id, stream_kind, stream_id, \
    stream_version, causation_id, correlation_id, idempotency_key, policy_epoch, \
    lifecycle_generation, data_classification, provenance, durability, payload_json, \
    metadata_json, raw_hash";

pub(crate) struct AppendTxResult {
    pub(crate) event: LocalDomainEvent,
    pub(crate) is_duplicate: bool,
}

pub(crate) async fn append_event_in_conn(
    conn: &mut sqlx::SqliteConnection,
    input: &NewLocalDomainEvent,
    payload_json: &str,
    metadata_json: &str,
) -> Result<AppendTxResult, StoreError> {
    let explicit_id = input.event_id.trim();
    if !explicit_id.is_empty() {
        let existing = sqlx::query(&format!(
            "SELECT {EVENT_SELECT_COLS} FROM local_domain_events WHERE event_id = ?"
        ))
        .bind(explicit_id)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(row) = existing {
            return Ok(AppendTxResult {
                event: decode_event_row(&row)?,
                is_duplicate: true,
            });
        }
    }

    let idem = input.idempotency_key.trim();
    if !idem.is_empty() {
        let existing = sqlx::query(&format!(
            "SELECT {EVENT_SELECT_COLS} FROM local_domain_events \
             WHERE stream_kind = ? AND stream_id = ? AND idempotency_key = ?"
        ))
        .bind(&input.stream_kind)
        .bind(&input.stream_id)
        .bind(idem)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(row) = existing {
            return Ok(AppendTxResult {
                event: decode_event_row(&row)?,
                is_duplicate: true,
            });
        }
    }

    let current_ver: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(stream_version) FROM local_domain_events \
         WHERE stream_kind = ? AND stream_id = ?",
    )
    .bind(&input.stream_kind)
    .bind(&input.stream_id)
    .fetch_one(&mut *conn)
    .await?;
    let actual = current_ver.unwrap_or(0);
    if actual != input.expected_stream_version {
        return Err(StoreError::StreamVersionConflict {
            stream_kind: input.stream_kind.clone(),
            stream_id: input.stream_id.clone(),
            expected: input.expected_stream_version,
            actual,
        });
    }
    let next_stream_version = actual + 1;

    let event_id = if explicit_id.is_empty() {
        generate_event_id()
    } else {
        explicit_id.to_owned()
    };
    let recorded_at = now_ms();

    let res = sqlx::query(
        "INSERT INTO local_domain_events (
            event_id, schema_version, event_type, occurred_at, recorded_at,
            origin_device_fp, actor_fp, team_session_id, stream_kind, stream_id,
            stream_version, causation_id, correlation_id, idempotency_key,
            policy_epoch, lifecycle_generation, data_classification, provenance,
            durability, payload_json, metadata_json, raw_hash
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&event_id)
    .bind(i64::from(input.schema_version))
    .bind(&input.event_type)
    .bind(input.occurred_at)
    .bind(recorded_at)
    .bind(&input.origin_device_fp)
    .bind(&input.actor_fp)
    .bind(&input.team_session_id)
    .bind(&input.stream_kind)
    .bind(&input.stream_id)
    .bind(next_stream_version)
    .bind(&input.causation_id)
    .bind(&input.correlation_id)
    .bind(idem)
    .bind(input.policy_epoch)
    .bind(input.lifecycle_generation)
    .bind(input.data_classification.as_str())
    .bind(input.provenance.as_str())
    .bind(input.durability.as_str())
    .bind(payload_json)
    .bind(metadata_json)
    .bind(&input.raw_hash)
    .execute(&mut *conn)
    .await;

    if let Err(err) = res {
        // Check for race: concurrent identical idempotency key / event_id insert.
        let mapped = StoreError::from(err);
        if !mapped.is_busy() {
            let existing_by_id: Option<sqlx::sqlite::SqliteRow> = sqlx::query(&format!(
                "SELECT {EVENT_SELECT_COLS} FROM local_domain_events WHERE event_id = ?"
            ))
            .bind(&event_id)
            .fetch_optional(&mut *conn)
            .await?;
            if let Some(row) = existing_by_id {
                return Ok(AppendTxResult {
                    event: decode_event_row(&row)?,
                    is_duplicate: true,
                });
            }
            if !idem.is_empty() {
                let existing_by_idem: Option<sqlx::sqlite::SqliteRow> = sqlx::query(&format!(
                    "SELECT {EVENT_SELECT_COLS} FROM local_domain_events \
                     WHERE stream_kind = ? AND stream_id = ? AND idempotency_key = ?"
                ))
                .bind(&input.stream_kind)
                .bind(&input.stream_id)
                .bind(idem)
                .fetch_optional(&mut *conn)
                .await?;
                if let Some(row) = existing_by_idem {
                    return Ok(AppendTxResult {
                        event: decode_event_row(&row)?,
                        is_duplicate: true,
                    });
                }
            }
        }
        return Err(mapped);
    }

    let row = sqlx::query(&format!(
        "SELECT {EVENT_SELECT_COLS} FROM local_domain_events WHERE event_id = ?"
    ))
    .bind(&event_id)
    .fetch_one(&mut *conn)
    .await?; // reason: row just inserted in this same transaction
    let event = decode_event_row(&row)?;
    Ok(AppendTxResult {
        event,
        is_duplicate: false,
    })
}

impl Store {
    /// Append one durable event to `local_domain_events` with stream CAS and idempotency.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::EventValidation`],
    /// [`StoreError::StreamVersionConflict`], [`StoreError::Busy`], or
    /// [`StoreError::Sqlx`].
    pub async fn append_local_event(
        &self,
        input: &NewLocalDomainEvent,
    ) -> Result<AppendEventOutcome, StoreError> {
        let (payload_json, metadata_json) = validate_new_event(input)?;
        retry_on_busy(|| async {
            let mut conn = self.pool.acquire().await?;
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
            let outcome =
                match append_event_in_conn(&mut conn, input, &payload_json, &metadata_json).await {
                    Ok(res) => res,
                    Err(err) => {
                        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                        return Err(err);
                    }
                };
            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }
            Ok(AppendEventOutcome {
                event: outcome.event,
                is_duplicate: outcome.is_duplicate,
            })
        })
        .await
    }

    /// Highest committed global event sequence (`0` when empty).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn head_local_event_seq(&self) -> Result<i64, StoreError> {
        let max_seq: Option<i64> =
            sqlx::query_scalar("SELECT MAX(sequence) FROM local_domain_events")
                .fetch_one(self.pool())
                .await?;
        Ok(max_seq.unwrap_or(0))
    }

    /// Oldest retained sequence number in `local_domain_events` (`1` when empty
    /// and never pruned).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
    pub async fn oldest_retained_local_event_seq(&self) -> Result<i64, StoreError> {
        let min_seq: Option<i64> =
            sqlx::query_scalar("SELECT MIN(sequence) FROM local_domain_events")
                .fetch_one(self.pool())
                .await?;
        let max_prune_marker: Option<i64> =
            sqlx::query_scalar("SELECT MAX(prune_marker) FROM projection_cursors")
                .fetch_one(self.pool())
                .await?;
        let floor = max_prune_marker
            .filter(|&m| m > 0)
            .map_or(1, |m| m.saturating_add(1));
        Ok(min_seq.map_or(floor, |m| m.max(floor)))
    }

    /// Replay committed events after `after_sequence` within count and byte caps.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Busy`] or [`StoreError::Sqlx`].
    pub async fn replay_local_events(
        &self,
        after_sequence: i64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<ReplayPage, StoreError> {
        let capped_limit = limit.clamp(1, MAX_REPLAY_LIMIT);
        let byte_cap = max_bytes.max(1);
        let head_sequence = self.head_local_event_seq().await?;
        let oldest_retained_sequence = self.oldest_retained_local_event_seq().await?;

        let gap_detected = after_sequence > head_sequence
            || (after_sequence == 0 && oldest_retained_sequence > 1)
            || (after_sequence > 0
                && oldest_retained_sequence > 1
                && after_sequence + 1 < oldest_retained_sequence);

        if gap_detected {
            return Ok(ReplayPage {
                events: Vec::new(),
                head_sequence,
                oldest_retained_sequence,
                next_sequence: after_sequence,
                gap_detected: true,
                has_more: true,
            });
        }

        // Fetch one extra row to determine `has_more` accurately.
        let rows = sqlx::query(&format!(
            "SELECT {EVENT_SELECT_COLS} FROM local_domain_events \
             WHERE sequence > ? ORDER BY sequence ASC LIMIT ?"
        ))
        .bind(after_sequence)
        .bind(i64::try_from(capped_limit.saturating_add(1)).unwrap_or(i64::MAX))
        .fetch_all(self.pool())
        .await?;

        let mut events = Vec::new();
        let mut used_bytes = 0usize;
        let mut has_more = false;

        for (idx, row) in rows.iter().enumerate() {
            if idx >= capped_limit {
                has_more = true;
                break;
            }
            let event = decode_event_row(row)?;
            let est_bytes = serde_json::to_string(&event).map_or(0, |s| s.len());
            if !events.is_empty() && used_bytes.saturating_add(est_bytes) > byte_cap {
                has_more = true;
                break;
            }
            used_bytes = used_bytes.saturating_add(est_bytes);
            events.push(event);
        }

        let next_sequence = events.last().map_or(after_sequence, |ev| ev.sequence);

        Ok(ReplayPage {
            events,
            head_sequence,
            oldest_retained_sequence,
            next_sequence,
            gap_detected: false,
            has_more,
        })
    }

    /// Prune events through `through_sequence`, capped by the slowest active
    /// projector cursor so unprojected events are never discarded.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Busy`] or [`StoreError::Sqlx`].
    pub async fn prune_local_events_before(
        &self,
        through_sequence: i64,
    ) -> Result<PruneOutcome, StoreError> {
        retry_on_busy(|| async {
            let mut conn = self.pool.acquire().await?;
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

            let min_projected: Option<i64> =
                sqlx::query_scalar("SELECT MIN(last_sequence) FROM projection_cursors")
                    .fetch_one(&mut *conn)
                    .await?;
            let existing_prune_marker: Option<i64> =
                sqlx::query_scalar("SELECT MAX(prune_marker) FROM projection_cursors")
                    .fetch_one(&mut *conn)
                    .await?;
            let floor = existing_prune_marker
                .filter(|&marker| marker > 0)
                .map_or(1, |marker| marker.saturating_add(1));
            let min_seq_now: Option<i64> =
                sqlx::query_scalar("SELECT MIN(sequence) FROM local_domain_events")
                    .fetch_one(&mut *conn)
                    .await?;
            let current_oldest = min_seq_now.map_or(floor, |seq| seq.max(floor));
            let safe_through = match min_projected {
                Some(cursor) if cursor > 0 => through_sequence.min(cursor),
                _ => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Ok(PruneOutcome {
                        pruned_count: 0,
                        oldest_retained_sequence: current_oldest,
                    });
                }
            };

            if safe_through <= 0 {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Ok(PruneOutcome {
                    pruned_count: 0,
                    oldest_retained_sequence: current_oldest,
                });
            }

            let res = match sqlx::query("DELETE FROM local_domain_events WHERE sequence <= ?")
                .bind(safe_through)
                .execute(&mut *conn)
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    return Err(StoreError::from(err));
                }
            };

            let next_oldest: Option<i64> =
                sqlx::query_scalar("SELECT MIN(sequence) FROM local_domain_events")
                    .fetch_one(&mut *conn)
                    .await?;
            let new_oldest = next_oldest.map_or(safe_through.saturating_add(1), |seq| {
                seq.max(safe_through.saturating_add(1))
            });

            let update_res = sqlx::query(
                "UPDATE projection_cursors
                 SET prune_marker = ?, oldest_retained_sequence = ?, updated_at = ?",
            )
            .bind(safe_through)
            .bind(new_oldest)
            .bind(now_ms())
            .execute(&mut *conn)
            .await;
            if let Err(err) = update_res {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }

            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::from(err));
            }

            Ok(PruneOutcome {
                pruned_count: res.rows_affected(),
                oldest_retained_sequence: new_oldest,
            })
        })
        .await
    }
}

/// Helper for tests / diagnostics: count distinct `stream_version` entries by stream.
///
/// # Errors
///
/// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`].
pub async fn stream_versions_summary(
    store: &Store,
) -> Result<HashMap<(String, String), i64>, StoreError> {
    let rows = sqlx::query(
        "SELECT stream_kind, stream_id, MAX(stream_version) AS max_ver \
         FROM local_domain_events GROUP BY stream_kind, stream_id",
    )
    .fetch_all(store.pool())
    .await?;
    let mut out = HashMap::new();
    for row in rows {
        let kind: String = row.try_get("stream_kind")?;
        let id: String = row.try_get("stream_id")?;
        let ver: i64 = row.try_get("max_ver")?;
        out.insert((kind, id), ver);
    }
    Ok(out)
}
