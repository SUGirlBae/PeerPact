//! The local SQLite replica, sequencer, leases, outbox and audit log.
//!
//! One file, thirteen `STRICT` tables (spec §7.2), WAL journaling with
//! `synchronous = NORMAL` and `foreign_keys = ON`. Every statement here uses
//! runtime `sqlx::query`, never a compile-time macro, so the crate builds
//! without a live database.
//!
//! Three guarantees this crate is responsible for:
//!
//! * **Monotonic sequences.** [`Store::next_seq`] hands out a dense, gap-free
//!   counter per `(project, channel)`. Two peers asking at the same instant get
//!   two different numbers, and no number is ever reused.
//! * **Single-holder leases.** [`Store::lease_acquire`] runs under
//!   `BEGIN IMMEDIATE`, so of two concurrent acquisitions on one path exactly
//!   one succeeds and the other is told who holds it.
//! * **Write-ahead outbox.** [`Store::enqueue`] commits a frame to disk before
//!   any send is attempted, so a crash at any point loses no message and a
//!   duplicate send is deduplicated by the primary key.

#![deny(missing_docs)]

pub mod event_store;
pub mod projections;
#[cfg(test)]
mod repair_journal_fixture;
pub mod schema;

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use peerpact_proto::ErrorCode;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};

/// How long the outbox keeps an unacknowledged frame before it may be dropped
/// (spec G2: `OUTBOX_RETENTION_DAYS`).
pub const OUTBOX_RETENTION_DAYS: u64 = 7;

/// How long SQLite waits for a competing write lock before reporting busy.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum bounded retries on `SQLITE_BUSY` / `SQLITE_LOCKED` during open/init.
const INIT_MAX_RETRIES: usize = 5;

/// What happened to an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditResult {
    /// The action completed.
    Ok,
    /// The action was refused by policy.
    Denied,
    /// The action was attempted and failed.
    Error,
}

impl AuditResult {
    /// The stable database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// A failure from the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite returned `SQLITE_BUSY` or `SQLITE_LOCKED`; the caller may retry.
    #[error("store busy: {0}")]
    Busy(String),
    /// The database rejected a statement.
    #[error("database error: {0}")]
    Sqlx(sqlx::Error),
    /// A protocol-level refusal, e.g. a revoked peer.
    #[error("{0}")]
    Protocol(#[from] peerpact_proto::ProtoError),
    /// The path is leased by another holder.
    #[error("path {rel_path} is leased by {holder} until {expires_at}")]
    LeaseHeld {
        /// The current holder's fingerprint.
        holder: String,
        /// The path in question.
        rel_path: String,
        /// When the lease expires, milliseconds since the Unix epoch.
        expires_at: i64,
    },
    /// The project or channel does not exist on this replica.
    #[error("unknown {kind}: {id}")]
    Unknown {
        /// What was looked up, e.g. `"project"`.
        kind: &'static str,
        /// The id that was not found.
        id: String,
    },
    /// The database additive schema is newer than this binary understands.
    #[error("unsupported schema version {found}; maximum supported is {max_supported}")]
    UnsupportedSchemaVersion {
        /// Version found in the migration ledger or requested by the caller.
        found: u32,
        /// Highest version supported by this binary.
        max_supported: u32,
    },
    /// A stored migration name or checksum differs from the binary's migration.
    #[error(
        "migration checksum/name mismatch at version {version}: expected {expected}, found {found}"
    )]
    MigrationChecksumMismatch {
        /// Migration version.
        version: u32,
        /// Expected checksum.
        expected: String,
        /// Stored checksum.
        found: String,
    },
    /// A migration step failed and its transaction was rolled back.
    #[error("migration {version} failed: {message}")]
    MigrationFailed {
        /// Migration version.
        version: u32,
        /// Bounded error description.
        message: String,
    },
    /// Event append expected a stale or future stream version.
    #[error(
        "stream {stream_kind}/{stream_id} version conflict: expected {expected}, actual {actual}"
    )]
    StreamVersionConflict {
        /// Stream family.
        stream_kind: String,
        /// Stream identifier.
        stream_id: String,
        /// Expected stream version.
        expected: i64,
        /// Current stream version.
        actual: i64,
    },
    /// A local event envelope failed schema, size, or secret/path validation.
    #[error("invalid local event: {0}")]
    EventValidation(String),
    /// A value read back from the database did not parse.
    #[error("corrupt row: {0}")]
    Corrupt(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        if is_sqlite_busy(&err) {
            Self::Busy(err.to_string())
        } else {
            Self::Sqlx(err)
        }
    }
}

/// Return `true` when `err` represents SQLite lock contention (`SQLITE_BUSY` or
/// `SQLITE_LOCKED`).
#[must_use]
pub fn is_sqlite_busy(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        if let Some(code) = db_err.code() {
            if code == "5" || code == "6" {
                return true;
            }
            if let Ok(num) = code.parse::<u32>() {
                let primary = num & 0xff;
                if primary == 5 || primary == 6 {
                    return true;
                }
            }
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("database is locked") || msg.contains("database table is locked")
}

fn is_missing_table_error(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return db_err
            .message()
            .to_ascii_lowercase()
            .contains("no such table");
    }
    false
}

impl StoreError {
    /// Return `true` when this failure was caused by SQLite lock contention
    /// (`SQLITE_BUSY` or `SQLITE_LOCKED`) and may succeed on retry.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        match self {
            Self::Busy(_) => true,
            Self::Sqlx(err) => is_sqlite_busy(err),
            Self::Protocol(_)
            | Self::LeaseHeld { .. }
            | Self::Unknown { .. }
            | Self::Corrupt(_)
            | Self::UnsupportedSchemaVersion { .. }
            | Self::MigrationChecksumMismatch { .. }
            | Self::MigrationFailed { .. }
            | Self::StreamVersionConflict { .. }
            | Self::EventValidation(_) => false,
        }
    }

    /// The protocol error code this failure maps onto, when it has one.
    ///
    /// Infrastructure failures (a disk error, lock contention, a missing row)
    /// return `None`: they are not part of the twelve-code wire vocabulary and
    /// must not be dressed up as one.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::LeaseHeld { .. } => Some(ErrorCode::LeaseHeld),
            Self::Protocol(e) => Some(e.code),
            Self::Busy(_)
            | Self::Sqlx(_)
            | Self::Unknown { .. }
            | Self::Corrupt(_)
            | Self::UnsupportedSchemaVersion { .. }
            | Self::MigrationChecksumMismatch { .. }
            | Self::MigrationFailed { .. }
            | Self::StreamVersionConflict { .. }
            | Self::EventValidation(_) => None,
        }
    }
}

/// A held file lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The project the path belongs to.
    pub project_id: String,
    /// POSIX relative path inside the workspace binding.
    pub rel_path: String,
    /// The holder's fingerprint.
    pub holder_fp: String,
    /// When the lease was acquired, milliseconds since the Unix epoch.
    pub acquired_at: i64,
    /// When the lease expires, milliseconds since the Unix epoch.
    pub expires_at: i64,
}

/// A row of the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic row id.
    pub entry_id: i64,
    /// Who acted: `"system"`, `"user"`, or a fingerprint.
    pub actor: String,
    /// What they did, e.g. `"lease.acquire"`.
    pub action: String,
    /// What they did it to.
    pub target: Option<String>,
    /// The outcome.
    pub result: String,
    /// Free-form JSON detail.
    pub detail_json: Option<String>,
    /// When it happened, milliseconds since the Unix epoch.
    pub created_at: i64,
}

/// A board message as stored locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    /// The message id.
    pub msg_id: String,
    /// The project.
    pub project_id: String,
    /// The channel.
    pub channel_id: String,
    /// The sequencer-assigned number, if any.
    pub seq: Option<i64>,
    /// The author's fingerprint.
    pub author_fp: String,
    /// The message kind.
    pub kind: String,
    /// The plaintext JSON body.
    pub body_json: String,
    /// The sequence number this message replies to.
    pub ref_seq: Option<i64>,
    /// Creation time at the author.
    pub created_at: i64,
    /// Arrival time on this replica.
    pub received_at: i64,
}

/// A message about to be written to the replica.
///
/// Borrowed rather than owned so the tool layer can build one from the strings
/// it already has, and grouped rather than passed as ten arguments so a caller
/// cannot put `author_fp` where `kind` goes and still compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMessage<'a> {
    /// The message id, unique per replica.
    pub msg_id: &'a str,
    /// The project.
    pub project_id: &'a str,
    /// The channel.
    pub channel_id: &'a str,
    /// The sequencer-assigned number, if any.
    pub seq: Option<i64>,
    /// The author's fingerprint.
    pub author_fp: &'a str,
    /// The message kind.
    pub kind: &'a str,
    /// The plaintext JSON body.
    pub body_json: &'a str,
    /// The sequence number this message replies to.
    pub ref_seq: Option<i64>,
    /// Creation time at the author.
    pub created_at: i64,
}

/// The local replica.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    /// Open (or create) the replica at `path`, apply the frozen v1 schema if needed,
    /// and return it. Additive migrations are validated read-only but not applied.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`] when the file
    /// cannot be opened or the schema cannot be applied, and fails closed on an
    /// unsupported additive schema or migration checksum mismatch.
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_internal(path, false).await
    }

    /// Open (or create) the replica and apply all supported additive migrations.
    /// The v1 `local_device.schema_version` compatibility floor remains `"1"`.
    ///
    /// # Errors
    ///
    /// Returns a store error when opening or applying the additive migration fails.
    pub async fn open_with_additive_migrations(path: &Path) -> Result<Self, StoreError> {
        Self::open_internal(path, true).await
    }

    async fn open_internal(path: &Path, apply_additive: bool) -> Result<Self, StoreError> {
        let opts = Self::connect_options()
            .filename(path)
            .create_if_missing(true);
        let pool = retry_on_busy(|| async {
            SqlitePoolOptions::new()
                .max_connections(8)
                .connect_with(opts.clone())
                .await
                .map_err(StoreError::from)
        })
        .await?;
        let store = Self::init(pool).await?;
        if apply_additive {
            store.apply_additive_migrations().await?;
        }
        Ok(store)
    }

    /// Open a single-connection in-memory replica. Intended for tests and for
    /// ephemeral probes; production uses [`Store::open`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`] when the
    /// connection or schema fails.
    pub async fn open_in_memory() -> Result<Self, StoreError> {
        let opts = Self::connect_options().filename(":memory:");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        Self::init(pool).await
    }

    /// Open a single-connection in-memory replica and apply v2/v3 additive migrations.
    ///
    /// # Errors
    ///
    /// Returns a store error when connection, v1 schema, or additive migration fails.
    pub async fn open_in_memory_with_additive_migrations() -> Result<Self, StoreError> {
        let store = Self::open_in_memory().await?;
        store.apply_additive_migrations().await?;
        Ok(store)
    }

    fn connect_options() -> SqliteConnectOptions {
        SqliteConnectOptions::new()
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT)
    }

    async fn init(pool: SqlitePool) -> Result<Self, StoreError> {
        retry_on_busy(|| Self::check_and_migrate(&pool)).await?;
        Ok(Self { pool })
    }

    async fn check_and_migrate(pool: &SqlitePool) -> Result<(), StoreError> {
        let mut conn = pool.acquire().await?;
        let version: Result<Option<String>, sqlx::Error> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE k = 'schema_version'")
                .fetch_optional(&mut *conn)
                .await;
        let needs_migrate = match version {
            Ok(Some(v)) => v != schema::SCHEMA_VERSION,
            Ok(None) => true,
            Err(err) => {
                if is_sqlite_busy(&err) {
                    return Err(StoreError::from(err));
                }
                if is_missing_table_error(&err) {
                    true
                } else {
                    return Err(StoreError::from(err));
                }
            }
        };
        if needs_migrate {
            schema::migrate(&mut conn).await?;
        }
        drop(conn);
        // Read-only ledger validation preserves exact v1-only open behavior while
        // rejecting newer/tampered additive databases before any caller uses them.
        schema::inspect_additive_schema(pool).await?;
        Ok(())
    }

    /// Apply all supported additive migrations up to v3.
    ///
    /// # Errors
    ///
    /// Returns a store error on migration failure or unsupported/tampered schema.
    pub async fn apply_additive_migrations(&self) -> Result<u32, StoreError> {
        self.apply_additive_migrations_up_to(schema::CURRENT_ADDITIVE_SCHEMA_VERSION)
            .await
    }

    /// Apply additive migrations sequentially through `target_version`.
    ///
    /// # Errors
    ///
    /// Returns a store error on migration failure or unsupported/tampered schema.
    pub async fn apply_additive_migrations_up_to(
        &self,
        target_version: u32,
    ) -> Result<u32, StoreError> {
        schema::apply_additive_migrations_with_specs(
            &self.pool,
            &schema::ADDITIVE_MIGRATIONS,
            target_version,
        )
        .await
    }

    /// Highest additive migration version currently applied (`1` for v1-only).
    ///
    /// # Errors
    ///
    /// Returns a store error when ledger inspection fails.
    pub async fn additive_schema_version(&self) -> Result<u32, StoreError> {
        schema::inspect_additive_schema(&self.pool).await
    }

    /// Whether the additive durable event journal is installed.
    ///
    /// # Errors
    ///
    /// Returns a store error when ledger inspection fails.
    pub async fn has_additive_event_store(&self) -> Result<bool, StoreError> {
        Ok(self.additive_schema_version().await? >= 2)
    }

    /// The underlying pool, for callers that need a bespoke query.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// The active journal mode, as SQLite reports it (lowercase, e.g. `"wal"`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the pragma cannot be read.
    pub async fn journal_mode(&self) -> Result<String, StoreError> {
        let row = sqlx::query("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await?;
        let mode: String = row.try_get(0)?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Whether foreign key enforcement is on for this connection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the pragma cannot be read.
    pub async fn foreign_keys_enabled(&self) -> Result<bool, StoreError> {
        let value: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&self.pool)
            .await?;
        Ok(value != 0)
    }

    /// Every table name in the schema, sorted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when `sqlite_master` cannot be read.
    pub async fn table_names(&self) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row.try_get::<String, _>(0)?);
        }
        Ok(out)
    }

    /// Read a local-only key from `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn get_local(&self, key: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT v FROM local_device WHERE k = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            None => Ok(None),
            Some(row) => Ok(Some(row.try_get::<String, _>(0)?)),
        }
    }

    /// Write a local-only key into `local_device`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn set_local(&self, key: &str, value: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Register a project, or update its name and repo if it already exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn upsert_project(
        &self,
        project_id: &str,
        name: &str,
        repo_url: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        sqlx::query(
            "INSERT INTO projects (project_id, name, repo_url, last_seq, created_at, updated_at)
             VALUES (?, ?, ?, 0, ?, ?)
             ON CONFLICT(project_id) DO UPDATE SET
               name = excluded.name,
               repo_url = excluded.repo_url,
               updated_at = excluded.updated_at",
        )
        .bind(project_id)
        .bind(name)
        .bind(repo_url)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Register a channel if it is not present yet.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails, for example because
    /// the project does not exist (foreign key) or the name is taken.
    pub async fn ensure_channel(
        &self,
        channel_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO channels (channel_id, project_id, name, created_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(project_id, name) DO NOTHING",
        )
        .bind(channel_id)
        .bind(project_id)
        .bind(name)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The next sequence number for `(project_id, channel_id)`.
    ///
    /// The first call for a channel returns `1`; each later call returns exactly
    /// one more than the last, whatever the order of concurrent callers. The
    /// counter lives in `local_device`, so the replicated schema stays exactly
    /// as specified.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the counter cannot be read or written,
    /// and [`StoreError::Corrupt`] when the stored counter is not an integer.
    pub async fn next_seq(&self, project_id: &str, channel_id: &str) -> Result<u64, StoreError> {
        let key = format!("seq.{project_id}.{channel_id}");
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = Self::bump_counter(&mut conn, &key).await;
        match outcome {
            Ok(value) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(value)
            }
            Err(err) => {
                // The original failure is the useful one; the connection is
                // discarded by the pool either way.
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    async fn bump_counter(conn: &mut sqlx::SqliteConnection, key: &str) -> Result<u64, StoreError> {
        let current: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
            .bind(key)
            .fetch_optional(&mut *conn)
            .await?;
        let next = match current {
            None => 1u64,
            Some(text) => {
                let parsed: u64 = text
                    .parse()
                    .map_err(|_| StoreError::Corrupt(format!("sequence counter {text}")))?;
                parsed
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Corrupt("sequence counter overflow".to_owned()))?
            }
        };
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(key)
        .bind(next.to_string())
        .execute(&mut *conn)
        .await?;
        Ok(next)
    }

    /// Acquire or renew the lease on `(project_id, rel_path)`.
    ///
    /// Runs under `BEGIN IMMEDIATE`. A live lease held by another fingerprint is
    /// a [`StoreError::LeaseHeld`]; an expired one is taken over; the same
    /// holder renews in place.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, [`StoreError::LeaseHeld`] when
    /// another live holder has the path, and [`StoreError::Sqlx`] if the
    /// transaction fails.
    pub async fn lease_acquire(
        &self,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        ttl_s: u64,
    ) -> Result<Lease, StoreError> {
        self.lease_acquire_with_reason(project_id, rel_path, holder_fp, ttl_s, None)
            .await
    }

    /// Acquire or renew a single-holder file lease with an optional `reason`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, [`StoreError::LeaseHeld`] when
    /// another live holder has the path, and [`StoreError::Sqlx`] if the
    /// transaction fails.
    pub async fn lease_acquire_with_reason(
        &self,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        ttl_s: u64,
        reason: Option<&str>,
    ) -> Result<Lease, StoreError> {
        let canonical = peerpact_proto::canonical_lease_key(rel_path)?;
        let now = now_ms();
        let ttl_ms = i64::try_from(ttl_s)
            .map_err(|_| StoreError::Corrupt("ttl overflow".to_owned()))?
            .saturating_mul(1000);
        let expires_at = now.saturating_add(ttl_ms);

        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = Self::acquire_in_tx(
            &mut conn, project_id, &canonical, holder_fp, now, expires_at, reason,
        )
        .await;
        match outcome {
            Ok(lease) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(lease)
            }
            Err(err) => {
                // Keep the original error.
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    async fn acquire_in_tx(
        conn: &mut sqlx::SqliteConnection,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        now: i64,
        expires_at: i64,
        reason: Option<&str>,
    ) -> Result<Lease, StoreError> {
        let existing = sqlx::query(
            "SELECT holder_fp, acquired_at, expires_at FROM file_leases
             WHERE project_id = ? AND rel_path = ?",
        )
        .bind(project_id)
        .bind(rel_path)
        .fetch_optional(&mut *conn)
        .await?;

        let acquired_at = match existing {
            None => {
                sqlx::query(
                    "INSERT INTO file_leases
                       (project_id, rel_path, holder_fp, acquired_at, expires_at, reason)
                     VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(project_id)
                .bind(rel_path)
                .bind(holder_fp)
                .bind(now)
                .bind(expires_at)
                .bind(reason)
                .execute(&mut *conn)
                .await?;
                now
            }
            Some(row) => {
                let current_holder: String = row.try_get("holder_fp")?;
                let current_acquired: i64 = row.try_get("acquired_at")?;
                let current_expires: i64 = row.try_get("expires_at")?;
                let same_holder = current_holder == holder_fp;
                if !same_holder && current_expires > now {
                    return Err(StoreError::LeaseHeld {
                        holder: current_holder,
                        rel_path: rel_path.to_owned(),
                        expires_at: current_expires,
                    });
                }
                let acquired_at = if same_holder { current_acquired } else { now };
                sqlx::query(
                    "UPDATE file_leases
                     SET holder_fp = ?, acquired_at = ?, expires_at = ?, reason = ?
                     WHERE project_id = ? AND rel_path = ?",
                )
                .bind(holder_fp)
                .bind(acquired_at)
                .bind(expires_at)
                .bind(reason)
                .bind(project_id)
                .bind(rel_path)
                .execute(&mut *conn)
                .await?;
                acquired_at
            }
        };

        Ok(Lease {
            project_id: project_id.to_owned(),
            rel_path: rel_path.to_owned(),
            holder_fp: holder_fp.to_owned(),
            acquired_at,
            expires_at,
        })
    }

    /// Release a lease held by `holder_fp`.
    ///
    /// Releasing a path nobody holds is a no-op. Releasing someone else's live
    /// lease is [`StoreError::LeaseHeld`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, [`StoreError::LeaseHeld`] when
    /// another holder owns the path, and [`StoreError::Sqlx`] if the
    /// transaction fails.
    pub async fn lease_release(
        &self,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
    ) -> Result<(), StoreError> {
        let canonical = peerpact_proto::canonical_lease_key(rel_path)?;
        let now = now_ms();
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        let outcome = Self::release_in_tx(&mut conn, project_id, &canonical, holder_fp, now).await;
        match outcome {
            Ok(()) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(())
            }
            Err(err) => {
                // Keep the original error.
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                Err(err)
            }
        }
    }

    async fn release_in_tx(
        conn: &mut sqlx::SqliteConnection,
        project_id: &str,
        rel_path: &str,
        holder_fp: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let existing = sqlx::query(
            "SELECT holder_fp, expires_at FROM file_leases WHERE project_id = ? AND rel_path = ?",
        )
        .bind(project_id)
        .bind(rel_path)
        .fetch_optional(&mut *conn)
        .await?;
        match existing {
            None => Ok(()),
            Some(row) => {
                let current_holder: String = row.try_get("holder_fp")?;
                let current_expires: i64 = row.try_get("expires_at")?;
                if current_holder != holder_fp && current_expires > now {
                    return Err(StoreError::LeaseHeld {
                        holder: current_holder,
                        rel_path: rel_path.to_owned(),
                        expires_at: current_expires,
                    });
                }
                sqlx::query("DELETE FROM file_leases WHERE project_id = ? AND rel_path = ?")
                    .bind(project_id)
                    .bind(rel_path)
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            }
        }
    }

    /// Read a lease without taking it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Protocol`] when `rel_path` fails lease-key
    /// canonicalization or policy checks, and [`StoreError::Sqlx`] when the
    /// query fails.
    pub async fn lease_get(
        &self,
        project_id: &str,
        rel_path: &str,
    ) -> Result<Option<Lease>, StoreError> {
        let canonical = peerpact_proto::canonical_lease_key(rel_path)?;
        let row = sqlx::query(
            "SELECT holder_fp, acquired_at, expires_at FROM file_leases
             WHERE project_id = ? AND rel_path = ?",
        )
        .bind(project_id)
        .bind(&canonical)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            None => Ok(None),
            Some(row) => Ok(Some(Lease {
                project_id: project_id.to_owned(),
                rel_path: canonical,
                holder_fp: row.try_get("holder_fp")?,
                acquired_at: row.try_get("acquired_at")?,
                expires_at: row.try_get("expires_at")?,
            })),
        }
    }

    /// Write a frame to the outbox before it is sent.
    ///
    /// Re-enqueuing an existing `msg_id` is a no-op: the first payload wins and
    /// the ack state is preserved, so a retry cannot resurrect an acked message.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn enqueue(
        &self,
        msg_id: &str,
        project_id: &str,
        frame: &[u8],
    ) -> Result<(), StoreError> {
        self.enqueue_to(msg_id, project_id, None, frame).await
    }

    /// Write a frame destined for one peer to the outbox.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn enqueue_to(
        &self,
        msg_id: &str,
        project_id: &str,
        peer_fp: Option<&str>,
        frame: &[u8],
    ) -> Result<(), StoreError> {
        let now = now_ms();
        sqlx::query(
            "INSERT INTO outbox
               (msg_id, project_id, peer_fp, frame_blob, attempts, next_attempt_at, acked_at, created_at)
             VALUES (?, ?, ?, ?, 0, ?, NULL, ?)
             ON CONFLICT(msg_id) DO NOTHING",
        )
        .bind(msg_id)
        .bind(project_id)
        .bind(peer_fp)
        .bind(frame)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically enqueue an authenticated artifact data frame and its local
    /// audit marker. Only this explicit path is eligible for post-ACK payload
    /// compaction; ordinary messages retain their existing bytes and semantics.
    /// Reusing an existing message id does not relabel or overwrite it.
    /// # Errors
    /// Returns a store error when the transaction fails.
    pub async fn enqueue_artifact_data_to(
        &self,
        msg_id: &str,
        project_id: &str,
        peer_fp: &str,
        frame: &[u8],
        transfer_id: &str,
        index: u32,
    ) -> Result<(), StoreError> {
        let now = now_ms();
        let mut tx = self.pool.begin().await?;
        let inserted=sqlx::query(
            "INSERT INTO outbox (msg_id,project_id,peer_fp,frame_blob,attempts,next_attempt_at,acked_at,created_at)
             VALUES (?,?,?,?,0,?,NULL,?) ON CONFLICT(msg_id) DO NOTHING")
            .bind(msg_id).bind(project_id).bind(peer_fp).bind(frame).bind(now).bind(now)
            .execute(&mut *tx).await?;
        if inserted.rows_affected() == 1 {
            let marker = serde_json::json!({"state":"pending","transfer_id":transfer_id,"index":index,"project_id":project_id,"peer_fp":peer_fp});
            sqlx::query("INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v")
             .bind(format!("artifact.outbox.{msg_id}")).bind(marker.to_string()).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Mark a frame as acknowledged by its peer.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the update fails.
    pub async fn ack(&self, msg_id: &str) -> Result<(), StoreError> {
        let key = format!("artifact.outbox.{msg_id}");
        if self.get_local(&key).await?.is_none() {
            // Ordinary outbox retains its exact old payload.
            sqlx::query("UPDATE outbox SET acked_at = ? WHERE msg_id = ? AND acked_at IS NULL")
                .bind(now_ms())
                .bind(msg_id)
                .execute(&self.pool)
                .await?;
            return Ok(());
        }
        let at = now_ms();
        let mut tx = self.pool.begin().await?;
        // Acquire the write lock before reading the actual ACKed payload. A
        // concurrent reseal cannot change the digest after this point.
        let payload: Option<Vec<u8>> = sqlx::query_scalar(
            "UPDATE outbox SET acked_at=? WHERE msg_id=? AND acked_at IS NULL RETURNING frame_blob",
        )
        .bind(at)
        .bind(msg_id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(payload) = payload {
            let value: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
                .bind(&key)
                .fetch_one(&mut *tx)
                .await?;
            let mut marker: serde_json::Value = serde_json::from_str(&value).map_err(|_| {
                StoreError::Protocol(peerpact_proto::ProtoError::new(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "artifact outbox marker malformed",
                ))
            })?;
            if marker.get("state").and_then(serde_json::Value::as_str) != Some("pending") {
                return Err(StoreError::Protocol(peerpact_proto::ProtoError::new(
                    peerpact_proto::ErrorCode::HashMismatch,
                    "artifact outbox marker state invalid",
                )));
            }
            marker["state"] = serde_json::json!("acked");
            marker["sealed_blake3"] =
                serde_json::json!(blake3::hash(&payload).to_hex().to_string());
            marker["sealed_bytes"] = serde_json::json!(payload.len());
            marker["acked_at"] = serde_json::json!(at);
            sqlx::query("UPDATE local_device SET v=? WHERE k=?")
                .bind(marker.to_string())
                .bind(&key)
                .execute(&mut *tx)
                .await?;
            // Keep msg_id, recipient, project and ACK time; reclaim only the
            // large authenticated artifact payload. No pending bytes are cleared.
            sqlx::query("UPDATE outbox SET frame_blob=X'' WHERE msg_id=? AND acked_at=?")
                .bind(msg_id)
                .bind(at)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Count frames still waiting for an ack.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn pending_count(&self) -> Result<i64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    /// Record how many times a frame has been attempted and when to try again.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the update fails.
    pub async fn record_attempt(
        &self,
        msg_id: &str,
        next_attempt_at: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ? WHERE msg_id = ?",
        )
        .bind(next_attempt_at)
        .bind(msg_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The retained payload and attempt count of an outbox row. An acknowledged
    /// compacted artifact payload is absent; its audit marker and ACK row remain.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn outbox_frame(&self, msg_id: &str) -> Result<Option<(Vec<u8>, i64)>, StoreError> {
        let row = sqlx::query("SELECT frame_blob, attempts FROM outbox WHERE msg_id = ? AND NOT (acked_at IS NOT NULL AND length(frame_blob)=0 AND EXISTS(SELECT 1 FROM local_device WHERE k='artifact.outbox.'||outbox.msg_id))")
            .bind(msg_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            None => Ok(None),
            Some(row) => {
                let blob: Vec<u8> = row.try_get("frame_blob")?;
                let attempts: i64 = row.try_get("attempts")?;
                Ok(Some((blob, attempts)))
            }
        }
    }

    /// Append an entry to the local audit log.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        result: AuditResult,
        detail_json: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, result, detail_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(result.as_str())
        .bind(detail_json)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The most recent `limit` audit entries, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn audit_tail(&self, limit: i64) -> Result<Vec<AuditEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT entry_id, actor, action, target, result, detail_json, created_at
             FROM audit_log ORDER BY entry_id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AuditEntry {
                entry_id: row.try_get("entry_id")?,
                actor: row.try_get("actor")?,
                action: row.try_get("action")?,
                target: row.try_get("target")?,
                result: row.try_get("result")?,
                detail_json: row.try_get("detail_json")?,
                created_at: row.try_get("created_at")?,
            });
        }
        out.reverse();
        Ok(out)
    }

    /// Store a board message. Re-storing the same `msg_id` is a no-op, which is
    /// what makes at-least-once delivery safe.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn insert_message(&self, message: &NewMessage<'_>) -> Result<(), StoreError> {
        self.insert_message_if_new(message).await.map(|_| ())
    }

    /// True only for the writer that inserted this message. A duplicate must
    /// not notify an agent again, even if two transports deliver it concurrently.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the insert fails.
    pub async fn insert_message_if_new(
        &self,
        message: &NewMessage<'_>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "INSERT INTO messages
               (msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq, created_at, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(msg_id) DO NOTHING",
        )
        .bind(message.msg_id)
        .bind(message.project_id)
        .bind(message.channel_id)
        .bind(message.seq)
        .bind(message.author_fp)
        .bind(message.kind)
        .bind(message.body_json)
        .bind(message.ref_seq)
        .bind(message.created_at)
        .bind(now_ms())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Board messages after `since_seq`, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn messages_since(
        &self,
        project_id: &str,
        channel_id: &str,
        since_seq: i64,
        limit: i64,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let rows = sqlx::query(
            "SELECT msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
                    created_at, received_at
             FROM messages
             WHERE project_id = ? AND channel_id = ? AND seq IS NOT NULL AND seq > ?
             ORDER BY seq ASC LIMIT ?",
        )
        .bind(project_id)
        .bind(channel_id)
        .bind(since_seq)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(StoredMessage {
                msg_id: row.try_get("msg_id")?,
                project_id: row.try_get("project_id")?,
                channel_id: row.try_get("channel_id")?,
                seq: row.try_get("seq")?,
                author_fp: row.try_get("author_fp")?,
                kind: row.try_get("kind")?,
                body_json: row.try_get("body_json")?,
                ref_seq: row.try_get("ref_seq")?,
                created_at: row.try_get("created_at")?,
                received_at: row.try_get("received_at")?,
            });
        }
        Ok(out)
    }

    /// The highest sequence number assigned so far for a channel.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] when the query fails.
    pub async fn high_seq(&self, project_id: &str, channel_id: &str) -> Result<i64, StoreError> {
        let key = format!("seq.{project_id}.{channel_id}");
        let value: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        match value {
            None => Ok(0),
            Some(text) => text
                .parse()
                .map_err(|_| StoreError::Corrupt(format!("sequence counter {text}"))),
        }
    }
}

async fn retry_on_busy<T, F, Fut>(mut op: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, StoreError>>,
{
    const BACKOFF_MS: [u64; INIT_MAX_RETRIES] = [20, 40, 80, 120, 160];
    let mut attempt = 0usize;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if err.is_busy() && attempt < INIT_MAX_RETRIES => {
                let base_ms = BACKOFF_MS.get(attempt).copied().unwrap_or(160);
                let jitter_ms = u64::from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |delta| delta.subsec_millis() % 17),
                );
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(base_ms + jitter_ms)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(delta) => i64::try_from(delta.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}
