//! Embedded schema and the migration that applies it.
//!
//! The schema is a single SQL script applied inside one transaction. Every
//! statement is `CREATE ... IF NOT EXISTS`, so running the migration twice is a
//! no-op (spec M3: "migration idempotent").
//!
//! Additive v2/v3 tables are managed by a checksummed ledger in
//! [`ADDITIVE_MIGRATIONS`] running sequentially under `BEGIN IMMEDIATE`, while
//! the 13 v1 tables in [`SCHEMA_SQL`] remain frozen (`OD-01`).

use sqlx::{Executor, Row, SqlitePool};

use crate::{retry_on_busy, StoreError};

/// Current schema version recorded in `local_device` under `'schema_version'`.
pub const SCHEMA_VERSION: &str = "1";

/// The embedded `schema.sql` text.
pub const SCHEMA_SQL: &str = include_str!("schema.sql");

/// The thirteen table names the schema creates, in spec §7.2 order.
pub const TABLES: [&str; 13] = [
    "projects",
    "peers",
    "workspace_bindings",
    "channels",
    "messages",
    "tasks",
    "boost_sessions",
    "file_leases",
    "artifact_blobs",
    "outbox",
    "telemetry_events",
    "audit_log",
    "local_device",
];

/// Frozen v1 baseline table set (`OD-01`).
pub const BASE_TABLES_V1: [&str; 13] = TABLES;

/// Additive v2 table names (`OD-01` approved allocation).
pub const ADDITIVE_TABLES_V2: [&str; 3] = [
    "schema_migrations",
    "local_domain_events",
    "projection_cursors",
];

/// Additive v3 table names (`OD-01` approved allocation).
pub const ADDITIVE_TABLES_V3: [&str; 4] = [
    "thread_projections",
    "turn_projections",
    "turn_item_projections",
    "provider_session_projections",
];

/// Additive v4 table names (`OD-01` approved allocation).
pub const ADDITIVE_TABLES_V4: [&str; 2] = ["checkpoint_projections", "worktree_projections"];

/// Additive v5 private direct-wake tables.
pub const ADDITIVE_TABLES_V5: [&str; 2] = ["direct_wake_grants", "direct_wake_projections"];

/// Additive v7 project membership and clock-watermark tables.
pub const ADDITIVE_TABLES_V7: [&str; 2] = ["project_memberships", "membership_watermarks"];

/// Embedded additive v2 DDL (strict tables, ledger, event journal, cursors).
pub const SCHEMA_V2_SQL: &str = include_str!("schema_v2.sql");

/// Embedded additive v3 DDL (strict local projections).
pub const SCHEMA_V3_SQL: &str = include_str!("schema_v3.sql");

/// Embedded additive v4 DDL (strict checkpoint and worktree projections).
pub const SCHEMA_V4_SQL: &str = include_str!("schema_v4.sql");

/// Embedded additive v5 DDL for direct-wake grants and projections.
pub const SCHEMA_V5_SQL: &str = include_str!("schema_v5.sql");

/// Embedded additive v6 DDL for conversation-scoped wake.
pub const SCHEMA_V6_SQL: &str = include_str!("schema_v6.sql");

/// Embedded additive v7 DDL for outbox pending index and timed memberships.
pub const SCHEMA_V7_SQL: &str = include_str!("schema_v7.sql");

/// Highest additive schema version understood by this binary.
pub const CURRENT_ADDITIVE_SCHEMA_VERSION: u32 = 7;

/// One sequentially applied additive migration step.
#[derive(Debug, Clone, Copy)]
pub struct MigrationSpec {
    /// Monotonic additive schema version (`>= 2`).
    pub version: u32,
    /// Stable migration name recorded in the ledger.
    pub name: &'static str,
    /// SQL DDL applied atomically inside `BEGIN IMMEDIATE`.
    pub sql: &'static str,
}

/// The ordered additive migrations shipped by this binary.
pub const ADDITIVE_MIGRATIONS: [MigrationSpec; 6] = [
    MigrationSpec {
        version: 2,
        name: "additive_v2_event_store_and_migrations",
        sql: SCHEMA_V2_SQL,
    },
    MigrationSpec {
        version: 3,
        name: "additive_v3_local_projections",
        sql: SCHEMA_V3_SQL,
    },
    MigrationSpec {
        version: 4,
        name: "additive_v4_checkpoint_and_worktree_projections",
        sql: SCHEMA_V4_SQL,
    },
    MigrationSpec {
        version: 5,
        name: "additive_v5_direct_wake",
        sql: SCHEMA_V5_SQL,
    },
    MigrationSpec {
        version: 6,
        name: "additive_v6_conversation_wake",
        sql: SCHEMA_V6_SQL,
    },
    MigrationSpec {
        version: 7,
        name: "additive_v7_outbox_index_and_memberships",
        sql: SCHEMA_V7_SQL,
    },
];

/// One row recorded in `schema_migrations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedMigration {
    /// Additive schema version.
    pub version: u32,
    /// Migration name.
    pub name: String,
    /// BLAKE3 hex checksum of the normalized SQL body.
    pub checksum: String,
    /// Application timestamp in milliseconds since Unix epoch.
    pub applied_at: i64,
}

/// Deterministic BLAKE3 hex checksum of a migration SQL body with normalized
/// line endings.
#[must_use]
pub fn migration_checksum(sql: &str) -> String {
    let normalized = sql.replace("\r\n", "\n");
    blake3::hash(normalized.as_bytes()).to_hex().to_string()
}

/// Apply the v1 baseline schema to `conn`.
///
/// # Errors
///
/// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`] if any statement fails.
/// The whole script runs in one transaction, so a partial schema is never left
/// behind.
pub async fn migrate(conn: &mut sqlx::SqliteConnection) -> Result<(), StoreError> {
    let mut tx = sqlx::Connection::begin(conn).await?;
    tx.execute(SCHEMA_SQL).await?;
    sqlx::query(
        "INSERT INTO local_device (k, v) VALUES ('schema_version', ?)
         ON CONFLICT(k) DO UPDATE SET v = excluded.v",
    )
    .bind(SCHEMA_VERSION)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Read-only inspection of additive migration state without taking a write lock.
///
/// Returns `1` when `schema_migrations` does not exist yet. Fails closed on:
/// - a database newer than [`CURRENT_ADDITIVE_SCHEMA_VERSION`],
/// - an unknown version or name recorded in the ledger, or
/// - a mismatched checksum for any applied migration.
///
/// # Errors
///
/// Returns [`StoreError::Sqlx`], [`StoreError::Busy`],
/// [`StoreError::UnsupportedSchemaVersion`],
/// [`StoreError::MigrationChecksumMismatch`], or [`StoreError::MigrationFailed`].
pub async fn inspect_additive_schema(pool: &SqlitePool) -> Result<u32, StoreError> {
    let mut conn = pool.acquire().await?;
    inspect_additive_schema_conn(&mut conn).await
}

async fn inspect_additive_schema_conn(
    conn: &mut sqlx::SqliteConnection,
) -> Result<u32, StoreError> {
    let exists: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master \
         WHERE type = 'table' AND name = 'schema_migrations'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if exists == 0 {
        return Ok(1);
    }

    let rows =
        sqlx::query("SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC")
            .fetch_all(&mut *conn)
            .await?;

    let mut highest = 1u32;
    for row in rows {
        let version_i: i64 = row.try_get("version")?;
        let name: String = row.try_get("name")?;
        let checksum: String = row.try_get("checksum")?;
        let version = u32::try_from(version_i).map_err(|_| StoreError::MigrationFailed {
            version: 0,
            message: format!("invalid negative schema_migrations version {version_i}"),
        })?;
        if version > CURRENT_ADDITIVE_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: version,
                max_supported: CURRENT_ADDITIVE_SCHEMA_VERSION,
            });
        }
        if version < 2 {
            return Err(StoreError::MigrationFailed {
                version,
                message: format!("unexpected v1 or invalid ledger version {version}"),
            });
        }
        let Some(spec) = ADDITIVE_MIGRATIONS.iter().find(|s| s.version == version) else {
            return Err(StoreError::UnsupportedSchemaVersion {
                found: version,
                max_supported: CURRENT_ADDITIVE_SCHEMA_VERSION,
            });
        };
        let expected = migration_checksum(spec.sql);
        if name != spec.name || checksum != expected {
            return Err(StoreError::MigrationChecksumMismatch {
                version,
                expected,
                found: checksum,
            });
        }
        highest = highest.max(version);
    }
    Ok(highest)
}

/// Return the applied additive migration rows in ascending version order.
///
/// # Errors
///
/// Returns [`StoreError::Sqlx`] or [`StoreError::Busy`] when the query fails.
pub async fn list_applied_migrations(
    pool: &SqlitePool,
) -> Result<Vec<AppliedMigration>, StoreError> {
    let mut conn = pool.acquire().await?;
    let exists: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master \
         WHERE type = 'table' AND name = 'schema_migrations'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if exists == 0 {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let version_i: i64 = row.try_get("version")?;
        let version = u32::try_from(version_i)
            .map_err(|_| StoreError::Corrupt(format!("migration version {version_i}")))?;
        out.push(AppliedMigration {
            version,
            name: row.try_get("name")?,
            checksum: row.try_get("checksum")?,
            applied_at: row.try_get("applied_at")?,
        });
    }
    Ok(out)
}

/// Apply pending additive migrations sequentially up to `target_version`.
///
/// Uses a read-only fast path first so already-migrated databases skip taking
/// a write lock. Each pending step runs inside `BEGIN IMMEDIATE` and rolls back
/// atomically on failure or concurrent opener progress.
///
/// # Errors
///
/// Returns [`StoreError::UnsupportedSchemaVersion`],
/// [`StoreError::MigrationChecksumMismatch`], [`StoreError::MigrationFailed`],
/// or [`StoreError::Busy`].
pub async fn apply_additive_migrations_with_specs(
    pool: &SqlitePool,
    specs: &[MigrationSpec],
    target_version: u32,
) -> Result<u32, StoreError> {
    let current = inspect_additive_schema(pool).await?;
    if target_version > CURRENT_ADDITIVE_SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion {
            found: target_version,
            max_supported: CURRENT_ADDITIVE_SCHEMA_VERSION,
        });
    }
    if current >= target_version {
        return Ok(current);
    }

    let mut ordered: Vec<MigrationSpec> = specs
        .iter()
        .copied()
        .filter(|s| s.version >= 2 && s.version <= target_version)
        .collect();
    ordered.sort_by_key(|s| s.version);

    for spec in ordered {
        retry_on_busy(|| apply_single_additive_spec(pool, spec)).await?;
    }

    inspect_additive_schema(pool).await
}

async fn apply_single_additive_spec(
    pool: &SqlitePool,
    spec: MigrationSpec,
) -> Result<(), StoreError> {
    let mut conn = pool.acquire().await?;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

    // Re-check ledger inside the exclusive transaction so concurrent openers
    // safely observe already-applied steps and newer-than-binary schema.
    let exists: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master \
         WHERE type = 'table' AND name = 'schema_migrations'",
    )
    .fetch_one(&mut *conn)
    .await?;

    if exists > 0 {
        let max_ver: Option<i64> = sqlx::query_scalar("SELECT MAX(version) FROM schema_migrations")
            .fetch_one(&mut *conn)
            .await?;
        if let Some(mv) = max_ver {
            let mv_u32 = u32::try_from(mv).map_err(|_| StoreError::MigrationFailed {
                version: spec.version,
                message: format!("invalid negative schema_migrations version {mv}"),
            })?;
            if mv_u32 > CURRENT_ADDITIVE_SCHEMA_VERSION {
                let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(StoreError::UnsupportedSchemaVersion {
                    found: mv_u32,
                    max_supported: CURRENT_ADDITIVE_SCHEMA_VERSION,
                });
            }
        }
        let existing: Option<(String, String)> =
            sqlx::query_as("SELECT name, checksum FROM schema_migrations WHERE version = ?")
                .bind(i64::from(spec.version))
                .fetch_optional(&mut *conn)
                .await?;
        if let Some((name, checksum)) = existing {
            let expected = migration_checksum(spec.sql);
            let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            if name != spec.name || checksum != expected {
                return Err(StoreError::MigrationChecksumMismatch {
                    version: spec.version,
                    expected,
                    found: checksum,
                });
            }
            return Ok(());
        }
    }

    if let Err(err) = conn.execute(spec.sql).await {
        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        let mapped = StoreError::from(err);
        if mapped.is_busy() {
            return Err(mapped);
        }
        return Err(StoreError::MigrationFailed {
            version: spec.version,
            message: mapped.to_string(),
        });
    }

    let checksum = migration_checksum(spec.sql);
    let inserted = sqlx::query(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
         VALUES (?, ?, ?, ?)",
    )
    .bind(i64::from(spec.version))
    .bind(spec.name)
    .bind(&checksum)
    .bind(crate::now_ms())
    .execute(&mut *conn)
    .await;

    if let Err(err) = inserted {
        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        let mapped = StoreError::from(err);
        if mapped.is_busy() {
            return Err(mapped);
        }
        return Err(StoreError::MigrationFailed {
            version: spec.version,
            message: mapped.to_string(),
        });
    }

    if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
        let _rollback = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        let mapped = StoreError::from(err);
        if mapped.is_busy() {
            return Err(mapped);
        }
        return Err(StoreError::MigrationFailed {
            version: spec.version,
            message: mapped.to_string(),
        });
    }

    Ok(())
}
