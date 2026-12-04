//! Embedded schema and the migration that applies it.
//!
//! The schema is a single SQL script applied inside one transaction. Every
//! statement is `CREATE ... IF NOT EXISTS`, so running the migration twice is a
//! no-op (spec M3: "migration idempotent").

use sqlx::{Connection, Executor};

use crate::StoreError;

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

/// Apply the schema to `conn`.
///
/// # Errors
///
/// Returns [`StoreError::Sqlx`] if any statement fails. The whole script runs in
/// one transaction, so a partial schema is never left behind.
pub async fn migrate(conn: &mut sqlx::SqliteConnection) -> Result<(), StoreError> {
    let mut tx = conn.begin().await?;
    tx.execute(SCHEMA_SQL).await?;
    tx.commit().await?;
    Ok(())
}
