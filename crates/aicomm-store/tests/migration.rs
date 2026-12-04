//! Schema and pragma tests (spec M3 step 1, G7).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aicomm_store::schema::{self, TABLES};
use aicomm_store::Store;

#[tokio::test]
async fn open_creates_all_thirteen_tables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let mut names = store.table_names().await.expect("tables");
    names.sort();
    let mut expected: Vec<String> = TABLES.iter().map(|t| (*t).to_owned()).collect();
    expected.sort();

    assert_eq!(names.len(), 13, "expected exactly 13 tables, got {names:?}");
    assert_eq!(names, expected);
}

#[tokio::test]
async fn migration_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("replica.db");

    let first = Store::open(&path).await.expect("first open");
    let first_tables = first.table_names().await.expect("tables");
    drop(first);

    let second = Store::open(&path).await.expect("second open must not fail");
    let second_tables = second.table_names().await.expect("tables");

    assert_eq!(first_tables, second_tables);

    // Applying the script a third time on a live connection must also be a no-op.
    let mut conn = second.pool().acquire().await.expect("acquire");
    schema::migrate(&mut conn).await.expect("re-migrate");
    drop(conn);
    assert_eq!(second.table_names().await.expect("tables").len(), 13);
}

#[tokio::test]
async fn journal_mode_is_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");
    assert_eq!(store.journal_mode().await.expect("journal"), "wal");
}

#[tokio::test]
async fn foreign_keys_are_enforced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");
    assert!(store.foreign_keys_enabled().await.expect("pragma"));

    // A channel for a project that does not exist must be refused.
    let err = store
        .ensure_channel("c1", "no-such-project", "general")
        .await
        .expect_err("foreign key must reject an orphan channel");
    assert!(err.to_string().contains("FOREIGN KEY") || err.to_string().contains("foreign key"));
}

#[tokio::test]
async fn tables_are_strict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let ddl: Vec<String> = store.table_names().await.expect("tables");
    assert_eq!(ddl.len(), 13);

    // STRICT is a table-level property; the schema text is the source of truth.
    let strict_tables = schema::SCHEMA_SQL.matches(") STRICT;").count();
    assert_eq!(strict_tables, 13, "every table must be STRICT");
}

#[tokio::test]
async fn message_index_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let row: (String,) = sqlx::query_as(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_messages_seq'",
    )
    .fetch_one(store.pool())
    .await
    .expect("index row");
    assert_eq!(row.0, "idx_messages_seq");
}
