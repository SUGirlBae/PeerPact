//! M1-A: Additive SQLite v2/v3 migration tests (OD-01).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use peerpact_store::schema::{
    self, ADDITIVE_MIGRATIONS, ADDITIVE_TABLES_V2, ADDITIVE_TABLES_V3, ADDITIVE_TABLES_V4,
    ADDITIVE_TABLES_V5, ADDITIVE_TABLES_V7, BASE_TABLES_V1, CURRENT_ADDITIVE_SCHEMA_VERSION,
};
use peerpact_store::{Store, StoreError};

async fn all_table_strict_flags(store: &Store) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT name, strict FROM pragma_table_list \
         WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%' \
         ORDER BY name",
    )
    .fetch_all(store.pool())
    .await
    .expect("pragma_table_list")
}

#[tokio::test]
async fn v1_frozen_exact_13_and_additive_v3_tables_are_strict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_v3.db");

    // Plain Store::open MUST preserve exact v1 13-table baseline for compatibility.
    let v1_only = Store::open(&path).await.expect("open v1");
    assert_eq!(v1_only.additive_schema_version().await.expect("ver"), 1);
    assert!(!v1_only.has_additive_event_store().await.expect("has v2"));
    let v1_names = v1_only.table_names().await.expect("tables");
    assert_eq!(
        v1_names.len(),
        13,
        "plain Store::open stays exact 13 v1 tables"
    );
    drop(v1_only);

    // Upgrading v1 -> v3 adds exactly 7 STRICT additive tables and preserves all 13 v1 tables.
    let v3 = Store::open_with_additive_migrations(&path)
        .await
        .expect("open v3");
    assert_eq!(
        v3.additive_schema_version().await.expect("ver"),
        CURRENT_ADDITIVE_SCHEMA_VERSION
    );
    assert!(v3.has_additive_event_store().await.expect("has v2"));
    // local_device.schema_version stays "1" (v1 compatibility floor).
    assert_eq!(
        v3.get_local("schema_version")
            .await
            .expect("local")
            .as_deref(),
        Some(schema::SCHEMA_VERSION)
    );

    let all = all_table_strict_flags(&v3).await;
    assert_eq!(
        all.len(),
        13 + 3 + 4 + 2 + 2 + 2,
        // 13 v1 + 3 v2 + 4 v3 + 2 v4 + 2 v5 + 2 v7 (project_memberships, membership_watermarks)
        "expected 26 tables total, got {all:?}"
    );
    assert!(
        all.iter().all(|(_, strict)| *strict == 1),
        "every table must be STRICT: {all:?}"
    );

    let names: Vec<String> = all.iter().map(|(n, _)| n.clone()).collect();
    for base in BASE_TABLES_V1 {
        assert!(names.iter().any(|n| n == base), "missing v1 table {base}");
    }
    for add in ADDITIVE_TABLES_V2
        .iter()
        .chain(ADDITIVE_TABLES_V3.iter())
        .chain(ADDITIVE_TABLES_V4.iter())
        .chain(ADDITIVE_TABLES_V5.iter())
        .chain(ADDITIVE_TABLES_V7.iter())
    {
        assert!(
            names.iter().any(|n| n == add),
            "missing additive table {add}"
        );
    }
    // Frozen SCHEMA_SQL untouched: exactly 13 STRICT tables.
    assert_eq!(schema::SCHEMA_SQL.matches(") STRICT;").count(), 13);
    assert_eq!(
        schema::SCHEMA_V2_SQL.matches(") STRICT;").count(),
        ADDITIVE_TABLES_V2.len()
    );
    assert_eq!(
        schema::SCHEMA_V3_SQL.matches(") STRICT;").count(),
        ADDITIVE_TABLES_V3.len()
    );
    assert_eq!(
        schema::SCHEMA_V4_SQL.matches(") STRICT;").count(),
        ADDITIVE_TABLES_V4.len(),
        "OD-01 v4 adds exactly two STRICT tables"
    );
    assert_eq!(
        schema::SCHEMA_V5_SQL.matches(") STRICT;").count(),
        ADDITIVE_TABLES_V5.len()
    );
    assert_eq!(
        schema::SCHEMA_V7_SQL.matches(") STRICT;").count(),
        ADDITIVE_TABLES_V7.len()
    );
    assert_eq!(ADDITIVE_MIGRATIONS.len(), 6);
}

#[tokio::test]
async fn additive_migration_is_stepwise_and_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_step.db");

    let v1 = Store::open(&path).await.expect("open v1");
    assert_eq!(v1.table_names().await.expect("t").len(), 13);
    // Step to v2 only.
    assert_eq!(
        v1.apply_additive_migrations_up_to(2).await.expect("to v2"),
        2
    );
    assert_eq!(v1.additive_schema_version().await.expect("ver"), 2);
    assert_eq!(v1.table_names().await.expect("t").len(), 16);
    assert!(v1.has_additive_event_store().await.expect("has v2"));

    // Re-run up to v2 is a no-op.
    assert_eq!(
        v1.apply_additive_migrations_up_to(2).await.expect("re v2"),
        2
    );
    // Step to v7.
    assert_eq!(v1.apply_additive_migrations().await.expect("to v7"), 7);
    assert_eq!(v1.additive_schema_version().await.expect("ver"), 7);
    assert_eq!(v1.table_names().await.expect("t").len(), 26);
    drop(v1);

    // Re-open with additive migrations repeated is idempotent.
    let again = Store::open_with_additive_migrations(&path)
        .await
        .expect("reopen");
    assert_eq!(again.additive_schema_version().await.expect("ver"), 7);
    assert_eq!(again.table_names().await.expect("t").len(), 26);
}

#[tokio::test]
async fn concurrent_open_with_additive_migrations_succeeds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_concurrent.db");
    // Seed v1 first.
    drop(Store::open(&path).await.expect("seed"));

    let mut handles = Vec::new();
    for _ in 0..6 {
        let p = path.clone();
        handles.push(tokio::spawn(async move {
            Store::open_with_additive_migrations(&p).await
        }));
    }
    for h in handles {
        let store = h.await.expect("join").expect("concurrent open");
        assert_eq!(store.additive_schema_version().await.expect("ver"), 7);
    }
}

#[tokio::test]
async fn reopen_with_additive_migrations_skips_writes_under_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_lock.db");
    let store = Store::open_with_additive_migrations(&path)
        .await
        .expect("open v7");
    assert_eq!(store.additive_schema_version().await.expect("ver"), 7);

    let mut lock_conn = store.pool().acquire().await.expect("acquire");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await
        .expect("begin immediate");

    let reopened = tokio::time::timeout(
        Duration::from_secs(3),
        Store::open_with_additive_migrations(&path),
    )
    .await
    .expect("must not block under write lock")
    .expect("reopen");
    assert_eq!(reopened.additive_schema_version().await.expect("ver"), 7);

    sqlx::query("ROLLBACK")
        .execute(&mut *lock_conn)
        .await
        .expect("rollback");
}

#[tokio::test]
async fn failed_migration_step_rolls_back_with_zero_partial_tables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_crash.db");
    let store = Store::open(&path).await.expect("open v1");
    store
        .apply_additive_migrations_up_to(2)
        .await
        .expect("to v2");
    drop(store);

    let store = Store::open(&path).await.expect("reopen v1");
    let bad_specs = [
        schema::ADDITIVE_MIGRATIONS[0],
        schema::MigrationSpec {
            version: 3,
            name: "broken_v3",
            sql: "CREATE TABLE partial_should_rollback (x INTEGER) STRICT; THIS IS INVALID SQL;",
        },
    ];
    let err = schema::apply_additive_migrations_with_specs(store.pool(), &bad_specs, 3)
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, StoreError::MigrationFailed { version: 3, .. }),
        "expected MigrationFailed(3), got {err:?}"
    );
    // Rolled back: no partial table and ledger did not advance to 3.
    let names = store.table_names().await.expect("tables");
    assert!(
        !names.iter().any(|n| n == "partial_should_rollback"),
        "partial table leaked: {names:?}"
    );
    assert_eq!(store.additive_schema_version().await.expect("ver"), 2);
}

#[tokio::test]
async fn tampered_checksum_fails_closed_on_open_and_additive_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_tamper.db");
    let store = Store::open_with_additive_migrations(&path)
        .await
        .expect("seed v3");
    sqlx::query("UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 2")
        .execute(store.pool())
        .await
        .expect("tamper");
    drop(store);

    let err1 = Store::open(&path)
        .await
        .expect_err("open must reject tampered checksum");
    assert!(
        matches!(
            err1,
            StoreError::MigrationChecksumMismatch { version: 2, .. }
        ),
        "got {err1:?}"
    );
    let err2 = Store::open_with_additive_migrations(&path)
        .await
        .expect_err("additive open must reject tampered checksum");
    assert!(
        matches!(
            err2,
            StoreError::MigrationChecksumMismatch { version: 2, .. }
        ),
        "got {err2:?}"
    );
}

#[tokio::test]
async fn newer_database_version_fails_closed_without_downgrade() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mig_newer.db");
    let store = Store::open_with_additive_migrations(&path)
        .await
        .expect("seed v3");
    sqlx::query(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (99, 'future', 'aaaa', 1)",
    )
    .execute(store.pool())
    .await
    .expect("insert future version");
    drop(store);

    let err1 = Store::open(&path)
        .await
        .expect_err("open must reject newer db");
    assert!(
        matches!(
            err1,
            StoreError::UnsupportedSchemaVersion {
                found: 99,
                max_supported: CURRENT_ADDITIVE_SCHEMA_VERSION
            }
        ),
        "got {err1:?}"
    );
    let err2 = Store::open_with_additive_migrations(&path)
        .await
        .expect_err("additive open must reject newer db");
    assert!(
        matches!(
            err2,
            StoreError::UnsupportedSchemaVersion {
                found: 99,
                max_supported: CURRENT_ADDITIVE_SCHEMA_VERSION
            }
        ),
        "got {err2:?}"
    );
}
