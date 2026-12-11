//! SQLite lock contention (`SQLITE_BUSY` / `SQLITE_LOCKED`) tests (P0-9).

use std::time::Duration;

use peerpact_store::{is_sqlite_busy, Store, StoreError};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::Connection;

#[tokio::test]
async fn sqlite_busy_maps_to_store_error_busy() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("replica.db");
    let store = Store::open(&path).await?;

    let mut lock_conn = store.pool().acquire().await?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await?;

    let opts = SqliteConnectOptions::new()
        .filename(&path)
        .busy_timeout(Duration::from_millis(50));
    let mut contended = SqliteConnection::connect_with(&opts).await?;

    let raw_err = match sqlx::query("BEGIN IMMEDIATE").execute(&mut contended).await {
        Ok(_) => return Err("expected SQLITE_BUSY under held write lock".into()),
        Err(err) => err,
    };
    assert!(
        is_sqlite_busy(&raw_err),
        "expected busy sqlx error, got {raw_err}"
    );

    let converted = StoreError::from(raw_err);
    assert!(matches!(converted, StoreError::Busy(_)));
    assert!(converted.is_busy());
    assert_eq!(converted.code(), None);

    let raw_err2 = match sqlx::query("BEGIN IMMEDIATE").execute(&mut contended).await {
        Ok(_) => return Err("expected SQLITE_BUSY on second attempt".into()),
        Err(err) => err,
    };
    let wrapped = StoreError::Sqlx(raw_err2);
    assert!(wrapped.is_busy());
    assert_eq!(wrapped.code(), None);

    sqlx::query("ROLLBACK").execute(&mut *lock_conn).await?;
    drop(contended);
    drop(lock_conn);
    Ok(())
}

#[tokio::test]
async fn non_busy_sqlx_error_is_not_classified_as_busy() -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open_in_memory().await?;
    let err = match store
        .ensure_channel("c1", "missing-project", "general")
        .await
    {
        Ok(()) => return Err("expected foreign key error".into()),
        Err(err) => err,
    };
    assert!(matches!(err, StoreError::Sqlx(_)));
    assert!(!err.is_busy());
    assert_eq!(err.code(), None);
    Ok(())
}

#[tokio::test]
async fn concurrent_open_and_reads_succeed_under_write_lock(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("replica.db");
    let primary = Store::open(&path).await?;
    primary.set_local("node_role", "serve").await?;

    let mut lock_conn = primary.pool().acquire().await?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await?;

    let mut handles = Vec::with_capacity(6);
    for _ in 0..6 {
        let db_path = path.clone();
        handles.push(tokio::spawn(async move {
            let cli_store = Store::open(&db_path).await?;
            let val = cli_store.get_local("node_role").await?;
            let tables = cli_store.table_names().await?;
            let mode = cli_store.journal_mode().await?;
            Ok::<_, StoreError>((val, tables.len(), mode))
        }));
    }

    for handle in handles {
        let (val, table_count, mode) =
            tokio::time::timeout(Duration::from_secs(3), handle).await???;
        assert_eq!(val.as_deref(), Some("serve"));
        assert_eq!(table_count, 13);
        assert_eq!(mode, "wal");
    }

    sqlx::query("ROLLBACK").execute(&mut *lock_conn).await?;
    drop(lock_conn);
    Ok(())
}

#[tokio::test]
async fn concurrent_writes_recover_within_busy_timeout() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("replica.db");
    let serve_store = Store::open(&path).await?;
    let cli_store = Store::open(&path).await?;

    let mut lock_conn = serve_store.pool().acquire().await?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *lock_conn)
        .await?;

    let release_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        sqlx::query("COMMIT").execute(&mut *lock_conn).await
    });

    cli_store.set_local("cli_write", "ok").await?;
    let seq = cli_store.next_seq("proj-1", "chan-1").await?;
    assert_eq!(seq, 1);

    release_task.await??;
    assert_eq!(
        serve_store.get_local("cli_write").await?.as_deref(),
        Some("ok")
    );
    Ok(())
}
