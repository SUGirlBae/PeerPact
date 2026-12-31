//! Deterministic WAL snapshot-isolation tests for scoped project export,
//! orphan message channel checks, and verified transactional restore.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::ErrorCode;
use peerpact_store::{NewMessage, ScopedProjectBackup, Store, StoreError};
use sqlx::Row;
use tokio::sync::oneshot;

const PROJ_A: &str = "proj-a";
const PROJ_B: &str = "proj-b";
const CH_A1: &str = "proj-a:ch-1";
const CH_A2: &str = "proj-a:ch-2";
const CH_B1: &str = "proj-b:ch-1";
const PUBKEY_A_HEX: &str = "abababababababababababababababababababababababababababababababab";
const AUTH_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SIG_GEN1: &str = "01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101";
const SIG_GEN2: &str = "02020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202";

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

fn pin_key_for(project_id: &str) -> String {
    format!(
        "project_membership_authority.v1.{}",
        encode_hex_lower(project_id.as_bytes())
    )
}

async fn seed_initial_project(store: &Store) {
    store
        .upsert_project(PROJ_A, "Project A", None)
        .await
        .unwrap();
    sqlx::query("UPDATE projects SET last_seq = 1, updated_at = 1000 WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(store.pool())
        .await
        .unwrap();
    store.ensure_channel(CH_A1, PROJ_A, "ch-1").await.unwrap();
    store
        .insert_message(&NewMessage {
            msg_id: "msg-a-1",
            project_id: PROJ_A,
            channel_id: CH_A1,
            seq: Some(1),
            author_fp: "aa11bb22",
            kind: "chat",
            body_json: r#"{"text":"before"}"#,
            ref_seq: None,
            created_at: 1000,
        })
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation, op, role,
            issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES (?, ?, 'aa11bb22', ?, 1, 'grant', 'collaborator', 1000, 99999, '{}', ?, 1000)",
    )
    .bind(PROJ_A)
    .bind(PUBKEY_A_HEX)
    .bind(AUTH_HEX)
    .bind(SIG_GEN1)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO membership_watermarks (
            project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
         ) VALUES (?, ?, 1000, 1, 1000)",
    )
    .bind(PROJ_A)
    .bind(PUBKEY_A_HEX)
    .execute(store.pool())
    .await
    .unwrap();
    store
        .set_local("seq.proj-a.proj-a:ch-1", "1")
        .await
        .unwrap();
}

async fn seed_neighbor_project(store: &Store) {
    store
        .upsert_project(PROJ_B, "Project B", None)
        .await
        .unwrap();
    store.ensure_channel(CH_B1, PROJ_B, "ch-1").await.unwrap();
    store
        .insert_message(&NewMessage {
            msg_id: "msg-b-1",
            project_id: PROJ_B,
            channel_id: CH_B1,
            seq: Some(1),
            author_fp: "cc33dd44",
            kind: "chat",
            body_json: r#"{"text":"neighbor"}"#,
            ref_seq: None,
            created_at: 1000,
        })
        .await
        .unwrap();
    store
        .set_local("seq.proj-b.proj-b:ch-1", "7")
        .await
        .unwrap();
}

async fn snapshot_all_tables(store: &Store) -> Vec<(String, Vec<String>)> {
    let queries: &[(&str, &str)] = &[
        (
            "projects",
            "SELECT project_id, name, last_seq, updated_at FROM projects ORDER BY project_id",
        ),
        (
            "channels",
            "SELECT channel_id, project_id, name FROM channels ORDER BY channel_id",
        ),
        (
            "messages",
            "SELECT msg_id, project_id, channel_id, seq, body_json FROM messages ORDER BY msg_id",
        ),
        (
            "project_memberships",
            "SELECT project_id, subject_pubkey, generation, op, role, signature_hex FROM project_memberships ORDER BY project_id, subject_pubkey",
        ),
        (
            "membership_watermarks",
            "SELECT project_id, subject_pubkey, max_observed_at_ms, max_generation FROM membership_watermarks ORDER BY project_id, subject_pubkey",
        ),
        ("local_device", "SELECT k, v FROM local_device ORDER BY k"),
    ];
    let mut out = Vec::with_capacity(queries.len());
    for &(name, sql) in queries {
        let rows = sqlx::query(sql).fetch_all(store.pool()).await.unwrap();
        let mut rendered = Vec::with_capacity(rows.len());
        for row in rows {
            let line = match name {
                "projects" => format!(
                    "{}|{}|{}|{}",
                    row.get::<String, _>("project_id"),
                    row.get::<String, _>("name"),
                    row.get::<i64, _>("last_seq"),
                    row.get::<i64, _>("updated_at"),
                ),
                "channels" => format!(
                    "{}|{}|{}",
                    row.get::<String, _>("channel_id"),
                    row.get::<String, _>("project_id"),
                    row.get::<String, _>("name"),
                ),
                "messages" => format!(
                    "{}|{}|{}|{:?}|{}",
                    row.get::<String, _>("msg_id"),
                    row.get::<String, _>("project_id"),
                    row.get::<String, _>("channel_id"),
                    row.get::<Option<i64>, _>("seq"),
                    row.get::<String, _>("body_json"),
                ),
                "project_memberships" => format!(
                    "{}|{}|{}|{}|{}|{}",
                    row.get::<String, _>("project_id"),
                    row.get::<String, _>("subject_pubkey"),
                    row.get::<i64, _>("generation"),
                    row.get::<String, _>("op"),
                    row.get::<String, _>("role"),
                    row.get::<String, _>("signature_hex"),
                ),
                "membership_watermarks" => format!(
                    "{}|{}|{}|{}",
                    row.get::<String, _>("project_id"),
                    row.get::<String, _>("subject_pubkey"),
                    row.get::<i64, _>("max_observed_at_ms"),
                    row.get::<i64, _>("max_generation"),
                ),
                "local_device" => format!(
                    "{}|{}",
                    row.get::<String, _>("k"),
                    row.get::<String, _>("v"),
                ),
                _ => unreachable!(),
            };
            rendered.push(line);
        }
        out.push((name.to_owned(), rendered));
    }
    out
}

#[tokio::test]
async fn export_snapshot_after_channels() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");

    let reader = Store::open_with_additive_migrations(&db_path)
        .await
        .unwrap();
    assert_eq!(reader.journal_mode().await.unwrap(), "wal");
    let writer = Store::open_with_additive_migrations(&db_path)
        .await
        .unwrap();

    seed_initial_project(&reader).await;
    seed_neighbor_project(&reader).await;

    let before_backup = reader.export_project_scope(PROJ_A).await.unwrap();
    before_backup.verify_integrity().unwrap();

    let (at_channels_tx, at_channels_rx) = oneshot::channel::<()>();
    let (writer_committed_tx, writer_committed_rx) = oneshot::channel::<()>();

    let reader_handle = {
        let reader = reader.clone();
        tokio::spawn(async move {
            reader
                .export_project_scope_with_after_channels_hook(PROJ_A, move || async move {
                    at_channels_tx.send(()).unwrap();
                    writer_committed_rx.await.unwrap();
                })
                .await
        })
    };

    // Wait deterministically until the reader has read `channels` inside its
    // open `BEGIN DEFERRED` read transaction.
    at_channels_rx.await.unwrap();

    // Commit a new channel, messages, membership/watermark generation bump, and
    // updated seq counters on an independent WAL connection while the reader is
    // paused between `channels` and `messages`.
    let mut wconn = writer.pool().acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *wconn)
        .await
        .unwrap();
    sqlx::query("UPDATE projects SET last_seq = 2, updated_at = 2000 WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(&mut *wconn)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO channels (channel_id, project_id, name, created_at)
         VALUES (?, ?, 'ch-2', 2000)",
    )
    .bind(CH_A2)
    .bind(PROJ_A)
    .execute(&mut *wconn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO messages (
            msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
            created_at, received_at
         ) VALUES ('msg-a-2', ?, ?, 1, 'aa11bb22', 'chat', '{\"text\":\"after-ch2\"}', NULL, 2000, 2000)",
    )
    .bind(PROJ_A)
    .bind(CH_A2)
    .execute(&mut *wconn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO messages (
            msg_id, project_id, channel_id, seq, author_fp, kind, body_json, ref_seq,
            created_at, received_at
         ) VALUES ('msg-a-3', ?, ?, 2, 'aa11bb22', 'chat', '{\"text\":\"after-ch1\"}', NULL, 2001, 2001)",
    )
    .bind(PROJ_A)
    .bind(CH_A1)
    .execute(&mut *wconn)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE project_memberships
         SET generation = 2, issued_at_ms = 2000, signature_hex = ?, recorded_at_ms = 2000
         WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(SIG_GEN2)
    .bind(PROJ_A)
    .bind(PUBKEY_A_HEX)
    .execute(&mut *wconn)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE membership_watermarks
         SET max_observed_at_ms = 2000, max_generation = 2, updated_at_ms = 2000
         WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(PROJ_A)
    .bind(PUBKEY_A_HEX)
    .execute(&mut *wconn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO local_device (k, v) VALUES ('seq.proj-a.proj-a:ch-1', '2')
         ON CONFLICT(k) DO UPDATE SET v = excluded.v",
    )
    .execute(&mut *wconn)
    .await
    .unwrap();
    sqlx::query("INSERT INTO local_device (k, v) VALUES ('seq.proj-a.proj-a:ch-2', '1')")
        .execute(&mut *wconn)
        .await
        .unwrap();
    sqlx::query("INSERT INTO local_device (k, v) VALUES ('seq.proj-b.proj-b:ch-2', '9')")
        .execute(&mut *wconn)
        .await
        .unwrap();
    sqlx::query("COMMIT").execute(&mut *wconn).await.unwrap();
    drop(wconn);

    // Confirm writer commit is visible outside the reader's pinned snapshot.
    let live_ch_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM channels WHERE project_id = ?")
            .bind(PROJ_A)
            .fetch_one(writer.pool())
            .await
            .unwrap();
    assert_eq!(live_ch_count, 2);

    // Release the reader to finish reading remaining tables and local_device seq.%.
    writer_committed_tx.send(()).unwrap();
    let snapshot_backup = reader_handle.await.unwrap().unwrap();
    snapshot_backup.verify_integrity().unwrap();

    let mut expected_payload = before_backup.payload.clone();
    expected_payload.exported_at_ms = snapshot_backup.payload.exported_at_ms;
    assert_eq!(
        snapshot_backup.payload, expected_payload,
        "export inside single read transaction must match pre-commit snapshot 100%"
    );
    assert_eq!(snapshot_backup.payload.channels.len(), 1);
    assert_eq!(snapshot_backup.payload.messages.len(), 1);
    assert_eq!(snapshot_backup.payload.project.last_seq, 1);
    assert_eq!(snapshot_backup.payload.project_memberships[0].generation, 1);
    assert_eq!(
        snapshot_backup.payload.membership_watermarks[0].max_generation,
        1
    );
    assert_eq!(snapshot_backup.payload.channel_seqs.len(), 1);
    assert_eq!(
        snapshot_backup.payload.channel_seqs[0].key,
        "seq.proj-a.proj-a:ch-1"
    );
    assert_eq!(snapshot_backup.payload.channel_seqs[0].value, "1");

    // Verify no orphan message channel references exist in the snapshot.
    let ch_ids: std::collections::BTreeSet<&str> = snapshot_backup
        .payload
        .channels
        .iter()
        .map(|c| c.channel_id.as_str())
        .collect();
    assert!(snapshot_backup
        .payload
        .messages
        .iter()
        .all(|m| ch_ids.contains(m.channel_id.as_str())));

    // After the read transaction finishes cleanly, a new export observes the full post-commit state.
    let after_backup = reader.export_project_scope(PROJ_A).await.unwrap();
    after_backup.verify_integrity().unwrap();
    assert_eq!(after_backup.payload.channels.len(), 2);
    assert_eq!(after_backup.payload.messages.len(), 3);
    assert_eq!(after_backup.payload.project.last_seq, 2);
    assert_eq!(after_backup.payload.project_memberships[0].generation, 2);
    assert_eq!(
        after_backup.payload.membership_watermarks[0].max_generation,
        2
    );
    assert_eq!(after_backup.payload.channel_seqs.len(), 2);
    assert_eq!(after_backup.payload.channel_seqs[0].value, "2");
    assert_eq!(after_backup.payload.channel_seqs[1].value, "1");
}

#[tokio::test]
async fn verify_integrity_rejects_message_with_missing_channel() {
    let src = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_initial_project(&src).await;
    let mut payload = src.export_project_scope(PROJ_A).await.unwrap().payload;
    payload.messages[0].channel_id = "proj-a:missing-ch".to_owned();
    let sealed = ScopedProjectBackup::seal(payload).unwrap();
    assert!(matches!(
        sealed.verify_integrity().unwrap_err(),
        StoreError::Corrupt(_)
    ));
}

#[tokio::test]
async fn export_unknown_project_rolls_back_read_tx_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rollback.sqlite");
    let store = Store::open_with_additive_migrations(&db_path)
        .await
        .unwrap();
    seed_initial_project(&store).await;

    let err = store
        .export_project_scope_with_after_channels_hook("does-not-exist", || async {
            panic!("after_channels hook must not run when project does not exist");
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::Unknown {
            kind: "project",
            ..
        }
    ));

    // Connection returned to pool must not remain inside a dangling transaction.
    let backup = store.export_project_scope(PROJ_A).await.unwrap();
    backup.verify_integrity().unwrap();
    store.set_local("post.rollback.probe", "ok").await.unwrap();
    assert_eq!(
        store
            .get_local("post.rollback.probe")
            .await
            .unwrap()
            .as_deref(),
        Some("ok")
    );
}

#[tokio::test]
async fn restore_project_scope_verified_enforces_project_pin_and_atomicity() {
    let src = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_initial_project(&src).await;
    let backup_gen1 = src.export_project_scope(PROJ_A).await.unwrap();

    // 1. Mismatched, empty, or padded expected_project_id fails with ConsentRequired
    //    and `restore_project_mismatch` without invoking the callback or mutating DB.
    let dst = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_neighbor_project(&dst).await;
    let dst_before = snapshot_all_tables(&dst).await;

    for bad_expected in ["proj-b", "", " proj-a "] {
        let mut called = false;
        let err = dst
            .restore_project_scope_verified(bad_expected, &backup_gen1, |_, _, _| {
                called = true;
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(!called);
        assert_eq!(err.code(), Some(ErrorCode::ConsentRequired));
        assert!(
            err.to_string().contains("restore_project_mismatch"),
            "unexpected error message: {err}"
        );
        assert_eq!(snapshot_all_tables(&dst).await, dst_before);
    }

    // 2. Callback sees `None` when no pin exists and rolls back cleanly on error.
    let mut seen_pin = Some("sentinel".to_owned());
    let err = dst
        .restore_project_scope_verified(PROJ_A, &backup_gen1, |raw_pin, mems, wms| {
            seen_pin = raw_pin.map(str::to_owned);
            assert_eq!(mems.len(), 1);
            assert_eq!(wms.len(), 1);
            Err(StoreError::Protocol(peerpact_proto::ProtoError::new(
                ErrorCode::ConsentRequired,
                "restore_pin_missing",
            )))
        })
        .await
        .unwrap_err();
    assert_eq!(seen_pin, None);
    assert!(err.to_string().contains("restore_pin_missing"));
    assert_eq!(snapshot_all_tables(&dst).await, dst_before);

    // 3. Pin lookup uses hex-encoded project_id key matching roster.rs.
    let pin_json = format!(r#"{{"project_id":"{PROJ_A}","authority_pubkey":"{AUTH_HEX}"}}"#);
    dst.set_local(&pin_key_for(PROJ_A), &pin_json)
        .await
        .unwrap();
    let dst_pinned_before = snapshot_all_tables(&dst).await;

    let mut observed_pin = None;
    let report = dst
        .restore_project_scope_verified(PROJ_A, &backup_gen1, |raw_pin, mems, wms| {
            observed_pin = raw_pin.map(str::to_owned);
            assert_eq!(mems.len(), 1);
            assert_eq!(wms.len(), 1);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(observed_pin.as_deref(), Some(pin_json.as_str()));
    assert_eq!(report.project_id, PROJ_A);
    assert_eq!(report.channels_restored, 1);
    assert_eq!(report.messages_restored, 1);
    assert_eq!(report.memberships_restored, 1);
    assert_ne!(snapshot_all_tables(&dst).await, dst_pinned_before);

    // 4. Stale generation rejected inside the same `BEGIN IMMEDIATE` tx rolls back 100%.
    sqlx::query(
        "UPDATE project_memberships
         SET generation = 2, issued_at_ms = 2000, signature_hex = ?, recorded_at_ms = 2000
         WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(SIG_GEN2)
    .bind(PROJ_A)
    .bind(PUBKEY_A_HEX)
    .execute(dst.pool())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE membership_watermarks
         SET max_observed_at_ms = 2000, max_generation = 2, updated_at_ms = 2000
         WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(PROJ_A)
    .bind(PUBKEY_A_HEX)
    .execute(dst.pool())
    .await
    .unwrap();
    let dst_gen2_before = snapshot_all_tables(&dst).await;

    let mut stale_payload = backup_gen1.payload.clone();
    stale_payload.project.last_seq = 99;
    stale_payload.channels[0].name = "SHOULD-ROLLBACK".to_owned();
    let stale_backup = ScopedProjectBackup::seal(stale_payload).unwrap();

    let err = dst
        .restore_project_scope_verified(PROJ_A, &stale_backup, |raw_pin, _, _| {
            assert_eq!(raw_pin, Some(pin_json.as_str()));
            Ok(())
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert!(
        err.to_string().contains("stale membership generation"),
        "unexpected anti-rollback message: {err}"
    );
    assert_eq!(snapshot_all_tables(&dst).await, dst_gen2_before);
}
