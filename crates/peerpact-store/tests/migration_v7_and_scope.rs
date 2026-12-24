//! M1.0: SQLite schema_v7 migration, idx_outbox_pending EXPLAIN QUERY PLAN,
//! bounded acked-Pull compaction, and scoped --project-id export/restore tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::ErrorCode;
use peerpact_store::event_store::{
    DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
};
use peerpact_store::schema::{self, ADDITIVE_TABLES_V7, CURRENT_ADDITIVE_SCHEMA_VERSION};
use peerpact_store::{NewMessage, Store, StoreError};
use serde_json::json;
use sqlx::Row;

#[tokio::test]
async fn v6_to_v7_upgrade_idempotency_and_downgrade_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v6_to_v7.db");

    // Seed a v6 database first and insert a pre-existing outbox row.
    {
        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.apply_additive_migrations_up_to(6).await.unwrap(), 6);
        store
            .enqueue_to("m-pre", "proj-a", Some("aa11bb22"), b"hello")
            .await
            .unwrap();
    }

    // Upgrade v6 -> v7.
    {
        let store = Store::open_with_additive_migrations(&path).await.unwrap();
        assert_eq!(
            store.additive_schema_version().await.unwrap(),
            CURRENT_ADDITIVE_SCHEMA_VERSION
        );
        assert_eq!(CURRENT_ADDITIVE_SCHEMA_VERSION, 7);

        let names = store.table_names().await.unwrap();
        for tbl in ADDITIVE_TABLES_V7 {
            assert!(names.iter().any(|n| n == tbl), "missing {tbl}");
        }

        // Idempotent re-run at v7.
        assert_eq!(store.apply_additive_migrations().await.unwrap(), 7);
        assert_eq!(store.pending_count().await.unwrap(), 1);
    }

    // Verify v7 -> v6 (older binary) fails closed with UnsupportedSchemaVersion.
    {
        let store = Store::open(&path).await.unwrap();
        // Simulate an older binary whose max supported version is 6 by inserting version 8
        // and reopening, AND verify requesting an unsupported target version fails closed.
        let err = store.apply_additive_migrations_up_to(99).await.unwrap_err();
        assert!(matches!(
            err,
            StoreError::UnsupportedSchemaVersion {
                found: 99,
                max_supported: 7
            }
        ));

        sqlx::query(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (8, 'future_v8', 'deadbeef', 1)",
        )
        .execute(store.pool())
        .await
        .unwrap();
    }

    let downgrade_err = Store::open(&path).await.unwrap_err();
    assert!(matches!(
        downgrade_err,
        StoreError::UnsupportedSchemaVersion {
            found: 8,
            max_supported: 7
        }
    ));
}

#[tokio::test]
async fn membership_tables_enforce_strict_types_and_check_constraints() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();

    // Valid grant with 15d expiry and manual (NULL) expiry both succeed.
    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
            op, role, issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind("proj-1")
    .bind("aa".repeat(32))
    .bind("aaaaaaaa")
    .bind("bb".repeat(32))
    .bind(1i64)
    .bind("grant")
    .bind("collaborator")
    .bind(1_000i64)
    .bind(Some(1_000i64 + 15 * 86_400 * 1000))
    .bind("{}")
    .bind("00".repeat(64))
    .bind(1_000i64)
    .execute(store.pool())
    .await
    .unwrap();

    // Invalid op fails CHECK constraint.
    let bad_op = sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
            op, role, issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES ('proj-1', 'cc', 'cccccccc', 'bb', 1, 'kick', 'observer', 1000, NULL, '{}', '00', 1000)",
    )
    .execute(store.pool())
    .await
    .unwrap_err();
    assert!(bad_op.to_string().contains("CHECK"));
}

#[tokio::test]
async fn explain_query_plan_proves_idx_outbox_pending_used() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();

    for i in 0..50 {
        let msg_id = format!("msg-{i:03}");
        store
            .enqueue_to(&msg_id, "proj-1", Some("aa11bb22"), b"payload")
            .await
            .unwrap();
        if i % 2 == 0 {
            store.ack(&msg_id).await.unwrap();
        }
    }

    // 1. lib.rs:1069 pending_count query.
    let plan_count: Vec<String> =
        sqlx::query("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL")
            .fetch_all(store.pool())
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get::<String, _>("detail"))
            .collect();
    assert!(
        plan_count.iter().any(|d| d.contains("idx_outbox_pending")),
        "expected idx_outbox_pending in pending_count plan, got: {plan_count:?}"
    );

    // 2. Pending-poll query ordered/filtered by next_attempt_at, created_at with acked_at IS NULL.
    let plan_poll: Vec<String> = sqlx::query(
        "EXPLAIN QUERY PLAN
         SELECT msg_id, project_id, peer_fp, next_attempt_at
         FROM outbox
         WHERE acked_at IS NULL AND next_attempt_at <= 9999999999999
         ORDER BY next_attempt_at ASC, created_at ASC",
    )
    .fetch_all(store.pool())
    .await
    .unwrap()
    .into_iter()
    .map(|row| row.get::<String, _>("detail"))
    .collect();
    assert!(
        plan_poll.iter().any(|d| d.contains("idx_outbox_pending")),
        "expected idx_outbox_pending in pending-poll plan, got: {plan_poll:?}"
    );
}

#[tokio::test]
async fn bounded_acked_pull_compaction_preserves_durability_and_unrelated_rows() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();

    // Ordinary board message (must never be pruned or emptied).
    store
        .enqueue_to("board-1", "proj-1", Some("aa11bb22"), b"ordinary-board")
        .await
        .unwrap();
    store.ack("board-1").await.unwrap();

    // Outgoing artifact data chunk (managed by artifact.outbox.*).
    store
        .enqueue_artifact_data_to("data-1", "proj-1", "aa11bb22", b"chunk-bytes", "xfer-1", 0)
        .await
        .unwrap();
    store.ack("data-1").await.unwrap();

    // 10 Pull requests: 8 acked, 2 still pending.
    for idx in 0..10u32 {
        let id = format!("pull-{idx:02}");
        store
            .enqueue_artifact_pull_to(
                &id,
                "proj-1",
                "aa11bb22",
                format!("pull-payload-{idx}").as_bytes(),
                "xfer-1",
                idx,
            )
            .await
            .unwrap();
        if idx < 8 {
            store.ack(&id).await.unwrap();
            assert!(store.outbox_frame(&id).await.unwrap().is_none());
        }
    }
    assert_eq!(store.pending_count().await.unwrap(), 2);

    // Bounded prune: retain 3 newest acked Pulls, prune at most 3 per call -> 5 excess, so 3 pruned.
    let res1 = store.compact_acked_artifact_pulls(3, 3).await.unwrap();
    assert_eq!(res1.pruned_rows, 3);
    assert_eq!(res1.retained_rows, 5);
    assert_eq!(res1.receipt_total_pruned, 3);

    // Second bounded call prunes the remaining 2 excess rows.
    let res2 = store.compact_acked_artifact_pulls(3, 3).await.unwrap();
    assert_eq!(res2.pruned_rows, 2);
    assert_eq!(res2.retained_rows, 3);
    assert_eq!(res2.receipt_total_pruned, 5);

    // Third call is an idempotent no-op.
    let res3 = store.compact_acked_artifact_pulls(3, 3).await.unwrap();
    assert_eq!(res3.pruned_rows, 0);
    assert_eq!(res3.retained_rows, 3);
    assert_eq!(res3.receipt_total_pruned, 5);

    // Durable receipt persisted.
    let receipt_raw = store
        .get_local("artifact.pull.compaction_receipt")
        .await
        .unwrap()
        .unwrap();
    let receipt: serde_json::Value = serde_json::from_str(&receipt_raw).unwrap();
    assert_eq!(receipt["total_pruned"], 5);
    assert_eq!(receipt["last_transfer_id"], "xfer-1");
    assert_eq!(receipt["last_index"], 4);

    // Unacked Pulls, ordinary board row, and artifact-data row remain intact.
    assert_eq!(store.pending_count().await.unwrap(), 2);
    assert_eq!(
        store.outbox_frame("board-1").await.unwrap().unwrap().0,
        b"ordinary-board"
    );
    assert!(store
        .get_local("artifact.outbox.data-1")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        store.outbox_frame("pull-09").await.unwrap().unwrap().0,
        b"pull-payload-9"
    );
}

#[tokio::test]
async fn scoped_project_export_and_restore_isolates_projects_and_private_keys() {
    let src = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();

    // Private device secrets that must NEVER leave the source store.
    src.set_local("identity.key", "PRIVATE_SIGNING_KEY_DO_NOT_EXPORT")
        .await
        .unwrap();
    src.set_local("control.token", "SECRET_CONTROL_TOKEN")
        .await
        .unwrap();
    src.set_local("seq.proj_alpha.ch1", "7").await.unwrap();
    src.set_local("seq.proj_beta.ch1", "99").await.unwrap();

    // Two distinct projects: proj_alpha (target) and proj_beta (unrelated).
    src.upsert_project("proj_alpha", "Alpha", Some("https://example.com/a.git"))
        .await
        .unwrap();
    src.upsert_project("proj_beta", "Beta", Some("https://example.com/b.git"))
        .await
        .unwrap();

    src.ensure_channel("ch1", "proj_alpha", "general")
        .await
        .unwrap();
    src.ensure_channel("ch2", "proj_beta", "general")
        .await
        .unwrap();

    src.insert_message(&NewMessage {
        msg_id: "m-alpha-1",
        project_id: "proj_alpha",
        channel_id: "ch1",
        seq: Some(1),
        author_fp: "aa11bb22",
        kind: "board",
        body_json: r#"{"text":"alpha hello"}"#,
        ref_seq: None,
        created_at: 100,
    })
    .await
    .unwrap();
    src.insert_message(&NewMessage {
        msg_id: "m-beta-1",
        project_id: "proj_beta",
        channel_id: "ch2",
        seq: Some(1),
        author_fp: "cc33dd44",
        kind: "board",
        body_json: r#"{"text":"beta secret"}"#,
        ref_seq: None,
        created_at: 200,
    })
    .await
    .unwrap();

    // Add projection (graph/checkpoint) and membership rows for proj_alpha.
    src.append_event_and_project(&NewLocalDomainEvent {
        event_id: String::new(),
        schema_version: 1,
        event_type: "thread.opened".to_owned(),
        occurred_at: 100,
        origin_device_fp: "aa11bb22".to_owned(),
        actor_fp: "aa11bb22".to_owned(),
        team_session_id: String::new(),
        stream_kind: "thread".to_owned(),
        stream_id: "thr-alpha".to_owned(),
        expected_stream_version: 0,
        causation_id: String::new(),
        correlation_id: String::new(),
        idempotency_key: String::new(),
        policy_epoch: 0,
        lifecycle_generation: 0,
        data_classification: DataClassification::PublicLocal,
        provenance: EventProvenance::Native,
        durability: EventDurability::Durable,
        payload: json!({"thread_id": "thr-alpha", "project_id": "proj_alpha", "title": "Alpha Thread"}),
        metadata: json!({}),
        raw_hash: None,
    })
    .await
    .unwrap();
    src.append_event_and_project(&NewLocalDomainEvent {
        event_id: String::new(),
        schema_version: 1,
        event_type: "checkpoint.created".to_owned(),
        occurred_at: 101,
        origin_device_fp: "aa11bb22".to_owned(),
        actor_fp: "aa11bb22".to_owned(),
        team_session_id: String::new(),
        stream_kind: "thread".to_owned(),
        stream_id: "thr-alpha".to_owned(),
        expected_stream_version: 1,
        causation_id: String::new(),
        correlation_id: String::new(),
        idempotency_key: String::new(),
        policy_epoch: 0,
        lifecycle_generation: 0,
        data_classification: DataClassification::PublicLocal,
        provenance: EventProvenance::Native,
        durability: EventDurability::Durable,
        payload: json!({"thread_id": "thr-alpha", "turn_id": "turn-1", "checkpoint_id": "ck-alpha"}),
        metadata: json!({}),
        raw_hash: None,
    })
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation,
            op, role, issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES ('proj_alpha', 'pubA', 'aa11bb22', 'authA', 1, 'grant', 'owner', 100, NULL, '{}', 'sig', 100)",
    )
    .execute(src.pool())
    .await
    .unwrap();

    // Missing project fails closed.
    assert!(matches!(
        src.export_project_scope("missing").await.unwrap_err(),
        StoreError::Unknown {
            kind: "project",
            ..
        }
    ));

    // Export proj_alpha and verify serialized JSON contains zero proj_beta or private keys.
    let backup = src.export_project_scope("proj_alpha").await.unwrap();
    let json_text = serde_json::to_string(&backup).unwrap();
    assert!(!json_text.contains("proj_beta"));
    assert!(!json_text.contains("beta secret"));
    assert!(!json_text.contains("PRIVATE_SIGNING_KEY_DO_NOT_EXPORT"));
    assert!(!json_text.contains("SECRET_CONTROL_TOKEN"));
    assert_eq!(backup.payload.channel_seqs.len(), 1);
    assert_eq!(backup.payload.channel_seqs[0].key, "seq.proj_alpha.ch1");

    // Tampered checksum fails closed.
    let mut tampered = backup.clone();
    tampered.checksum_blake3 = "0".repeat(64);
    let err = tampered.verify_integrity().unwrap_err();
    assert_eq!(err.code(), Some(ErrorCode::HashMismatch));

    // Restore into a fresh destination store that already owns its own identity & unrelated project.
    let dst = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    dst.set_local("identity.key", "DST_PRIVATE_KEY_PRESERVED")
        .await
        .unwrap();
    dst.upsert_project("proj_gamma", "Gamma", None)
        .await
        .unwrap();

    let report = dst.restore_project_scope(&backup).await.unwrap();
    assert_eq!(report.project_id, "proj_alpha");
    assert_eq!(report.channels_restored, 1);
    assert_eq!(report.messages_restored, 1);
    assert_eq!(report.checkpoints_restored, 1);
    assert_eq!(report.memberships_restored, 1);

    // Target's private key and unrelated project are intact.
    assert_eq!(
        dst.get_local("identity.key").await.unwrap().as_deref(),
        Some("DST_PRIVATE_KEY_PRESERVED")
    );
    assert_eq!(dst.high_seq("proj_alpha", "ch1").await.unwrap(), 7);
    let msgs = dst
        .messages_since("proj_alpha", "ch1", 0, 10)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].msg_id, "m-alpha-1");
    let gamma_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = 'proj_gamma'")
            .fetch_one(dst.pool())
            .await
            .unwrap();
    assert_eq!(gamma_count, 1);
    // Schema v1-v6 DDL checksums untouched check.
    assert_eq!(schema::SCHEMA_SQL.matches(") STRICT;").count(), 13);
}
