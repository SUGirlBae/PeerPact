//! M2-A: Additive SQLite v4 migration and checkpoint/worktree projection tests (OD-01).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_store::event_store::{
    DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
};
use peerpact_store::schema::{
    self, ADDITIVE_MIGRATIONS, ADDITIVE_TABLES_V2, ADDITIVE_TABLES_V3, ADDITIVE_TABLES_V4,
    ADDITIVE_TABLES_V5, ADDITIVE_TABLES_V7, BASE_TABLES_V1, CURRENT_ADDITIVE_SCHEMA_VERSION,
};
use peerpact_store::{Store, StoreError};
use serde_json::json;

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

fn sample_event(
    stream_id: &str,
    event_type: &str,
    payload: serde_json::Value,
) -> NewLocalDomainEvent {
    NewLocalDomainEvent {
        event_id: String::new(),
        schema_version: 1,
        event_type: event_type.to_owned(),
        occurred_at: 1_000,
        origin_device_fp: "aa11".to_owned(),
        actor_fp: "aa11".to_owned(),
        team_session_id: String::new(),
        stream_kind: "thread".to_owned(),
        stream_id: stream_id.to_owned(),
        expected_stream_version: 0,
        causation_id: String::new(),
        correlation_id: String::new(),
        idempotency_key: String::new(),
        policy_epoch: 0,
        lifecycle_generation: 0,
        data_classification: DataClassification::PublicLocal,
        provenance: EventProvenance::Native,
        durability: EventDurability::Durable,
        payload,
        metadata: json!({}),
        raw_hash: None,
    }
}

#[tokio::test]
async fn v1_frozen_exact_13_and_additive_v4_tables_are_strict() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v4.db");

    // Plain Store::open MUST preserve exact v1 13-table baseline.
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

    // Upgrading v1 -> v4 adds exactly 9 STRICT additive tables (3 v2 + 4 v3 + 2 v4).
    let v4 = Store::open_with_additive_migrations(&path)
        .await
        .expect("open v4");
    assert_eq!(
        v4.additive_schema_version().await.expect("ver"),
        CURRENT_ADDITIVE_SCHEMA_VERSION
    );
    assert_eq!(CURRENT_ADDITIVE_SCHEMA_VERSION, 7);
    assert!(v4.has_additive_event_store().await.expect("has v2"));
    // local_device.schema_version stays "1" (v1 compatibility floor).
    assert_eq!(
        v4.get_local("schema_version")
            .await
            .expect("local")
            .as_deref(),
        Some(schema::SCHEMA_VERSION)
    );

    let all = all_table_strict_flags(&v4).await;
    assert_eq!(
        all.len(),
        13 + 3 + 4 + 2 + 2 + 2,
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
    // Source-level STRICT table counts are frozen per migration.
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
async fn additive_migration_v4_stepwise_and_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v4_step.db");

    let v1 = Store::open(&path).await.expect("open v1");
    assert_eq!(v1.table_names().await.expect("t").len(), 13);

    // Step to v2 only.
    assert_eq!(
        v1.apply_additive_migrations_up_to(2).await.expect("to v2"),
        2
    );
    assert_eq!(v1.table_names().await.expect("t").len(), 16);
    // Step to v3.
    assert_eq!(
        v1.apply_additive_migrations_up_to(3).await.expect("to v3"),
        3
    );
    assert_eq!(v1.table_names().await.expect("t").len(), 20);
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
async fn concurrent_open_with_additive_migrations_v4_succeeds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v4_concurrent.db");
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
        assert_eq!(store.table_names().await.expect("t").len(), 26);
    }
}

#[tokio::test]
async fn failed_v4_migration_rolls_back_with_zero_partial_tables() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v4_crash.db");
    let store = Store::open(&path).await.expect("open v1");
    store
        .apply_additive_migrations_up_to(2)
        .await
        .expect("to v2");
    store
        .apply_additive_migrations_up_to(3)
        .await
        .expect("to v3");
    drop(store);

    let store = Store::open(&path).await.expect("reopen v3");
    let bad_specs = [
        schema::ADDITIVE_MIGRATIONS[0],
        schema::ADDITIVE_MIGRATIONS[1],
        schema::MigrationSpec {
            version: 4,
            name: "broken_v4",
            sql: "CREATE TABLE partial_should_rollback_v4 (x INTEGER) STRICT; THIS IS INVALID SQL;",
        },
    ];
    let err = schema::apply_additive_migrations_with_specs(store.pool(), &bad_specs, 4)
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, StoreError::MigrationFailed { version: 4, .. }),
        "expected MigrationFailed(4), got {err:?}"
    );
    // Rolled back: no partial table and ledger did not advance to 4.
    let names = store.table_names().await.expect("tables");
    assert!(
        !names.iter().any(|n| n == "partial_should_rollback_v4"),
        "partial table leaked: {names:?}"
    );
    assert_eq!(store.additive_schema_version().await.expect("ver"), 3);
}

#[tokio::test]
async fn tampered_v4_checksum_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v4_tamper.db");
    let store = Store::open_with_additive_migrations(&path)
        .await
        .expect("seed v4");
    sqlx::query("UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 4")
        .execute(store.pool())
        .await
        .expect("tamper v4");
    drop(store);

    let err1 = Store::open(&path)
        .await
        .expect_err("open must reject tampered v4 checksum");
    assert!(
        matches!(
            err1,
            StoreError::MigrationChecksumMismatch { version: 4, .. }
        ),
        "got {err1:?}"
    );
    let err2 = Store::open_with_additive_migrations(&path)
        .await
        .expect_err("additive open must reject tampered v4 checksum");
    assert!(
        matches!(
            err2,
            StoreError::MigrationChecksumMismatch { version: 4, .. }
        ),
        "got {err2:?}"
    );
}

#[tokio::test]
async fn v5_newer_than_binary_fails_closed_without_downgrade() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("v4_newer.db");
    let store = Store::open_with_additive_migrations(&path)
        .await
        .expect("seed v4");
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

#[tokio::test]
async fn worktree_checkpoint_review_and_git_projection_upserts() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open v4");

    // worktree.* -> worktree_projections
    store
        .append_event_and_project(&sample_event(
            "wt-open-1",
            "worktree.opened",
            json!({"project_id": "proj-1", "worktree_id": "wt-1", "branch": "main", "head_checkpoint": "ck-0"}),
        ))
        .await
        .expect("worktree.opened");
    store
        .append_event_and_project(&sample_event(
            "wt-upd-1",
            "worktree.updated",
            json!({"project_id": "proj-1", "worktree_id": "wt-1", "branch": "main", "head_checkpoint": "ck-1"}),
        ))
        .await
        .expect("worktree.updated");
    store
        .append_event_and_project(&sample_event(
            "wt-cls-1",
            "worktree.closed",
            json!({"project_id": "proj-1", "worktree_id": "wt-1", "state": "closed"}),
        ))
        .await
        .expect("worktree.closed");

    // checkpoint.* -> checkpoint_projections
    store
        .append_event_and_project(&sample_event(
            "cp-cre-1",
            "checkpoint.created",
            json!({"thread_id": "thr-1", "turn_id": "tu-1", "checkpoint_id": "ck-1", "baseline_turn_id": "tu-0"}),
        ))
        .await
        .expect("checkpoint.created");
    store
        .append_event_and_project(&sample_event(
            "cp-fin-1",
            "checkpoint.finalized",
            json!({"thread_id": "thr-1", "turn_id": "tu-1", "checkpoint_id": "ck-1", "final_turn_id": "tu-1"}),
        ))
        .await
        .expect("checkpoint.finalized");

    // review.* -> checkpoint_projections
    store
        .append_event_and_project(&sample_event(
            "rv-cls-1",
            "review.closed",
            json!({"thread_id": "thr-1", "turn_id": "tu-1", "checkpoint_id": "ck-2", "state": "approved"}),
        ))
        .await
        .expect("review.closed");

    // git.* -> worktree_projections
    store
        .append_event_and_project(&sample_event(
            "git-ref-1",
            "git.ref_updated",
            json!({"project_id": "proj-1", "worktree_id": "wt-2", "branch": "feature", "head_checkpoint": "ck-3"}),
        ))
        .await
        .expect("git.ref_updated");

    let worktrees = store
        .list_worktree_projections("aa11")
        .await
        .expect("worktrees");
    assert_eq!(worktrees.len(), 2);
    let wt1 = worktrees
        .iter()
        .find(|w| w.worktree_id == "wt-1")
        .expect("wt-1");
    assert_eq!(wt1.state, "closed");
    assert_eq!(wt1.head_checkpoint.as_deref(), Some("ck-1"));
    let wt2 = worktrees
        .iter()
        .find(|w| w.worktree_id == "wt-2")
        .expect("wt-2");
    assert_eq!(wt2.branch.as_deref(), Some("feature"));

    let checkpoints = store
        .list_checkpoint_projections("aa11")
        .await
        .expect("checkpoints");
    assert_eq!(checkpoints.len(), 2);
    let ck1 = checkpoints
        .iter()
        .find(|c| c.checkpoint_id == "ck-1")
        .expect("ck-1");
    assert_eq!(ck1.state, "finalized");
    assert_eq!(ck1.final_turn_id.as_deref(), Some("tu-1"));
    let ck2 = checkpoints
        .iter()
        .find(|c| c.checkpoint_id == "ck-2")
        .expect("ck-2");
    assert_eq!(ck2.state, "approved");

    // get helpers
    assert!(store
        .get_checkpoint_projection("aa11", "thr-1", "tu-1", "ck-1")
        .await
        .expect("get ck-1")
        .is_some());
    assert!(store
        .get_worktree_projection("aa11", "proj-1", "wt-1")
        .await
        .expect("get wt-1")
        .is_some());
    assert!(store
        .get_checkpoint_projection("aa11", "thr-1", "tu-1", "missing")
        .await
        .expect("get missing")
        .is_none());
}

#[tokio::test]
async fn projection_metadata_rejects_secret_and_absolute_path() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open v4");

    // Secret key in projection metadata is rejected before any projection write.
    let mut secret_meta = sample_event(
        "sm-1",
        "worktree.opened",
        json!({"project_id": "p", "worktree_id": "w"}),
    );
    secret_meta.metadata =
        json!({"api_key": concat!("sk", "-", "00000000000000000000000000000000")});
    let err = store
        .append_event_and_project(&secret_meta)
        .await
        .expect_err("secret metadata");
    assert!(matches!(err, StoreError::EventValidation(_)));

    // Absolute host path in projection metadata is rejected.
    let mut abs_meta = sample_event(
        "am-1",
        "checkpoint.created",
        json!({"thread_id": "t", "turn_id": "tu", "checkpoint_id": "ck"}),
    );
    abs_meta.metadata = json!({"abs_path": "/etc/passwd"});
    let err = store
        .append_event_and_project(&abs_meta)
        .await
        .expect_err("abs path metadata");
    assert!(matches!(err, StoreError::EventValidation(_)));

    // No events persisted after all rejected writes.
    assert_eq!(store.head_local_event_seq().await.expect("head"), 0);
}

#[tokio::test]
async fn prune_unreferenced_diff_blobs_bounded_retention() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open v4");

    // Insert 7 blobs with distinct created_at.
    for i in 0..7 {
        sqlx::query(
            "INSERT INTO artifact_blobs (hash, size_bytes, mime, rel_path_hint, complete, created_at)
             VALUES (?, ?, ?, ?, 0, ?)",
        )
        .bind(format!("blob-{i:02}"))
        .bind(100i64)
        .bind("application/octet-stream")
        .bind(format!("path/{i}.bin"))
        .bind(1000 + i as i64)
        .execute(store.pool())
        .await
        .expect("insert blob");
    }

    // Retain the 3 most recent -> prune the 4 oldest, bounded.
    let outcome = store
        .prune_unreferenced_diff_blobs(3)
        .await
        .expect("prune 3");
    assert_eq!(outcome.pruned_count, 4);
    assert_eq!(outcome.retained_count, 3);

    // Idempotent: pruning again with the same retain deletes nothing more.
    let outcome2 = store
        .prune_unreferenced_diff_blobs(3)
        .await
        .expect("prune 3 again");
    assert_eq!(outcome2.pruned_count, 0);
    assert_eq!(outcome2.retained_count, 3);

    // Retaining more than exist prunes nothing.
    let outcome3 = store
        .prune_unreferenced_diff_blobs(100)
        .await
        .expect("prune 100");
    assert_eq!(outcome3.pruned_count, 0);
    assert_eq!(outcome3.retained_count, 3);
}

#[tokio::test]
async fn rebuild_core_projections_all_six_tables_bumps_epoch() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open v4");

    // Append events covering all 6 projection tables (journal only, no live projection).
    let events = [
        sample_event(
            "t1",
            "thread.opened",
            json!({"thread_id": "thr-1", "project_id": "p1", "title": "T"}),
        ),
        sample_event(
            "tu1",
            "turn.started",
            json!({"thread_id": "thr-1", "turn_id": "turn-1", "provider_session_id": "ps-1", "ordinal": 1}),
        ),
        sample_event(
            "it1",
            "turn.item.recorded",
            json!({"thread_id": "thr-1", "turn_id": "turn-1", "item_id": "item-1", "item_kind": "message", "redacted_summary": "hi", "native_ref": "nr"}),
        ),
        sample_event(
            "ps1",
            "provider.session.opened",
            json!({"provider_session_id": "ps-1", "provider_name": "acp", "adapter_name": "off", "sanitized_native_id": "n1", "capabilities": {}}),
        ),
        sample_event(
            "ck1",
            "checkpoint.created",
            json!({"thread_id": "thr-1", "turn_id": "turn-1", "checkpoint_id": "ck-1"}),
        ),
        sample_event(
            "wt1",
            "worktree.opened",
            json!({"project_id": "p1", "worktree_id": "wt-1", "branch": "main"}),
        ),
    ];
    for ev in &events {
        store.append_local_event(ev).await.expect("append");
    }
    assert_eq!(store.head_local_event_seq().await.expect("head"), 6);

    // Cursor not yet created -> epoch 0.
    assert_eq!(store.core_projection_epoch().await.expect("epoch0"), 0);

    // Deterministic TEMP-table swap rebuild replays all 6 events and bumps epoch to 2.
    let rebuilt = store.rebuild_core_projections().await.expect("rebuild");
    assert_eq!(rebuilt.events_replayed, 6);
    assert_eq!(rebuilt.new_projection_epoch, 2);
    assert_eq!(store.core_projection_epoch().await.expect("epoch2"), 2);

    // All six tables are populated after the atomic swap.
    assert_eq!(
        store
            .list_thread_projections("aa11")
            .await
            .expect("threads")
            .len(),
        1
    );
    assert_eq!(
        store
            .list_turn_projections("aa11", "thr-1")
            .await
            .expect("turns")
            .len(),
        1
    );
    assert_eq!(
        store
            .list_turn_item_projections("aa11", "thr-1", "turn-1")
            .await
            .expect("items")
            .len(),
        1
    );
    assert_eq!(
        store
            .list_provider_session_projections("aa11")
            .await
            .expect("sessions")
            .len(),
        1
    );
    assert_eq!(
        store
            .list_checkpoint_projections("aa11")
            .await
            .expect("checkpoints")
            .len(),
        1
    );
    assert_eq!(
        store
            .list_worktree_projections("aa11")
            .await
            .expect("worktrees")
            .len(),
        1
    );

    // Rebuild again is deterministic: same rows, epoch bumps to 3.
    let threads_before = store
        .list_thread_projections("aa11")
        .await
        .expect("threads");
    let rebuilt2 = store.rebuild_core_projections().await.expect("rebuild2");
    assert_eq!(rebuilt2.events_replayed, 6);
    assert_eq!(rebuilt2.new_projection_epoch, 3);
    assert_eq!(
        store
            .list_thread_projections("aa11")
            .await
            .expect("threads2"),
        threads_before
    );
}

#[tokio::test]
async fn v6_wake_scope_preserves_legacy_rows_and_separates_conversations() {
    let store = Store::open_in_memory().await.expect("v1");
    store.apply_additive_migrations_up_to(5).await.expect("v5");
    sqlx::query("INSERT INTO direct_wake_grants(grant_id,project_id,session_id,grant_json,expires_at) VALUES('old','p','session','{}',123)")
        .execute(store.pool()).await.expect("legacy grant");
    store.apply_additive_migrations().await.expect("v6");
    let row: (String, Option<String>) = sqlx::query_as(
        "SELECT grant_id,conversation_id FROM direct_wake_grants WHERE grant_id='old'",
    )
    .fetch_one(store.pool())
    .await
    .expect("preserved");
    assert_eq!(row, ("old".into(), None));
    for (id, conv) in [("one", "conv-v1-one"), ("two", "conv-v1-two")] {
        sqlx::query("INSERT INTO direct_wake_grants(grant_id,project_id,session_id,grant_json,expires_at,conversation_id) VALUES(?,'p','session','{}',123,?)")
            .bind(id).bind(conv).execute(store.pool()).await.expect("distinct active scope");
    }
    assert!(sqlx::query("INSERT INTO direct_wake_grants(grant_id,project_id,session_id,grant_json,expires_at,conversation_id) VALUES('duplicate','p','session','{}',123,'conv-v1-one')")
        .execute(store.pool()).await.is_err());
    assert!(sqlx::query("INSERT INTO direct_wake_grants(grant_id,project_id,session_id,grant_json,expires_at) VALUES('duplicate-legacy','p','session','{}',123)")
        .execute(store.pool()).await.is_err());
}
