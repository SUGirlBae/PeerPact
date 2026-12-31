//! Shiro Issue #10 regression tests: scoped project restore cross-project ID
//! collision isolation (P0-1) and anti-rollback protection for membership
//! ledgers, watermarks, peer trust state, project metadata, and channel
//! sequence counters (P0-2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::ErrorCode;
use peerpact_store::{ExportedChannelSeq, NewMessage, ScopedProjectBackup, Store, StoreError};
use sqlx::Row;

const PROJ_A: &str = "proj-a";
const PROJ_B: &str = "proj-b";
const PUBKEY_PEERA: &[u8] = b"\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab\xab";
const PUBKEY_PEERA_ALT: &[u8] = b"\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22";
const PUBKEY_PEERB: &[u8] = b"\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33\x33";
const SUBJECT_PUBKEY_A_HEX: &str =
    "abababababababababababababababababababababababababababababababab";
const AUTHORITY_PUBKEY_HEX: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SIG_HEX_GEN3: &str =
    "03030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303";
const SIG_HEX_GEN10: &str =
    "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

/// Captures a deterministic full-row snapshot of every table touched by scoped
/// project restore (plus `local_device`) as canonical JSON strings so byte-for-byte
/// equivalence across before/after states can be asserted directly.
async fn snapshot_all_tables(store: &Store) -> Vec<(String, Vec<String>)> {
    let queries: &[(&str, &str)] = &[
        (
            "projects",
            "SELECT project_id, name, COALESCE(repo_url,'<NULL>'), COALESCE(repo_owner,'<NULL>'), \
             COALESCE(repo_name,'<NULL>'), COALESCE(hex(content_key_wrapped),'<NULL>'), \
             COALESCE(sequencer_peer,'<NULL>'), last_seq, created_at, updated_at \
             FROM projects ORDER BY project_id",
        ),
        (
            "peers",
            "SELECT project_id, fingerprint, display_name, COALESCE(github_username,'<NULL>'), \
             os_arch, role, hex(pubkey), paired_at, COALESCE(CAST(last_seen_at AS TEXT),'<NULL>'), \
             trust_state FROM peers ORDER BY project_id, fingerprint",
        ),
        (
            "channels",
            "SELECT channel_id, project_id, name, created_at \
             FROM channels ORDER BY channel_id",
        ),
        (
            "messages",
            "SELECT msg_id, project_id, channel_id, COALESCE(CAST(seq AS TEXT),'<NULL>'), \
             author_fp, kind, body_json, COALESCE(CAST(ref_seq AS TEXT),'<NULL>'), \
             created_at, received_at FROM messages ORDER BY msg_id",
        ),
        (
            "tasks",
            "SELECT task_id, project_id, title, contract_json, state, author_fp, \
             COALESCE(assignee_fp,'<NULL>'), COALESCE(verifier_fp,'<NULL>'), created_at, updated_at \
             FROM tasks ORDER BY task_id",
        ),
        (
            "boost_sessions",
            "SELECT boost_id, project_id, requester_fp, responder_fp, question, max_rounds, \
             turn_budget, rounds_used, state, COALESCE(conclusion,'<NULL>'), created_at, updated_at \
             FROM boost_sessions ORDER BY boost_id",
        ),
        (
            "file_leases",
            "SELECT project_id, rel_path, holder_fp, acquired_at, expires_at, \
             COALESCE(reason,'<NULL>') FROM file_leases ORDER BY project_id, rel_path",
        ),
        (
            "telemetry_events",
            "SELECT event_id, project_id, kind, severity, COALESCE(peer_fp,'<NULL>'), \
             COALESCE(detail_json,'<NULL>'), created_at FROM telemetry_events ORDER BY event_id",
        ),
        (
            "thread_projections",
            "SELECT owner_fp, thread_id, project_id, COALESCE(worktree_id,'<NULL>'), title, state, \
             COALESCE(active_turn_id,'<NULL>'), last_event_seq, created_at, updated_at \
             FROM thread_projections ORDER BY owner_fp, thread_id",
        ),
        (
            "turn_projections",
            "SELECT owner_fp, thread_id, turn_id, COALESCE(provider_session_id,'<NULL>'), ordinal, \
             state, COALESCE(baseline_checkpoint,'<NULL>'), COALESCE(final_checkpoint,'<NULL>'), \
             started_at, COALESCE(CAST(ended_at AS TEXT),'<NULL>'), last_event_seq \
             FROM turn_projections ORDER BY owner_fp, thread_id, turn_id",
        ),
        (
            "turn_item_projections",
            "SELECT owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary, \
             COALESCE(native_ref,'<NULL>'), payload_json, last_event_seq, created_at \
             FROM turn_item_projections ORDER BY owner_fp, thread_id, turn_id, item_id",
        ),
        (
            "checkpoint_projections",
            "SELECT owner_fp, thread_id, turn_id, checkpoint_id, \
             COALESCE(baseline_turn_id,'<NULL>'), COALESCE(final_turn_id,'<NULL>'), state, \
             captured_at, last_event_seq \
             FROM checkpoint_projections ORDER BY owner_fp, thread_id, turn_id, checkpoint_id",
        ),
        (
            "worktree_projections",
            "SELECT owner_fp, project_id, worktree_id, COALESCE(branch,'<NULL>'), \
             COALESCE(head_checkpoint,'<NULL>'), state, last_event_seq, created_at, updated_at \
             FROM worktree_projections ORDER BY owner_fp, project_id, worktree_id",
        ),
        (
            "project_memberships",
            "SELECT project_id, subject_pubkey, subject_fp, authority_pubkey, generation, op, role, \
             issued_at_ms, COALESCE(CAST(expires_at_ms AS TEXT),'<NULL>'), record_json, \
             signature_hex, recorded_at_ms \
             FROM project_memberships ORDER BY project_id, subject_pubkey",
        ),
        (
            "membership_watermarks",
            "SELECT project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms \
             FROM membership_watermarks ORDER BY project_id, subject_pubkey",
        ),
        (
            "local_device",
            "SELECT k, v FROM local_device ORDER BY k",
        ),
    ];

    let mut snapshot = Vec::with_capacity(queries.len());
    for (table, sql) in queries {
        let rows = sqlx::query(sql).fetch_all(store.pool()).await.unwrap();
        let mut rendered = Vec::with_capacity(rows.len());
        for row in rows {
            let mut cols = Vec::with_capacity(row.len());
            for idx in 0..row.len() {
                let v: String = match row.try_get::<String, _>(idx) {
                    Ok(s) => format!("S:{s}"),
                    Err(_) => {
                        let i: i64 = row.try_get(idx).unwrap();
                        format!("I:{i}")
                    }
                };
                cols.push(v);
            }
            rendered.push(serde_json::to_string(&cols).unwrap());
        }
        snapshot.push(((*table).to_owned(), rendered));
    }
    snapshot
}

async fn seed_project_b(store: &Store) {
    store
        .upsert_project(PROJ_B, "Project B", Some("https://example.invalid/b.git"))
        .await
        .unwrap();
    sqlx::query("UPDATE projects SET last_seq = 77, updated_at = 9000 WHERE project_id = ?")
        .bind(PROJ_B)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state
         ) VALUES (?, 'bb22cc33', 'Peer B', 'peerb', 'linux-x64', 'owner', ?, 1000, 9000, 'pinned')",
    )
    .bind(PROJ_B)
    .bind(PUBKEY_PEERB)
    .execute(store.pool())
    .await
    .unwrap();
    store
        .ensure_channel("ch-b-shared", PROJ_B, "general")
        .await
        .unwrap();
    store
        .insert_message(&NewMessage {
            msg_id: "msg-b-shared",
            project_id: PROJ_B,
            channel_id: "ch-b-shared",
            seq: Some(1),
            author_fp: "bb22cc33",
            kind: "board",
            body_json: r#"{"text":"proj-b immutable message"}"#,
            ref_seq: None,
            created_at: 2000,
        })
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tasks (
            task_id, project_id, title, contract_json, state, author_fp, assignee_fp, verifier_fp,
            created_at, updated_at
         ) VALUES ('task-b-shared', ?, 'B Task', '{\"scope\":\"b\"}', 'active', 'bb22cc33', 'bb22cc33', NULL, 2000, 9000)",
    )
    .bind(PROJ_B)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO boost_sessions (
            boost_id, project_id, requester_fp, responder_fp, question, max_rounds, turn_budget,
            rounds_used, state, conclusion, created_at, updated_at
         ) VALUES ('boost-b-shared', ?, 'bb22cc33', 'bb22cc33', 'B Question', 3, 6, 2, 'active', 'b-note', 2000, 9000)",
    )
    .bind(PROJ_B)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO telemetry_events (
            event_id, project_id, kind, severity, peer_fp, detail_json, created_at
         ) VALUES ('evt-b-shared', ?, 'sync', 'info', 'bb22cc33', '{\"owner\":\"b\"}', 2000)",
    )
    .bind(PROJ_B)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO thread_projections (
            owner_fp, thread_id, project_id, worktree_id, title, state, active_turn_id,
            last_event_seq, created_at, updated_at
         ) VALUES ('owner-shared', 'thr-shared', ?, 'wt-b', 'B Thread', 'open', 'turn-shared', 5, 2000, 9000)",
    )
    .bind(PROJ_B)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO turn_projections (
            owner_fp, thread_id, turn_id, provider_session_id, ordinal, state,
            baseline_checkpoint, final_checkpoint, started_at, ended_at, last_event_seq
         ) VALUES ('owner-shared', 'thr-shared', 'turn-shared', 'ps-b', 1, 'completed', 'ck-b0', 'ck-shared', 2000, 3000, 5)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO turn_item_projections (
            owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary, native_ref,
            payload_json, last_event_seq, created_at
         ) VALUES ('owner-shared', 'thr-shared', 'turn-shared', 'item-shared', 'message', 'proj-b item', 'ref-b', '{\"p\":\"b\"}', 5, 2500)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checkpoint_projections (
            owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id, final_turn_id,
            state, captured_at, last_event_seq
         ) VALUES ('owner-shared', 'thr-shared', 'turn-shared', 'ck-shared', 'turn-shared', 'turn-shared', 'captured', 2800, 5)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    store
        .set_local("seq.proj-b.ch-b-shared", "77")
        .await
        .unwrap();
    store
        .set_local("identity.key", "DST_PRIVATE_KEY_UNTOUCHED")
        .await
        .unwrap();
}

async fn seed_clean_project_a(store: &Store) {
    store
        .upsert_project(PROJ_A, "Project A", Some("https://example.invalid/a.git"))
        .await
        .unwrap();
    sqlx::query("UPDATE projects SET last_seq = 5, updated_at = 5000 WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state
         ) VALUES (?, 'aa11bb22', 'Peer A', 'peera', 'windows-x64', 'collaborator', ?, 1000, 5000, 'pinned')",
    )
    .bind(PROJ_A)
    .bind(PUBKEY_PEERA)
    .execute(store.pool())
    .await
    .unwrap();
    store
        .ensure_channel("ch-a-clean", PROJ_A, "general")
        .await
        .unwrap();
    store
        .insert_message(&NewMessage {
            msg_id: "msg-a-clean",
            project_id: PROJ_A,
            channel_id: "ch-a-clean",
            seq: Some(1),
            author_fp: "aa11bb22",
            kind: "board",
            body_json: r#"{"text":"proj-a clean message"}"#,
            ref_seq: None,
            created_at: 1100,
        })
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tasks (
            task_id, project_id, title, contract_json, state, author_fp, assignee_fp, verifier_fp,
            created_at, updated_at
         ) VALUES ('task-a-clean', ?, 'A Task', '{\"scope\":\"a\"}', 'proposed', 'aa11bb22', NULL, NULL, 1200, 5000)",
    )
    .bind(PROJ_A)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO boost_sessions (
            boost_id, project_id, requester_fp, responder_fp, question, max_rounds, turn_budget,
            rounds_used, state, conclusion, created_at, updated_at
         ) VALUES ('boost-a-clean', ?, 'aa11bb22', 'aa11bb22', 'A Question', 2, 4, 1, 'open', NULL, 1300, 5000)",
    )
    .bind(PROJ_A)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO file_leases (project_id, rel_path, holder_fp, acquired_at, expires_at, reason)
         VALUES (?, 'src/lib.rs', 'aa11bb22', 1400, 999999, 'edit')",
    )
    .bind(PROJ_A)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO telemetry_events (
            event_id, project_id, kind, severity, peer_fp, detail_json, created_at
         ) VALUES ('evt-a-clean', ?, 'sync', 'info', 'aa11bb22', '{\"owner\":\"a\"}', 1500)",
    )
    .bind(PROJ_A)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO thread_projections (
            owner_fp, thread_id, project_id, worktree_id, title, state, active_turn_id,
            last_event_seq, created_at, updated_at
         ) VALUES ('owner-a', 'thr-a-clean', ?, 'wt-a', 'A Thread', 'open', 'turn-a-1', 3, 1600, 5000)",
    )
    .bind(PROJ_A)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO turn_projections (
            owner_fp, thread_id, turn_id, provider_session_id, ordinal, state,
            baseline_checkpoint, final_checkpoint, started_at, ended_at, last_event_seq
         ) VALUES ('owner-a', 'thr-a-clean', 'turn-a-1', 'ps-a', 1, 'running', 'ck-a0', 'ck-a1', 1600, NULL, 3)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO turn_item_projections (
            owner_fp, thread_id, turn_id, item_id, item_kind, redacted_summary, native_ref,
            payload_json, last_event_seq, created_at
         ) VALUES ('owner-a', 'thr-a-clean', 'turn-a-1', 'item-a-1', 'tool', 'proj-a item', 'ref-a', '{\"p\":\"a\"}', 3, 1700)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checkpoint_projections (
            owner_fp, thread_id, turn_id, checkpoint_id, baseline_turn_id, final_turn_id,
            state, captured_at, last_event_seq
         ) VALUES ('owner-a', 'thr-a-clean', 'turn-a-1', 'ck-a-1', 'turn-a-1', 'turn-a-1', 'captured', 1800, 3)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO worktree_projections (
            owner_fp, project_id, worktree_id, branch, head_checkpoint, state, last_event_seq,
            created_at, updated_at
         ) VALUES ('owner-a', ?, 'wt-a', 'feat/a', 'ck-a-1', 'active', 3, 1600, 5000)",
    )
    .bind(PROJ_A)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation, op, role,
            issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES (?, ?, 'aa11bb22', ?, 3, 'grant', 'collaborator', 3000, 99999999, '{\"gen\":3,\"op\":\"grant\"}', ?, 3000)",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .bind(AUTHORITY_PUBKEY_HEX)
    .bind(SIG_HEX_GEN3)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO membership_watermarks (
            project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
         ) VALUES (?, ?, 3000, 3, 3000)",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .execute(store.pool())
    .await
    .unwrap();
    store.set_local("seq.proj-a.ch-a-clean", "5").await.unwrap();
}

async fn export_clean_project_a() -> ScopedProjectBackup {
    let src = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_clean_project_a(&src).await;
    src.export_project_scope(PROJ_A).await.unwrap()
}

async fn assert_collision_fails_closed_and_rolls_back(
    case_name: &str,
    mutate: impl FnOnce(&mut peerpact_store::ScopedProjectBackupPayload),
) {
    let dst = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_project_b(&dst).await;
    let before = snapshot_all_tables(&dst).await;

    let mut payload = export_clean_project_a().await.payload;
    mutate(&mut payload);
    let backup = ScopedProjectBackup::seal(payload).unwrap();

    let err = dst
        .restore_project_scope(&backup)
        .await
        .expect_err(&format!(
            "{case_name}: expected cross-project collision refusal"
        ));
    assert_eq!(
        err.code(),
        Some(ErrorCode::PathConflict),
        "{case_name}: expected ErrorCode::PathConflict, got {err:?}"
    );

    let after = snapshot_all_tables(&dst).await;
    assert_eq!(
        after, before,
        "{case_name}: destination DB (proj-b and rollback of proj-a partial writes) must remain byte-for-byte identical"
    );
}

#[tokio::test]
async fn p0_1_cross_project_collisions_fail_closed_and_leave_proj_b_untouched() {
    // 1. channels.channel_id collision (and message referencing it).
    assert_collision_fails_closed_and_rolls_back("channel_id", |p| {
        p.channels[0].channel_id = "ch-b-shared".to_owned();
        p.messages[0].channel_id = "ch-b-shared".to_owned();
    })
    .await;

    // 2. messages.channel_id referencing proj-b's channel while exported channels stay disjoint
    //    now fails verify_integrity() and restore_project_scope() with StoreError::Corrupt.
    let dst = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_project_b(&dst).await;
    let before = snapshot_all_tables(&dst).await;
    let mut orphan_msg_payload = export_clean_project_a().await.payload;
    orphan_msg_payload.messages[0].channel_id = "ch-b-shared".to_owned();
    let orphan_msg = ScopedProjectBackup::seal(orphan_msg_payload).unwrap();
    assert!(matches!(
        orphan_msg.verify_integrity().unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert!(matches!(
        dst.restore_project_scope(&orphan_msg).await.unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert_eq!(
        snapshot_all_tables(&dst).await,
        before,
        "messages.channel_id missing from payload.channels must leave destination DB unchanged"
    );

    // 3. messages.msg_id collision.
    assert_collision_fails_closed_and_rolls_back("msg_id", |p| {
        p.messages[0].msg_id = "msg-b-shared".to_owned();
    })
    .await;

    // 4. tasks.task_id collision.
    assert_collision_fails_closed_and_rolls_back("task_id", |p| {
        p.tasks[0].task_id = "task-b-shared".to_owned();
    })
    .await;

    // 5. boost_sessions.boost_id collision.
    assert_collision_fails_closed_and_rolls_back("boost_id", |p| {
        p.boost_sessions[0].boost_id = "boost-b-shared".to_owned();
    })
    .await;

    // 6. telemetry_events.event_id collision.
    assert_collision_fails_closed_and_rolls_back("event_id", |p| {
        p.telemetry_events[0].event_id = "evt-b-shared".to_owned();
    })
    .await;

    // 7. (owner_fp, thread_id) collision WITH child turn, turn_item, and checkpoint projections.
    assert_collision_fails_closed_and_rolls_back("thread_projection_and_children", |p| {
        p.thread_projections[0].owner_fp = "owner-shared".to_owned();
        p.thread_projections[0].thread_id = "thr-shared".to_owned();
        p.thread_projections[0].active_turn_id = Some("turn-shared".to_owned());
        p.thread_projections[0].title = "MALICIOUS OVERWRITE".to_owned();

        p.turn_projections[0].owner_fp = "owner-shared".to_owned();
        p.turn_projections[0].thread_id = "thr-shared".to_owned();
        p.turn_projections[0].turn_id = "turn-shared".to_owned();
        p.turn_projections[0].state = "failed".to_owned();
        p.turn_projections[0].last_event_seq = 999;

        p.turn_item_projections[0].owner_fp = "owner-shared".to_owned();
        p.turn_item_projections[0].thread_id = "thr-shared".to_owned();
        p.turn_item_projections[0].turn_id = "turn-shared".to_owned();
        p.turn_item_projections[0].item_id = "item-shared".to_owned();
        p.turn_item_projections[0].redacted_summary = "MALICIOUS ITEM".to_owned();

        p.checkpoint_projections[0].owner_fp = "owner-shared".to_owned();
        p.checkpoint_projections[0].thread_id = "thr-shared".to_owned();
        p.checkpoint_projections[0].turn_id = "turn-shared".to_owned();
        p.checkpoint_projections[0].checkpoint_id = "ck-shared".to_owned();
        p.checkpoint_projections[0].state = "corrupted".to_owned();
    })
    .await;
}

#[tokio::test]
async fn p0_1_verify_integrity_rejects_orphan_child_projections_and_tampering() {
    let base = export_clean_project_a().await;

    // 1. Orphan turn_projections (owner_fp, thread_id missing from thread_projections).
    let mut p = base.payload.clone();
    p.turn_projections[0].thread_id = "thr-missing".to_owned();
    let orphan_turn = ScopedProjectBackup::seal(p).unwrap();
    let err = orphan_turn
        .verify_integrity()
        .expect_err("orphan turn_projections must fail verify_integrity");
    assert!(
        matches!(err, StoreError::Corrupt(_) | StoreError::Protocol(_)),
        "unexpected error for orphan turn_projections: {err:?}"
    );

    // 2. Orphan turn_item_projections (turn_id missing from turn_projections).
    let mut p = base.payload.clone();
    p.turn_item_projections[0].turn_id = "turn-missing".to_owned();
    let orphan_item = ScopedProjectBackup::seal(p).unwrap();
    assert!(
        orphan_item.verify_integrity().is_err(),
        "orphan turn_item_projections must fail verify_integrity"
    );

    // 3. Orphan checkpoint_projections (owner_fp, thread_id missing from thread_projections).
    let mut p = base.payload.clone();
    p.checkpoint_projections[0].thread_id = "thr-missing".to_owned();
    let orphan_ck = ScopedProjectBackup::seal(p).unwrap();
    assert!(
        orphan_ck.verify_integrity().is_err(),
        "orphan checkpoint_projections without parent thread must fail verify_integrity"
    );

    // 3b. Option A (#256): checkpoint_projections attached to a valid thread_projections row
    //     without a matching turn_projections row remains valid (matches migration_v7_and_scope.rs).
    let mut p = base.payload.clone();
    p.checkpoint_projections[0].turn_id = "turn-without-projection-row".to_owned();
    let thread_only_ck = ScopedProjectBackup::seal(p).unwrap();
    thread_only_ck
        .verify_integrity()
        .expect("checkpoint attached to valid thread must pass verify_integrity under Option A");

    // 4. Child turn_projections referencing a thread owned by a different project (empty parent list).
    let mut p = base.payload.clone();
    p.thread_projections.clear();
    let dangling_turn = ScopedProjectBackup::seal(p).unwrap();
    assert!(
        dangling_turn.verify_integrity().is_err(),
        "turn_projections without thread_projections parent must fail verify_integrity"
    );

    // 5. Cross-project local_device seq key rejected even with valid checksum.
    let mut p = base.payload.clone();
    p.channel_seqs.push(ExportedChannelSeq {
        key: "seq.proj-b.ch-b-shared".to_owned(),
        value: "1".to_owned(),
    });
    let cross_seq = ScopedProjectBackup::seal(p).unwrap();
    assert!(cross_seq.verify_integrity().is_err());

    // 6. Unsealed checksum tampering fails with HashMismatch.
    let mut tampered = base;
    tampered.payload.turn_projections[0].state = "tampered".to_owned();
    let err = tampered
        .verify_integrity()
        .expect_err("unsealed mutation must fail checksum verification");
    assert_eq!(err.code(), Some(ErrorCode::HashMismatch));
}

async fn seed_live_revoked_project_a(store: &Store) {
    store
        .upsert_project(
            PROJ_A,
            "Project A Live",
            Some("https://example.invalid/a.git"),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE projects SET last_seq = 10, updated_at = 20000 WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO peers (
            project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state
         ) VALUES (?, 'aa11bb22', 'Peer A', 'peera', 'windows-x64', 'collaborator', ?, 1000, 20000, 'revoked')",
    )
    .bind(PROJ_A)
    .bind(PUBKEY_PEERA)
    .execute(store.pool())
    .await
    .unwrap();
    store
        .ensure_channel("general", PROJ_A, "general")
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey, generation, op, role,
            issued_at_ms, expires_at_ms, record_json, signature_hex, recorded_at_ms
         ) VALUES (?, ?, 'aa11bb22', ?, 10, 'revoke', 'collaborator', 18000, NULL, '{\"gen\":10,\"op\":\"revoke\"}', ?, 18000)",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .bind(AUTHORITY_PUBKEY_HEX)
    .bind(SIG_HEX_GEN10)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO membership_watermarks (
            project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms
         ) VALUES (?, ?, 18000, 10, 18000)",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .execute(store.pool())
    .await
    .unwrap();
    store.set_local("seq.proj-a.general", "10").await.unwrap();
}

async fn make_stale_grant_gen3_backup() -> ScopedProjectBackup {
    let mut payload = export_clean_project_a().await.payload;
    payload.project.last_seq = 2;
    payload.project.updated_at = 2000;
    payload.peers[0].trust_state = "pinned".to_owned();
    payload.peers[0].last_seen_at = Some(2000);
    payload.channels[0].channel_id = "general".to_owned();
    payload.messages[0].channel_id = "general".to_owned();
    payload.project_memberships[0].generation = 3;
    payload.project_memberships[0].op = "grant".to_owned();
    payload.project_memberships[0].issued_at_ms = 3000;
    payload.project_memberships[0].record_json = r#"{"gen":3,"op":"grant"}"#.to_owned();
    payload.project_memberships[0].signature_hex = SIG_HEX_GEN3.to_owned();
    payload.membership_watermarks[0].max_generation = 3;
    payload.membership_watermarks[0].max_observed_at_ms = 3000;
    payload.membership_watermarks[0].updated_at_ms = 3000;
    payload.channel_seqs = vec![ExportedChannelSeq {
        key: "seq.proj-a.general".to_owned(),
        value: "2".to_owned(),
    }];
    ScopedProjectBackup::seal(payload).unwrap()
}

#[tokio::test]
async fn p0_2_stale_snapshot_cannot_rollback_revoke_watermark_peer_or_seq() {
    let live = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_live_revoked_project_a(&live).await;
    let before = snapshot_all_tables(&live).await;

    // 1. Stale grant gen=3, seq='2', peer='pinned' MUST fail closed with VersionUnsupported.
    let stale = make_stale_grant_gen3_backup().await;
    let err = live
        .restore_project_scope(&stale)
        .await
        .expect_err("stale gen=3 grant must not overwrite live gen=10 revoke");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&live).await, before);

    let (gen, op): (i64, String) = sqlx::query_as(
        "SELECT generation, op FROM project_memberships WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .fetch_one(live.pool())
    .await
    .unwrap();
    assert_eq!((gen, op.as_str()), (10, "revoke"));

    let (wm_gen, wm_ts): (i64, i64) = sqlx::query_as(
        "SELECT max_generation, max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .fetch_one(live.pool())
    .await
    .unwrap();
    assert_eq!((wm_gen, wm_ts), (10, 18000));

    let trust: String = sqlx::query_scalar(
        "SELECT trust_state FROM peers WHERE project_id = ? AND fingerprint = 'aa11bb22'",
    )
    .bind(PROJ_A)
    .fetch_one(live.pool())
    .await
    .unwrap();
    assert_eq!(trust, "revoked");
    assert_eq!(
        live.get_local("seq.proj-a.general")
            .await
            .unwrap()
            .as_deref(),
        Some("10")
    );

    // 2. Same-generation (gen=10) grant trying to overwrite revoke MUST fail closed.
    let mut same_gen_payload = stale.payload.clone();
    same_gen_payload.project_memberships[0].generation = 10;
    same_gen_payload.project_memberships[0].op = "grant".to_owned();
    same_gen_payload.project_memberships[0].record_json = r#"{"gen":10,"op":"grant"}"#.to_owned();
    same_gen_payload.membership_watermarks[0].max_generation = 10;
    let same_gen_grant = ScopedProjectBackup::seal(same_gen_payload).unwrap();
    let err = live
        .restore_project_scope(&same_gen_grant)
        .await
        .expect_err("same-gen grant must not overwrite revoke");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&live).await, before);

    // 3a. Stale peers.trust_state='pinned' against live 'revoked' (even with empty memberships)
    //     MUST fail closed with VersionUnsupported and leave everything untouched.
    let mut peer_downgrade_payload = stale.payload.clone();
    peer_downgrade_payload.project_memberships.clear();
    let peer_downgrade = ScopedProjectBackup::seal(peer_downgrade_payload).unwrap();
    let err = live
        .restore_project_scope(&peer_downgrade)
        .await
        .expect_err("stale peer trust_state='pinned' must not downgrade live 'revoked'");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&live).await, before);

    // 3b. Resurrecting a peer absent from live `peers` while live `project_memberships` is revoked
    //     MUST fail closed with VersionUnsupported and insert no peer row.
    let ghost = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_live_revoked_project_a(&ghost).await;
    sqlx::query("DELETE FROM peers WHERE project_id = ? AND fingerprint = 'aa11bb22'")
        .bind(PROJ_A)
        .execute(ghost.pool())
        .await
        .unwrap();
    let ghost_before = snapshot_all_tables(&ghost).await;
    let err = ghost
        .restore_project_scope(&peer_downgrade)
        .await
        .expect_err("must not resurrect peer whose live membership is revoked");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&ghost).await, ghost_before);

    // 3c. Monotonic non-rollback merge when NO membership/trust conflict exists:
    //     stale project metadata, watermark, peer last_seen_at, and seq='2' MUST NOT regress.
    let mut merge_payload = stale.payload.clone();
    merge_payload.project_memberships.clear();
    merge_payload.peers[0].trust_state = "revoked".to_owned();
    let merge_backup = ScopedProjectBackup::seal(merge_payload).unwrap();
    live.restore_project_scope(&merge_backup).await.unwrap();

    let (proj_last_seq, proj_updated_at): (i64, i64) =
        sqlx::query_as("SELECT last_seq, updated_at FROM projects WHERE project_id = ?")
            .bind(PROJ_A)
            .fetch_one(live.pool())
            .await
            .unwrap();
    assert_eq!(proj_last_seq, 10, "projects.last_seq must not regress");
    assert_eq!(
        proj_updated_at, 20000,
        "projects.updated_at must not regress"
    );

    let (wm_gen_after, wm_ts_after): (i64, i64) = sqlx::query_as(
        "SELECT max_generation, max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(PROJ_A)
    .bind(SUBJECT_PUBKEY_A_HEX)
    .fetch_one(live.pool())
    .await
    .unwrap();
    assert_eq!((wm_gen_after, wm_ts_after), (10, 18000));

    let (trust_after, last_seen_after): (String, i64) = sqlx::query_as(
        "SELECT trust_state, last_seen_at FROM peers WHERE project_id = ? AND fingerprint = 'aa11bb22'",
    )
    .bind(PROJ_A)
    .fetch_one(live.pool())
    .await
    .unwrap();
    assert_eq!(
        trust_after, "revoked",
        "peers.trust_state must remain revoked"
    );
    assert_eq!(
        last_seen_after, 20000,
        "peers.last_seen_at must not regress"
    );

    assert_eq!(
        live.get_local("seq.proj-a.general")
            .await
            .unwrap()
            .as_deref(),
        Some("10"),
        "channel seq counter must remain 10 and never regress to 2"
    );

    // 4. Watermark-only rollback (no row in project_memberships, only membership_watermarks.max_generation=10).
    let wm_only = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_live_revoked_project_a(&wm_only).await;
    sqlx::query("DELETE FROM project_memberships WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(wm_only.pool())
        .await
        .unwrap();
    let wm_before = snapshot_all_tables(&wm_only).await;
    let err = wm_only
        .restore_project_scope(&stale)
        .await
        .expect_err("watermark max_generation=10 must block incoming gen=3 membership");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&wm_only).await, wm_before);

    // 5. Peer pubkey mismatch for (project_id, fingerprint) fails closed with PathConflict.
    let mut bad_pk_payload = stale.payload.clone();
    bad_pk_payload.project_memberships.clear();
    bad_pk_payload.peers[0].trust_state = "revoked".to_owned();
    bad_pk_payload.peers[0].pubkey = PUBKEY_PEERA_ALT.to_vec();
    let bad_pk = ScopedProjectBackup::seal(bad_pk_payload).unwrap();
    let before_bad_pk = snapshot_all_tables(&live).await;
    let err = live
        .restore_project_scope(&bad_pk)
        .await
        .expect_err("peer pubkey mismatch must fail closed");
    assert_eq!(err.code(), Some(ErrorCode::PathConflict));
    assert_eq!(snapshot_all_tables(&live).await, before_bad_pk);

    // 6. Non-numeric, signed, and empty incoming channel seq fail closed with Corrupt.
    for bad_seq in ["abc", "-1", "+5", ""] {
        let mut bad_seq_payload = stale.payload.clone();
        bad_seq_payload.project_memberships.clear();
        bad_seq_payload.peers[0].trust_state = "revoked".to_owned();
        bad_seq_payload.channel_seqs = vec![ExportedChannelSeq {
            key: "seq.proj-a.general".to_owned(),
            value: bad_seq.to_owned(),
        }];
        let bad_seq_backup = ScopedProjectBackup::seal(bad_seq_payload).unwrap();
        let err = live
            .restore_project_scope(&bad_seq_backup)
            .await
            .expect_err("non-numeric or negative incoming seq must fail closed");
        assert!(
            matches!(err, StoreError::Corrupt(_)),
            "expected StoreError::Corrupt for seq={bad_seq:?}, got {err:?}"
        );
        assert_eq!(
            live.get_local("seq.proj-a.general")
                .await
                .unwrap()
                .as_deref(),
            Some("10")
        );
    }

    // 7. Non-numeric existing channel seq in live DB also fails closed with Corrupt.
    live.set_local("seq.proj-a.general", "not-a-number")
        .await
        .unwrap();
    let mut clean_seq_payload = stale.payload.clone();
    clean_seq_payload.project_memberships.clear();
    clean_seq_payload.peers[0].trust_state = "revoked".to_owned();
    clean_seq_payload.channel_seqs = vec![ExportedChannelSeq {
        key: "seq.proj-a.general".to_owned(),
        value: "2".to_owned(),
    }];
    let clean_seq_backup = ScopedProjectBackup::seal(clean_seq_payload).unwrap();
    let err = live
        .restore_project_scope(&clean_seq_backup)
        .await
        .expect_err("corrupt existing seq must fail closed");
    assert!(matches!(err, StoreError::Corrupt(_)));
    assert_eq!(
        live.get_local("seq.proj-a.general")
            .await
            .unwrap()
            .as_deref(),
        Some("not-a-number")
    );

    // 8. Uppercase `subject_pubkey` alias must NOT bypass watermark/live-revoke checks (#274).
    let upper_store = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_live_revoked_project_a(&upper_store).await;
    let upper_before = snapshot_all_tables(&upper_store).await;
    let mut upper_mem_payload = stale.payload.clone();
    upper_mem_payload.peers.clear();
    let upper_pk = SUBJECT_PUBKEY_A_HEX.to_ascii_uppercase();
    assert_ne!(upper_pk, SUBJECT_PUBKEY_A_HEX);
    upper_mem_payload.project_memberships[0].subject_pubkey = upper_pk.clone();
    upper_mem_payload.membership_watermarks[0].subject_pubkey = upper_pk;
    let upper_mem_backup = ScopedProjectBackup::seal(upper_mem_payload).unwrap();
    let err = upper_store
        .restore_project_scope(&upper_mem_backup)
        .await
        .expect_err("uppercase subject_pubkey alias must not bypass live revoke/watermark");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&upper_store).await, upper_before);

    // 9. Uppercase `peers.fingerprint` alias must NOT bypass revoked-peer or pubkey-mismatch checks (#274).
    let fp_store = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_live_revoked_project_a(&fp_store).await;
    sqlx::query("DELETE FROM project_memberships WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(fp_store.pool())
        .await
        .unwrap();
    sqlx::query("DELETE FROM membership_watermarks WHERE project_id = ?")
        .bind(PROJ_A)
        .execute(fp_store.pool())
        .await
        .unwrap();
    let fp_before = snapshot_all_tables(&fp_store).await;

    let mut upper_fp_downgrade = stale.payload.clone();
    upper_fp_downgrade.project_memberships.clear();
    upper_fp_downgrade.membership_watermarks.clear();
    upper_fp_downgrade.peers[0].fingerprint = "AA11BB22".to_owned();
    upper_fp_downgrade.peers[0].trust_state = "pinned".to_owned();
    let upper_fp_backup = ScopedProjectBackup::seal(upper_fp_downgrade).unwrap();
    let err = fp_store
        .restore_project_scope(&upper_fp_backup)
        .await
        .expect_err("uppercase fingerprint alias must not bypass revoked trust_state");
    assert_eq!(err.code(), Some(ErrorCode::VersionUnsupported));
    assert_eq!(snapshot_all_tables(&fp_store).await, fp_before);

    let mut upper_fp_bad_pk = stale.payload;
    upper_fp_bad_pk.project_memberships.clear();
    upper_fp_bad_pk.membership_watermarks.clear();
    upper_fp_bad_pk.peers[0].fingerprint = "AA11BB22".to_owned();
    upper_fp_bad_pk.peers[0].trust_state = "revoked".to_owned();
    upper_fp_bad_pk.peers[0].pubkey = PUBKEY_PEERA_ALT.to_vec();
    let upper_fp_bad_pk_backup = ScopedProjectBackup::seal(upper_fp_bad_pk).unwrap();
    let err = fp_store
        .restore_project_scope(&upper_fp_bad_pk_backup)
        .await
        .expect_err("uppercase fingerprint alias must not bypass peer pubkey mismatch");
    assert_eq!(err.code(), Some(ErrorCode::PathConflict));
    assert_eq!(snapshot_all_tables(&fp_store).await, fp_before);
}

#[tokio::test]
async fn positive_clean_roundtrip_and_idempotent_rerestore_succeed() {
    let src = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_clean_project_a(&src).await;
    src.set_local("identity.key", "SRC_PRIVATE_KEY")
        .await
        .unwrap();
    src.set_local("control.token", "SRC_TOKEN").await.unwrap();

    let backup = src.export_project_scope(PROJ_A).await.unwrap();
    backup.verify_integrity().unwrap();

    // Ensure no secret keys leaked.
    let serialized = serde_json::to_string(&backup).unwrap();
    assert!(!serialized.contains("SRC_PRIVATE_KEY"));
    assert!(!serialized.contains("SRC_TOKEN"));

    // 1. Clean restore into fresh DB that already owns proj-b and its own identity key.
    let dst = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_project_b(&dst).await;
    let mut proj_b_before = dst.export_project_scope(PROJ_B).await.unwrap().payload;
    proj_b_before.exported_at_ms = 0;

    let report = dst.restore_project_scope(&backup).await.unwrap();
    assert_eq!(report.project_id, PROJ_A);
    assert_eq!(report.peers_restored, 1);
    assert_eq!(report.channels_restored, 1);
    assert_eq!(report.messages_restored, 1);
    assert_eq!(report.tasks_restored, 1);
    assert_eq!(report.checkpoints_restored, 1);
    assert_eq!(report.memberships_restored, 1);

    // Confirm proj-a rows match source backup and destination private key + proj-b are intact.
    let reexported = dst.export_project_scope(PROJ_A).await.unwrap();
    assert_eq!(reexported.payload.project, backup.payload.project);
    assert_eq!(reexported.payload.peers, backup.payload.peers);
    assert_eq!(reexported.payload.channels, backup.payload.channels);
    assert_eq!(reexported.payload.messages, backup.payload.messages);
    assert_eq!(reexported.payload.tasks, backup.payload.tasks);
    assert_eq!(
        reexported.payload.boost_sessions,
        backup.payload.boost_sessions
    );
    assert_eq!(reexported.payload.file_leases, backup.payload.file_leases);
    assert_eq!(
        reexported.payload.telemetry_events,
        backup.payload.telemetry_events
    );
    assert_eq!(
        reexported.payload.thread_projections,
        backup.payload.thread_projections
    );
    assert_eq!(
        reexported.payload.turn_projections,
        backup.payload.turn_projections
    );
    assert_eq!(
        reexported.payload.turn_item_projections,
        backup.payload.turn_item_projections
    );
    assert_eq!(
        reexported.payload.checkpoint_projections,
        backup.payload.checkpoint_projections
    );
    assert_eq!(
        reexported.payload.worktree_projections,
        backup.payload.worktree_projections
    );
    assert_eq!(
        reexported.payload.project_memberships,
        backup.payload.project_memberships
    );
    assert_eq!(
        reexported.payload.membership_watermarks,
        backup.payload.membership_watermarks
    );
    assert_eq!(reexported.payload.channel_seqs, backup.payload.channel_seqs);

    assert_eq!(
        dst.get_local("identity.key").await.unwrap().as_deref(),
        Some("DST_PRIVATE_KEY_UNTOUCHED")
    );
    assert_eq!(
        dst.get_local("seq.proj-b.ch-b-shared")
            .await
            .unwrap()
            .as_deref(),
        Some("77")
    );
    let mut proj_b_after = dst.export_project_scope(PROJ_B).await.unwrap().payload;
    proj_b_after.exported_at_ms = 0;
    assert_eq!(
        proj_b_after, proj_b_before,
        "proj-b must remain untouched after clean proj-a restore"
    );

    // 2. Idempotent re-restore of the exact same clean backup succeeds with zero drift.
    let snap_after_first = snapshot_all_tables(&dst).await;
    dst.restore_project_scope(&backup).await.unwrap();
    assert_eq!(snapshot_all_tables(&dst).await, snap_after_first);

    // 3. Idempotent re-restore of a revoked gen=10 live state also succeeds with zero drift.
    let revoked = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    seed_live_revoked_project_a(&revoked).await;
    let revoked_backup = revoked.export_project_scope(PROJ_A).await.unwrap();
    let revoked_before = snapshot_all_tables(&revoked).await;
    revoked
        .restore_project_scope(&revoked_backup)
        .await
        .unwrap();
    assert_eq!(snapshot_all_tables(&revoked).await, revoked_before);

    // Confirm pubkey helper compiles and matches hex constant cleanly.
    assert_eq!(encode_hex(PUBKEY_PEERA), SUBJECT_PUBKEY_A_HEX);
}

#[tokio::test]
async fn issue11_dotted_and_wildcard_project_ids_isolate_channel_seq_scope() {
    // 1. dotted_sibling: export("qa") excludes qa.other counters and leaves dst qa.other 7 -> 7.
    {
        let src = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        src.upsert_project("qa", "QA", None).await.unwrap();
        src.upsert_project("qa.other", "QA Other", None)
            .await
            .unwrap();
        src.ensure_channel("qa:general", "qa", "general")
            .await
            .unwrap();
        src.ensure_channel("qa.other:general", "qa.other", "general")
            .await
            .unwrap();
        src.set_local("seq.qa.qa:general", "3").await.unwrap();
        src.set_local("seq.qa.other.qa.other:general", "9")
            .await
            .unwrap();

        let backup = src.export_project_scope("qa").await.unwrap();
        backup.verify_integrity().unwrap();
        let encoded = serde_json::to_string(&backup).unwrap();
        assert!(!encoded.contains("qa.other"), "backup leaked qa.other");
        assert_eq!(backup.payload.channel_seqs.len(), 1);
        assert_eq!(backup.payload.channel_seqs[0].key, "seq.qa.qa:general");
        assert_eq!(backup.payload.channel_seqs[0].value, "3");

        let dst = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        dst.upsert_project("qa.other", "QA Other Dst", None)
            .await
            .unwrap();
        dst.ensure_channel("qa.other:general", "qa.other", "general")
            .await
            .unwrap();
        dst.set_local("seq.qa.other.qa.other:general", "7")
            .await
            .unwrap();
        let mut other_before = dst.export_project_scope("qa.other").await.unwrap().payload;
        other_before.exported_at_ms = 0;

        dst.restore_project_scope(&backup).await.unwrap();
        assert_eq!(
            dst.get_local("seq.qa.qa:general").await.unwrap().as_deref(),
            Some("3")
        );
        assert_eq!(
            dst.get_local("seq.qa.other.qa.other:general")
                .await
                .unwrap()
                .as_deref(),
            Some("7")
        );
        let mut other_after = dst.export_project_scope("qa.other").await.unwrap().payload;
        other_after.exported_at_ms = 0;
        assert_eq!(other_after, other_before);
    }

    // 2. dotted_lower: dst qa.other at 1 must remain 1 when qa (seq 3) is restored.
    {
        let src = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        src.upsert_project("qa", "QA", None).await.unwrap();
        src.upsert_project("qa.other", "QA Other", None)
            .await
            .unwrap();
        src.ensure_channel("qa:general", "qa", "general")
            .await
            .unwrap();
        src.ensure_channel("qa.other:general", "qa.other", "general")
            .await
            .unwrap();
        src.set_local("seq.qa.qa:general", "3").await.unwrap();
        src.set_local("seq.qa.other.qa.other:general", "3")
            .await
            .unwrap();

        let backup = src.export_project_scope("qa").await.unwrap();
        backup.verify_integrity().unwrap();
        assert_eq!(backup.payload.channel_seqs.len(), 1);
        assert_eq!(backup.payload.channel_seqs[0].key, "seq.qa.qa:general");

        let dst = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        dst.upsert_project("qa.other", "QA Other Dst", None)
            .await
            .unwrap();
        dst.ensure_channel("qa.other:general", "qa.other", "general")
            .await
            .unwrap();
        dst.set_local("seq.qa.other.qa.other:general", "1")
            .await
            .unwrap();

        dst.restore_project_scope(&backup).await.unwrap();
        assert_eq!(
            dst.get_local("seq.qa.qa:general").await.unwrap().as_deref(),
            Some("3")
        );
        assert_eq!(
            dst.get_local("seq.qa.other.qa.other:general")
                .await
                .unwrap()
                .as_deref(),
            Some("1")
        );
    }

    // 3. wildcard_sibling: LIKE wildcards (`_`, `%`) in sibling project IDs never leak.
    {
        let src = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        src.upsert_project("qa", "QA", None).await.unwrap();
        src.upsert_project("qa_1%", "QA Wildcard", None)
            .await
            .unwrap();
        src.ensure_channel("qa:general", "qa", "general")
            .await
            .unwrap();
        src.ensure_channel("qa_1%:general", "qa_1%", "general")
            .await
            .unwrap();
        src.set_local("seq.qa.qa:general", "2").await.unwrap();
        src.set_local("seq.qa_1%.qa_1%:general", "8").await.unwrap();

        let backup = src.export_project_scope("qa").await.unwrap();
        backup.verify_integrity().unwrap();
        let encoded = serde_json::to_string(&backup).unwrap();
        assert!(!encoded.contains("qa_1%"), "backup leaked qa_1%");
        assert_eq!(backup.payload.channel_seqs.len(), 1);
        assert_eq!(backup.payload.channel_seqs[0].key, "seq.qa.qa:general");

        let dst = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        dst.upsert_project("qa_1%", "QA Wildcard Dst", None)
            .await
            .unwrap();
        dst.ensure_channel("qa_1%:general", "qa_1%", "general")
            .await
            .unwrap();
        dst.set_local("seq.qa_1%.qa_1%:general", "5").await.unwrap();

        dst.restore_project_scope(&backup).await.unwrap();
        assert_eq!(
            dst.get_local("seq.qa_1%.qa_1%:general")
                .await
                .unwrap()
                .as_deref(),
            Some("5")
        );
    }

    // 4. reverse_dotted: export("qa.other") keeps its own counter and excludes `qa` (stays 7 -> 7).
    {
        let src = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        src.upsert_project("qa", "QA", None).await.unwrap();
        src.upsert_project("qa.other", "QA Other", None)
            .await
            .unwrap();
        src.ensure_channel("qa:general", "qa", "general")
            .await
            .unwrap();
        src.ensure_channel("qa.other:general", "qa.other", "general")
            .await
            .unwrap();
        src.set_local("seq.qa.qa:general", "4").await.unwrap();
        src.set_local("seq.qa.other.qa.other:general", "9")
            .await
            .unwrap();

        let backup = src.export_project_scope("qa.other").await.unwrap();
        backup.verify_integrity().unwrap();
        let encoded = serde_json::to_string(&backup).unwrap();
        assert!(
            !encoded.contains("\"seq.qa.qa:general\""),
            "reverse_dotted leaked qa counter"
        );
        assert_eq!(backup.payload.channel_seqs.len(), 1);
        assert_eq!(
            backup.payload.channel_seqs[0].key,
            "seq.qa.other.qa.other:general"
        );
        assert_eq!(backup.payload.channel_seqs[0].value, "9");

        let dst = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        dst.upsert_project("qa", "QA Dst", None).await.unwrap();
        dst.ensure_channel("qa:general", "qa", "general")
            .await
            .unwrap();
        dst.set_local("seq.qa.qa:general", "7").await.unwrap();

        dst.restore_project_scope(&backup).await.unwrap();
        assert_eq!(
            dst.get_local("seq.qa.qa:general").await.unwrap().as_deref(),
            Some("7")
        );
        assert_eq!(
            dst.get_local("seq.qa.other.qa.other:general")
                .await
                .unwrap()
                .as_deref(),
            Some("9")
        );
    }
}

#[tokio::test]
async fn issue11_forged_dotted_channel_and_seq_aliases_fail_closed() {
    let src = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    src.upsert_project("qa", "QA", None).await.unwrap();
    src.ensure_channel("qa:general", "qa", "general")
        .await
        .unwrap();
    src.set_local("seq.qa.qa:general", "2").await.unwrap();
    let base_backup = src.export_project_scope("qa").await.unwrap();

    let dst = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    dst.upsert_project("qa.other", "QA Other", None)
        .await
        .unwrap();
    dst.ensure_channel("qa.other:general", "qa.other", "general")
        .await
        .unwrap();
    dst.set_local("seq.qa.other.qa.other:general", "1")
        .await
        .unwrap();
    let dst_before = snapshot_all_tables(&dst).await;

    // 1. Forged channel_id `"other.qa.other:general"` + matching seq key fails verify_integrity & restore.
    let mut forged_ch_payload = base_backup.payload.clone();
    forged_ch_payload.channels[0].channel_id = "other.qa.other:general".to_owned();
    forged_ch_payload.channel_seqs = vec![ExportedChannelSeq {
        key: "seq.qa.other.qa.other:general".to_owned(),
        value: "99".to_owned(),
    }];
    let forged_ch = ScopedProjectBackup::seal(forged_ch_payload).unwrap();
    assert!(matches!(
        forged_ch.verify_integrity().unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert!(matches!(
        dst.restore_project_scope(&forged_ch).await.unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert_eq!(snapshot_all_tables(&dst).await, dst_before);

    // 2. Clean channel with forged dotted seq key fails verify_integrity & restore.
    let mut forged_seq_payload = base_backup.payload.clone();
    forged_seq_payload.channel_seqs = vec![ExportedChannelSeq {
        key: "seq.qa.other.qa.other:general".to_owned(),
        value: "99".to_owned(),
    }];
    let forged_seq = ScopedProjectBackup::seal(forged_seq_payload).unwrap();
    assert!(matches!(
        forged_seq.verify_integrity().unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert!(matches!(
        dst.restore_project_scope(&forged_seq).await.unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert_eq!(snapshot_all_tables(&dst).await, dst_before);

    // 3. Invalid seq value in a valid key fails verify_integrity & restore.
    let mut bad_val_payload = base_backup.payload.clone();
    bad_val_payload.channel_seqs = vec![ExportedChannelSeq {
        key: "seq.qa.qa:general".to_owned(),
        value: "+5".to_owned(),
    }];
    let bad_val = ScopedProjectBackup::seal(bad_val_payload).unwrap();
    assert!(matches!(
        bad_val.verify_integrity().unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert!(matches!(
        dst.restore_project_scope(&bad_val).await.unwrap_err(),
        StoreError::Corrupt(_)
    ));
    assert_eq!(snapshot_all_tables(&dst).await, dst_before);

    // 4. Valid-on-its-own backup whose dotted non-colon seq key collides with dst sibling `qa.other`
    //    must fail inside restore_project_scope() transaction with PathConflict and roll back.
    let mut sibling_collision_payload = base_backup.payload;
    sibling_collision_payload.channels[0].channel_id = "other.sub".to_owned();
    sibling_collision_payload.channel_seqs = vec![ExportedChannelSeq {
        key: "seq.qa.other.sub".to_owned(),
        value: "9".to_owned(),
    }];
    let sibling_collision = ScopedProjectBackup::seal(sibling_collision_payload).unwrap();
    sibling_collision.verify_integrity().unwrap();
    let err = dst
        .restore_project_scope(&sibling_collision)
        .await
        .expect_err("restore must reject seq key colliding with sibling project qa.other");
    assert_eq!(err.code(), Some(ErrorCode::PathConflict));
    assert_eq!(snapshot_all_tables(&dst).await, dst_before);
}
