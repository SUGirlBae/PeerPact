//! M1-A: Durable local event log and transactional projection tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_store::event_store::{
    DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
    MAX_EVENT_PAYLOAD_BYTES,
};
use peerpact_store::projections::{CORE_PROJECTION_SCHEMA_VERSION, CORE_PROJECTOR_NAME};
use peerpact_store::{Store, StoreError};
use serde_json::json;

fn sample_event(
    device_fp: &str,
    stream_id: &str,
    expected_stream_version: i64,
    event_type: &str,
    idempotency_key: &str,
    payload: serde_json::Value,
) -> NewLocalDomainEvent {
    NewLocalDomainEvent {
        event_id: String::new(),
        schema_version: 1,
        event_type: event_type.to_owned(),
        occurred_at: 1_000,
        origin_device_fp: device_fp.to_owned(),
        actor_fp: device_fp.to_owned(),
        team_session_id: String::new(),
        stream_kind: "thread".to_owned(),
        stream_id: stream_id.to_owned(),
        expected_stream_version,
        causation_id: String::new(),
        correlation_id: String::new(),
        idempotency_key: idempotency_key.to_owned(),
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
async fn append_enforces_stream_cas_and_idempotency() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open");

    let ev1 = sample_event(
        "aa11",
        "thr-1",
        0,
        "thread.opened",
        "idem-1",
        json!({"thread_id": "thr-1", "project_id": "proj-1", "title": "Initial"}),
    );
    let out1 = store.append_local_event(&ev1).await.expect("append 1");
    assert!(!out1.is_duplicate);
    assert_eq!(out1.event.sequence, 1);
    assert_eq!(out1.event.stream_version, 1);

    // Replay same idempotency_key (even with expected_stream_version 0) returns original committed event.
    let dup = store
        .append_local_event(&ev1)
        .await
        .expect("idempotent retry");
    assert!(dup.is_duplicate);
    assert_eq!(dup.event.sequence, 1);
    assert_eq!(dup.event.event_id, out1.event.event_id);

    // Replay same explicit event_id returns original committed event.
    let mut same_id = sample_event(
        "aa11",
        "thr-1",
        99,
        "thread.updated",
        "idem-other",
        json!({"thread_id": "thr-1"}),
    );
    same_id.event_id = out1.event.event_id.clone();
    let dup2 = store
        .append_local_event(&same_id)
        .await
        .expect("dup event_id");
    assert!(dup2.is_duplicate);
    assert_eq!(dup2.event.sequence, 1);

    // Stale/conflicting expected_stream_version returns StreamVersionConflict.
    let bad_cas = sample_event(
        "aa11",
        "thr-1",
        0,
        "thread.updated",
        "idem-2",
        json!({"thread_id": "thr-1", "title": "v2"}),
    );
    let err = store
        .append_local_event(&bad_cas)
        .await
        .expect_err("CAS conflict expected");
    assert!(
        matches!(
            err,
            StoreError::StreamVersionConflict {
                expected: 0,
                actual: 1,
                ..
            }
        ),
        "got {err:?}"
    );

    let ok2 = sample_event(
        "aa11",
        "thr-1",
        1,
        "thread.updated",
        "idem-2",
        json!({"thread_id": "thr-1", "title": "v2"}),
    );
    let out2 = store.append_local_event(&ok2).await.expect("append 2");
    assert_eq!(out2.event.sequence, 2);
    assert_eq!(out2.event.stream_version, 2);
    assert_eq!(store.head_local_event_seq().await.expect("head"), 2);
}

#[tokio::test]
async fn event_validation_rejects_malformed_oversized_secret_and_absolute_paths() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open");

    // Unknown schema version fails closed.
    let mut bad_ver = sample_event(
        "aa11",
        "s1",
        0,
        "thread.opened",
        "",
        json!({"thread_id": "t1"}),
    );
    bad_ver.schema_version = 99;
    assert!(matches!(
        store
            .append_local_event(&bad_ver)
            .await
            .expect_err("bad version"),
        StoreError::EventValidation(_)
    ));

    // Non-object payload rejected.
    let bad_payload = sample_event("aa11", "s1", 0, "thread.opened", "", json!(["not-object"]));
    assert!(matches!(
        store
            .append_local_event(&bad_payload)
            .await
            .expect_err("non-object"),
        StoreError::EventValidation(_)
    ));

    // Oversized payload rejected.
    let oversized = sample_event(
        "aa11",
        "s1",
        0,
        "thread.opened",
        "",
        json!({"thread_id": "t1", "blob": "x".repeat(MAX_EVENT_PAYLOAD_BYTES + 100)}),
    );
    assert!(matches!(
        store
            .append_local_event(&oversized)
            .await
            .expect_err("oversized"),
        StoreError::EventValidation(_)
    ));

    // Excessive nesting depth rejected.
    let mut nested = json!({"leaf": 1});
    for _ in 0..20 {
        nested = json!({"nested": nested});
    }
    let too_deep = sample_event("aa11", "s1", 0, "thread.opened", "", nested);
    assert!(matches!(
        store
            .append_local_event(&too_deep)
            .await
            .expect_err("depth"),
        StoreError::EventValidation(_)
    ));

    // Forbidden credential key rejected.
    let secret_key = sample_event(
        "aa11",
        "s1",
        0,
        "thread.opened",
        "",
        json!({"thread_id": "t1", "control_token": "synthetic-canary"}),
    );
    assert!(matches!(
        store
            .append_local_event(&secret_key)
            .await
            .expect_err("secret key"),
        StoreError::EventValidation(_)
    ));

    // Raw secret token prefix rejected.
    let secret_val = sample_event(
        "aa11",
        "s1",
        0,
        "thread.opened",
        "",
        json!({"thread_id": "t1", "note": "sk-1234567890abcdef"}),
    );
    assert!(matches!(
        store
            .append_local_event(&secret_val)
            .await
            .expect_err("secret prefix"),
        StoreError::EventValidation(_)
    ));

    // Absolute host path rejected.
    let abs_path = sample_event(
        "aa11",
        "s1",
        0,
        "thread.opened",
        "",
        json!({"thread_id": "t1", "path": "C:\\Users\\Admin\\repo\\file.rs"}),
    );
    assert!(matches!(
        store
            .append_local_event(&abs_path)
            .await
            .expect_err("abs path"),
        StoreError::EventValidation(_)
    ));

    // Zero events persisted after all rejected writes.
    assert_eq!(store.head_local_event_seq().await.expect("head"), 0);
}

#[tokio::test]
async fn bounded_replay_and_safe_pruning() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open");

    for i in 0..5 {
        let ev = sample_event(
            "aa11",
            &format!("thr-{i}"),
            0,
            "thread.opened",
            &format!("idem-{i}"),
            json!({"thread_id": format!("thr-{i}"), "project_id": "proj-1", "title": format!("T{i}")}),
        );
        store.append_local_event(&ev).await.expect("append");
    }

    // Count-bounded replay page.
    let page1 = store
        .replay_local_events(0, 2, 64 * 1024)
        .await
        .expect("page1");
    assert_eq!(page1.events.len(), 2);
    assert_eq!(page1.events[0].sequence, 1);
    assert_eq!(page1.events[1].sequence, 2);
    assert_eq!(page1.next_sequence, 2);
    assert!(!page1.gap_detected);

    // Byte-bounded replay page (tiny budget stops after first event).
    let byte_page = store
        .replay_local_events(0, 10, 64)
        .await
        .expect("byte page");
    assert_eq!(byte_page.events.len(), 1);
    assert_eq!(byte_page.next_sequence, 1);

    // Gap detection when cursor is ahead of head.
    let ahead = store
        .replay_local_events(10, 10, 64 * 1024)
        .await
        .expect("ahead");
    assert!(ahead.gap_detected);
    assert!(ahead.events.is_empty());

    // Safe prune: no projector has advanced yet -> cannot prune unprojected events.
    let blocked = store
        .prune_local_events_before(5)
        .await
        .expect("prune blocked");
    assert_eq!(blocked.pruned_count, 0);
    assert_eq!(blocked.oldest_retained_sequence, 1);
    assert_eq!(
        store
            .oldest_retained_local_event_seq()
            .await
            .expect("oldest"),
        1
    );

    // Register core projector cursor at sequence 2 -> only 1..=2 can be safely pruned.
    store
        .apply_projections_batch(CORE_PROJECTOR_NAME, 2)
        .await
        .expect("project 2");
    let pruned = store.prune_local_events_before(5).await.expect("prune 2");
    assert_eq!(pruned.pruned_count, 2);
    assert_eq!(pruned.oldest_retained_sequence, 3);
    assert_eq!(
        store
            .oldest_retained_local_event_seq()
            .await
            .expect("oldest"),
        3
    );

    // Replay starting at cursor 0 now detects gap because oldest retained is 3.
    let gap = store
        .replay_local_events(0, 10, 64 * 1024)
        .await
        .expect("gap");
    assert!(gap.gap_detected);

    // Replay starting at cursor 2 has no gap and returns 3..=5.
    let tail = store
        .replay_local_events(2, 10, 64 * 1024)
        .await
        .expect("tail");
    assert!(!tail.gap_detected);
    assert_eq!(tail.events.len(), 3);
    assert_eq!(tail.events[0].sequence, 3);
}

#[tokio::test]
async fn projections_backfill_and_deterministic_rebuild_bump_epoch() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .expect("open");

    // Append core projection events (threads, turns, items, provider sessions).
    let events = [
        sample_event(
            "aa11",
            "thr-1",
            0,
            "thread.opened",
            "p1",
            json!({"thread_id": "thr-1", "project_id": "proj-1", "title": "Main Thread"}),
        ),
        sample_event(
            "aa11",
            "ps-1",
            0,
            "provider.session.opened",
            "p2",
            json!({
                "provider_session_id": "ps-1",
                "provider_name": "acp-local",
                "adapter_name": "official",
                "sanitized_native_id": "native-1",
                "capabilities": {"stream": true}
            }),
        ),
        sample_event(
            "aa11",
            "thr-1",
            1,
            "turn.started",
            "p3",
            json!({
                "thread_id": "thr-1",
                "turn_id": "turn-1",
                "provider_session_id": "ps-1",
                "ordinal": 1
            }),
        ),
        sample_event(
            "aa11",
            "thr-1",
            2,
            "turn.item.recorded",
            "p4",
            json!({
                "thread_id": "thr-1",
                "turn_id": "turn-1",
                "item_id": "item-1",
                "item_kind": "message",
                "redacted_summary": "Completed task",
                "native_ref": "local-ref-1"
            }),
        ),
        sample_event(
            "aa11",
            "thr-1",
            3,
            "turn.completed",
            "p5",
            json!({"thread_id": "thr-1", "turn_id": "turn-1"}),
        ),
    ];

    for ev in &events {
        store.append_local_event(ev).await.expect("append");
    }

    // Cursor not yet created -> epoch 0.
    assert_eq!(store.core_projection_epoch().await.expect("epoch0"), 0);

    // Bounded resumable backfill with max_events=2 takes 3 batches to process 5 events.
    let b1 = store
        .apply_projections_batch(CORE_PROJECTOR_NAME, 2)
        .await
        .expect("b1");
    assert_eq!(b1.processed_events, 2);
    assert_eq!(b1.last_sequence, 2);
    assert!(!b1.caught_up);

    let b2 = store
        .apply_projections_batch(CORE_PROJECTOR_NAME, 2)
        .await
        .expect("b2");
    assert_eq!(b2.processed_events, 2);
    assert_eq!(b2.last_sequence, 4);
    assert!(!b2.caught_up);

    let b3 = store
        .apply_projections_batch(CORE_PROJECTOR_NAME, 2)
        .await
        .expect("b3");
    assert_eq!(b3.processed_events, 1);
    assert_eq!(b3.last_sequence, 5);
    assert!(b3.caught_up);

    let cursor = store
        .get_projection_cursor(CORE_PROJECTOR_NAME)
        .await
        .expect("cursor")
        .expect("cursor exists");
    assert_eq!(
        cursor.projection_schema_version,
        CORE_PROJECTION_SCHEMA_VERSION
    );
    assert_eq!(cursor.last_sequence, 5);
    assert_eq!(cursor.projection_epoch, 1);

    let threads_before = store
        .list_thread_projections("aa11")
        .await
        .expect("threads");
    assert_eq!(threads_before.len(), 1);
    assert_eq!(threads_before[0].title, "Main Thread");
    assert_eq!(threads_before[0].state, "open");

    let turns_before = store
        .list_turn_projections("aa11", "thr-1")
        .await
        .expect("turns");
    assert_eq!(turns_before.len(), 1);
    assert_eq!(turns_before[0].state, "completed");

    let items_before = store
        .list_turn_item_projections("aa11", "thr-1", "turn-1")
        .await
        .expect("items");
    assert_eq!(items_before.len(), 1);
    assert_eq!(items_before[0].redacted_summary, "Completed task");

    let sessions_before = store
        .list_provider_session_projections("aa11")
        .await
        .expect("sessions");
    assert_eq!(sessions_before.len(), 1);
    assert_eq!(sessions_before[0].provider_name, "acp-local");

    // Deterministic rebuild swaps atomically and increments projection_epoch.
    let rebuilt = store.rebuild_core_projections().await.expect("rebuild");
    assert_eq!(rebuilt.events_replayed, 5);
    assert_eq!(rebuilt.new_projection_epoch, 2);
    assert_eq!(store.core_projection_epoch().await.expect("epoch2"), 2);

    let threads_after = store
        .list_thread_projections("aa11")
        .await
        .expect("threads after");
    assert_eq!(threads_before, threads_after);
    let turns_after = store
        .list_turn_projections("aa11", "thr-1")
        .await
        .expect("turns after");
    assert_eq!(turns_before, turns_after);
    let items_after = store
        .list_turn_item_projections("aa11", "thr-1", "turn-1")
        .await
        .expect("items after");
    assert_eq!(items_before, items_after);
    let sessions_after = store
        .list_provider_session_projections("aa11")
        .await
        .expect("sessions after");
    assert_eq!(sessions_before, sessions_after);
}

#[tokio::test]
async fn conversation_binding_projection_and_event_rollback_on_conflict() {
    let store = Store::open_in_memory_with_additive_migrations()
        .await
        .unwrap();
    let open = sample_event(
        "aa11",
        "conversation-thread-a",
        0,
        "thread.opened",
        "conv-a",
        json!({"thread_id":"conversation-thread-a","project_id":"p","title":"A"}),
    );
    let other = sample_event(
        "aa11",
        "conversation-thread-b",
        0,
        "thread.opened",
        "conv-b",
        json!({"thread_id":"conversation-thread-b","project_id":"p","title":"B"}),
    );
    let key = "conversation.v1.local.fixture-a";
    let first = store
        .append_conversation_binding_and_project(&open, key, "fixture-a")
        .await
        .unwrap();
    assert!(!first.is_duplicate);
    assert!(
        store
            .append_conversation_binding_and_project(&open, key, "fixture-a")
            .await
            .unwrap()
            .is_duplicate
    );
    assert!(store
        .append_conversation_binding_and_project(
            &open,
            "conversation.v1.local.fixture-b",
            "fixture-a"
        )
        .await
        .is_err());
    assert!(store
        .append_conversation_binding_and_project(&other, key, "fixture-b")
        .await
        .is_err());
    let threads = store.list_thread_projections("aa11").await.unwrap();
    assert_eq!(threads.len(), 1);
    assert_eq!(threads[0].thread_id, "conversation-thread-a");
    assert_eq!(
        store.get_local(key).await.unwrap().as_deref(),
        Some("fixture-a")
    );
    assert_eq!(
        store
            .get_local("conversation.v1.local.fixture-b")
            .await
            .unwrap(),
        None
    );
}
