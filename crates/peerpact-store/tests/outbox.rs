//! Outbox tests (spec M3 step 4, §5.5): write-ahead, dedupe, ack.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_store::{AuditResult, Store};

#[tokio::test]
async fn enqueue_is_write_ahead() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("replica.db");

    {
        let store = Store::open(&path).await.expect("open");
        store
            .enqueue("m1", "p1", b"ciphertext")
            .await
            .expect("enqueue");
        assert_eq!(store.pending_count().await.expect("pending"), 1);
    }

    // Reopen from disk: the frame must still be there, byte for byte.
    let store = Store::open(&path).await.expect("reopen");
    assert_eq!(store.pending_count().await.expect("pending"), 1);
    let (frame, attempts) = store.outbox_frame("m1").await.expect("frame").expect("row");
    assert_eq!(frame, b"ciphertext");
    assert_eq!(attempts, 0);
}

#[tokio::test]
async fn ack_removes_from_pending() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    for id in ["m1", "m2", "m3"] {
        store.enqueue(id, "p1", b"x").await.expect("enqueue");
    }
    assert_eq!(store.pending_count().await.expect("pending"), 3);

    store.ack("m1").await.expect("ack m1");
    store.ack("m2").await.expect("ack m2");
    assert_eq!(store.pending_count().await.expect("pending"), 1);

    let (_, attempts) = store.outbox_frame("m3").await.expect("frame").expect("row");
    assert_eq!(attempts, 0);
}

#[tokio::test]
async fn duplicate_enqueue_keeps_the_original_frame_and_ack_state() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store.enqueue("m1", "p1", b"first").await.expect("first");
    store.ack("m1").await.expect("ack");
    store
        .enqueue("m1", "p1", b"second")
        .await
        .expect("duplicate");

    // The acked frame must not come back to life with a different payload.
    assert_eq!(store.pending_count().await.expect("pending"), 0);
    let (frame, _) = store.outbox_frame("m1").await.expect("frame").expect("row");
    assert_eq!(frame, b"first");
}

#[tokio::test]
async fn record_attempt_increments_and_reschedules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store.enqueue("m1", "p1", b"x").await.expect("enqueue");
    store.record_attempt("m1", 42).await.expect("attempt");
    store.record_attempt("m1", 84).await.expect("attempt");

    let (_, attempts) = store.outbox_frame("m1").await.expect("frame").expect("row");
    assert_eq!(attempts, 2);

    let next: i64 = sqlx::query_scalar("SELECT next_attempt_at FROM outbox WHERE msg_id = 'm1'")
        .fetch_one(store.pool())
        .await
        .expect("next_attempt_at");
    assert_eq!(next, 84);
}

#[tokio::test]
async fn peer_scoped_enqueue_round_trips() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store
        .enqueue_to("m1", "p1", Some("aabbccdd"), b"x")
        .await
        .expect("enqueue");
    let peer: Option<String> = sqlx::query_scalar("SELECT peer_fp FROM outbox WHERE msg_id = 'm1'")
        .fetch_one(store.pool())
        .await
        .expect("peer_fp");
    assert_eq!(peer.as_deref(), Some("aabbccdd"));
}

#[tokio::test]
async fn audit_tail_reads_back_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store
        .audit(
            "user",
            "lease.acquire",
            Some("src/app.ts"),
            AuditResult::Ok,
            None,
        )
        .await
        .expect("audit ok");
    store
        .audit(
            "system",
            "file.send",
            Some("notes/a.txt"),
            AuditResult::Denied,
            Some("{\"reason\":\"secrets\"}"),
        )
        .await
        .expect("audit denied");

    let entries = store.audit_tail(10).await.expect("tail");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].action, "lease.acquire");
    assert_eq!(entries[1].action, "file.send");
    assert_eq!(entries[1].result, "denied");
    assert_eq!(entries[1].target.as_deref(), Some("notes/a.txt"));
    assert!(entries[1].detail_json.is_some());
}

#[tokio::test]
async fn audit_rejects_an_unknown_result() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let err = sqlx::query(
        "INSERT INTO audit_log (actor, action, target, result, detail_json, created_at)
         VALUES ('user', 'x', NULL, 'maybe', NULL, 0)",
    )
    .execute(store.pool())
    .await
    .expect_err("CHECK constraint must reject it");
    assert!(err.to_string().contains("CHECK"));
}
