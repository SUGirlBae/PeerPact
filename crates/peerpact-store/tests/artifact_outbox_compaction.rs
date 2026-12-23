//! Artifact-only ACK compaction retains audit metadata, never ordinary traffic.
#![allow(clippy::unwrap_used)]
use peerpact_store::Store;
#[tokio::test]
async fn durable_artifact_ack_compacts_only_marked_payload_and_preserves_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    let board = b"ordinary sealed board payload";
    let data = vec![7u8; 262144];
    let pending = vec![8u8; 262144];
    {
        let store = Store::open(&db).await.unwrap();
        store
            .enqueue_to("board", "p", Some("peer"), board)
            .await
            .unwrap();
        store
            .enqueue_artifact_data_to("artifact", "p", "peer", &data, "transfer", 4)
            .await
            .unwrap();
        store
            .enqueue_artifact_data_to("pending", "p", "peer", &pending, "transfer", 5)
            .await
            .unwrap();
        // A colliding id cannot attach an artifact marker to an ordinary row.
        store
            .enqueue_artifact_data_to("board", "p", "peer", &data, "transfer", 6)
            .await
            .unwrap();
        assert!(store
            .get_local("artifact.outbox.board")
            .await
            .unwrap()
            .is_none());
        assert_eq!(store.pending_count().await.unwrap(), 3);
        assert_eq!(
            store.outbox_frame("artifact").await.unwrap().unwrap().0,
            data
        );
    }
    let store = Store::open(&db).await.unwrap();
    store.ack("board").await.unwrap();
    // An existing session-recovery path may reseal an unacked outbox row.
    // The audit digest must describe the actual final acknowledged ciphertext.
    let resealed = vec![9u8; data.len() + 13];
    sqlx::query("UPDATE outbox SET frame_blob=? WHERE msg_id='artifact' AND acked_at IS NULL")
        .bind(&resealed)
        .execute(store.pool())
        .await
        .unwrap();
    store.ack("artifact").await.unwrap();
    let read = |id: &'static str| {
        sqlx::query_as::<_, (Vec<u8>, Option<i64>)>(
            "SELECT frame_blob,acked_at FROM outbox WHERE msg_id=?",
        )
        .bind(id)
        .fetch_one(store.pool())
    };
    let (ordinary, ordinary_ack) = read("board").await.unwrap();
    assert_eq!(ordinary, board);
    assert!(ordinary_ack.is_some());
    let (compacted, acked) = read("artifact").await.unwrap();
    assert!(compacted.is_empty());
    assert!(store.outbox_frame("artifact").await.unwrap().is_none());
    assert_eq!(store.outbox_frame("board").await.unwrap().unwrap().0, board);
    let at = acked.unwrap();
    let evidence = store
        .get_local("artifact.outbox.artifact")
        .await
        .unwrap()
        .unwrap();
    let e: serde_json::Value = serde_json::from_str(&evidence).unwrap();
    assert_eq!(e["state"], "acked");
    assert_eq!(e["index"], 4);
    assert_eq!(e["transfer_id"], "transfer");
    assert_eq!(
        e["sealed_blake3"],
        blake3::hash(&resealed).to_hex().to_string()
    );
    assert_eq!(e["sealed_bytes"], resealed.len() as u64);
    assert_eq!(e["acked_at"], at);
    store.ack("artifact").await.unwrap();
    assert_eq!(
        store
            .get_local("artifact.outbox.artifact")
            .await
            .unwrap()
            .unwrap(),
        evidence
    );
    assert_eq!(read("pending").await.unwrap(), (pending, None));
    assert_eq!(store.pending_count().await.unwrap(), 1);

    // A corrupted marker must roll the whole ACK transaction back, keeping
    // the exact pending bytes and ack state unchanged.
    store
        .enqueue_artifact_data_to("corrupt", "p", "peer", b"protected", "transfer", 8)
        .await
        .unwrap();
    store
        .set_local("artifact.outbox.corrupt", "bad-json")
        .await
        .unwrap();
    assert!(store.ack("corrupt").await.is_err());
    assert_eq!(
        read("corrupt").await.unwrap(),
        (b"protected".to_vec(), None)
    );
    assert_eq!(store.pending_count().await.unwrap(), 2);
}
