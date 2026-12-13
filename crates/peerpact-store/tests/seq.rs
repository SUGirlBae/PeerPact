//! Sequencer tests (spec M3 step 2): dense, monotonic, per channel.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_store::Store;

#[tokio::test]
async fn seq_is_monotonic_per_channel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let mut seen = Vec::with_capacity(100);
    for _ in 0..100 {
        seen.push(store.next_seq("p1", "general").await.expect("seq"));
    }

    assert_eq!(seen, (1..=100u64).collect::<Vec<_>>());
    assert_eq!(store.high_seq("p1", "general").await.expect("high"), 100);
}

#[tokio::test]
async fn two_channels_advance_independently() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let a1 = store.next_seq("p1", "general").await.expect("a1");
    let b1 = store.next_seq("p1", "frontend").await.expect("b1");
    let a2 = store.next_seq("p1", "general").await.expect("a2");
    let b2 = store.next_seq("p1", "frontend").await.expect("b2");

    assert_eq!((a1, a2), (1, 2));
    assert_eq!((b1, b2), (1, 2));
}

#[tokio::test]
async fn two_projects_advance_independently() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    assert_eq!(store.next_seq("p1", "general").await.expect("p1"), 1);
    assert_eq!(store.next_seq("p2", "general").await.expect("p2"), 1);
    assert_eq!(store.next_seq("p1", "general").await.expect("p1"), 2);
}

#[tokio::test]
async fn concurrent_callers_never_share_a_number() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let mut handles = Vec::new();
    for _ in 0..8 {
        let clone = store.clone();
        handles.push(tokio::spawn(async move {
            let mut mine = Vec::with_capacity(10);
            for _ in 0..10 {
                mine.push(clone.next_seq("p1", "general").await.expect("seq"));
            }
            mine
        }));
    }

    let mut all = Vec::new();
    for handle in handles {
        all.extend(handle.await.expect("join"));
    }
    all.sort_unstable();

    assert_eq!(all, (1..=80u64).collect::<Vec<_>>());
    assert_eq!(store.high_seq("p1", "general").await.expect("high"), 80);
}

#[tokio::test]
async fn seq_survives_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("replica.db");

    {
        let store = Store::open(&path).await.expect("open");
        assert_eq!(store.next_seq("p1", "general").await.expect("seq"), 1);
        assert_eq!(store.next_seq("p1", "general").await.expect("seq"), 2);
    }

    let store = Store::open(&path).await.expect("reopen");
    assert_eq!(store.next_seq("p1", "general").await.expect("seq"), 3);
}

#[tokio::test]
async fn high_seq_is_zero_before_any_assignment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");
    assert_eq!(store.high_seq("p1", "general").await.expect("high"), 0);
}
