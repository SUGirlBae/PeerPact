//! Lease tests (spec M3 step 3, E3): one live holder per path, always.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::ErrorCode;
use peerpact_store::{Store, StoreError};

#[tokio::test]
async fn concurrent_acquire_yields_single_holder() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let a = store.clone();
    let b = store.clone();
    let (first, second) = tokio::join!(
        a.lease_acquire("p1", "src/app.ts", "aaaa1111", 900),
        b.lease_acquire("p1", "src/app.ts", "bbbb2222", 900),
    );

    let winners = [&first, &second].iter().filter(|r| r.is_ok()).count();
    let losers = [&first, &second].iter().filter(|r| r.is_err()).count();
    assert_eq!(winners, 1, "exactly one acquire must win");
    assert_eq!(losers, 1, "exactly one acquire must lose");

    let held = match (&first, &second) {
        (Err(StoreError::LeaseHeld { .. }), _) => first.as_ref().err(),
        (_, Err(StoreError::LeaseHeld { .. })) => second.as_ref().err(),
        other => panic!("expected one LeaseHeld, got {other:?}"),
    };
    let code = held.and_then(StoreError::code);
    assert_eq!(code, Some(ErrorCode::LeaseHeld));

    let winner = first.or(second).expect("one winner");
    let stored = store
        .lease_get("p1", "src/app.ts")
        .await
        .expect("get")
        .expect("row");
    assert_eq!(stored.holder_fp, winner.holder_fp);
}

#[tokio::test]
async fn held_lease_reports_the_holder() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 900)
        .await
        .expect("first");

    let err = store
        .lease_acquire("p1", "src/app.ts", "bbbb2222", 900)
        .await
        .expect_err("second must fail");
    match err {
        StoreError::LeaseHeld {
            holder, rel_path, ..
        } => {
            assert_eq!(holder, "aaaa1111");
            assert_eq!(rel_path, "src/app.ts");
        }
        other => panic!("expected LeaseHeld, got {other:?}"),
    }
}

#[tokio::test]
async fn expired_lease_can_be_taken() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    // A zero-second TTL expires the moment it is written.
    store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 0)
        .await
        .expect("first");
    let taken = store
        .lease_acquire("p1", "src/app.ts", "bbbb2222", 900)
        .await
        .expect("expired lease must be takeable");
    assert_eq!(taken.holder_fp, "bbbb2222");
}

#[tokio::test]
async fn same_holder_renews_without_changing_acquired_at() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    let first = store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 1)
        .await
        .expect("first");
    let renewed = store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 900)
        .await
        .expect("renew");
    assert_eq!(renewed.acquired_at, first.acquired_at);
    assert!(renewed.expires_at >= first.expires_at);
}

#[tokio::test]
async fn release_frees_the_path_for_others() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 900)
        .await
        .expect("acquire");
    store
        .lease_release("p1", "src/app.ts", "aaaa1111")
        .await
        .expect("release");
    assert!(store
        .lease_get("p1", "src/app.ts")
        .await
        .expect("get")
        .is_none());

    store
        .lease_acquire("p1", "src/app.ts", "bbbb2222", 900)
        .await
        .expect("other holder may take it now");
}

#[tokio::test]
async fn release_by_another_holder_is_refused_while_live() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 900)
        .await
        .expect("acquire");
    let err = store
        .lease_release("p1", "src/app.ts", "bbbb2222")
        .await
        .expect_err("must not steal a live lease");
    assert_eq!(err.code(), Some(ErrorCode::LeaseHeld));
}

#[tokio::test]
async fn release_of_unheld_path_is_a_no_op() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");
    store
        .lease_release("p1", "src/never-existed.ts", "aaaa1111")
        .await
        .expect("no-op");
}

#[tokio::test]
async fn leases_are_scoped_per_project() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("open");

    store
        .lease_acquire("p1", "src/app.ts", "aaaa1111", 900)
        .await
        .expect("p1");
    store
        .lease_acquire("p2", "src/app.ts", "bbbb2222", 900)
        .await
        .expect("p2 is a different scope");
}
