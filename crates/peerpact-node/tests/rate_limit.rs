//! Rate-limiter tests (spec M6 step 3, §9.5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_node::rate_limit::{
    LimitKind, RateLimiter, MSG_PER_HOUR_PER_PROJECT, MSG_PER_MIN_PER_PEER,
};

const T0: i64 = 1_700_000_000_000;

#[test]
fn limits_match_the_spec() {
    assert_eq!(MSG_PER_MIN_PER_PEER, 30);
    assert_eq!(MSG_PER_HOUR_PER_PROJECT, 600);
}

#[test]
fn thirty_per_minute_then_rate_limited() {
    let limiter = RateLimiter::new();
    for index in 0..MSG_PER_MIN_PER_PEER {
        assert!(
            limiter.admit("peer-a", "project-1", T0).is_ok(),
            "message {} should be allowed",
            index + 1
        );
    }
    let limited = limiter.admit("peer-a", "project-1", T0).expect_err("31st");
    assert_eq!(limited.kind, LimitKind::PerPeerMinute);
    assert_eq!(limited.limit, MSG_PER_MIN_PER_PEER);
    assert_eq!(limited.window_resets_at, T0 / 60_000 * 60_000 + 60_000);
}

#[test]
fn six_hundred_per_hour_per_project() {
    let limiter = RateLimiter::new();
    // Twenty peers each using their full per-minute allowance reach exactly 600
    // project messages in the same hour.
    let mut admitted = 0usize;
    for peer in 0..20 {
        let name = format!("peer-{peer}");
        for _ in 0..MSG_PER_MIN_PER_PEER {
            limiter
                .admit(&name, "project-1", T0)
                .unwrap_or_else(|err| panic!("{name} was limited early: {err:?}"));
            admitted += 1;
        }
    }
    assert_eq!(admitted, 600);

    let limited = limiter
        .admit("peer-20", "project-1", T0)
        .expect_err("601st project message");
    assert_eq!(limited.kind, LimitKind::PerProjectHour);
    assert_eq!(limited.limit, MSG_PER_HOUR_PER_PROJECT);
}

#[test]
fn the_per_peer_limit_is_checked_first() {
    let limiter = RateLimiter::new();
    for _ in 0..MSG_PER_MIN_PER_PEER {
        limiter.admit("peer-a", "project-1", T0).expect("allowed");
    }
    // A single peer at its own limit reports the peer limit, not the project one,
    // because that is the limit it can do something about.
    let limited = limiter
        .admit("peer-a", "project-1", T0)
        .expect_err("limited");
    assert_eq!(limited.kind, LimitKind::PerPeerMinute);
}

#[test]
fn a_new_minute_resets_the_peer_window() {
    let limiter = RateLimiter::new();
    for _ in 0..MSG_PER_MIN_PER_PEER {
        limiter.admit("peer-a", "project-1", T0).expect("allowed");
    }
    assert!(limiter.admit("peer-a", "project-1", T0 + 60_000).is_ok());
}

#[test]
fn projects_are_counted_separately() {
    let limiter = RateLimiter::new();
    for _ in 0..MSG_PER_MIN_PER_PEER {
        limiter.admit("peer-a", "project-1", T0).expect("allowed");
    }
    assert!(limiter.admit("peer-b", "project-2", T0).is_ok());
}

#[test]
fn a_refusal_does_not_count_against_the_caller() {
    let limiter = RateLimiter::new();
    for _ in 0..MSG_PER_MIN_PER_PEER {
        limiter.admit("peer-a", "project-1", T0).expect("allowed");
    }
    assert!(limiter.admit("peer-a", "project-1", T0).is_err());
    assert!(limiter.admit("peer-a", "project-1", T0).is_err());
    // Usage stayed at the limit: a client that backs off is not penalised twice.
    assert_eq!(limiter.peer_used("peer-a", T0), MSG_PER_MIN_PER_PEER);
}

#[tokio::test]
async fn the_board_post_tool_returns_rate_limited() {
    use std::sync::Arc;

    use peerpact_node::mcp;
    use peerpact_node::tools::{Node, Ports};
    use peerpact_proto::ErrorCode;
    use peerpact_store::Store;

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        None,
        dir.path().join("blobs"),
    )
    .expect("node");

    for index in 0..MSG_PER_MIN_PER_PEER {
        let result = node
            .call(
                "peerpact_board_post",
                &serde_json::json!({"text": "x", "project_id": "p1"}),
            )
            .await;
        assert!(mcp::is_ok(&result), "message {index} was refused: {result}");
    }
    let refused = node
        .call(
            "peerpact_board_post",
            &serde_json::json!({"text": "x", "project_id": "p1"}),
        )
        .await;
    assert_eq!(mcp::error_code(&refused), Some(ErrorCode::RateLimited));

    // The refused message consumed no sequence number.
    let high = node.store.high_seq("p1", "p1:general").await.expect("high");
    assert_eq!(high, i64::from(MSG_PER_MIN_PER_PEER));
    drop(Arc::new(node));
}

#[tokio::test]
async fn the_project_limit_also_records_task_stalled() {
    use peerpact_node::tools::{Node, Ports};
    use peerpact_store::Store;

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        None,
        dir.path().join("blobs"),
    )
    .expect("node");

    // Fill the project hour through the limiter, using 20 distinct peers so the
    // per-peer minute window is not the reason for the refusal.
    for peer in 0..20 {
        let name = format!("peer-{peer}");
        for _ in 0..MSG_PER_MIN_PER_PEER {
            node.rate_limiter
                .admit(&name, "p1", peerpact_store::now_ms())
                .expect("allowed");
        }
    }

    let refused = node
        .call(
            "peerpact_board_post",
            &serde_json::json!({"text": "x", "project_id": "p1"}),
        )
        .await;
    assert!(!peerpact_node::mcp::is_ok(&refused));

    let entries = node.store.audit_tail(20).await.expect("audit");
    assert!(
        entries
            .iter()
            .any(|entry| entry.action == "rate_limit.project_hour" && entry.result == "denied"),
        "the project limit must be audited as a stall: {entries:?}"
    );
}
