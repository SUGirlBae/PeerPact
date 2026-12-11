//! Resume tests (spec M4 step 3, E2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::ErrorCode;
use peerpact_transport::{resume_error, ResumeWindow, RESUME_WINDOW};

#[test]
fn resume_within_window_replays_in_order() {
    let mut window = ResumeWindow::new();
    for seq in 1..=10 {
        window.record(seq);
    }
    let replayed: Vec<u64> = window.replay_after(3).unwrap().collect();
    assert_eq!(replayed, vec![4, 5, 6, 7, 8, 9, 10]);
}

#[test]
fn resume_beyond_window_requires_rehandshake() {
    // E2: the sequencer is at 300, the peer asks to resume from 10.
    assert_eq!(resume_error(300, 10), Err(ErrorCode::NotPaired));
    // The premise: 290 frames of gap is beyond the window. Stated as a runtime
    // check on the constant so the test still means something if the window moves.
    let gap = 300_u64 - 10_u64;
    assert!(
        gap > RESUME_WINDOW,
        "the premise is that {gap} exceeds the {RESUME_WINDOW}-frame window"
    );
}

#[test]
fn resume_exactly_at_the_window_edge_is_allowed() {
    assert_eq!(resume_error(256, 0), Ok(()));
    assert_eq!(resume_error(257, 0), Err(ErrorCode::NotPaired));
}

#[test]
fn replay_at_the_window_edge_is_allowed() {
    let mut window = ResumeWindow::new();
    for seq in 1..=300 {
        window.record(seq);
    }
    // 300 - 44 = 256 exactly.
    assert!(window.can_resume(44));
    let replayed: Vec<u64> = window.replay_after(44).unwrap().collect();
    assert_eq!(replayed.len(), 256);
    assert_eq!(replayed.first(), Some(&45));
    assert_eq!(replayed.last(), Some(&300));

    assert!(!window.can_resume(43));
    assert_eq!(window.replay_after(43), Err(ErrorCode::NotPaired));
}

#[test]
fn resume_from_the_future_is_a_hash_mismatch() {
    assert_eq!(resume_error(10, 20), Err(ErrorCode::HashMismatch));
    let window = ResumeWindow::new();
    assert_eq!(window.replay_after(1), Err(ErrorCode::HashMismatch));
}

#[test]
fn empty_window_cannot_resume_anything() {
    let window = ResumeWindow::new();
    assert!(window.can_resume(0));
    assert!(!window.can_resume(1));
}
