//! The resume window (spec M4 step 3, E2, §7.4).
//!
//! A reconnecting peer asks to resume from the last sequence number it saw. That
//! is only safe while the sequencer still holds those frames: the receiver keeps
//! the most recent [`RESUME_WINDOW`] frame numbers, so a request within the
//! window can be served by replay and a request beyond it must rehandshake.
//!
//! The failure is deliberately *not* silent. Serving a gap would leave the peer
//! with a board that looks complete and is missing messages, which is worse than
//! a visible rehandshake.

use peerpact_proto::ErrorCode;

/// How many recent frame numbers a peer may resume from.
pub const RESUME_WINDOW: u64 = 256;

/// Whether the receiver can replay from `since` when it is currently at
/// `current`.
///
/// `current >= since` is required (a peer cannot resume from the future), and
/// the gap must be at most [`RESUME_WINDOW`].
///
/// # Errors
///
/// Returns [`ErrorCode::NotPaired`] when the gap exceeds the window: the peer
/// must rehandshake. Returns [`ErrorCode::HashMismatch`] when `since` is ahead of
/// `current`, which means the peer's belief and ours disagree about the board.
pub fn resume_error(current: u64, since: u64) -> Result<(), ErrorCode> {
    if since > current {
        return Err(ErrorCode::HashMismatch);
    }
    if current.saturating_sub(since) > RESUME_WINDOW {
        return Err(ErrorCode::NotPaired);
    }
    Ok(())
}

/// Whether a resume from `since` is inside the window at `current`.
#[must_use]
pub fn is_resumable(current: u64, since: u64) -> bool {
    resume_error(current, since).is_ok()
}

/// The frame numbers a receiver is still able to replay.
#[derive(Debug, Clone)]
pub struct ResumeWindow {
    current: u64,
    retained: u64,
}

impl Default for ResumeWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ResumeWindow {
    /// An empty window.
    #[must_use]
    pub fn new() -> Self {
        Self {
            current: 0,
            retained: RESUME_WINDOW,
        }
    }

    /// A window with an explicit size, for tests that do not want 300 frames.
    #[must_use]
    pub fn with_size(retained: u64) -> Self {
        Self {
            current: 0,
            retained: retained.max(1),
        }
    }

    /// Record that frame `seq` was delivered.
    ///
    /// Sequence numbers are dense, so this simply moves the head. A number at or
    /// below the head is a duplicate replay and changes nothing.
    pub fn record(&mut self, seq: u64) {
        if seq > self.current {
            self.current = seq;
        }
    }

    /// The highest frame delivered so far.
    #[must_use]
    pub fn current(&self) -> u64 {
        self.current
    }

    /// The lowest frame number still replayable.
    #[must_use]
    pub fn oldest_available(&self) -> u64 {
        self.current.saturating_sub(self.retained).saturating_add(1)
    }

    /// Whether `since` is inside the replay window.
    #[must_use]
    pub fn can_resume(&self, since: u64) -> bool {
        if since > self.current {
            return false;
        }
        self.current.saturating_sub(since) <= self.retained
    }

    /// Request the frames after `since`, in order.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the window has moved past `since`
    /// and the peer must rehandshake, and [`ErrorCode::HashMismatch`] when
    /// `since` is ahead of the head.
    pub fn replay_after(&self, since: u64) -> Result<std::ops::RangeInclusive<u64>, ErrorCode> {
        if since > self.current {
            return Err(ErrorCode::HashMismatch);
        }
        if self.current.saturating_sub(since) > self.retained {
            return Err(ErrorCode::NotPaired);
        }
        Ok(since.saturating_add(1)..=self.current)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn window_is_256_frames() {
        assert_eq!(RESUME_WINDOW, 256);
    }

    #[test]
    fn resume_within_window_replays_in_order() {
        let mut window = ResumeWindow::new();
        for seq in 1..=10 {
            window.record(seq);
        }
        let range = window.replay_after(3).expect("resumable");
        assert_eq!(range.collect::<Vec<_>>(), vec![4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn resume_beyond_window_requires_rehandshake() {
        // E2: current = 300, since = 10 => gap 290 > 256.
        assert_eq!(resume_error(300, 10), Err(ErrorCode::NotPaired));
        assert!(!is_resumable(300, 10));

        let mut window = ResumeWindow::new();
        for seq in 1..=300 {
            window.record(seq);
        }
        assert!(!window.can_resume(10));
        assert_eq!(window.replay_after(10), Err(ErrorCode::NotPaired));
    }

    #[test]
    fn exact_window_boundary_is_allowed() {
        assert_eq!(resume_error(300, 44), Ok(()));
        assert!(is_resumable(300, 44));
        assert_eq!(resume_error(300, 43), Err(ErrorCode::NotPaired));
    }

    #[test]
    fn resume_from_the_head_replays_nothing() {
        let mut window = ResumeWindow::new();
        for seq in 1..=5 {
            window.record(seq);
        }
        let range = window.replay_after(5).expect("ok");
        assert!(range.is_empty());
    }

    #[test]
    fn resume_from_the_future_is_rejected() {
        assert_eq!(resume_error(10, 11), Err(ErrorCode::HashMismatch));
        let window = ResumeWindow::new();
        assert_eq!(window.replay_after(1), Err(ErrorCode::HashMismatch));
    }

    #[test]
    fn oldest_available_tracks_the_window() {
        let mut window = ResumeWindow::with_size(4);
        for seq in 1..=10 {
            window.record(seq);
        }
        assert_eq!(window.oldest_available(), 7);
        assert!(window.can_resume(6));
        assert!(!window.can_resume(5));
    }

    #[test]
    fn duplicate_record_does_not_move_the_head_backwards() {
        let mut window = ResumeWindow::new();
        window.record(10);
        window.record(4);
        assert_eq!(window.current(), 10);
    }
}
