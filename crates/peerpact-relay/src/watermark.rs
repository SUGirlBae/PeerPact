//! Per-sender watermark tracking.
//!
//! The watermark is the only anti-replay mechanism the relay has, because it
//! cannot verify a MAC over content it cannot read. That makes the details matter:
//!
//! * The watermark must **advance**, not merely differ. A frame below the last
//!   accepted value is as much a replay as an equal one — a captured frame
//!   re-sent after a burst would otherwise slip through.
//! * The state is keyed by `(project, sender)`, so one noisy project cannot make
//!   another project's frames look stale.
//! * The high-water mark only moves forward. There is no "reset" on the data path;
//!   a sender that needs to restart from a lower number must re-register, which is
//!   a visible event rather than a silent gap.

use std::collections::HashMap;

/// The highest watermark accepted from each `(project, peer)`.
#[derive(Debug, Clone, Default)]
pub struct Watermark {
    seen: HashMap<(String, String), u64>,
}

impl Watermark {
    /// An empty watermark table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The highest value accepted from `peer` in `project_id`, or `0`.
    #[must_use]
    pub fn get(&self, project_id: &str, peer: &str) -> u64 {
        self.seen
            .get(&(project_id.to_owned(), peer.to_owned()))
            .copied()
            .unwrap_or(0)
    }

    /// Whether `value` is acceptable from `peer` in `project_id`.
    #[must_use]
    pub fn accepts(&self, project_id: &str, peer: &str, value: u64) -> bool {
        value > self.get(project_id, peer)
    }

    /// Record `value` as accepted.
    ///
    /// Returns `false` when the value did not advance, in which case nothing is
    /// written: a refused frame must not move the mark.
    pub fn record(&mut self, project_id: &str, peer: &str, value: u64) -> bool {
        let entry = self
            .seen
            .entry((project_id.to_owned(), peer.to_owned()))
            .or_insert(0);
        if value <= *entry {
            return false;
        }
        *entry = value;
        true
    }

    /// Forget one sender, for an explicit operator reset.
    pub fn forget(&mut self, project_id: &str, peer: &str) {
        self.seen.remove(&(project_id.to_owned(), peer.to_owned()));
    }

    /// How many senders are tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no sender is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_first_frame_is_always_accepted() {
        let mut watermark = Watermark::new();
        assert!(watermark.accepts("p1", "alice", 1));
        assert!(watermark.record("p1", "alice", 1));
        assert_eq!(watermark.get("p1", "alice"), 1);
    }

    #[test]
    fn only_advancing_values_are_accepted() {
        let mut watermark = Watermark::new();
        watermark.record("p1", "alice", 5);
        assert!(watermark.accepts("p1", "alice", 6));
        assert!(!watermark.accepts("p1", "alice", 5));
        assert!(!watermark.accepts("p1", "alice", 4));
    }

    #[test]
    fn a_refused_value_does_not_move_the_mark() {
        let mut watermark = Watermark::new();
        watermark.record("p1", "alice", 5);
        assert!(!watermark.record("p1", "alice", 3));
        assert_eq!(watermark.get("p1", "alice"), 5);
    }

    #[test]
    fn senders_and_projects_are_independent() {
        let mut watermark = Watermark::new();
        watermark.record("p1", "alice", 10);
        assert!(watermark.accepts("p2", "alice", 1));
        assert!(watermark.accepts("p1", "bob", 1));
        assert_eq!(watermark.len(), 1);
    }

    #[test]
    fn forget_resets_one_sender() {
        let mut watermark = Watermark::new();
        watermark.record("p1", "alice", 10);
        watermark.forget("p1", "alice");
        assert!(watermark.accepts("p1", "alice", 1));
        assert!(watermark.is_empty());
    }

    #[test]
    fn zero_is_the_initial_mark() {
        let watermark = Watermark::new();
        assert_eq!(watermark.get("p1", "nobody"), 0);
        assert!(!watermark.accepts("p1", "nobody", 0));
    }
}
