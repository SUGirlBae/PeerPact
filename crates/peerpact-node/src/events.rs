//! A bounded, in-memory queue of events waiting for the host to drain them
//! (spec §10.3, path 1 and 2).
//!
//! The queue is what makes the zero-polling hook work: a peer's board post lands
//! here, the next `PreInvocation` hook drains it, and the agent sees it in the
//! same turn without anyone asking for it. `peerpact_wait` blocks on the same
//! queue, which is why waiting costs no tokens.
//!
//! Events are *not* the source of truth — the board table is. The queue is a
//! notification mechanism, so it is bounded: if the host does not drain for a
//! long time, the oldest events fall off and the agent catches up through
//! `peerpact_board_read(since_seq)` instead.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// How many undrained events the queue keeps.
pub const EVENT_QUEUE_CAPACITY: usize = 512;

/// One event waiting for the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// The board sequence number the event corresponds to.
    pub seq: i64,
    /// The project it belongs to.
    pub project_id: String,
    /// The channel it arrived on.
    pub channel_id: String,
    /// What happened, e.g. `"board.post"`.
    pub kind: String,
    /// The author's fingerprint.
    pub author_fp: String,
    /// A display name for the author, when known.
    pub author_name: String,
    /// The peer's plaintext body, already inside `<peer-content>` on the hook
    /// side. Never executed, always quoted.
    pub body: String,
    /// When it arrived, milliseconds since the Unix epoch.
    pub received_at: i64,
    /// Extracted or explicit resolved mentions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
    /// Message tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Parent sequence number this message replies to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_seq: Option<i64>,
    /// Root thread identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    /// Whether the local node is subscribed to the bare channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_subscribed: Option<bool>,
}

/// The queue plus its wakeup signal.
#[derive(Debug, Clone)]
pub struct EventQueue {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    events: std::sync::Mutex<VecDeque<Event>>,
    notify: Notify,
    seq: AtomicI64,
    dropped_events: AtomicU64,
}

impl Default for EventQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl EventQueue {
    /// An empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                events: std::sync::Mutex::new(VecDeque::new()),
                notify: Notify::new(),
                seq: AtomicI64::new(0),
                dropped_events: AtomicU64::new(0),
            }),
        }
    }

    /// Allocate the next monotonic event-queue sequence number, starting at 1.
    ///
    /// Keeping one sequence across board, task, boost, goal and git-sync events
    /// ensures [`Self::pending`] and [`Self::wait_for`] never skip an event due
    /// to per-channel numbering collisions.
    #[must_use]
    pub fn allocate_seq(&self) -> i64 {
        self.inner.seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Ensure future [`Self::allocate_seq`] values are strictly greater than `min_seq`.
    pub fn advance_seq_floor(&self, min_seq: i64) {
        let _prev = self.inner.seq.fetch_max(min_seq, Ordering::SeqCst);
    }

    /// Highest event sequence number allocated or currently present in the queue.
    #[must_use]
    pub fn head_seq(&self) -> i64 {
        let allocated = self.inner.seq.load(Ordering::SeqCst);
        let queued_max = self
            .inner
            .events
            .lock()
            .ok()
            .and_then(|queue| queue.iter().map(|event| event.seq).max())
            .unwrap_or(0);
        allocated.max(queued_max)
    }

    /// Push an event and wake every waiter.
    pub fn push(&self, event: Event) {
        if let Ok(mut queue) = self.inner.events.lock() {
            while queue.len() >= EVENT_QUEUE_CAPACITY {
                queue.pop_front();
                self.inner.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
            queue.push_back(event);
        }
        self.inner.notify.notify_waiters();
    }

    /// Total number of oldest events evicted because the queue reached
    /// [`EVENT_QUEUE_CAPACITY`].
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.inner.dropped_events.load(Ordering::Relaxed)
    }

    /// Every event queued after `since_seq`, oldest first, without removing them.
    #[must_use]
    pub fn pending(&self, since_seq: i64) -> Vec<Event> {
        let Ok(queue) = self.inner.events.lock() else {
            return Vec::new();
        };
        queue
            .iter()
            .filter(|event| event.seq > since_seq)
            .cloned()
            .collect()
    }

    /// How many events are queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .events
            .lock()
            .map(|queue| queue.len())
            .unwrap_or(0)
    }

    /// Whether the queue is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Wait until an event after `since_seq` exists, or `timeout` elapses.
    ///
    /// Returns `None` on timeout, which is exactly the `{event: null}` result
    /// `peerpact_wait` promises: the caller re-arms rather than polls.
    pub async fn wait_for(&self, since_seq: i64, timeout: std::time::Duration) -> Option<Event> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Register interest *before* checking, so an event pushed between the
            // check and the await is not slept through.
            let notified = self.inner.notify.notified();
            if let Some(event) = self
                .inner
                .events
                .lock()
                .ok()
                .and_then(|queue| queue.iter().find(|e| e.seq > since_seq).cloned())
            {
                return Some(event);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return None;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn event(seq: i64) -> Event {
        Event {
            seq,
            project_id: "p1".into(),
            channel_id: "general".into(),
            kind: "board.post".into(),
            author_fp: "aabbccdd".into(),
            author_name: "Mai-Laptop".into(),
            body: format!("message {seq}"),
            received_at: 0,
            mentions: Vec::new(),
            tags: Vec::new(),
            ref_seq: None,
            thread_id: None,
            channel_subscribed: None,
        }
    }

    #[test]
    fn pending_filters_by_seq() {
        let queue = EventQueue::new();
        for seq in 1..=5 {
            queue.push(event(seq));
        }
        let pending = queue.pending(2);
        assert_eq!(pending.len(), 3);
        assert_eq!(pending.first().map(|e| e.seq), Some(3));
    }

    #[test]
    fn capacity_drops_the_oldest() {
        let queue = EventQueue::new();
        for seq in 1..=(EVENT_QUEUE_CAPACITY as i64 + 5) {
            queue.push(event(seq));
        }
        assert_eq!(queue.len(), EVENT_QUEUE_CAPACITY);
        assert_eq!(queue.pending(0).first().map(|e| e.seq), Some(6));
    }

    #[test]
    fn dropped_events_counts_evictions() {
        let queue = EventQueue::new();
        assert_eq!(queue.dropped_events(), 0);
        for seq in 1..=(EVENT_QUEUE_CAPACITY as i64 + 5) {
            queue.push(event(seq));
        }
        assert_eq!(queue.len(), EVENT_QUEUE_CAPACITY);
        assert_eq!(queue.dropped_events(), 5);
    }

    #[test]
    fn pending_advances_cursor_without_mutating_queue() {
        let queue = EventQueue::new();
        queue.push(event(1));
        queue.push(event(2));
        queue.push(event(3));
        let first_page = queue.pending(0);
        assert_eq!(first_page.len(), 3);
        let cursor = first_page.last().map(|e| e.seq).unwrap_or(0);
        assert_eq!(cursor, 3);
        assert!(queue.pending(cursor).is_empty());
        assert_eq!(queue.len(), 3);
    }

    #[tokio::test]
    async fn wait_returns_immediately_when_an_event_is_already_there() {
        let queue = EventQueue::new();
        queue.push(event(7));
        let found = queue.wait_for(6, Duration::from_millis(50)).await;
        assert_eq!(found.map(|e| e.seq), Some(7));
    }

    #[tokio::test]
    async fn wait_times_out_with_none() {
        let queue = EventQueue::new();
        queue.push(event(1));
        let found = queue.wait_for(1, Duration::from_millis(20)).await;
        assert!(found.is_none());
    }

    #[tokio::test]
    async fn wait_wakes_on_a_later_push() {
        let queue = EventQueue::new();
        let waiter = queue.clone();
        let handle = tokio::spawn(async move { waiter.wait_for(0, Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        queue.push(event(9));
        let found = handle.await.expect("join");
        assert_eq!(found.map(|e| e.seq), Some(9));
    }

    #[test]
    fn allocate_seq_is_strictly_monotonic() {
        let queue = EventQueue::new();
        assert_eq!(queue.allocate_seq(), 1);
        assert_eq!(queue.allocate_seq(), 2);
        queue.advance_seq_floor(10);
        assert_eq!(queue.allocate_seq(), 11);
    }
}
