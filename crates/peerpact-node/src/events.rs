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

/// Capacity of the bounded local UI invalidation ring.
pub const UI_EVENT_QUEUE_CAPACITY: usize = 512;

/// One UI-stream invalidation event.
///
/// Unlike [`Event`] (hook/peer queue), invalidation frames carry only routing
/// metadata and never contain peer prose, secrets, or host credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiEvent {
    /// Monotonic UI stream sequence number starting at 1.
    pub ui_event_seq: i64,
    /// Originating device fingerprint.
    pub origin_device_fp: String,
    /// Project identifier (empty when global).
    pub project_id: String,
    /// UI panel hint (e.g. `"tasks"`, `"board"`, `"peers"`, `"graph"`).
    pub panel: String,
    /// Event kind (e.g. `"board.posted"`, `"task.updated"`).
    pub kind: String,
    /// Optional target entity identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    /// Whether this invalidation corresponds to a committed durable event.
    pub durable: bool,
    /// Current projection epoch at publication time.
    pub projection_epoch: u64,
    /// Event timestamp in milliseconds since Unix epoch.
    pub occurred_at: i64,
    /// Committed durable event sequence when `durable` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_seq: Option<i64>,
}

/// Bounded UI-event ring separated from [`EventQueue`] so UI subscribers never
/// alter hook/peer cursor semantics or block peer receive.
#[derive(Debug, Clone)]
pub struct UiEventStream {
    inner: Arc<UiEventInner>,
}

#[derive(Debug)]
struct UiEventInner {
    events: std::sync::Mutex<VecDeque<UiEvent>>,
    notify: Arc<Notify>,
    seq: AtomicI64,
    dropped_events: AtomicU64,
    projection_epoch: AtomicU64,
}

impl Default for UiEventStream {
    fn default() -> Self {
        Self::new()
    }
}

impl UiEventStream {
    /// Create an empty UI event stream.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(UiEventInner {
                events: std::sync::Mutex::new(VecDeque::new()),
                notify: Arc::new(Notify::new()),
                seq: AtomicI64::new(0),
                dropped_events: AtomicU64::new(0),
                // A browser can reconnect after this process restarts at the
                // same device fingerprint. Different boot epochs force a
                // durable snapshot rather than accepting a reused cursor.
                projection_epoch: AtomicU64::new({
                    let salt = crate::manual_auth::generate_epoch_salt();
                    // Keep below JavaScript's exact-integer bound, with room
                    // to increment the epoch during this process lifetime.
                    (u64::from_le_bytes(salt[..8].try_into().unwrap_or([0; 8]))
                        & ((1u64 << 51) - 1))
                        .saturating_add(1)
                }),
            }),
        }
    }

    /// Return the shared `Notify` for subscribe-before-high-water registration.
    #[must_use]
    pub fn subscribe_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.inner.notify)
    }

    /// Highest published UI stream sequence number (`0` when empty).
    #[must_use]
    pub fn head_seq(&self) -> i64 {
        self.inner.seq.load(Ordering::SeqCst)
    }

    /// Oldest sequence number currently retained in the ring (`head + 1` when empty).
    #[must_use]
    pub fn oldest_retained_seq(&self) -> i64 {
        let Ok(queue) = self.inner.events.lock() else {
            return self.head_seq().saturating_add(1);
        };
        if let Some(first) = queue.front() {
            first.ui_event_seq
        } else {
            self.head_seq().saturating_add(1)
        }
    }

    /// Current monotonic projection epoch.
    #[must_use]
    pub fn projection_epoch(&self) -> u64 {
        self.inner.projection_epoch.load(Ordering::SeqCst)
    }

    /// Advance projection epoch and return the new value.
    pub fn bump_projection_epoch(&self) -> u64 {
        self.inner.projection_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Total oldest evictions due to bounded capacity.
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.inner.dropped_events.load(Ordering::Relaxed)
    }

    /// Number of events currently retained in the ring.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.events.lock().map_or(0, |q| q.len())
    }

    /// Whether the ring currently contains no events.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Publish a UI invalidation event and wake subscribers.
    ///
    /// Never blocks on network I/O, never holds the mutex across `.await`,
    /// and assigns a monotonically increasing `ui_event_seq`.
    pub fn push(&self, mut event: UiEvent) -> UiEvent {
        {
            // Allocate and insert under one mutex so concurrent publishers
            // cannot append a higher sequence before a lower one.
            let mut queue = self
                .inner
                .events
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let next_seq = self.inner.seq.fetch_add(1, Ordering::SeqCst) + 1;
            event.ui_event_seq = next_seq;
            event.projection_epoch = self.projection_epoch();
            while queue.len() >= UI_EVENT_QUEUE_CAPACITY {
                queue.pop_front();
                self.inner.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
            queue.push_back(event.clone());
        }
        self.inner.notify.notify_waiters();
        event
    }

    /// All retained events strictly after `since_seq`, oldest first, bounded by `limit`.
    #[must_use]
    pub fn pending_after(&self, since_seq: i64, limit: usize) -> Vec<UiEvent> {
        let cap = limit.max(1);
        let Ok(queue) = self.inner.events.lock() else {
            return Vec::new();
        };
        queue
            .iter()
            .filter(|ev| ev.ui_event_seq > since_seq)
            .take(cap)
            .cloned()
            .collect()
    }

    /// Whether a cursor needs a full snapshot resync instead of incremental replay.
    #[must_use]
    pub fn needs_resync(&self, since_seq: i64) -> bool {
        if since_seq < 0 {
            return true;
        }
        let Ok(queue) = self.inner.events.lock() else {
            return true;
        };
        let head = self.inner.seq.load(Ordering::SeqCst);
        let oldest = queue
            .front()
            .map_or_else(|| head.saturating_add(1), |event| event.ui_event_seq);
        since_seq > head || (head > 0 && since_seq.saturating_add(1) < oldest)
    }

    /// Wait until an event after `since_seq` exists, or `timeout` elapses.
    ///
    /// Registers `notified()` before checking the ring so no wakeup is lost.
    pub async fn wait_for(&self, since_seq: i64, timeout: std::time::Duration) -> Option<UiEvent> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(ev) = self
                .inner
                .events
                .lock()
                .ok()
                .and_then(|q| q.iter().find(|e| e.ui_event_seq > since_seq).cloned())
            {
                return Some(ev);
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

fn mirrored_panel_name(kind: &str) -> &'static str {
    if kind.starts_with("task.") {
        "tasks"
    } else if kind.starts_with("board.") || kind.starts_with("message.") {
        "board"
    } else if kind.starts_with("lease.")
        || kind.starts_with("member.")
        || kind.starts_with("profile.")
        || kind.starts_with("telemetry.")
    {
        "peers"
    } else if kind.starts_with("graph.") {
        "graph"
    } else if kind.starts_with("boost.")
        || kind.starts_with("goal.")
        || kind.starts_with("workflow.")
        || kind.starts_with("git.")
        || kind.starts_with("file.")
    {
        "workflow"
    } else {
        "tasks"
    }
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
    ui_mirror: Option<(UiEventStream, String)>,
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
                ui_mirror: None,
            }),
        }
    }

    /// Create an empty hook/peer queue that mirrors metadata-only invalidation
    /// notifications into a separate [`UiEventStream`].
    ///
    /// Mirroring carries zero peer prose or secrets and never mutates hook or
    /// `peerpact_wait` cursor semantics.
    #[must_use]
    pub fn with_ui_mirror(ui_stream: UiEventStream, origin_device_fp: String) -> Self {
        Self {
            inner: Arc::new(Inner {
                events: std::sync::Mutex::new(VecDeque::new()),
                notify: Notify::new(),
                seq: AtomicI64::new(0),
                dropped_events: AtomicU64::new(0),
                ui_mirror: Some((ui_stream, origin_device_fp)),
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
        let mut mirrored: Option<(String, String, String, Option<String>, i64)> = None;
        if let Ok(mut queue) = self.inner.events.lock() {
            while queue.len() >= EVENT_QUEUE_CAPACITY {
                queue.pop_front();
                self.inner.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
            if self.inner.ui_mirror.is_some() {
                let panel = mirrored_panel_name(&event.kind);
                mirrored = Some((
                    event.project_id.clone(),
                    panel.to_owned(),
                    format!("event.{panel}"),
                    event.thread_id.clone(),
                    event.received_at,
                ));
            }
            queue.push_back(event);
        }
        self.inner.notify.notify_waiters();
        if let (
            Some((ref ui_stream, ref origin_fp)),
            Some((project_id, panel, kind, entity_id, occurred_at)),
        ) = (&self.inner.ui_mirror, mirrored)
        {
            let _pushed = ui_stream.push(UiEvent {
                ui_event_seq: 0,
                origin_device_fp: origin_fp.clone(),
                project_id,
                panel,
                kind,
                entity_id,
                durable: false,
                projection_epoch: 0,
                occurred_at,
                durable_seq: None,
            });
        }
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
            // Register and enable interest *before* checking, so an event pushed
            // between the check and the await is never slept through.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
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
    fn ui_stream_boot_epoch_and_concurrent_order() {
        let stream = UiEventStream::new();
        assert_ne!(
            stream.projection_epoch(),
            UiEventStream::new().projection_epoch()
        );
        let workers = (0..8)
            .map(|_| {
                let stream = stream.clone();
                std::thread::spawn(move || {
                    for _ in 0..16 {
                        stream.push(UiEvent {
                            ui_event_seq: 0,
                            origin_device_fp: "synthetic".into(),
                            project_id: "p1".into(),
                            panel: "graph".into(),
                            kind: "graph.test".into(),
                            entity_id: None,
                            durable: false,
                            projection_epoch: 0,
                            occurred_at: 0,
                            durable_seq: None,
                        });
                    }
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().unwrap();
        }
        let seqs = stream
            .pending_after(0, 512)
            .into_iter()
            .map(|ev| ev.ui_event_seq)
            .collect::<Vec<_>>();
        assert_eq!(seqs, (1..=128).collect::<Vec<_>>());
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

    #[test]
    fn ui_mirror_maps_graph_and_board_panels() {
        let ui = UiEventStream::new();
        let queue = EventQueue::with_ui_mirror(ui.clone(), "aabbccdd".into());
        let mut ev = event(1);
        ev.kind = "graph.updated".into();
        queue.push(ev);
        queue.push(event(2));
        let mirrored = ui.pending_after(0, 10);
        assert_eq!(mirrored.len(), 2);
        assert_eq!(mirrored[0].panel, "graph");
        assert_eq!(mirrored[1].panel, "board");
    }
}
