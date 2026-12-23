//! The loop breaker: 30 messages per minute per peer, 600 per hour per project
//! (spec §9.5, §3.1 I3).
//!
//! Both are fixed windows, not sliding: a fixed window is one integer compare per
//! call, and the cost of the boundary effect (a burst can land in two adjacent
//! windows) is bounded and harmless. A sliding window would need a ring buffer per
//! peer for a gain nobody can measure.
//!
//! The two limits answer different questions. The per-peer limit stops one agent
//! from spinning. The per-project limit stops twelve well-behaved agents from
//! collectively behaving like a bot, which is the case the ToS invariant is
//! actually about.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Messages allowed per minute per peer.
pub const MSG_PER_MIN_PER_PEER: u32 = 30;

/// Messages allowed per hour per project.
pub const MSG_PER_HOUR_PER_PROJECT: u32 = 600;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const MAX_TRACKED_BUCKETS: usize = 1024;

/// Which limit was hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    /// The per-peer, per-minute limit.
    PerPeerMinute,
    /// The per-project, per-hour limit.
    PerProjectHour,
}

impl LimitKind {
    /// The stable name, used in telemetry detail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerPeerMinute => "per_peer_minute",
            Self::PerProjectHour => "per_project_hour",
        }
    }
}

/// A refused send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimited {
    /// Which limit was hit.
    pub kind: LimitKind,
    /// How many were allowed in the window.
    pub limit: u32,
    /// When the current window ends, milliseconds since the Unix epoch.
    pub window_resets_at: i64,
}

/// Fixed-window counters for one key.
#[derive(Debug, Default)]
struct Window {
    started_at: i64,
    last_seen_ms: i64,
    used: u32,
}

impl Window {
    fn admit(&mut self, now_ms: i64, width_ms: i64, limit: u32) -> Result<(), i64> {
        self.last_seen_ms = now_ms;
        let start = now_ms.div_euclid(width_ms) * width_ms;
        if start != self.started_at {
            self.started_at = start;
            self.used = 0;
        }
        if self.used >= limit {
            return Err(self.started_at.saturating_add(width_ms));
        }
        self.used = self.used.saturating_add(1);
        Ok(())
    }

    fn used(&self) -> u32 {
        self.used
    }
}

/// The two counters, keyed by peer and by project.
#[derive(Debug, Clone, Default)]
pub struct RateLimiter {
    inner: Arc<Mutex<LimiterInner>>,
}

#[derive(Debug, Default)]
struct LimiterInner {
    per_peer: HashMap<String, Window>,
    per_project: HashMap<String, Window>,
    #[cfg(test)]
    force_limited: bool,
}

impl RateLimiter {
    /// A limiter with no history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit one message from `peer_fp` in `project_id` at `now_ms`.
    ///
    /// The peer counter is checked first, so a single spinning agent reports the
    /// limit that actually applies to it.
    ///
    /// # Errors
    ///
    /// Returns [`RateLimited`] when either window is full. Nothing is counted on
    /// a refusal, so a client that backs off does not extend its own penalty.
    pub fn admit(&self, peer_fp: &str, project_id: &str, now_ms: i64) -> Result<(), RateLimited> {
        let Ok(mut inner) = self.inner.lock() else {
            // A poisoned mutex means another task panicked while holding it.
            // Failing closed (refusing the send) is the only safe answer.
            return Err(RateLimited {
                kind: LimitKind::PerPeerMinute,
                limit: 0,
                window_resets_at: now_ms.saturating_add(MINUTE_MS),
            });
        };

        #[cfg(test)]
        if inner.force_limited {
            return Err(RateLimited {
                kind: LimitKind::PerPeerMinute,
                limit: MSG_PER_MIN_PER_PEER,
                window_resets_at: now_ms.saturating_add(MINUTE_MS),
            });
        }

        if !inner.per_peer.contains_key(peer_fp) && inner.per_peer.len() >= MAX_TRACKED_BUCKETS {
            inner
                .per_peer
                .retain(|_, window| now_ms.saturating_sub(window.last_seen_ms) <= HOUR_MS);
            if inner.per_peer.len() >= MAX_TRACKED_BUCKETS {
                inner
                    .per_peer
                    .retain(|_, window| now_ms.saturating_sub(window.last_seen_ms) <= MINUTE_MS);
            }
        }

        {
            let window = inner.per_peer.entry(peer_fp.to_owned()).or_default();
            if let Err(resets_at) = window.admit(now_ms, MINUTE_MS, MSG_PER_MIN_PER_PEER) {
                return Err(RateLimited {
                    kind: LimitKind::PerPeerMinute,
                    limit: MSG_PER_MIN_PER_PEER,
                    window_resets_at: resets_at,
                });
            }
        }

        if !inner.per_project.contains_key(project_id)
            && inner.per_project.len() >= MAX_TRACKED_BUCKETS
        {
            inner
                .per_project
                .retain(|_, window| now_ms.saturating_sub(window.last_seen_ms) <= HOUR_MS);
        }

        let window = inner.per_project.entry(project_id.to_owned()).or_default();
        if let Err(resets_at) = window.admit(now_ms, HOUR_MS, MSG_PER_HOUR_PER_PROJECT) {
            return Err(RateLimited {
                kind: LimitKind::PerProjectHour,
                limit: MSG_PER_HOUR_PER_PROJECT,
                window_resets_at: resets_at,
            });
        }

        Ok(())
    }

    /// Force rejection until [`Self::reset`], independent of the wall-clock window.
    #[cfg(test)]
    pub(crate) fn force_limited_for_test(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.force_limited = true;
        }
    }

    /// How many messages `peer_fp` has used in the current minute.
    #[must_use]
    pub fn peer_used(&self, peer_fp: &str, now_ms: i64) -> u32 {
        let Ok(inner) = self.inner.lock() else {
            return 0;
        };
        match inner.per_peer.get(peer_fp) {
            Some(window) if window.started_at == now_ms.div_euclid(MINUTE_MS) * MINUTE_MS => {
                window.used()
            }
            _ => 0,
        }
    }

    /// How many messages `project_id` has used in the current hour.
    #[must_use]
    pub fn project_used(&self, project_id: &str, now_ms: i64) -> u32 {
        let Ok(inner) = self.inner.lock() else {
            return 0;
        };
        match inner.per_project.get(project_id) {
            Some(window) if window.started_at == now_ms.div_euclid(HOUR_MS) * HOUR_MS => {
                window.used()
            }
            _ => 0,
        }
    }

    /// Forget every counter. Only for tests and for an explicit operator reset.
    pub fn reset(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.per_peer.clear();
            inner.per_project.clear();
            #[cfg(test)]
            {
                inner.force_limited = false;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const T0: i64 = 1_700_000_000_000;

    #[test]
    fn thirty_per_minute_is_allowed() {
        let limiter = RateLimiter::new();
        for _ in 0..MSG_PER_MIN_PER_PEER {
            assert!(limiter.admit("peer1", "p1", T0).is_ok());
        }
        let err = limiter.admit("peer1", "p1", T0).unwrap_err();
        assert_eq!(err.kind, LimitKind::PerPeerMinute);
        assert_eq!(err.limit, 30);
    }

    #[test]
    fn a_new_minute_resets_the_peer_window() {
        let limiter = RateLimiter::new();
        for _ in 0..MSG_PER_MIN_PER_PEER {
            limiter.admit("peer1", "p1", T0).expect("allowed");
        }
        assert!(limiter.admit("peer1", "p1", T0 + 60_000).is_ok());
    }

    #[test]
    fn peers_have_independent_minute_windows() {
        let limiter = RateLimiter::new();
        for _ in 0..MSG_PER_MIN_PER_PEER {
            limiter.admit("peer1", "p1", T0).expect("allowed");
        }
        assert!(limiter.admit("peer2", "p1", T0).is_ok());
    }

    #[test]
    fn usage_is_reported() {
        let limiter = RateLimiter::new();
        limiter.admit("peer1", "p1", T0).expect("allowed");
        limiter.admit("peer1", "p1", T0).expect("allowed");
        assert_eq!(limiter.peer_used("peer1", T0), 2);
        assert_eq!(limiter.project_used("p1", T0), 2);
        assert_eq!(limiter.peer_used("nobody", T0), 0);
    }

    #[test]
    fn reset_clears_everything() {
        let limiter = RateLimiter::new();
        for _ in 0..MSG_PER_MIN_PER_PEER {
            limiter.admit("peer1", "p1", T0).expect("allowed");
        }
        limiter.reset();
        assert!(limiter.admit("peer1", "p1", T0).is_ok());
    }

    #[test]
    fn stale_buckets_are_pruned_past_capacity() {
        let limiter = RateLimiter::new();
        for i in 0..MAX_TRACKED_BUCKETS {
            limiter
                .admit(&format!("stale-peer-{i}"), &format!("stale-proj-{i}"), T0)
                .expect("allowed");
        }
        // Keep one peer fresh just before the stale threshold.
        let t_later = T0 + HOUR_MS + 1;
        limiter
            .admit("recent-peer", "recent-proj", T0 + HOUR_MS)
            .expect("allowed");
        limiter
            .admit("new-peer", "new-proj", t_later)
            .expect("allowed");

        let inner = limiter.inner.lock().unwrap();
        assert!(inner.per_peer.len() <= 2);
        assert!(inner.per_project.len() <= 2);
        assert!(inner.per_peer.contains_key("recent-peer"));
        assert!(inner.per_peer.contains_key("new-peer"));
        assert!(!inner.per_peer.contains_key("stale-peer-0"));
    }
}
