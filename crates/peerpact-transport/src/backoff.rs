//! Retry pacing and the circuit breaker (spec §5.6).
//!
//! The ladder starts at 250 ms and doubles, capped at 30 s, with ±30% jitter on
//! every delay. Jitter matters more than it looks: when a whole team loses the
//! same relay at the same moment, identical unjittered delays would have every
//! peer reconnect on the same millisecond and knock the relay over again.
//!
//! The breaker is the second half of the same idea. Five consecutive failures
//! open it for 60 s, and while it is open no attempt is made at all.

use std::time::Duration;

use crate::{
    BREAKER_FAILS, BREAKER_OPEN_MS, RETRY_CAP_MS, RETRY_INITIAL_MS, RETRY_JITTER, RETRY_MULTIPLIER,
};

/// A jitter source: returns a factor in `1.0 - RETRY_JITTER ..= 1.0 + RETRY_JITTER`.
///
/// Production uses [`OsJitter`]; tests use a deterministic implementation.
pub trait Jitter: Send + Sync {
    /// A multiplier to apply to the base delay.
    fn factor(&self) -> f64;
}

/// Jitter from the OS RNG, uniform in the allowed band.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsJitter;

impl Jitter for OsJitter {
    fn factor(&self) -> f64 {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        1.0 + rng.gen_range(-RETRY_JITTER..=RETRY_JITTER)
    }
}

/// No jitter at all: every delay is exactly the ladder value.
///
/// This exists so tests can assert the ladder itself. It is not for production
/// use; callers that want deterministic pacing are hiding a thundering herd.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoJitter;

impl Jitter for NoJitter {
    fn factor(&self) -> f64 {
        1.0
    }
}

/// The retry ladder: 250 ms, ×2, ±30% jitter, 30 s cap.
#[derive(Debug, Clone, Copy)]
pub struct BackoffPolicy {
    initial_ms: u64,
    multiplier: f64,
    cap_ms: u64,
    jitter: f64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial_ms: RETRY_INITIAL_MS,
            multiplier: RETRY_MULTIPLIER,
            // The cap is a hard ceiling on the *jittered* delay as well as the
            // base, so a full 30 s wait really is the worst case.
            cap_ms: RETRY_CAP_MS,
            jitter: RETRY_JITTER,
        }
    }
}

impl BackoffPolicy {
    /// The policy of spec §5.6.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A policy with explicit constants, for tests and for operators.
    #[must_use]
    pub fn with_constants(initial_ms: u64, multiplier: f64, jitter: f64, cap_ms: u64) -> Self {
        Self {
            initial_ms,
            multiplier,
            cap_ms,
            jitter,
        }
    }

    /// The unjittered delay for `attempt` (0 is the first retry).
    #[must_use]
    pub fn base_delay_ms(&self, attempt: u32) -> u64 {
        let mut delay = self.initial_ms as f64;
        for _ in 0..attempt {
            delay *= self.multiplier;
            if delay >= self.cap_ms as f64 {
                return self.cap_ms;
            }
        }
        let rounded = delay.round();
        if rounded >= self.cap_ms as f64 {
            self.cap_ms
        } else {
            rounded as u64
        }
    }

    /// The delay for `attempt`, jittered and capped.
    #[must_use]
    pub fn next_delay_with(&self, attempt: u32, jitter: &dyn Jitter) -> Duration {
        let base = self.base_delay_ms(attempt) as f64;
        let factor = jitter.factor().clamp(1.0 - self.jitter, 1.0 + self.jitter);
        let jittered = (base * factor).round();
        let capped = jittered.min(self.cap_ms as f64).max(0.0);
        Duration::from_millis(capped as u64)
    }

    /// The delay for `attempt` using the OS RNG for jitter.
    #[must_use]
    pub fn next_delay(&self, attempt: u32) -> Duration {
        self.next_delay_with(attempt, &OsJitter)
    }
}

/// What the breaker did with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Attempts are allowed.
    Closed,
    /// The breaker is open; no attempt is allowed.
    Open,
}

/// Five consecutive failures open the breaker for 60 s, then one trial is let
/// through; a success closes it, a failure re-opens it.
#[derive(Debug, Clone, Copy)]
pub struct CircuitBreaker {
    consecutive_failures: u32,
    open_until_ms: Option<u64>,
    failures_to_open: u32,
    open_for_ms: u64,
    trials_in_flight: bool,
    generation: u64,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            open_until_ms: None,
            failures_to_open: BREAKER_FAILS,
            open_for_ms: BREAKER_OPEN_MS,
            trials_in_flight: false,
            generation: 0,
        }
    }
}

impl CircuitBreaker {
    /// The breaker of spec §5.6.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A breaker with explicit thresholds.
    #[must_use]
    pub fn with_thresholds(failures_to_open: u32, open_for_ms: u64) -> Self {
        Self {
            failures_to_open: failures_to_open.max(1),
            open_for_ms,
            ..Self::default()
        }
    }

    /// The current state at `now_ms`.
    ///
    /// Once the open window has elapsed this reports [`BreakerState::Closed`]
    /// because a single trial request is now allowed (half-open).
    #[must_use]
    pub fn state(&self, now_ms: u64) -> BreakerState {
        match self.open_until_ms {
            None => BreakerState::Closed,
            Some(until) if now_ms >= until => BreakerState::Closed,
            Some(_) => BreakerState::Open,
        }
    }

    /// Whether an attempt may be made at `now_ms`.
    ///
    /// In the half-open window exactly one attempt is let through: the next call
    /// returns `false` until that attempt reports back.
    pub fn allow(&mut self, now_ms: u64) -> bool {
        match self.open_until_ms {
            None => true,
            Some(until) if now_ms >= until => {
                if self.trials_in_flight {
                    false
                } else {
                    self.trials_in_flight = true;
                    true
                }
            }
            Some(_) => false,
        }
    }

    /// Record the outcome of an attempt.
    pub fn record(&mut self, ok: bool, now_ms: u64) {
        if ok {
            self.consecutive_failures = 0;
            self.open_until_ms = None;
            self.trials_in_flight = false;
            return;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.trials_in_flight = false;
        if self.consecutive_failures >= self.failures_to_open {
            self.open_until_ms = Some(now_ms.saturating_add(self.open_for_ms));
            self.generation = self.generation.saturating_add(1);
        }
    }

    /// How many failures in a row have been recorded.
    #[must_use]
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// How many times the breaker has opened.
    #[must_use]
    pub fn open_count(&self) -> u64 {
        self.generation
    }

    /// When the current open window ends, if it is open.
    #[must_use]
    pub fn open_until_ms(&self) -> Option<u64> {
        self.open_until_ms
    }

    /// Force the breaker closed, e.g. after an operator pins a new relay.
    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.open_until_ms = None;
        self.trials_in_flight = false;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn first_retry_is_250ms() {
        assert_eq!(BackoffPolicy::new().base_delay_ms(0), 250);
    }

    #[test]
    fn doubles_each_attempt() {
        let policy = BackoffPolicy::new();
        assert_eq!(policy.base_delay_ms(1), 500);
        assert_eq!(policy.base_delay_ms(2), 1_000);
        assert_eq!(policy.base_delay_ms(3), 2_000);
        assert_eq!(policy.base_delay_ms(4), 4_000);
    }

    #[test]
    fn caps_at_30s() {
        let policy = BackoffPolicy::new();
        assert_eq!(policy.base_delay_ms(20), 30_000);
        assert_eq!(policy.base_delay_ms(u32::MAX), 30_000);
    }

    #[test]
    fn jitter_stays_within_30_percent() {
        let policy = BackoffPolicy::new();
        for attempt in 0..12 {
            let base = policy.base_delay_ms(attempt) as f64;
            for _ in 0..200 {
                let delay = policy.next_delay(attempt).as_millis() as f64;
                assert!(
                    delay >= base * 0.7 - 1.0 && delay <= base * 1.3 + 1.0,
                    "attempt {attempt}: {delay} outside [{}, {}]",
                    base * 0.7,
                    base * 1.3
                );
            }
        }
    }

    #[test]
    fn jittered_delay_never_exceeds_the_cap() {
        let policy = BackoffPolicy::new();
        for _ in 0..2_000 {
            assert!(policy.next_delay(20).as_millis() <= 30_000);
        }
    }

    #[test]
    fn no_jitter_is_exact() {
        let policy = BackoffPolicy::new();
        assert_eq!(
            policy.next_delay_with(3, &NoJitter),
            Duration::from_millis(2_000)
        );
        assert_eq!(
            policy.next_delay_with(20, &NoJitter),
            Duration::from_millis(30_000)
        );
    }

    #[test]
    fn breaker_opens_after_five_failures() {
        let mut breaker = CircuitBreaker::new();
        for i in 0..4 {
            assert!(breaker.allow(0));
            breaker.record(false, 0);
            assert_eq!(
                breaker.state(0),
                BreakerState::Closed,
                "still closed at {i}"
            );
        }
        assert!(breaker.allow(0));
        breaker.record(false, 100);
        assert_eq!(breaker.consecutive_failures(), 5);
        assert_eq!(breaker.state(100), BreakerState::Open);
        assert!(!breaker.allow(100));
        assert_eq!(breaker.open_until_ms(), Some(60_100));
    }

    #[test]
    fn success_resets_the_failure_run() {
        let mut breaker = CircuitBreaker::new();
        for _ in 0..4 {
            breaker.record(false, 0);
        }
        breaker.record(true, 0);
        assert_eq!(breaker.consecutive_failures(), 0);
        for _ in 0..4 {
            breaker.record(false, 0);
        }
        assert_eq!(breaker.state(0), BreakerState::Closed);
    }

    #[test]
    fn breaker_half_opens_after_the_window() {
        let mut breaker = CircuitBreaker::with_thresholds(1, 1_000);
        breaker.record(false, 0);
        assert!(!breaker.allow(0));
        assert!(!breaker.allow(999));
        assert!(breaker.allow(1_000), "first trial after the window");
        assert!(!breaker.allow(1_000), "only one trial at a time");
        breaker.record(true, 1_000);
        assert!(breaker.allow(1_000));
    }

    #[test]
    fn failed_trial_reopens_the_breaker() {
        let mut breaker = CircuitBreaker::with_thresholds(1, 1_000);
        breaker.record(false, 0);
        assert!(breaker.allow(1_000));
        breaker.record(false, 1_000);
        assert_eq!(breaker.state(1_000), BreakerState::Open);
        assert_eq!(breaker.open_until_ms(), Some(2_000));
        assert_eq!(breaker.open_count(), 2);
    }
}
