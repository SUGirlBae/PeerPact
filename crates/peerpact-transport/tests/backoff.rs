//! Backoff and circuit breaker tests (spec M4 step 2, §5.6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use peerpact_transport::{
    BackoffPolicy, BreakerState, CircuitBreaker, NoJitter, BREAKER_FAILS, BREAKER_OPEN_MS,
    RETRY_INITIAL_MS, RETRY_JITTER, RETRY_MULTIPLIER,
};

#[test]
fn spec_constants() {
    assert_eq!(RETRY_INITIAL_MS, 250);
    assert!((RETRY_MULTIPLIER - 2.0).abs() < f64::EPSILON);
    assert!((RETRY_JITTER - 0.30).abs() < f64::EPSILON);
    assert_eq!(BREAKER_FAILS, 5);
    assert_eq!(BREAKER_OPEN_MS, 60_000);
}

#[test]
fn first_retry_is_250ms() {
    assert_eq!(BackoffPolicy::new().base_delay_ms(0), 250);
    assert_eq!(
        BackoffPolicy::new().next_delay_with(0, &NoJitter),
        Duration::from_millis(250)
    );
}

#[test]
fn doubles_each_attempt() {
    let policy = BackoffPolicy::new();
    assert_eq!(policy.base_delay_ms(1), 500);
    assert_eq!(policy.base_delay_ms(2), 1_000);
    assert_eq!(policy.base_delay_ms(3), 2_000);
}

#[test]
fn caps_at_30s() {
    let policy = BackoffPolicy::new();
    assert_eq!(policy.base_delay_ms(20), 30_000);
    assert_eq!(
        policy.next_delay_with(20, &NoJitter),
        Duration::from_millis(30_000)
    );
}

#[test]
fn jitter_within_30_percent() {
    let policy = BackoffPolicy::new();
    for attempt in [0u32, 1, 5, 10] {
        let base = policy.base_delay_ms(attempt) as f64;
        for _ in 0..500 {
            let delay = policy.next_delay(attempt).as_millis() as f64;
            assert!(
                delay >= base * 0.7 - 1.0 && delay <= base * 1.3 + 1.0,
                "attempt {attempt}: {delay} outside ±30% of {base}"
            );
        }
    }
}

#[test]
fn breaker_opens_after_five_failures() {
    let mut breaker = CircuitBreaker::new();
    for _ in 0..5 {
        assert!(breaker.allow(0));
        breaker.record(false, 0);
    }
    assert_eq!(breaker.state(0), BreakerState::Open);
    assert!(!breaker.allow(0));
    assert_eq!(breaker.open_until_ms(), Some(60_000));
}

#[test]
fn breaker_recloses_after_sixty_seconds() {
    let mut breaker = CircuitBreaker::new();
    for _ in 0..5 {
        breaker.record(false, 1_000);
    }
    assert!(!breaker.allow(60_999));
    assert!(breaker.allow(61_000));
    breaker.record(true, 61_000);
    assert_eq!(breaker.state(61_000), BreakerState::Closed);
}

#[test]
fn a_single_success_breaks_the_failure_run() {
    let mut breaker = CircuitBreaker::new();
    for _ in 0..4 {
        breaker.record(false, 0);
    }
    breaker.record(true, 0);
    for _ in 0..4 {
        breaker.record(false, 0);
    }
    assert_eq!(breaker.state(0), BreakerState::Closed);
}

#[test]
fn custom_thresholds_are_respected() {
    let policy = BackoffPolicy::with_constants(100, 3.0, 0.0, 5_000);
    assert_eq!(policy.base_delay_ms(0), 100);
    assert_eq!(policy.base_delay_ms(1), 300);
    assert_eq!(policy.base_delay_ms(2), 900);
    assert_eq!(policy.base_delay_ms(10), 5_000);

    let mut breaker = CircuitBreaker::with_thresholds(2, 500);
    breaker.record(false, 0);
    assert_eq!(breaker.state(0), BreakerState::Closed);
    breaker.record(false, 0);
    assert_eq!(breaker.state(0), BreakerState::Open);
    assert!(breaker.allow(500));
}

#[test]
fn reset_forces_the_breaker_closed() {
    let mut breaker = CircuitBreaker::new();
    for _ in 0..5 {
        breaker.record(false, 0);
    }
    assert!(!breaker.allow(0));
    breaker.reset();
    assert!(breaker.allow(0));
    assert_eq!(breaker.consecutive_failures(), 0);
}
