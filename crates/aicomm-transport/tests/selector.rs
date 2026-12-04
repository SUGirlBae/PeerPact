//! Selector tests (spec M4 step 1, §5.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aicomm_transport::{score, HealthSample, TransportKind, TransportSelector, HEALTH_HYSTERESIS};

fn sample(kind: TransportKind, rtt_ms: f64, loss: f64, bps: f64, switches: u32) -> HealthSample {
    HealthSample {
        candidate: kind,
        rtt_ms,
        loss_rate: loss,
        throughput_bps: bps,
        switches_in_10min: switches,
    }
}

#[test]
fn score_matches_spec_formula() {
    // rtt 50 ms -> 0.5 latency; no loss; 8 Mbit/s; no switches.
    let value = score(&sample(
        TransportKind::DirectQuic,
        50.0,
        0.0,
        8_000_000.0,
        0,
    ));
    assert!((value - 0.775).abs() < 1e-9, "got {value}");
}

#[test]
fn perfect_connection_scores_one() {
    let value = score(&sample(TransportKind::DirectQuic, 0.0, 0.0, 8_000_000.0, 0));
    assert!((value - 1.0).abs() < 1e-9, "got {value}");
}

#[test]
fn hysteresis_is_one_and_a_quarter() {
    assert!((HEALTH_HYSTERESIS - 1.25).abs() < f64::EPSILON);
}

#[test]
fn switches_only_above_hysteresis() {
    // Express a target score as a throughput value, keeping every other term
    // perfect, so the score is exactly the number we asked for.
    fn sample_at(kind: TransportKind, target: f64) -> HealthSample {
        let rest = 0.45 + 0.25 + 0.10;
        let bps = ((target - rest) / 0.20) * 8_000_000.0;
        assert!(bps < 8_000_000.0, "target {target} would be clamped");
        sample(kind, 0.0, 0.0, bps, 0)
    }

    // 0.70 * 1.26 = 0.882, safely below the perfect score, so the throughput
    // clamp cannot mask the comparison under test.
    let base = 0.70;
    let mut selector = TransportSelector::new(TransportKind::DirectQuic, base);

    // 1.24x: inside the margin, stay put.
    let marginal = sample_at(TransportKind::TunnelWsHttp, base * 1.24);
    assert!((score(&marginal) - base * 1.24).abs() < 1e-9);
    assert_eq!(selector.observe(&marginal), TransportKind::DirectQuic);

    // 1.26x: outside the margin, switch.
    let better = sample_at(TransportKind::TunnelWsHttp, base * 1.26);
    assert!((score(&better) - base * 1.26).abs() < 1e-9);
    assert_eq!(selector.observe(&better), TransportKind::TunnelWsHttp);
    assert_eq!(selector.switches(), 1);
}

#[test]
fn a_worse_candidate_never_wins() {
    let mut selector = TransportSelector::new(TransportKind::DirectQuic, 0.9);
    let worse = sample(TransportKind::RelayWsHttp, 400.0, 0.3, 500_000.0, 8);
    assert_eq!(selector.observe(&worse), TransportKind::DirectQuic);
    assert_eq!(selector.switches(), 0);
}

#[test]
fn incumbent_sample_updates_its_own_score() {
    let mut selector = TransportSelector::new(TransportKind::DirectQuic, 0.99);
    let now = sample(TransportKind::DirectQuic, 100.0, 0.0, 8_000_000.0, 0);
    selector.observe(&now);
    assert!((selector.current_score() - score(&now)).abs() < 1e-12);

    // With the incumbent's score now low, a modest candidate can take over.
    let candidate = sample(TransportKind::TunnelWsHttp, 10.0, 0.0, 8_000_000.0, 0);
    assert_eq!(selector.observe(&candidate), TransportKind::TunnelWsHttp);
}

#[test]
fn repeated_switching_is_counted() {
    // `sample_at` drives the throughput term, so it can only express scores at or
    // above the constant part (0.45 + 0.25 + 0.10 = 0.80). Each candidate must
    // also beat the incumbent outright, since the hysteresis is pinned at 1.00.
    fn sample_at(kind: TransportKind, target: f64) -> HealthSample {
        let rest = 0.45 + 0.25 + 0.10;
        let bps = ((target - rest) / 0.20) * 8_000_000.0;
        sample(kind, 0.0, 0.0, bps, 0)
    }

    let mut selector = TransportSelector::with_hysteresis(TransportKind::DirectQuic, 0.80, 1.00);
    for (kind, target) in [
        (TransportKind::RelayQuic, 0.84),
        (TransportKind::TunnelWsHttp, 0.88),
        (TransportKind::RelayWsHttp, 0.92),
    ] {
        let candidate = sample_at(kind, target);
        assert!((score(&candidate) - target).abs() < 1e-9);
        selector.observe(&candidate);
    }
    assert_eq!(selector.switches(), 3);
    assert_eq!(selector.current(), TransportKind::RelayWsHttp);
}

#[test]
fn stability_penalty_lowers_the_score() {
    let calm = score(&sample(
        TransportKind::DirectQuic,
        20.0,
        0.0,
        8_000_000.0,
        0,
    ));
    let restless = score(&sample(
        TransportKind::DirectQuic,
        20.0,
        0.0,
        8_000_000.0,
        10,
    ));
    assert!((calm - restless - 0.10).abs() < 1e-9);
}

#[test]
fn selector_reports_its_initial_state() {
    let selector = TransportSelector::new(TransportKind::RelayQuic, 0.42);
    assert_eq!(selector.current(), TransportKind::RelayQuic);
    assert!((selector.current_score() - 0.42).abs() < 1e-12);
    assert_eq!(selector.switches(), 0);
}
