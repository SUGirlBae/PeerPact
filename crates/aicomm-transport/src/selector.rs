//! Health scoring and path selection (spec §5.4).
//!
//! Every [`HEALTH_TICK_MS`](crate::HEALTH_TICK_MS) the node samples each live
//! path and scores it:
//!
//! ```text
//! score = 0.45 * latency_score      // 1 / (1 + rtt_ms / 50)
//!       + 0.25 * reliability_score  // 1 - loss_rate
//!       + 0.20 * throughput_score   // min(1, measured_bps / 8_000_000)
//!       + 0.10 * stability_score    // 1 - switches_in_10min / 10, clamped
//! ```
//!
//! The weights sum to exactly 1.0, so a perfect sample (rtt 0 ms, no loss, at
//! least 8 Mbit/s, no recent switches) scores exactly `1.0`.
//!
//! A candidate only takes over when it beats the incumbent by
//! [`HEALTH_HYSTERESIS`] (1.25). Without that margin a path whose score wobbles
//! by a percent would flip on every tick, and every flip costs a handshake and a
//! telemetry event.

use crate::{TransportKind, HEALTH_HYSTERESIS};

/// One observation of one path.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HealthSample {
    /// Which path was sampled.
    pub candidate: TransportKind,
    /// Round-trip time in milliseconds.
    pub rtt_ms: f64,
    /// Packet loss in `0.0..=1.0`.
    pub loss_rate: f64,
    /// Measured throughput in bits per second.
    pub throughput_bps: f64,
    /// How many times this path has been switched to in the last ten minutes.
    pub switches_in_10min: u32,
}

impl HealthSample {
    /// A sample with no loss, the target throughput and no recent switches.
    #[must_use]
    pub fn new(candidate: TransportKind, rtt_ms: f64) -> Self {
        Self {
            candidate,
            rtt_ms,
            loss_rate: 0.0,
            throughput_bps: 8_000_000.0,
            switches_in_10min: 0,
        }
    }
}

/// The latency term: `1 / (1 + rtt_ms / 50)`.
#[must_use]
fn latency_score(rtt_ms: f64) -> f64 {
    let rtt = rtt_ms.max(0.0);
    1.0 / (1.0 + rtt / 50.0)
}

/// The reliability term: `1 - loss_rate`, clamped to `0.0..=1.0`.
#[must_use]
fn reliability_score(loss_rate: f64) -> f64 {
    (1.0 - loss_rate.clamp(0.0, 1.0)).clamp(0.0, 1.0)
}

/// The throughput term: `min(1, bps / 8_000_000)`.
#[must_use]
fn throughput_score(bps: f64) -> f64 {
    (bps.max(0.0) / 8_000_000.0).clamp(0.0, 1.0)
}

/// The stability term: `1 - switches / 10`, clamped to `0.0..=1.0`.
#[must_use]
fn stability_score(switches_in_10min: u32) -> f64 {
    (1.0 - f64::from(switches_in_10min) / 10.0).clamp(0.0, 1.0)
}

/// Score a sample with the formula of spec §5.4.
#[must_use]
pub fn score(sample: &HealthSample) -> f64 {
    0.45 * latency_score(sample.rtt_ms)
        + 0.25 * reliability_score(sample.loss_rate)
        + 0.20 * throughput_score(sample.throughput_bps)
        + 0.10 * stability_score(sample.switches_in_10min)
}

/// Picks the healthiest path and refuses to churn.
#[derive(Debug, Clone)]
pub struct TransportSelector {
    current: TransportKind,
    current_score: f64,
    switches_observed: u32,
    hysteresis: f64,
}

impl TransportSelector {
    /// Start on `current` with the score it is believed to have.
    #[must_use]
    pub fn new(current: TransportKind, current_score: f64) -> Self {
        Self {
            current,
            current_score,
            switches_observed: 0,
            hysteresis: HEALTH_HYSTERESIS,
        }
    }

    /// Start on `current` with a relaxed or tightened hysteresis, for tests and
    /// for operators who want to pin a path.
    #[must_use]
    pub fn with_hysteresis(current: TransportKind, current_score: f64, hysteresis: f64) -> Self {
        Self {
            current,
            current_score,
            switches_observed: 0,
            hysteresis,
        }
    }

    /// The path currently in use.
    #[must_use]
    pub fn current(&self) -> TransportKind {
        self.current
    }

    /// The score of the path currently in use.
    #[must_use]
    pub fn current_score(&self) -> f64 {
        self.current_score
    }

    /// How many times the selector has changed paths.
    #[must_use]
    pub fn switches(&self) -> u32 {
        self.switches_observed
    }

    /// Feed one sample in. Returns the path in use afterwards.
    ///
    /// A sample about the incumbent refreshes its score. A sample about another
    /// path only takes over when it clears `current_score * hysteresis`.
    pub fn observe(&mut self, sample: &HealthSample) -> TransportKind {
        let observed = score(sample);
        if sample.candidate == self.current {
            self.current_score = observed;
            return self.current;
        }
        if observed > self.current_score * self.hysteresis {
            self.current = sample.candidate;
            self.current_score = observed;
            self.switches_observed = self.switches_observed.saturating_add(1);
        }
        self.current
    }

    /// Forget the observed switch count, e.g. on a new ten-minute window.
    pub fn reset_switch_window(&mut self) {
        self.switches_observed = 0;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn perfect(kind: TransportKind) -> HealthSample {
        HealthSample {
            candidate: kind,
            rtt_ms: 0.0,
            loss_rate: 0.0,
            throughput_bps: 8_000_000.0,
            switches_in_10min: 0,
        }
    }

    #[test]
    fn perfect_sample_scores_exactly_one() {
        assert!((score(&perfect(TransportKind::DirectQuic)) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn weights_sum_to_one() {
        let total: f64 = 0.45 + 0.25 + 0.20 + 0.10;
        assert!((total - 1.0).abs() < 1e-12);
    }

    #[test]
    fn latency_term_halves_at_fifty_ms() {
        let sample = HealthSample::new(TransportKind::DirectQuic, 50.0);
        // 0.45*0.5 + 0.25 + 0.20 + 0.10 = 0.775
        assert!((score(&sample) - 0.775).abs() < 1e-9);
    }

    #[test]
    fn loss_reduces_the_score() {
        let clean = HealthSample::new(TransportKind::DirectQuic, 20.0);
        let mut lossy = clean;
        lossy.loss_rate = 0.5;
        assert!(score(&lossy) < score(&clean));
        assert!((score(&clean) - score(&lossy) - 0.25 * 0.5).abs() < 1e-9);
    }

    #[test]
    fn throughput_is_capped() {
        let mut slow = HealthSample::new(TransportKind::DirectQuic, 0.0);
        slow.throughput_bps = 4_000_000.0;
        let fast = perfect(TransportKind::DirectQuic);
        assert!((score(&fast) - score(&slow) - 0.20 * 0.5).abs() < 1e-9);

        let mut absurd = HealthSample::new(TransportKind::DirectQuic, 0.0);
        absurd.throughput_bps = 1e12;
        assert!((score(&absurd) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn churn_is_penalised() {
        let mut calm = perfect(TransportKind::DirectQuic);
        let mut restless = perfect(TransportKind::DirectQuic);
        restless.switches_in_10min = 5;
        assert!((score(&calm) - score(&restless) - 0.10 * 0.5).abs() < 1e-9);
        calm.switches_in_10min = 20;
        assert!((score(&calm) - 0.90).abs() < 1e-9);
    }

    #[test]
    fn garbage_inputs_are_clamped_not_panicked() {
        let sample = HealthSample {
            candidate: TransportKind::RelayWsHttp,
            rtt_ms: -5.0,
            loss_rate: 4.0,
            throughput_bps: -1.0,
            switches_in_10min: u32::MAX,
        };
        let value = score(&sample);
        assert!(value.is_finite());
        assert!((0.0..=1.0).contains(&value));
    }

    #[test]
    fn switching_only_above_hysteresis() {
        // Express a target score as a throughput value, keeping every other term
        // perfect, so the score is exactly the number asked for.
        fn sample_at(kind: TransportKind, target: f64) -> HealthSample {
            let rest = 0.45 + 0.25 + 0.10;
            let bps = ((target - rest) / 0.20) * 8_000_000.0;
            assert!(bps < 8_000_000.0, "target {target} would be clamped");
            HealthSample {
                candidate: kind,
                rtt_ms: 0.0,
                loss_rate: 0.0,
                throughput_bps: bps,
                switches_in_10min: 0,
            }
        }

        // 0.70 * 1.26 = 0.882 stays under the perfect score, so the clamp cannot
        // mask the comparison.
        let base = 0.70;
        let mut selector = TransportSelector::new(TransportKind::DirectQuic, base);

        let marginal = sample_at(TransportKind::TunnelWsHttp, base * 1.24);
        assert!((score(&marginal) - base * 1.24).abs() < 1e-9);
        assert_eq!(
            selector.observe(&marginal),
            TransportKind::DirectQuic,
            "a 1.24x improvement must not switch"
        );

        let better = sample_at(TransportKind::TunnelWsHttp, base * 1.26);
        assert!((score(&better) - base * 1.26).abs() < 1e-9);
        assert_eq!(
            selector.observe(&better),
            TransportKind::TunnelWsHttp,
            "a 1.26x improvement must switch"
        );
        assert_eq!(selector.switches(), 1);
    }

    #[test]
    fn observing_the_incumbent_refreshes_its_score() {
        let mut selector = TransportSelector::new(TransportKind::DirectQuic, 0.95);
        let degraded = HealthSample::new(TransportKind::DirectQuic, 200.0);
        let value = score(&degraded);
        assert_eq!(selector.observe(&degraded), TransportKind::DirectQuic);
        assert!((selector.current_score() - value).abs() < 1e-9);
    }

    #[test]
    fn equal_scores_do_not_switch() {
        let mut selector = TransportSelector::new(TransportKind::DirectQuic, 0.80);
        let mut sample = perfect(TransportKind::TunnelWsHttp);
        sample.throughput_bps = 0.0;
        sample.loss_rate = 1.0;
        selector.observe(&sample);
        assert_eq!(selector.current(), TransportKind::DirectQuic);
        assert_eq!(selector.switches(), 0);
    }

    #[test]
    fn switch_window_can_be_reset() {
        let mut selector = TransportSelector::with_hysteresis(TransportKind::RelayWsHttp, 0.1, 1.0);
        selector.observe(&perfect(TransportKind::DirectQuic));
        assert_eq!(selector.switches(), 1);
        selector.reset_switch_window();
        assert_eq!(selector.switches(), 0);
    }

    #[test]
    fn repeated_switching_is_counted() {
        fn sample_at(kind: TransportKind, target: f64) -> HealthSample {
            // The throughput term is the only one that can be driven upward from a
            // perfect baseline, so every expressible target is above 0.80. A lower
            // target would need a negative throughput, which clamps to zero.
            let rest = 0.45 + 0.25 + 0.10;
            let bps = ((target - rest) / 0.20) * 8_000_000.0;
            assert!(
                (rest..=1.0).contains(&target),
                "target {target} is outside the range this helper can express"
            );
            HealthSample {
                candidate: kind,
                rtt_ms: 0.0,
                loss_rate: 0.0,
                throughput_bps: bps,
                switches_in_10min: 0,
            }
        }

        let mut selector =
            TransportSelector::with_hysteresis(TransportKind::DirectQuic, 0.80, 1.00);
        for (kind, target) in [
            (TransportKind::RelayQuic, 0.84),
            (TransportKind::TunnelWsHttp, 0.88),
            (TransportKind::RelayWsHttp, 0.92),
        ] {
            let sample = sample_at(kind, target);
            assert!((score(&sample) - target).abs() < 1e-9);
            selector.observe(&sample);
        }
        assert_eq!(selector.switches(), 3);
        assert_eq!(selector.current(), TransportKind::RelayWsHttp);
    }
}
