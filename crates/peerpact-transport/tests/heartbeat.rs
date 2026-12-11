//! Heartbeat tests (spec M4 step 4, §5.6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::{ErrorCode, TelemetryKind};
use peerpact_transport::{
    DatagramTracker, HeartbeatMonitor, HEARTBEAT_INTERVAL_MS, HEARTBEAT_TIMEOUT_MS,
};

#[test]
fn silence_over_timeout_emits_peer_disconnected() {
    let mut monitor = HeartbeatMonitor::new(0);
    assert_eq!(
        monitor.check(6_000 - 1),
        peerpact_transport::HeartbeatEvent::Alive
    );
    let event = monitor.check(6_001);
    assert_eq!(event.telemetry(), Some(TelemetryKind::PeerDisconnected));
}

#[test]
fn three_missed_heartbeats_is_six_seconds() {
    assert_eq!(HEARTBEAT_INTERVAL_MS, 2_000);
    assert_eq!(HEARTBEAT_TIMEOUT_MS, 6_000);
    assert_eq!(HEARTBEAT_INTERVAL_MS * 3, HEARTBEAT_TIMEOUT_MS);
}

#[test]
fn a_datagram_resets_the_silence_clock() {
    let mut monitor = HeartbeatMonitor::new(0);
    monitor.check(5_000);
    monitor.on_datagram(5_000);
    assert_eq!(
        monitor.check(10_000),
        peerpact_transport::HeartbeatEvent::Alive
    );
    assert_eq!(
        monitor.check(11_001).telemetry(),
        Some(TelemetryKind::PeerDisconnected)
    );
}

#[test]
fn datagram_over_512_bytes_is_rejected() {
    let payload = vec![9u8; 513];
    assert_eq!(
        DatagramTracker::validate(&payload).unwrap_err(),
        ErrorCode::VersionUnsupported
    );
}

#[test]
fn datagram_at_the_cap_is_accepted() {
    let payload = vec![9u8; 512];
    assert!(DatagramTracker::validate(&payload).is_ok());
}

#[test]
fn datagram_tracker_counts_drops() {
    let mut tracker = DatagramTracker::new();
    // An accepted datagram, then an oversize one, then another accepted one:
    // the counter must survive both a rejection and a later success.
    assert!(tracker.observe(512).is_ok());
    assert_eq!(tracker.rejected(), 0);
    assert_eq!(tracker.observe(513), Err(ErrorCode::VersionUnsupported));
    assert_eq!(tracker.rejected(), 1);
    assert_eq!(tracker.last_size(), Some(512));
    assert!(tracker.observe(120).is_ok());
    assert_eq!(tracker.rejected(), 1);
    assert_eq!(tracker.last_size(), Some(120));
}
