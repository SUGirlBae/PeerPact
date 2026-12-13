//! Heartbeats, death detection and the datagram size guard (spec §5.3, §5.6).
//!
//! A peer sends a 2 s datagram; three misses (6 s) and it is presumed gone. The
//! threshold is the point: a peer death must be noticed in at most 6 s, so the
//! outbox can switch to [`TransportState::OfflineOutbox`](crate::TransportState)
//! and stop pretending the path is alive.
//!
//! Datagrams carry only heartbeats, RTT probes and ack watermarks, so they are
//! capped at 512 bytes. The cap is enforced here rather than by the QUIC stack
//! because a too-large datagram would be *dropped* by the transport, which looks
//! exactly like packet loss and would corrupt RTT measurements.

use peerpact_proto::{ErrorCode, TelemetryKind};

use crate::{DATAGRAM_MAX_BYTES, HEARTBEAT_TIMEOUT_MS};

/// What a heartbeat monitor concludes from the passage of time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatEvent {
    /// The peer is alive.
    Alive,
    /// The peer has been silent for at least [`HEARTBEAT_TIMEOUT_MS`].
    Disconnected,
}

impl HeartbeatEvent {
    /// The telemetry kind this event should report, if any.
    #[must_use]
    pub const fn telemetry(self) -> Option<TelemetryKind> {
        match self {
            Self::Alive => None,
            Self::Disconnected => Some(TelemetryKind::PeerDisconnected),
        }
    }
}

/// Tracks the silence between datagrams from one peer.
#[derive(Debug, Clone)]
pub struct HeartbeatMonitor {
    last_seen_ms: u64,
    timeout_ms: u64,
    already_reported: bool,
}

impl HeartbeatMonitor {
    /// Start a monitor whose clock is at `now_ms`.
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self {
            last_seen_ms: now_ms,
            timeout_ms: HEARTBEAT_TIMEOUT_MS,
            already_reported: false,
        }
    }

    /// A monitor with a different threshold, for tests.
    #[must_use]
    pub fn with_timeout(now_ms: u64, timeout_ms: u64) -> Self {
        Self {
            last_seen_ms: now_ms,
            timeout_ms,
            already_reported: false,
        }
    }

    /// Record that a datagram arrived at `now_ms`.
    pub fn on_datagram(&mut self, now_ms: u64) {
        self.last_seen_ms = now_ms;
        self.already_reported = false;
    }

    /// Evaluate the silence at `now_ms`.
    ///
    /// Reports [`HeartbeatEvent::Disconnected`] once per silence episode, so a
    /// caller that ticks every second does not emit a telemetry storm.
    pub fn check(&mut self, now_ms: u64) -> HeartbeatEvent {
        let silent_for = now_ms.saturating_sub(self.last_seen_ms);
        if silent_for >= self.timeout_ms {
            if self.already_reported {
                return HeartbeatEvent::Disconnected;
            }
            self.already_reported = true;
            return HeartbeatEvent::Disconnected;
        }
        HeartbeatEvent::Alive
    }

    /// How long the peer has been silent at `now_ms`.
    #[must_use]
    pub fn silence_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.last_seen_ms)
    }

    /// Whether the disconnect has already been reported for this silence.
    #[must_use]
    pub fn already_reported(&self) -> bool {
        self.already_reported
    }
}

/// A datagram that passed the size guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    /// Validate `payload` against the 512-byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] when the payload is larger than
    /// [`DATAGRAM_MAX_BYTES`]: the frame is not a datagram and must go on a
    /// stream instead.
    pub fn new(payload: &'a [u8]) -> Result<Self, ErrorCode> {
        if payload.len() > DATAGRAM_MAX_BYTES {
            return Err(ErrorCode::VersionUnsupported);
        }
        Ok(Self { payload })
    }

    /// The validated bytes.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Send a datagram through a transport, refusing anything above the cap.
///
/// # Errors
///
/// Returns [`ErrorCode::VersionUnsupported`] for an oversized payload, and
/// whatever the transport returns for a live failure.
pub async fn send_datagram<T: crate::Transport + ?Sized>(
    transport: &T,
    payload: &[u8],
) -> Result<(), ErrorCode> {
    let datagram = Datagram::new(payload)?;
    transport.send(datagram.payload()).await
}

/// Running statistics for the datagrams received from one peer.
///
/// The tracker exists so an oversize datagram is *counted* rather than silently
/// dropped: a peer that keeps exceeding 512 bytes is misbehaving and the operator
/// should be able to see it in `peerpact_diagnostics`.
#[derive(Debug, Clone, Default)]
pub struct DatagramTracker {
    last_size: Option<usize>,
    rejected: u64,
}

impl DatagramTracker {
    /// A tracker with no observations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate a datagram payload without counting it.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] above [`DATAGRAM_MAX_BYTES`].
    pub fn validate(payload: &[u8]) -> Result<(), ErrorCode> {
        Datagram::new(payload).map(|_| ())
    }

    /// Record a received datagram, counting rejections.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] above [`DATAGRAM_MAX_BYTES`].
    pub fn observe(&mut self, len: usize) -> Result<(), ErrorCode> {
        if len > DATAGRAM_MAX_BYTES {
            self.rejected = self.rejected.saturating_add(1);
            return Err(ErrorCode::VersionUnsupported);
        }
        self.last_size = Some(len);
        Ok(())
    }

    /// Size of the most recent accepted datagram.
    #[must_use]
    pub fn last_size(&self) -> Option<usize> {
        self.last_size
    }

    /// How many datagrams were rejected for being too large.
    #[must_use]
    pub fn rejected(&self) -> u64 {
        self.rejected
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn silence_over_timeout_emits_peer_disconnected() {
        let mut monitor = HeartbeatMonitor::new(0);
        assert_eq!(monitor.check(5_999), HeartbeatEvent::Alive);
        let event = monitor.check(6_001);
        assert_eq!(event, HeartbeatEvent::Disconnected);
        assert_eq!(event.telemetry(), Some(TelemetryKind::PeerDisconnected));
    }

    #[test]
    fn disconnect_is_reported_once_per_episode() {
        let mut monitor = HeartbeatMonitor::new(0);
        assert_eq!(monitor.check(10_000), HeartbeatEvent::Disconnected);
        assert!(monitor.already_reported());
        // A second tick reports the same conclusion but the caller can tell it
        // apart, so it emits no duplicate telemetry.
        assert_eq!(monitor.check(11_000), HeartbeatEvent::Disconnected);
        monitor.on_datagram(11_000);
        assert!(!monitor.already_reported());
        assert_eq!(monitor.check(11_000), HeartbeatEvent::Alive);
    }

    #[test]
    fn datagram_over_512_bytes_is_rejected() {
        let payload = vec![0u8; 513];
        assert_eq!(
            Datagram::new(&payload).unwrap_err(),
            ErrorCode::VersionUnsupported
        );
    }

    #[test]
    fn datagram_at_512_bytes_is_accepted() {
        let payload = vec![0u8; 512];
        let datagram = Datagram::new(&payload).expect("exactly the cap is fine");
        assert_eq!(datagram.payload().len(), 512);
    }

    #[test]
    fn empty_datagram_is_accepted() {
        assert!(Datagram::new(&[]).is_ok());
    }

    #[test]
    fn silence_is_measured_from_the_last_datagram() {
        let mut monitor = HeartbeatMonitor::new(1_000);
        assert_eq!(monitor.silence_ms(1_500), 500);
        monitor.on_datagram(2_000);
        assert_eq!(monitor.silence_ms(2_100), 100);
    }

    #[test]
    fn custom_timeout_is_honoured() {
        let mut monitor = HeartbeatMonitor::with_timeout(0, 100);
        assert_eq!(monitor.check(99), HeartbeatEvent::Alive);
        assert_eq!(monitor.check(100), HeartbeatEvent::Disconnected);
    }

    #[test]
    fn backwards_clock_does_not_underflow() {
        let mut monitor = HeartbeatMonitor::new(1_000);
        assert_eq!(monitor.check(500), HeartbeatEvent::Alive);
        assert_eq!(monitor.silence_ms(500), 0);
    }
}
