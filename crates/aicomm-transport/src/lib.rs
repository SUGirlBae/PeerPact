//! Transport selection: one trait, four paths, and the maths that picks one.
//!
//! The three real transports (QUIC direct, QUIC through the relay, TLS
//! WebSocket/HTTP-2) are deliberately absent from this crate's dependency list:
//! their wire libraries pull in a TLS stack and a QUIC stack, and everything
//! that decides *which* path to use is pure arithmetic that must be testable
//! without opening a socket. What lives here is the decision layer:
//!
//! The concrete transports live in [`wire`]: they are the only code in this
//! crate that opens a socket, and they exist because a decision layer nobody
//! wires to a real path is a simulation.
//!
//! QUIC is deliberately absent. `quinn` requires `unsafe` in its TLS backend and
//! the workspace forbids `unsafe_code`, so a QUIC path could not be added without
//! weakening a hard invariant. TCP plus WebSocket covers the same fallback ladder
//! the spec describes; the [`TransportKind`] names stay as they are because they
//! are wire vocabulary, not an implementation promise.
//!
//! * [`Transport`] — the trait every concrete transport implements, so the
//!   layers above never learn which path a frame took.
//! * [`selector`] — the health score of spec §5.4 and the 1.25 hysteresis that
//!   stops a marginal improvement from flapping the path.
//! * [`backoff`] — the retry ladder (250 ms, ×2, ±30% jitter, 30 s cap) and the
//!   circuit breaker (5 consecutive failures, 60 s open).
//! * [`resume`] — the 256-frame resume window that decides whether a reconnect
//!   can replay or must rehandshake.
//! * [`heartbeat`] — the 6 s silence threshold and the 512-byte datagram guard.
//! * [`wire`] — the relay HTTP/WebSocket path, direct TCP, and the UDP probe.

#![deny(missing_docs)]

pub mod backoff;
pub mod heartbeat;
pub mod resume;
pub mod selector;
pub mod wire;

pub use backoff::{BackoffPolicy, BreakerState, CircuitBreaker, Jitter, NoJitter, OsJitter};
pub use heartbeat::{Datagram, DatagramTracker, HeartbeatEvent, HeartbeatMonitor};
pub use resume::{is_resumable, resume_error, ResumeWindow, RESUME_WINDOW};
pub use selector::{score, HealthSample, TransportSelector};
pub use wire::{DirectTcpTransport, InboundFrame, RelayHttpWsTransport, UdpProbe, WireError};

use aicomm_proto::ErrorCode;

/// Interval between health samples, in milliseconds.
pub const HEALTH_TICK_MS: u64 = 5_000;

/// A candidate must beat the incumbent by this factor to take over.
pub const HEALTH_HYSTERESIS: f64 = 1.25;

/// A peer is presumed gone after this much silence, in milliseconds.
pub const HEARTBEAT_TIMEOUT_MS: u64 = 6_000;

/// Interval between heartbeats, in milliseconds.
pub const HEARTBEAT_INTERVAL_MS: u64 = 2_000;

/// Largest payload a datagram may carry.
pub const DATAGRAM_MAX_BYTES: usize = 512;

/// Initial retry delay, in milliseconds.
pub const RETRY_INITIAL_MS: u64 = 250;

/// Multiplier applied to the previous delay.
pub const RETRY_MULTIPLIER: f64 = 2.0;

/// Fractional jitter applied to every delay.
pub const RETRY_JITTER: f64 = 0.30;

/// Ceiling for a retry delay, in milliseconds.
pub const RETRY_CAP_MS: u64 = 30_000;

/// Consecutive failures that open the circuit breaker.
pub const BREAKER_FAILS: u32 = 5;

/// How long the breaker stays open, in milliseconds.
pub const BREAKER_OPEN_MS: u64 = 60_000;

/// Which physical path a frame is travelling on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// QUIC straight to the peer.
    DirectQuic,
    /// QUIC hop through the relay.
    RelayQuic,
    /// TLS WebSocket or HTTP/2 through a tunnel.
    TunnelWsHttp,
    /// TLS WebSocket through the relay: the last resort.
    RelayWsHttp,
}

impl TransportKind {
    /// Every kind, best path first.
    pub const ALL: [Self; 4] = [
        Self::DirectQuic,
        Self::RelayQuic,
        Self::TunnelWsHttp,
        Self::RelayWsHttp,
    ];

    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectQuic => "direct_quic",
            Self::RelayQuic => "relay_quic",
            Self::TunnelWsHttp => "tunnel_ws_http",
            Self::RelayWsHttp => "relay_ws_http",
        }
    }
}

/// The transport state machine of spec §5.2.
///
/// [`TransportState::OfflineOutbox`] is not an error state: messages are still
/// accepted, written to the outbox and marked pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportState {
    /// No path has been proven yet.
    Probing,
    /// Direct QUIC is healthy.
    DirectQuic,
    /// QUIC is only reachable through the relay.
    RelayQuic,
    /// The tunnel path is in use.
    TunnelWsHttp,
    /// The relay WebSocket path is in use.
    RelayWsHttp,
    /// Every path is down; frames queue in the outbox.
    OfflineOutbox,
}

impl TransportState {
    /// The transport the state is using, or `None` before a path is proven.
    #[must_use]
    pub const fn kind(self) -> Option<TransportKind> {
        match self {
            Self::Probing | Self::OfflineOutbox => None,
            Self::DirectQuic => Some(TransportKind::DirectQuic),
            Self::RelayQuic => Some(TransportKind::RelayQuic),
            Self::TunnelWsHttp => Some(TransportKind::TunnelWsHttp),
            Self::RelayWsHttp => Some(TransportKind::RelayWsHttp),
        }
    }

    /// The state that corresponds to a live transport.
    #[must_use]
    pub const fn from_kind(kind: TransportKind) -> Self {
        match kind {
            TransportKind::DirectQuic => Self::DirectQuic,
            TransportKind::RelayQuic => Self::RelayQuic,
            TransportKind::TunnelWsHttp => Self::TunnelWsHttp,
            TransportKind::RelayWsHttp => Self::RelayWsHttp,
        }
    }
}

/// A byte-level frame channel to one peer.
///
/// Implementations must be safe to call from several tasks: `send` and `recv`
/// take `&self`, and ordering is the transport's business, not the caller's.
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    /// Send one already-sealed frame.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Killed`] when the kill switch is on, and
    /// [`ErrorCode::NotPaired`] when the path to this peer is down and the frame
    /// must be queued in the outbox instead.
    async fn send(&self, frame: &[u8]) -> Result<(), ErrorCode>;

    /// Receive the next frame, waiting as long as the path is alive.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the path has gone away.
    async fn recv(&self) -> Result<Vec<u8>, ErrorCode>;

    /// Which path this transport is.
    fn kind(&self) -> TransportKind;

    /// Send a datagram, refusing anything above [`DATAGRAM_MAX_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] when the payload exceeds the
    /// datagram limit, and [`ErrorCode::Killed`] when the kill switch is on.
    async fn send_datagram(&self, payload: &[u8]) -> Result<(), ErrorCode> {
        if payload.len() > DATAGRAM_MAX_BYTES {
            return Err(ErrorCode::VersionUnsupported);
        }
        self.send(payload).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn four_transport_kinds() {
        assert_eq!(TransportKind::ALL.len(), 4);
    }

    #[test]
    fn every_state_except_probing_and_offline_has_a_kind() {
        assert!(TransportState::Probing.kind().is_none());
        assert!(TransportState::OfflineOutbox.kind().is_none());
        for kind in TransportKind::ALL {
            assert_eq!(TransportState::from_kind(kind).kind(), Some(kind));
        }
    }

    #[test]
    fn constants_match_the_spec() {
        assert_eq!(RESUME_WINDOW, 256);
        assert_eq!(HEARTBEAT_TIMEOUT_MS, 6_000);
        assert_eq!(DATAGRAM_MAX_BYTES, 512);
        assert_eq!(RETRY_INITIAL_MS, 250);
        assert_eq!(RETRY_CAP_MS, 30_000);
        assert_eq!(BREAKER_FAILS, 5);
        assert_eq!(BREAKER_OPEN_MS, 60_000);
        assert!((HEALTH_HYSTERESIS - 1.25).abs() < f64::EPSILON);
    }

    #[test]
    fn wire_names_are_snake_case() {
        for kind in TransportKind::ALL {
            assert!(kind
                .as_str()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_'));
        }
    }
}
