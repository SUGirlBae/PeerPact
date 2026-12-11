//! Transport abstraction and concrete peer/relay paths.
//!
//! The concrete transports live in [`wire`]: they are the only code in this
//! crate that opens a socket. Everything else in the crate is pure,
//! deterministic logic:
//!
//! * [`Transport`] — the trait every concrete transport implements, so the
//!   layers above never learn which path a frame took.
//! * [`backoff`] — the retry ladder (250 ms, ×2, ±30% jitter, 30 s cap) and the
//!   circuit breaker (5 consecutive failures, 60 s open).
//! * [`resume`] — the 256-frame resume window that decides whether a reconnect
//!   can replay or must rehandshake.
//! * [`heartbeat`] — the 6 s silence threshold and the 512-byte datagram guard.
//! * [`wire`] — the relay HTTP/WebSocket path, direct TCP, and the UDP probe.
//!
//! QUIC is deliberately absent. `quinn` requires `unsafe` in its TLS backend and
//! the workspace forbids `unsafe_code`, so a QUIC path could not be added without
//! weakening a hard invariant. Direct length-prefixed TCP plus relay HTTP/WebSocket
//! covers the transport ladder (`TunnelWsHttp` and `RelayWsHttp`).

#![deny(missing_docs)]

pub mod backoff;
pub mod heartbeat;
pub mod resume;
pub mod wire;

pub use backoff::{BackoffPolicy, BreakerState, CircuitBreaker, Jitter, NoJitter, OsJitter};
pub use heartbeat::{Datagram, DatagramTracker, HeartbeatEvent, HeartbeatMonitor};
pub use resume::{is_resumable, resume_error, ResumeWindow, RESUME_WINDOW};
pub use wire::{DirectTcpTransport, InboundFrame, RelayHttpWsTransport, UdpProbe, WireError};

use peerpact_proto::ErrorCode;

/// Interval between health samples, in milliseconds.
pub const HEALTH_TICK_MS: u64 = 5_000;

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
    /// Direct length-prefixed TCP or TLS WebSocket / HTTP-2 through a tunnel.
    TunnelWsHttp,
    /// HTTP + WebSocket through the relay: the fallback path.
    RelayWsHttp,
}

impl TransportKind {
    /// Every kind, best path first.
    pub const ALL: [Self; 2] = [Self::TunnelWsHttp, Self::RelayWsHttp];

    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TunnelWsHttp => "tunnel_ws_http",
            Self::RelayWsHttp => "relay_ws_http",
        }
    }
}

/// The transport state machine.
///
/// [`TransportState::OfflineOutbox`] is not an error state: messages are still
/// accepted, written to the outbox and marked pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportState {
    /// The direct / tunnel path is in use.
    TunnelWsHttp,
    /// The relay HTTP + WebSocket path is in use.
    RelayWsHttp,
    /// Every path is down; frames queue in the outbox.
    OfflineOutbox,
}

impl TransportState {
    /// The transport the state is using, or `None` when offline.
    #[must_use]
    pub const fn kind(self) -> Option<TransportKind> {
        match self {
            Self::OfflineOutbox => None,
            Self::TunnelWsHttp => Some(TransportKind::TunnelWsHttp),
            Self::RelayWsHttp => Some(TransportKind::RelayWsHttp),
        }
    }

    /// The state that corresponds to a live transport.
    #[must_use]
    pub const fn from_kind(kind: TransportKind) -> Self {
        match kind {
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
    fn two_transport_kinds() {
        assert_eq!(TransportKind::ALL.len(), 2);
    }

    #[test]
    fn every_state_except_offline_has_a_kind() {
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
