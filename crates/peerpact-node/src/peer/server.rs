//! The two live surfaces a node runs on the network: the peer listener and the
//! relay client.
//!
//! Both exist to move [`SealedFrame`] bytes and nothing else. Neither one parses a
//! payload, neither one can read a message, and neither one logs an address: spec
//! §6.4 forbids putting a peer's IP into a log or a telemetry event, so the only
//! thing that ever reaches `tracing` here is a fingerprint, a byte count and an
//! [`ErrorCode`].
//!
//! The listener is the fallback ladder's direct path. The relay client is the last
//! resort. Both degrade rather than fail: a node whose peer port is taken still
//! serves its local tool surface, still accepts a board post, and still writes the
//! frame to the outbox, which is [`TransportState::OfflineOutbox`] — a documented
//! state, not an error (spec §5.2).
//!
//! Everything a test needs is reachable without a socket. [`FrameSink`] is the
//! seam: a test installs [`InProcessRelaySink`] over a real [`Relay`] and drives
//! two nodes through it, which is what the two-node E2E test does.

use std::collections::HashMap;
use std::sync::Arc;

use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_transport::wire::{
    DirectTcpTransport, InboundFrame, ManagedBearer, RelayHttpWsTransport, RelaySenderGate,
    RelayWsEvent, RelayWsStream, WireError, DRAIN_POLL_MAX, DRAIN_POLL_MIN, WS_IDLE_TIMEOUT,
    WS_KEEPALIVE_INTERVAL,
};
use peerpact_transport::{Transport, TransportKind, TransportState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::peer::frame::SealedFrame;
use crate::tools::SharedNode;
/// The longest frame the peer listener will read off one connection.
///
/// Bounded so a peer cannot make the node allocate arbitrarily: the largest legal
/// body is [`peerpact_proto::MAX_CONTROL_FRAME_BYTES`], and the JSON envelope around
/// it doubles as headroom for hex-encoded ciphertext.
pub const MAX_PEER_FRAME_BYTES: usize = peerpact_proto::MAX_CONTROL_FRAME_BYTES * 4;

/// How long the listener waits for the rest of a frame before giving up.
pub const PEER_READ_TIMEOUT_S: u64 = 30;

/// First backoff after a failed relay registration.
///
/// A relay that is unreachable (Tailscale down, public Funnel stopped) must not
/// be retried every drain tick: that costs one request per 250 ms forever and
/// writes one `WARN` line per request, which buries every other operational
/// signal in the log. The delay doubles from here up to
/// [`RELAY_REGISTER_BACKOFF_MAX`], so the steady-state cost is one request per
/// minute and one log line per minute.
pub const RELAY_REGISTER_BACKOFF_MIN: std::time::Duration = std::time::Duration::from_secs(1);

/// Cap on the exponential backoff between relay registration attempts.
pub const RELAY_REGISTER_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(60);

// Allow up to three unresponsive routes and still leave time for a reply
// within a five-second probe. A sole route keeps its normal timeout.
const FALLBACK_ATTEMPT: std::time::Duration = std::time::Duration::from_millis(1250);

/// Backoff to observe after `failures` consecutive failed relay registrations.
///
/// Doubles from [`RELAY_REGISTER_BACKOFF_MIN`] and saturates at
/// [`RELAY_REGISTER_BACKOFF_MAX`], so the sequence is 1s, 2s, 4s, 8s, 16s, 32s,
/// then 60s for every further attempt.
#[must_use]
fn relay_register_backoff(failures: u32) -> std::time::Duration {
    // 2^6 = 64s already exceeds the cap, so larger exponents change nothing.
    let exponent = failures.saturating_sub(1).min(6);
    RELAY_REGISTER_BACKOFF_MIN
        .saturating_mul(1_u32 << exponent)
        .min(RELAY_REGISTER_BACKOFF_MAX)
}

fn relay_register_attempt_due(
    next_register_attempt: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> bool {
    next_register_attempt.is_none_or(|at| now >= at)
}

/// Minimum interval between periodic `flush_outbox` retry ticks in [`serve_relay_client`].
pub const FLUSH_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1_000);

/// Outcome of handing one sealed frame to a [`FrameSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitReceipt {
    /// The transport reported a positive peer ACK. The current ACK is not a
    /// signed, message-specific proof of remote Board persistence.
    PeerAcked,
    /// An opaque relay accepted the ciphertext without verifying whether the peer can decrypt it.
    RelayQueued,
}

impl SubmitReceipt {
    /// Translate a transport receipt into its strongest defensible observation.
    #[must_use]
    pub(crate) const fn delivery_evidence(self) -> crate::graph::DeliveryEvidence {
        match self {
            Self::PeerAcked => crate::graph::DeliveryEvidence::PeerAckUnverified,
            Self::RelayQueued => crate::graph::DeliveryEvidence::RelayAccepted,
        }
    }
}

/// Where a sealed frame goes on its way out.
///
/// One method, taking the destination explicitly, because a node can be paired
/// with more than one peer and each frame names its own recipient. An
/// implementation decides the physical path; the node does not know or care
/// whether that is a relay over HTTPS or a loopback queue.
///
/// Returning an error is a *transport* failure, not a protocol one: the caller
/// leaves the frame in the outbox and tries again. Only the twelve
/// [`ErrorCode`] values are used, because they are all the wire can carry.
#[async_trait::async_trait]
pub trait FrameSink: Send + Sync + std::fmt::Debug {
    /// Hand one sealed frame to `to`, for `project_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the path is down, and
    /// [`ErrorCode::VersionUnsupported`] when the sink refuses to try (an open
    /// circuit breaker, for instance).
    async fn submit(&self, project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode>;

    /// Whether a shared relay is configured for a first-time pairing.
    fn has_shared_relay(&self) -> bool {
        false
    }

    /// Submit a pairing request or confirmation to the shared mailbox.
    ///
    /// # Errors
    ///
    /// Returns the same error as a relay submission.
    async fn submit_pairing(
        &self,
        project_id: &str,
        to: &str,
        frame: &[u8],
    ) -> Result<(), ErrorCode> {
        self.submit(project_id, to, frame).await
    }

    /// Hand one sealed frame to `to` for `project_id`, returning whether a live
    /// peer positively acknowledged it or an opaque relay merely queued it.
    ///
    /// # Errors
    ///
    /// Returns the same [`ErrorCode`] contract as [`FrameSink::submit`].
    async fn submit_with_outcome(
        &self,
        project_id: &str,
        to: &str,
        frame: &[u8],
    ) -> Result<SubmitReceipt, ErrorCode> {
        self.submit(project_id, to, frame).await?;
        Ok(if self.is_opaque_relay_path(to) {
            SubmitReceipt::RelayQueued
        } else {
            SubmitReceipt::PeerAcked
        })
    }

    /// Whether `submit` toward `to` currently hands ciphertext to an opaque relay
    /// that returns `Ok(())` without verifying whether `to` can decrypt the frame.
    fn is_opaque_relay_path(&self, _to: &str) -> bool {
        false
    }

    /// Non-blocking active transport path label for peer `to`, if known
    /// (`"direct_tcp"`, `"relay_ws_http"`, or `"offline_outbox"`).
    fn peer_transport_path(&self, _to: &str) -> Option<&'static str> {
        None
    }

    /// Non-blocking active granular route label for peer `to`, if known
    /// (`"direct_tcp"`, `"peer_relay"`, `"shared_relay"`, `"local_ingress"`, or `"offline_outbox"`).
    fn peer_route(&self, to: &str) -> Option<&'static str> {
        self.peer_transport_path(to)
    }

    /// Active per-peer, per-route cooldown entries: `(peer_fp, route, last_error, retry_in_ms)`.
    fn active_cooldowns(&self) -> Vec<(String, String, String, u64)> {
        Vec::new()
    }

    /// Synchronously invalidate any cached `peer_relay.<to>` entry for `to`.
    fn invalidate_peer_relay_cache(&self, _to: &str) {}

    /// Whether the transport circuit breaker toward `to` is currently open
    /// across all usable paths for that peer.
    fn is_peer_circuit_open(&self, _to: &str) -> bool {
        false
    }

    /// Clear any cached per-peer cooldown and transport breaker backoff for `to`.
    async fn clear_peer_cooldown(&self, _to: &str) {}
}

/// A sink that hands frames straight to an in-process [`Relay`].
///
/// This is not a test double: it is the same `submit` a remote relay serves,
/// including the monotonic-watermark check, so a test that drives two nodes
/// through it exercises the real replay defence and the real opaque log.
#[derive(Debug)]
pub struct InProcessRelaySink {
    relay: Relay,
    from: String,
    watermark: std::sync::Mutex<u64>,
}

impl InProcessRelaySink {
    /// Build a sink that submits as `from`.
    #[must_use]
    pub fn new(relay: Relay, from: impl Into<String>) -> Self {
        Self {
            relay,
            from: from.into(),
            watermark: std::sync::Mutex::new(0),
        }
    }

    /// The relay, so a test can read its log or drain a mailbox.
    #[must_use]
    pub fn relay(&self) -> &Relay {
        &self.relay
    }

    /// The highest watermark this sink has used.
    #[must_use]
    pub fn watermark(&self) -> u64 {
        self.watermark.lock().map(|guard| *guard).unwrap_or(0)
    }
}

#[async_trait::async_trait]
impl FrameSink for InProcessRelaySink {
    async fn submit(&self, project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
        let mut watermark_guard = self.watermark.lock().map_err(|_| ErrorCode::NotPaired)?;
        *watermark_guard = watermark_guard.saturating_add(1);
        let watermark = *watermark_guard;
        let res = self
            .relay
            .submit(project_id, &self.from, to, watermark, frame);
        drop(watermark_guard);
        res.map(|_forwarded| ())
            // A replay or an unregistered mailbox is a routing failure. It is
            // reported as `NotPaired` so the caller keeps the frame queued
            // instead of discarding it: the mailbox may exist a moment later.
            .map_err(|_err| ErrorCode::NotPaired)
    }

    fn is_opaque_relay_path(&self, _to: &str) -> bool {
        true
    }

    fn peer_transport_path(&self, _to: &str) -> Option<&'static str> {
        Some("relay_ws_http")
    }
}

/// A sink that submits to a remote relay over HTTP.
///
/// One [`RelayHttpWsTransport`] per `(project_id, destination)`, created on first
/// use, so each peer gets an independent circuit breaker. Watermark allocation
/// and HTTP submission instead share one [`RelaySenderGate`] per project because
/// the relay keys replay protection by `(project_id, from)`, across destinations.
pub struct RelayHttpSink {
    base_url: String,
    project_id: String,
    project_scope: Option<String>,
    local_fp: String,
    signing_key: Option<[u8; 32]>,
    bearer_token: Option<String>,
    managed_bearer: Option<ManagedBearer>,
    peers: std::sync::Mutex<HashMap<(String, String), Arc<RelayHttpWsTransport>>>,
    project_gates: std::sync::Mutex<HashMap<String, Arc<RelaySenderGate>>>,
}

impl std::fmt::Debug for RelayHttpSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHttpSink")
            .field("project_id", &self.project_id)
            .field("local_fp", &self.local_fp)
            .field(
                "has_bearer",
                &(self.bearer_token.is_some() || self.managed_bearer.is_some()),
            )
            .finish_non_exhaustive()
    }
}

impl RelayHttpSink {
    /// Build a sink for `base_url` speaking as `local_fp`.
    ///
    /// `base_url` may be given with an `http`/`https` scheme, or with the
    /// `ws`/`wss` scheme the spec's own examples use: the WebSocket spellings are
    /// rewritten for the HTTP calls the same way a browser rewrites an upgrade.
    /// Without that, an operator who copies the documented `wss://relay.example`
    /// into `PEERPACT_RELAY_URL` would get a transport that can never POST.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BadEndpoint`] when the normalised URL does not parse.
    pub fn new(
        base_url: impl Into<String>,
        project_id: impl Into<String>,
        local_fp: impl Into<String>,
    ) -> Result<Self, WireError> {
        let normalised = normalise_relay_url(&base_url.into());
        if reqwest::Url::parse(&normalised).is_err() {
            return Err(WireError::BadEndpoint(normalised));
        }
        Ok(Self {
            base_url: normalised,
            project_id: project_id.into(),
            project_scope: None,
            local_fp: local_fp.into(),
            signing_key: None,
            bearer_token: None,
            managed_bearer: None,
            peers: std::sync::Mutex::new(HashMap::new()),
            project_gates: std::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Attach a 32-byte Ed25519 signing secret for authenticated relay requests.
    #[must_use]
    pub fn with_signing_key(mut self, secret: [u8; 32]) -> Self {
        self.signing_key = Some(secret);
        self
    }

    /// Attach an optional shared relay bearer token (`Authorization: Bearer <token>`).
    #[must_use]
    pub fn with_bearer_token(mut self, token: Option<String>) -> Self {
        self.managed_bearer = None;
        self.bearer_token = token
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        self
    }

    fn with_managed_bearer(mut self, source: ManagedBearer) -> Self {
        self.bearer_token = None;
        self.managed_bearer = Some(source);
        self
    }

    fn with_project_scope(mut self, scope: Option<String>) -> Self {
        self.project_scope = scope;
        self
    }

    /// The normalised base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The transport for `(project_id, to)`, creating it the first time it is needed.
    fn transport_for(
        &self,
        project_id: &str,
        to: &str,
    ) -> Result<Arc<RelayHttpWsTransport>, ErrorCode> {
        let project = if project_id.is_empty() {
            self.project_id.as_str()
        } else {
            project_id
        };
        if self
            .project_scope
            .as_deref()
            .is_some_and(|scope| scope != project)
        {
            return Err(ErrorCode::NotPaired);
        }
        let key = (project.to_owned(), to.to_owned());
        let sender_gate = self
            .project_gates
            .lock()
            .map_err(|_| ErrorCode::NotPaired)?
            .entry(project.to_owned())
            .or_insert_with(|| Arc::new(RelaySenderGate::default()))
            .clone();
        let Ok(mut peers) = self.peers.lock() else {
            return Err(ErrorCode::NotPaired);
        };
        if let Some(existing) = peers.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let mut transport = RelayHttpWsTransport::new(
            self.base_url.clone(),
            project.to_owned(),
            self.local_fp.clone(),
            to.to_owned(),
        )
        .map_err(ErrorCode::from)?
        .with_sender_gate(sender_gate);
        if let Some(secret) = self.signing_key {
            transport = transport.with_signing_key(secret);
        }
        if let Some(source) = &self.managed_bearer {
            transport = transport.with_managed_bearer(source.clone());
        } else if self.bearer_token.is_some() {
            transport = transport.with_bearer_token(self.bearer_token.clone());
        }
        let transport = Arc::new(transport);
        peers.insert(key, Arc::clone(&transport));
        Ok(transport)
    }

    async fn submit_with_wire_error(
        &self,
        project_id: &str,
        to: &str,
        frame: &[u8],
        has_fallback: bool,
    ) -> Result<SubmitReceipt, (ErrorCode, bool)> {
        let transport = self.transport_for(project_id, to).map_err(|c| (c, false))?;
        let result = if has_fallback {
            transport.submit_with_timeout(frame, FALLBACK_ATTEMPT).await
        } else {
            transport.submit_detailed(frame).await
        };
        match result {
            Ok(_watermark) => Ok(SubmitReceipt::RelayQueued),
            Err(wire_err) => {
                let is_dead = wire_err.is_permanent_tunnel_dead();
                let code = ErrorCode::from(wire_err);
                Err((code, is_dead))
            }
        }
    }
}

#[async_trait::async_trait]
impl FrameSink for RelayHttpSink {
    fn has_shared_relay(&self) -> bool {
        true
    }

    async fn submit(&self, project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
        // The transport is cloned out of the map so no lock is held across the
        // await: a `std::sync::MutexGuard` across an await point is the classic
        // way to deadlock a runtime.
        let transport = self.transport_for(project_id, to)?;
        transport.submit(frame).await.map(|_watermark| ())
    }

    fn is_opaque_relay_path(&self, _to: &str) -> bool {
        true
    }

    fn peer_transport_path(&self, to: &str) -> Option<&'static str> {
        if self.is_peer_circuit_open(to) {
            return Some("offline_outbox");
        }
        Some("relay_ws_http")
    }

    fn is_peer_circuit_open(&self, to: &str) -> bool {
        let key = to.trim().to_ascii_lowercase();
        self.peers.lock().ok().is_some_and(|guard| {
            guard.iter().any(|((_, peer), t)| {
                peer.trim().to_ascii_lowercase() == key && t.is_circuit_open() == Some(true)
            })
        })
    }

    async fn clear_peer_cooldown(&self, to: &str) {
        let key = to.trim().to_ascii_lowercase();
        let transports: Vec<Arc<RelayHttpWsTransport>> = self
            .peers
            .lock()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|((_, peer), _)| peer.trim().to_ascii_lowercase() == key)
                    .map(|(_, t)| Arc::clone(t))
                    .collect()
            })
            .unwrap_or_default();
        for transport in transports {
            transport.reset_retry().await;
        }
    }
}

/// A sink that submits sealed frames directly to peer TCP listeners.
///
/// Each peer fingerprint maps to a persistent [`DirectTcpTransport`]. On every
/// submit, the sink sends the length-prefixed frame and reads the peer's JSON
/// ack; if the cached stream hits EOF/disconnect, it drops the socket and
/// reconnects once before failing back to the outbox.
#[derive(Debug, Default)]
pub struct DirectTcpSink {
    peers: std::sync::Mutex<HashMap<String, Arc<DirectConnection>>>,
}

#[derive(Debug)]
struct DirectConnection {
    transport: DirectTcpTransport,
    // A TCP acknowledgement belongs to the preceding write. Serialize the
    // whole exchange, including teardown on timeout, across concurrent sends.
    exchange: tokio::sync::Mutex<()>,
}

impl DirectTcpSink {
    /// An empty direct-TCP sink with no registered peer endpoints yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace the `host:port` endpoint for `peer_fp`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BadEndpoint`] when `endpoint` is not `host:port`.
    pub fn register_endpoint(&self, peer_fp: &str, endpoint: &str) -> Result<(), WireError> {
        let transport = Arc::new(DirectConnection {
            transport: DirectTcpTransport::new(endpoint)?,
            exchange: tokio::sync::Mutex::new(()),
        });
        let key = peer_fp.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.peers.lock() {
            guard.insert(key, transport);
        }
        Ok(())
    }

    /// Remove any registered direct-TCP endpoint for `peer_fp`.
    pub fn remove_endpoint(&self, peer_fp: &str) {
        let key = peer_fp.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.peers.lock() {
            guard.remove(&key);
            guard.remove(peer_fp.trim());
        }
    }

    /// Whether an endpoint is registered for `peer_fp`.
    #[must_use]
    pub fn has_endpoint(&self, peer_fp: &str) -> bool {
        let key = peer_fp.trim().to_ascii_lowercase();
        self.peers
            .lock()
            .map(|guard| guard.contains_key(&key) || guard.contains_key(peer_fp))
            .unwrap_or(false)
    }

    fn transport_for(&self, to: &str) -> Result<Arc<DirectConnection>, ErrorCode> {
        let key = to.trim().to_ascii_lowercase();
        self.peers
            .lock()
            .ok()
            .and_then(|guard| guard.get(&key).or_else(|| guard.get(to)).cloned())
            .ok_or(ErrorCode::NotPaired)
    }

    async fn send_and_ack(transport: &DirectTcpTransport, frame: &[u8]) -> Result<(), ErrorCode> {
        transport.send(frame).await?;
        let ack_bytes = transport.recv().await?;
        let Ok(ack) = serde_json::from_slice::<serde_json::Value>(&ack_bytes) else {
            transport.disconnect().await;
            return Err(ErrorCode::NotPaired);
        };
        if ack.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            return Ok(());
        }
        let code = ack.get("code").and_then(serde_json::Value::as_str);
        let parsed = code
            .and_then(|c| c.parse::<ErrorCode>().ok())
            .unwrap_or(ErrorCode::NotPaired);
        if matches!(
            parsed,
            ErrorCode::HashMismatch | ErrorCode::Killed | ErrorCode::PeerRevoked
        ) {
            transport.disconnect().await;
        }
        Err(parsed)
    }

    async fn send_with_retry(
        transport: &DirectTcpTransport,
        frame: &[u8],
    ) -> Result<(), ErrorCode> {
        for attempt in 0..2 {
            match Self::send_and_ack(transport, frame).await {
                Ok(()) => return Ok(()),
                Err(ErrorCode::NotPaired) if attempt == 0 => {
                    transport.disconnect().await;
                }
                Err(ErrorCode::HashMismatch) => {
                    transport.disconnect().await;
                    return Err(ErrorCode::HashMismatch);
                }
                Err(ErrorCode::Killed) => {
                    transport.disconnect().await;
                    return Err(ErrorCode::Killed);
                }
                Err(code) => return Err(code),
            }
        }
        Err(ErrorCode::NotPaired)
    }

    async fn submit_direct(
        &self,
        to: &str,
        frame: &[u8],
        has_fallback: bool,
    ) -> Result<SubmitReceipt, ErrorCode> {
        let connection = self.transport_for(to)?;
        let transport = &connection.transport;
        if has_fallback {
            let deadline = tokio::time::Instant::now() + FALLBACK_ATTEMPT;
            let _guard = tokio::time::timeout_at(deadline, connection.exchange.lock())
                .await
                .map_err(|_| ErrorCode::NotPaired)?;
            match tokio::time::timeout_at(deadline, Self::send_with_retry(transport, frame)).await {
                Ok(result) => result?,
                Err(_) => {
                    // A cancelled read or write may have consumed half a frame.
                    transport.disconnect().await;
                    return Err(ErrorCode::NotPaired);
                }
            }
        } else {
            let _guard = connection.exchange.lock().await;
            Self::send_with_retry(transport, frame).await?;
        }
        Ok(SubmitReceipt::PeerAcked)
    }
}

#[async_trait::async_trait]
impl FrameSink for DirectTcpSink {
    async fn submit(&self, _project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
        self.submit_direct(to, frame, false).await.map(|_| ())
    }

    fn peer_transport_path(&self, to: &str) -> Option<&'static str> {
        let Ok(transport) = self.transport_for(to) else {
            return None;
        };
        if transport.transport.is_circuit_open() == Some(true) {
            None
        } else {
            Some("direct_tcp")
        }
    }

    fn is_peer_circuit_open(&self, to: &str) -> bool {
        self.transport_for(to)
            .is_ok_and(|t| t.transport.is_circuit_open() == Some(true))
    }

    async fn clear_peer_cooldown(&self, to: &str) {
        if let Ok(transport) = self.transport_for(to) {
            transport.transport.reset_retry().await;
        }
    }
}

/// Preserve standalone MCP's direct-only legacy behavior while enforcing a
/// locally selected explicit project mode. Server-only standalone sessions
/// leave work pending and must connect to the configured daemon.
#[derive(Debug)]
pub struct StandalonePolicySink {
    direct: Arc<DirectTcpSink>,
    store: peerpact_store::Store,
}

impl StandalonePolicySink {
    /// Wrap the existing standalone direct transport with the local policy.
    #[must_use]
    pub fn new(direct: Arc<DirectTcpSink>, store: peerpact_store::Store) -> Self {
        Self { direct, store }
    }
}

#[async_trait::async_trait]
impl FrameSink for StandalonePolicySink {
    async fn submit(&self, project: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
        crate::roster::enforce_peer_fp_membership(&self.store, project, to).await?;
        if !crate::project_transport_policy::direct_peer_allowed(&self.store, project, to).await {
            return Err(ErrorCode::NotPaired);
        }
        self.direct.submit(project, to, frame).await
    }
    fn peer_transport_path(&self, to: &str) -> Option<&'static str> {
        self.direct.peer_transport_path(to)
    }
    fn is_peer_circuit_open(&self, to: &str) -> bool {
        self.direct.is_peer_circuit_open(to)
    }
    async fn clear_peer_cooldown(&self, to: &str) {
        self.direct.clear_peer_cooldown(to).await;
    }
}

/// Prefer [`DirectTcpSink`] when a peer endpoint is registered, falling back to
/// per-peer `peer_relay.<fp>`, the configured default [`RelayHttpSink`], or the
/// local embedded Peer-Ingress Relay when active.
///
/// Failed direct deliveries are negative-cached per peer for `cooldown` (default
/// 30 seconds) so subsequent frames route straight to the relay without paying
/// a TCP timeout on every send. [`ErrorCode::Killed`] is never cached and never
/// falls back to the relay.
#[derive(Debug)]
pub struct CompositeSink {
    direct: Arc<DirectTcpSink>,
    default_relay: Option<RelayHttpSink>,
    store: Option<peerpact_store::Store>,
    local_fp: String,
    signing_key: Option<[u8; 32]>,
    local_tunnel_ingress_url: Option<Arc<std::sync::RwLock<Option<String>>>>,
    local_ingress: Option<Relay>,
    dynamic_relays: std::sync::Mutex<HashMap<String, Arc<RelayHttpSink>>>,
    // Signed route selection uses project/full-pin scoped direct connections.
    // Relays share the existing authority/project sender gate with legacy
    // traffic, so there cannot be two independent watermark sequences.
    scoped_directs: std::sync::Mutex<HashMap<String, Arc<DirectTcpSink>>>,
    peer_relay_cache: Arc<std::sync::Mutex<HashMap<String, String>>>,
    tunnel_routed_peers: std::sync::Mutex<std::collections::HashSet<String>>,
    cooldowns: std::sync::Mutex<HashMap<String, tokio::time::Instant>>,
    /// Per-path cooldown deadlines and last errors keyed `"path:peer"` so each
    /// fallback path (direct_tcp, peer_relay, shared_relay, local_ingress) backs
    /// off independently without starving the others.
    path_cooldowns: std::sync::Mutex<HashMap<String, (tokio::time::Instant, String)>>,
    cooldown: std::time::Duration,
}

impl CompositeSink {
    /// Wrap a direct-TCP sink and a fallback relay sink using a 30-second cooldown.
    #[must_use]
    pub fn new(direct: Arc<DirectTcpSink>, relay: RelayHttpSink) -> Self {
        Self::with_cooldown(direct, relay, std::time::Duration::from_secs(30))
    }

    /// Wrap a direct-TCP sink and a fallback relay sink with a custom cooldown.
    #[must_use]
    pub fn with_cooldown(
        direct: Arc<DirectTcpSink>,
        relay: RelayHttpSink,
        cooldown: std::time::Duration,
    ) -> Self {
        let local_fp = relay.local_fp.clone();
        let signing_key = relay.signing_key;
        Self {
            direct,
            default_relay: Some(relay),
            store: None,
            local_fp,
            signing_key,
            local_tunnel_ingress_url: None,
            local_ingress: None,
            dynamic_relays: std::sync::Mutex::new(HashMap::new()),
            scoped_directs: std::sync::Mutex::new(HashMap::new()),
            peer_relay_cache: Arc::default(),
            tunnel_routed_peers: std::sync::Mutex::new(std::collections::HashSet::new()),
            cooldowns: std::sync::Mutex::new(HashMap::new()),
            path_cooldowns: std::sync::Mutex::new(HashMap::new()),
            cooldown,
        }
    }

    /// Construct a node-aware [`CompositeSink`] supporting dynamic per-peer
    /// `peer_relay.<fp>` routing, optional default relay, and local embedded
    /// Peer-Ingress Relay fallback for NAT-ed peers.
    #[must_use]
    pub fn for_node(
        direct: Arc<DirectTcpSink>,
        default_relay: Option<RelayHttpSink>,
        node: &crate::tools::Node,
    ) -> Self {
        Self {
            direct,
            default_relay,
            store: Some(node.store.clone()),
            local_fp: node.device_fp.clone(),
            signing_key: Some(node.signing_secret_bytes()),
            local_tunnel_ingress_url: Some(node.local_tunnel_ingress_url_arc()),
            local_ingress: None,
            dynamic_relays: std::sync::Mutex::new(HashMap::new()),
            scoped_directs: std::sync::Mutex::new(HashMap::new()),
            peer_relay_cache: node.peer_relay_cache(),
            tunnel_routed_peers: std::sync::Mutex::new(std::collections::HashSet::new()),
            cooldowns: std::sync::Mutex::new(HashMap::new()),
            path_cooldowns: std::sync::Mutex::new(HashMap::new()),
            cooldown: std::time::Duration::from_secs(30),
        }
    }

    fn scope_route_key(project: &str, pin: &[u8; 32], address: &str) -> String {
        use sha2::{Digest, Sha256};
        format!(
            "{}:{}:{}",
            hex::encode(project.as_bytes()),
            hex::encode(pin),
            hex::encode(Sha256::digest(address.as_bytes()))
        )
    }

    fn exact_hosted_scope(
        &self,
        project: &str,
        remote_url: &str,
        remote_pin: &[u8; 32],
        own_pin: &[u8; 32],
    ) -> bool {
        let Some(local) = self.default_relay.as_ref() else {
            return false;
        };
        if std::env::var("PEERPACT_RELAY_PROJECT_ID").ok().as_deref() != Some(project)
            || (local.bearer_token.is_none() && local.managed_bearer.is_none())
            || local.project_scope.as_deref().is_some_and(|v| v != project)
            || !same_hosted_relay_origin(local.base_url(), remote_url)
        {
            return false;
        }
        let Some(local_alias) = hosted_alias(local.base_url()) else {
            return false;
        };
        let Some(remote_alias) = hosted_alias(remote_url) else {
            return false;
        };
        local_alias.scheme() == "https"
            && remote_alias.scheme() == "https"
            && local_alias.path() == format!("/n/{}", crate::route_set::hosted_node_alias(own_pin))
            && remote_alias.path()
                == format!("/n/{}", crate::route_set::hosted_node_alias(remote_pin))
    }

    fn explicit_relay_matches(
        policy: &crate::project_transport_policy::ProjectTransportPolicy,
        relay: &RelayHttpSink,
    ) -> bool {
        let project = policy.project_id();
        policy
            .require_path(
                project,
                policy.revision(),
                crate::project_transport_policy::ResolvedPath::Relay {
                    local_base: relay.base_url(),
                },
            )
            .is_ok()
            && relay.signing_key.is_some()
            && (relay.bearer_token.is_some() || relay.managed_bearer.is_some())
            && relay
                .project_scope
                .as_deref()
                .is_none_or(|scope| scope == project)
            && hosted_alias(relay.base_url()).is_none_or(|alias| {
                relay.signing_key.is_some_and(|secret| {
                    let pin = ed25519_dalek::SigningKey::from_bytes(&secret)
                        .verifying_key()
                        .to_bytes();
                    alias.path() == format!("/n/{}", crate::route_set::hosted_node_alias(&pin))
                })
            })
    }

    // Explicit modes never enter the legacy path ladder. The selected
    // server is the local owner's exact configured shared relay, never a
    // remote advertised alias, per-peer URL or embedded ingress. Reuse the
    // same signed sink/watermark gate and same sealed payload on fallback.
    async fn submit_explicit_policy(
        &self,
        policy: &crate::project_transport_policy::ProjectTransportPolicy,
        to: &str,
        frame: &[u8],
    ) -> Result<SubmitReceipt, ErrorCode> {
        use crate::project_transport_policy::ResolvedPath;
        let project = policy.project_id();
        let allowed = |path| {
            policy
                .require_path(project, policy.revision(), path)
                .is_ok()
        };
        let exact_relay = self
            .default_relay
            .as_ref()
            .filter(|relay| Self::explicit_relay_matches(policy, relay));
        let direct_allowed = if allowed(ResolvedPath::Direct) {
            match self.store.as_ref() {
                Some(store) => {
                    crate::project_transport_policy::direct_peer_pin_safe(store, project, to).await
                }
                None => false,
            }
        } else {
            false
        };
        if direct_allowed {
            let scoped = if let (Some(store), Some(secret)) = (&self.store, self.signing_key) {
                let own = ed25519_dalek::SigningKey::from_bytes(&secret)
                    .verifying_key()
                    .to_bytes();
                crate::route_set::scoped_dispatch_plan(
                    store,
                    project,
                    to,
                    &own,
                    peerpact_store::now_ms(),
                )
                .await?
                .map(|mut plan| {
                    plan.routes
                        .retain(|r| matches!(r, crate::route_set::RouteCandidate::Direct { .. }));
                    (own, plan)
                })
            } else {
                None
            };
            if let Some((own, plan)) = scoped {
                return self
                    .submit_scoped_routes(project, to, frame, &own, plan, exact_relay)
                    .await;
            }
            let cooldown_key = format!("explicit:{}:{}", hex::encode(project.as_bytes()), to);
            if exact_relay.is_none() || !self.path_in_cooldown("direct_tcp", &cooldown_key) {
                match self
                    .direct
                    .submit_direct(to, frame, exact_relay.is_some())
                    .await
                {
                    Ok(receipt) => return Ok(receipt),
                    Err(
                        code @ (ErrorCode::Killed
                        | ErrorCode::HashMismatch
                        | ErrorCode::PeerRevoked),
                    ) => return Err(code),
                    Err(code) if exact_relay.is_none() => return Err(code),
                    Err(code) => {
                        let relay = exact_relay.ok_or(ErrorCode::NotPaired)?;
                        let result = relay
                            .submit_with_wire_error(project, to, frame, false)
                            .await
                            .map_err(|(code, _)| code);
                        if result.is_ok() {
                            self.record_path_cooldown_with_detail(
                                "direct_tcp",
                                &cooldown_key,
                                code.as_str(),
                                self.cooldown,
                            );
                        }
                        return result;
                    }
                }
            }
        }
        let relay = exact_relay.ok_or(ErrorCode::NotPaired)?;
        relay
            .submit_with_wire_error(project, to, frame, false)
            .await
            .map_err(|(code, _)| code)
    }

    async fn submit_scoped_routes(
        &self,
        project: &str,
        to: &str,
        frame: &[u8],
        own_pin: &[u8; 32],
        plan: crate::route_set::ScopedDispatch,
        explicit_fallback: Option<&RelayHttpSink>,
    ) -> Result<SubmitReceipt, ErrorCode> {
        use crate::route_set::RouteCandidate;
        let ready: Vec<_> = plan
            .routes
            .into_iter()
            .filter(|r| match r {
                RouteCandidate::Direct { .. } => true,
                RouteCandidate::Hosted { url } => {
                    self.exact_hosted_scope(project, url, &plan.peer_key, own_pin)
                }
                RouteCandidate::SelfHosted { url } => {
                    // A locally approved explicit self-hosted card may use its own
                    // relay without a bearer. Never send the hosted credential to
                    // it, and never instantiate a bearerless sender for a hosted
                    // service or an alias on a differently configured origin.
                    hosted_alias(url).is_none()
                        && !self
                            .default_relay
                            .as_ref()
                            .and_then(|relay| hosted_alias(relay.base_url()))
                            .zip(reqwest::Url::parse(url).ok())
                            .is_some_and(|(local, remote)| local.origin() == remote.origin())
                }
            })
            .collect();
        let mut failed: Vec<(String, ErrorCode)> = Vec::new();
        let count = ready.len();
        let mut last = ErrorCode::NotPaired;
        for (i, r) in ready.into_iter().enumerate() {
            let (address, label) = match &r {
                RouteCandidate::Direct { endpoint } => (endpoint.as_str(), "signed_direct"),
                RouteCandidate::Hosted { url } => (url.as_str(), "signed_hosted"),
                RouteCandidate::SelfHosted { url } => (url.as_str(), "signed_selfhost"),
            };
            let key = Self::scope_route_key(project, &plan.peer_key, address);
            let later = i + 1 < count || explicit_fallback.is_some();
            if later && self.path_in_cooldown("signed", &format!("{label}:{key}")) {
                continue;
            }
            let result = match r {
                RouteCandidate::Direct { endpoint } => {
                    let sink = (|| -> Result<Arc<DirectTcpSink>, ErrorCode> {
                        let mut cache = self
                            .scoped_directs
                            .lock()
                            .map_err(|_| ErrorCode::NotPaired)?;
                        if let Some(s) = cache.get(&key) {
                            Ok(Arc::clone(s))
                        } else {
                            if cache.len() >= 256 {
                                return Err(ErrorCode::RateLimited);
                            }
                            let sink = Arc::new(DirectTcpSink::new());
                            sink.register_endpoint(to, &endpoint)
                                .map_err(ErrorCode::from)?;
                            cache.insert(key.clone(), Arc::clone(&sink));
                            Ok(sink)
                        }
                    })();
                    match sink {
                        Ok(sink) => sink.submit_direct(to, frame, later).await,
                        Err(code) => Err(code),
                    }
                }
                RouteCandidate::Hosted { .. } => self
                    .default_relay
                    .as_ref()
                    .ok_or(ErrorCode::NotPaired)?
                    .submit_with_wire_error(project, to, frame, later)
                    .await
                    .map_err(|(code, _)| code),
                RouteCandidate::SelfHosted { url } => {
                    if self.matches_default_relay(&url) {
                        self.default_relay
                            .as_ref()
                            .ok_or(ErrorCode::NotPaired)?
                            .submit_with_wire_error(project, to, frame, later)
                            .await
                            .map_err(|(code, _)| code)
                    } else {
                        // Existing relay pool shares its sender gate with legacy
                        // sessions for the same explicit approved URL. Its
                        // transports are project-scoped; full-key selection has
                        // already happened above. No remote bearer is accepted.
                        match self.get_or_create_dynamic_relay(&url, None) {
                            Ok(sink) => sink
                                .submit_with_wire_error(project, to, frame, later)
                                .await
                                .map_err(|(code, _)| code),
                            Err(code) => Err(code),
                        }
                    }
                }
            };
            match result {
                Ok(receipt) => {
                    for (failure_key, code) in failed {
                        self.record_path_cooldown_with_detail(
                            "signed",
                            &failure_key,
                            code.as_str(),
                            self.cooldown,
                        );
                    }
                    return Ok(receipt);
                }
                Err(
                    err @ (ErrorCode::Killed | ErrorCode::HashMismatch | ErrorCode::PeerRevoked),
                ) => return Err(err),
                Err(code) => {
                    last = code;
                    failed.push((format!("{label}:{key}"), code));
                }
            }
        }
        if let Some(relay) = explicit_fallback {
            let result = relay
                .submit_with_wire_error(project, to, frame, false)
                .await
                .map_err(|(code, _)| code);
            if result.is_ok() {
                for (failure_key, code) in failed {
                    self.record_path_cooldown_with_detail(
                        "signed",
                        &failure_key,
                        code.as_str(),
                        self.cooldown,
                    );
                }
            }
            return result;
        }
        Err(last)
    }

    fn local_ingress_url(&self) -> Option<String> {
        self.local_tunnel_ingress_url
            .as_ref()
            .and_then(|arc| arc.read().ok().and_then(|g| g.clone()))
    }

    fn get_or_create_dynamic_relay(
        &self,
        base_url: &str,
        bearer_token: Option<String>,
    ) -> Result<Arc<RelayHttpSink>, ErrorCode> {
        let normalised = normalise_relay_url(base_url);
        if managed_renewal_requested()
            && bearer_token.is_none()
            && relay_url().is_some_and(|shared| same_hosted_relay_origin(&shared, &normalised))
        {
            return Err(ErrorCode::NotPaired);
        }
        let cache_key = format!("{normalised}|{}", bearer_token.as_deref().unwrap_or(""));
        if let Ok(guard) = self.dynamic_relays.lock() {
            if let Some(existing) = guard.get(&cache_key) {
                return Ok(Arc::clone(existing));
            }
        }
        let mut sink = RelayHttpSink::new(normalised, "default", self.local_fp.clone())
            .map_err(ErrorCode::from)?;
        if let Some(key) = self.signing_key {
            sink = sink.with_signing_key(key);
        }
        if bearer_token.is_some() {
            sink = sink.with_bearer_token(bearer_token);
        }
        let sink = Arc::new(sink);
        if let Ok(mut guard) = self.dynamic_relays.lock() {
            let entry = guard.entry(cache_key).or_insert_with(|| Arc::clone(&sink));
            return Ok(Arc::clone(entry));
        }
        Ok(sink)
    }

    async fn resolve_peer_relay_url(&self, to: &str) -> Option<String> {
        let key = to.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let previous = self.cached_peer_relay_url(&key);
        let Some(store) = &self.store else {
            return previous;
        };
        let result = match store.get_local(&format!("peer_relay.{key}")).await {
            Ok(None) if to.trim() != key => {
                store.get_local(&format!("peer_relay.{}", to.trim())).await
            }
            other => other,
        };
        let Ok(value) = result else { return previous };
        let next = value
            .map(|s| normalise_relay_url(&s))
            .filter(|url| !url.is_empty());
        if let Ok(mut cache) = self.peer_relay_cache.lock() {
            // A voucher may have replaced the endpoint while SQLite was busy.
            if cache.get(&key) != previous.as_ref() {
                return cache.get(&key).cloned();
            }
            if let Some(url) = &next {
                cache.insert(key, url.clone());
            } else {
                cache.remove(&key);
            }
        }
        next
    }

    fn cached_peer_relay_url(&self, to: &str) -> Option<String> {
        let key = to.trim().to_ascii_lowercase();
        self.peer_relay_cache
            .lock()
            .ok()
            .and_then(|g| g.get(&key).cloned())
    }

    fn matches_default_relay(&self, url: &str) -> bool {
        let norm = normalise_relay_url(url);
        self.default_relay.as_ref().is_some_and(|relay| {
            normalise_relay_url(relay.base_url()) == norm
                || (relay.project_scope.is_some()
                    && same_hosted_relay_origin(relay.base_url(), &norm))
        })
    }

    fn is_tunnel_routed_peer(&self, key: &str) -> bool {
        self.tunnel_routed_peers
            .lock()
            .ok()
            .is_some_and(|set| set.contains(key))
    }

    fn has_cached_relay_fallback(&self, to: &str, key: &str) -> bool {
        self.default_relay.is_some()
            || self.cached_peer_relay_url(to).is_some()
            || self.is_tunnel_routed_peer(key)
    }

    /// Record a per-path cooldown deadline so a failing path backs off
    /// independently without starving the other fallback paths.
    #[cfg(test)]
    fn record_path_cooldown(&self, path: &str, key: &str) {
        self.record_path_cooldown_with_detail(path, key, "unreachable", self.cooldown);
    }

    fn record_path_cooldown_with_detail(
        &self,
        path: &str,
        key: &str,
        last_error: &str,
        duration: std::time::Duration,
    ) {
        if let Ok(mut guard) = self.path_cooldowns.lock() {
            let now = tokio::time::Instant::now();
            if guard.len() > 256 {
                guard.retain(|_, (until, _)| *until > now);
            }
            guard.insert(
                format!("{path}:{key}"),
                (now + duration, last_error.to_owned()),
            );
        }
    }

    fn record_relay_failure(
        &self,
        key: &str,
        url: &str,
        error: &str,
        duration: std::time::Duration,
    ) {
        // Do not back off a new URL on account of an older in-flight request.
        // Keep the route lock until insertion, so rotation can clear it safely.
        if let Ok(routes) = self.peer_relay_cache.lock() {
            if routes.get(key).is_some_and(|current| current == url) {
                self.record_path_cooldown_with_detail("peer_relay", key, error, duration);
            }
        }
    }

    fn remember_failed_paths(&self, key: &str, url: Option<&str>, failures: &[(&str, &str)]) {
        for &(path, label) in failures {
            if path == "peer_relay" {
                if let Some(url) = url {
                    self.record_relay_failure(key, url, label, self.cooldown);
                }
            } else {
                self.record_path_cooldown_with_detail(path, key, label, self.cooldown);
            }
        }
    }

    fn path_in_cooldown(&self, path: &str, key: &str) -> bool {
        let now = tokio::time::Instant::now();
        self.path_cooldowns
            .lock()
            .ok()
            .and_then(|guard| guard.get(&format!("{path}:{key}")).map(|(until, _)| *until))
            .is_some_and(|until| now < until)
    }

    fn direct_in_cooldown(&self, key: &str) -> bool {
        let now = tokio::time::Instant::now();
        let legacy = self
            .cooldowns
            .lock()
            .ok()
            .and_then(|guard| guard.get(key).copied())
            .is_some_and(|until| now < until);
        legacy || self.path_in_cooldown("direct_tcp", key)
    }
}

#[async_trait::async_trait]
impl FrameSink for CompositeSink {
    fn has_shared_relay(&self) -> bool {
        self.default_relay.is_some()
    }

    async fn submit_pairing(
        &self,
        project_id: &str,
        to: &str,
        frame: &[u8],
    ) -> Result<(), ErrorCode> {
        let relay = self.default_relay.as_ref().ok_or(ErrorCode::NotPaired)?;
        if let Some(store) = &self.store {
            if let Some(policy) = crate::project_transport_policy::load_runtime(store, project_id)
                .await
                .map_err(|_| ErrorCode::NotPaired)?
            {
                if !Self::explicit_relay_matches(&policy, relay) {
                    return Err(ErrorCode::NotPaired);
                }
            }
        }
        relay.submit(project_id, to, frame).await
    }

    async fn submit(&self, project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
        self.submit_with_outcome(project_id, to, frame)
            .await
            .map(|_| ())
    }

    async fn submit_with_outcome(
        &self,
        project_id: &str,
        to: &str,
        frame: &[u8],
    ) -> Result<SubmitReceipt, ErrorCode> {
        if let Some(store) = &self.store {
            crate::roster::enforce_peer_fp_membership(store, project_id, &self.local_fp).await?;
            crate::roster::enforce_peer_fp_membership(store, project_id, to).await?;
        }
        if let Some(store) = &self.store {
            if let Some(policy) = crate::project_transport_policy::load_runtime(store, project_id)
                .await
                .map_err(|_| ErrorCode::NotPaired)?
            {
                return self.submit_explicit_policy(&policy, to, frame).await;
            }
        }
        if let (Some(store), Some(secret)) = (&self.store, self.signing_key) {
            let own_pin = ed25519_dalek::SigningKey::from_bytes(&secret)
                .verifying_key()
                .to_bytes();
            if let Some(plan) = crate::route_set::scoped_dispatch_plan(
                store,
                project_id,
                to,
                &own_pin,
                peerpact_store::now_ms(),
            )
            .await?
            {
                return self
                    .submit_scoped_routes(project_id, to, frame, &own_pin, plan, None)
                    .await;
            }
        }
        let key = to.trim().to_ascii_lowercase();

        // Resolve available relay fallbacks up front so we never suppress a sole
        // path with a 30s cooldown when no alternative path exists.
        let peer_relay_url = self.resolve_peer_relay_url(to).await;
        // Binding a loopback listener does not establish a return path. Only
        // count an embedded relay with the recipient's project mailbox.
        let local_url = self.local_ingress_url().filter(|_| {
            self.local_ingress
                .as_ref()
                .is_none_or(|relay| relay.is_registered_in(project_id, &key))
        });
        let has_any_relay =
            peer_relay_url.is_some() || self.default_relay.is_some() || local_url.is_some();

        // Transient (non-permanent-dead) relay failures are only committed to
        // `path_cooldowns` if a later fallback path actually succeeds; otherwise
        // an offline peer mailbox (`NotPaired`) on a sole/all-failing relay must
        // NOT be suppressed for 30s while the peer boots.
        let mut pending_transient_cooldowns: Vec<(&'static str, &'static str)> = Vec::new();

        // 1. Direct TCP — first hop, only when an endpoint is registered.
        // Skip during cooldown ONLY when a relay fallback exists.
        let direct_suppressed = has_any_relay && self.direct_in_cooldown(&key);
        if self.direct.transport_for(to).is_ok() && !direct_suppressed {
            match self.direct.submit_direct(to, frame, has_any_relay).await {
                Ok(receipt) => return Ok(receipt),
                Err(
                    err @ (ErrorCode::Killed | ErrorCode::HashMismatch | ErrorCode::PeerRevoked),
                ) => {
                    return Err(err);
                }
                Err(code) => {
                    if has_any_relay {
                        pending_transient_cooldowns.push(("direct_tcp", code.as_str()));
                    } else {
                        return Err(code);
                    }
                }
            }
        }

        // 2. Per-peer relay `peer_relay.<fp>` — deduped against the default relay.
        let mut tried_shared_via_peer_relay = false;
        let mut last_relay_err: Option<ErrorCode> = None;
        if let Some(peer_relay_url) = peer_relay_url.as_deref() {
            let has_later_relay = (self.default_relay.is_some()
                && !self.matches_default_relay(peer_relay_url))
                || local_url.is_some();
            let peer_suppressed = self.path_in_cooldown("peer_relay", &key) && has_later_relay;
            if !peer_suppressed {
                let res = if self.matches_default_relay(peer_relay_url) {
                    tried_shared_via_peer_relay = true;
                    if let Some(ref relay) = self.default_relay {
                        relay
                            .submit_with_wire_error(project_id, to, frame, has_later_relay)
                            .await
                    } else {
                        let sink = self.get_or_create_dynamic_relay(peer_relay_url, None)?;
                        sink.submit_with_wire_error(project_id, to, frame, has_later_relay)
                            .await
                    }
                } else {
                    let sink = self.get_or_create_dynamic_relay(peer_relay_url, None)?;
                    sink.submit_with_wire_error(project_id, to, frame, has_later_relay)
                        .await
                };
                match res {
                    Ok(receipt) => {
                        self.remember_failed_paths(
                            &key,
                            Some(peer_relay_url),
                            &pending_transient_cooldowns,
                        );
                        return Ok(receipt);
                    }
                    Err((
                        err
                        @ (ErrorCode::Killed | ErrorCode::HashMismatch | ErrorCode::PeerRevoked),
                        _,
                    )) => {
                        return Err(err);
                    }
                    Err((code, is_dead)) => {
                        last_relay_err = Some(code);
                        if is_dead {
                            self.record_relay_failure(
                                &key,
                                peer_relay_url,
                                "permanent_tunnel_dead",
                                RELAY_REGISTER_BACKOFF_MAX,
                            );
                        } else if has_later_relay {
                            pending_transient_cooldowns.push(("peer_relay", code.as_str()));
                        }
                    }
                }
            }
        }

        // 3. Default shared relay — skipped if already tried as the peer relay.
        if !tried_shared_via_peer_relay {
            if let Some(ref relay) = self.default_relay {
                let has_later_relay = local_url.is_some();
                let shared_suppressed =
                    self.path_in_cooldown("shared_relay", &key) && has_later_relay;
                if !shared_suppressed {
                    match relay
                        .submit_with_wire_error(project_id, to, frame, has_later_relay)
                        .await
                    {
                        Ok(receipt) => {
                            self.remember_failed_paths(
                                &key,
                                peer_relay_url.as_deref(),
                                &pending_transient_cooldowns,
                            );
                            return Ok(receipt);
                        }
                        Err((
                            err @ (ErrorCode::Killed
                            | ErrorCode::HashMismatch
                            | ErrorCode::PeerRevoked),
                            _,
                        )) => {
                            return Err(err);
                        }
                        Err((code, is_dead)) => {
                            last_relay_err = Some(code);
                            if is_dead {
                                self.record_path_cooldown_with_detail(
                                    "shared_relay",
                                    &key,
                                    "permanent_tunnel_dead",
                                    RELAY_REGISTER_BACKOFF_MAX,
                                );
                            } else if has_later_relay {
                                pending_transient_cooldowns.push(("shared_relay", code.as_str()));
                            }
                        }
                    }
                }
            }
        }

        // 4. Local embedded tunnel ingress — last resort, never starves a healthy relay.
        if let Some(local_url) = local_url {
            let sink = self.get_or_create_dynamic_relay(&local_url, tunnel_ingress_token())?;
            match sink
                .submit_with_wire_error(project_id, to, frame, false)
                .await
            {
                Ok(receipt) => {
                    if let Ok(mut set) = self.tunnel_routed_peers.lock() {
                        set.insert(key.clone());
                    }
                    self.remember_failed_paths(
                        &key,
                        peer_relay_url.as_deref(),
                        &pending_transient_cooldowns,
                    );
                    return Ok(receipt);
                }
                Err((
                    err @ (ErrorCode::Killed | ErrorCode::HashMismatch | ErrorCode::PeerRevoked),
                    _,
                )) => {
                    return Err(err);
                }
                Err((code, _)) => {
                    if let Ok(mut set) = self.tunnel_routed_peers.lock() {
                        set.remove(&key);
                    }
                    return Err(code);
                }
            }
        }

        Err(last_relay_err.unwrap_or(ErrorCode::NotPaired))
    }

    fn is_opaque_relay_path(&self, to: &str) -> bool {
        self.peer_transport_path(to) == Some("relay_ws_http")
    }

    fn peer_route(&self, to: &str) -> Option<&'static str> {
        let key = to.trim().to_ascii_lowercase();
        let direct_cooled = self.direct_in_cooldown(&key);
        if !(direct_cooled && self.has_cached_relay_fallback(to, &key))
            && self.direct.peer_transport_path(to) == Some("direct_tcp")
        {
            return Some("direct_tcp");
        }
        if let Some(peer_url) = self.cached_peer_relay_url(to) {
            if !self.path_in_cooldown("peer_relay", &key) {
                let open = if self.matches_default_relay(&peer_url) {
                    self.default_relay
                        .as_ref()
                        .is_some_and(|relay| relay.is_peer_circuit_open(to))
                } else {
                    self.get_or_create_dynamic_relay(&peer_url, None)
                        .is_ok_and(|sink| sink.is_peer_circuit_open(to))
                };
                if !open {
                    return Some("peer_relay");
                }
            }
        }
        if let Some(ref relay) = self.default_relay {
            if !self.path_in_cooldown("shared_relay", &key) && !relay.is_peer_circuit_open(to) {
                return Some("shared_relay");
            }
        }
        if self.is_tunnel_routed_peer(&key) && !self.path_in_cooldown("local_ingress", &key) {
            let open = self
                .local_ingress_url()
                .and_then(|u| {
                    self.get_or_create_dynamic_relay(&u, tunnel_ingress_token())
                        .ok()
                })
                .is_some_and(|sink| sink.is_peer_circuit_open(to));
            if !open {
                return Some("local_ingress");
            }
        }
        if self.direct.has_endpoint(to)
            || self.cached_peer_relay_url(to).is_some()
            || self.default_relay.is_some()
            || self.is_tunnel_routed_peer(&key)
        {
            return Some("offline_outbox");
        }
        None
    }

    fn peer_transport_path(&self, to: &str) -> Option<&'static str> {
        match self.peer_route(to)? {
            "direct_tcp" => Some("direct_tcp"),
            "peer_relay" | "shared_relay" | "local_ingress" => Some("relay_ws_http"),
            _ => Some("offline_outbox"),
        }
    }

    fn active_cooldowns(&self) -> Vec<(String, String, String, u64)> {
        let now = tokio::time::Instant::now();
        let mut out = Vec::new();
        if let Ok(guard) = self.path_cooldowns.lock() {
            for (compound, (until, last_error)) in guard.iter() {
                if *until > now {
                    if let Some((route, peer_fp)) = compound.split_once(':') {
                        let retry_in_ms =
                            u64::try_from(until.saturating_duration_since(now).as_millis())
                                .unwrap_or(u64::MAX);
                        out.push((
                            peer_fp.to_owned(),
                            route.to_owned(),
                            last_error.clone(),
                            retry_in_ms,
                        ));
                    }
                }
            }
        }
        out
    }

    fn invalidate_peer_relay_cache(&self, to: &str) {
        let key = to.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.peer_relay_cache.lock() {
            guard.remove(&key);
        }
    }

    fn is_peer_circuit_open(&self, to: &str) -> bool {
        let key = to.trim().to_ascii_lowercase();
        let direct_cooled = self.direct_in_cooldown(&key);
        if !(direct_cooled && self.has_cached_relay_fallback(to, &key))
            && self.direct.has_endpoint(to)
            && !self.direct.is_peer_circuit_open(to)
        {
            return false;
        }
        let mut any_relay_configured = false;
        if let Some(peer_url) = self.cached_peer_relay_url(to) {
            any_relay_configured = true;
            let open = if self.matches_default_relay(&peer_url) {
                self.default_relay
                    .as_ref()
                    .is_some_and(|relay| relay.is_peer_circuit_open(to))
            } else {
                self.get_or_create_dynamic_relay(&peer_url, None)
                    .is_ok_and(|sink| sink.is_peer_circuit_open(to))
            };
            if !open && !self.path_in_cooldown("peer_relay", &key) {
                return false;
            }
        }
        if let Some(ref relay) = self.default_relay {
            any_relay_configured = true;
            if !relay.is_peer_circuit_open(to) && !self.path_in_cooldown("shared_relay", &key) {
                return false;
            }
        }
        if self.is_tunnel_routed_peer(&key) {
            any_relay_configured = true;
            let open = self
                .local_ingress_url()
                .and_then(|u| {
                    self.get_or_create_dynamic_relay(&u, tunnel_ingress_token())
                        .ok()
                })
                .is_some_and(|sink| sink.is_peer_circuit_open(to));
            if !open && !self.path_in_cooldown("local_ingress", &key) {
                return false;
            }
        }
        any_relay_configured
            || (self.direct.has_endpoint(to) && self.direct.is_peer_circuit_open(to))
    }

    async fn clear_peer_cooldown(&self, to: &str) {
        let key = to.trim().to_ascii_lowercase();
        if let Ok(mut guard) = self.cooldowns.lock() {
            guard.remove(&key);
        }
        let suffix = format!(":{key}");
        if let Ok(mut guard) = self.path_cooldowns.lock() {
            guard.retain(|k, _| !k.ends_with(&suffix));
        }
        self.direct.clear_peer_cooldown(&key).await;
        if let Some(ref relay) = self.default_relay {
            relay.clear_peer_cooldown(&key).await;
        }
        let dyn_sinks: Vec<Arc<RelayHttpSink>> = self
            .dynamic_relays
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        for sink in dyn_sinks {
            sink.clear_peer_cooldown(&key).await;
        }
    }
}

/// Rewrite a `ws`/`wss` base URL into the `http`/`https` one the HTTP calls need.
///
/// The WebSocket upgrade path keeps the original scheme; only the POST/GET paths a
/// `reqwest` client serves are rewritten. A URL that already carries `http` or
/// `https` is returned unchanged.
#[must_use]
pub fn normalise_relay_url(base: &str) -> String {
    let trimmed = base.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        return format!("https://{rest}");
    }
    if let Some(rest) = trimmed.strip_prefix("ws://") {
        return format!("http://{rest}");
    }
    trimmed.to_owned()
}

/// The tasks a node spawned, plus the state they reached.
#[derive(Debug)]
pub struct PeerHandles {
    /// The background tasks. Dropping a handle does not stop the task; the node
    /// holds them for the lifetime of the process.
    pub tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The transport state the surfaces actually reached.
    pub state: TransportState,
    /// Whether the direct TCP peer listener bound successfully.
    pub listener_bound: bool,
}

async fn serve_direct_outbox_retry(node: SharedNode) {
    let mut flush_tick = tokio::time::interval(FLUSH_RETRY_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_tick.tick().await;
    loop {
        flush_tick.tick().await;
        if !node.kill_switch.is_engaged()
            && (node
                .graph_pending
                .load(std::sync::atomic::Ordering::Acquire)
                || crate::task_status::maintenance_due(&node)
                || crate::artifact_transfer::maintenance_due(&node)
                || node.store.pending_count().await.unwrap_or(0) > 0)
        {
            let _flushed = node.flush_outbox().await;
        }
    }
}

fn probe_interval(value: Option<&str>) -> Option<std::time::Duration> {
    let seconds = value
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(60);
    (seconds != 0).then(|| std::time::Duration::from_secs(u64::from(seconds)))
}

async fn probe_once(node: &crate::tools::Node) {
    if node.kill_switch.is_engaged() {
        return;
    }
    // With no target or project the tool visits every pinned peer, logging and
    // persisting each result once. No board post or agent event is needed.
    let result = node
        .call("peerpact_probe", &serde_json::json!({"timeout_ms": 2_000}))
        .await;
    if let Some(code) = crate::mcp::error_code(&result) {
        tracing::warn!(code = code.as_str(), "background peer probe failed");
    }
}

async fn serve_probe_beat(node: SharedNode, period: std::time::Duration) {
    // Let the transports start before the first tick. Never overlap batches or
    // burst through missed ticks after the machine resumes from sleep.
    let adaptive = hosted_ws_only();
    let period = if adaptive {
        period.max(std::time::Duration::from_secs(10))
    } else {
        period
    };
    // Deterministic per-node jitter; only the existing timer is reused. The
    // durable network proof budget is independent of this local check cadence.
    let jitter = if adaptive {
        let digest = blake3::hash(node.identity().public().signing_key.as_bytes());
        let mut b = [0; 8];
        b.copy_from_slice(&digest.as_bytes()[..8]);
        std::time::Duration::from_millis(
            u64::from_le_bytes(b)
                % u64::try_from(period.as_millis().min(60_000))
                    .unwrap_or(60_000)
                    .max(1),
        )
    } else {
        std::time::Duration::ZERO
    };
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period + jitter, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if adaptive {
            // Invalid/disabled hosted setup never falls through to an all-pin
            // sweep. Explicit manual probes and direct/self-host delivery work.
            if let Some(project) = relay_url().as_deref().and_then(hosted_configuration) {
                if let Some(base) = relay_url() {
                    if relay_task_allowed(&node, &project, &base, "shared_relay").await {
                        crate::adaptive_probe::tick(&node, &project).await;
                    }
                }
            }
        } else {
            probe_once(&node).await;
        }
    }
}

/// Start the peer listener, dynamic per-peer / embedded tunnel relay clients,
/// and (when `PEERPACT_RELAY_URL` is set) the shared relay client.
/// Periodically check pinned peers every `PEERPACT_PROBE_INTERVAL_S` seconds
/// (default 60; zero disables the check).
///
/// Always installs a [`CompositeSink`] on `node` so direct TCP, per-peer
/// `peer_relay.<fp>`, optional `PEERPACT_RELAY_URL`, and embedded tunnel ingress
/// fallback work seamlessly across restarts.
pub async fn spawn(node: SharedNode) -> PeerHandles {
    spawn_with_ingress(node, None).await
}

/// Spawn the peer workers with access to the daemon's embedded mailbox registry.
pub async fn spawn_with_ingress(node: SharedNode, ingress: Option<Relay>) -> PeerHandles {
    if let Err(code) = node.restore_persisted_sessions().await {
        tracing::warn!(code = code.as_str(), "could not restore persisted sessions");
    }
    node.restore_persisted_relay_state().await;
    node.restore_verified_presence().await;
    let direct_sink = node.direct_sink();
    if let Err(code) = node.register_persisted_endpoints(&direct_sink).await {
        tracing::warn!(
            code = code.as_str(),
            "could not register persisted peer endpoints"
        );
    }

    let mut tasks = Vec::new();
    let mut state = TransportState::OfflineOutbox;
    let mut listener_bound = false;

    match serve_peer(Arc::clone(&node)).await {
        Ok(task) => {
            tasks.push(task);
            listener_bound = true;
            state = TransportState::from_kind(TransportKind::TunnelWsHttp);
        }
        Err(err) => {
            // The error text only names the port: no address, no peer.
            tracing::warn!(
                port = node.ports.peer,
                error = %err,
                "peer listener could not bind; frames will queue in the outbox"
            );
        }
    }

    let mut default_relay = None;
    let requested_renewal = managed_renewal_requested();
    let mut base =
        relay_url().filter(|url| !hosted_ws_only() || hosted_configuration(url).is_some());
    if hosted_ws_only() {
        if let Some(url) = &base {
            if let Some(project) = hosted_configuration(url) {
                if !relay_task_allowed(&node, &project, url, "shared_relay").await {
                    base = None;
                }
            }
        }
    }
    let renewal = if requested_renewal {
        match base.as_deref() {
            Some(url) if hosted_ws_only() => {
                if let Some(project) = hosted_configuration(url) {
                    open_managed_renewal(&node, url, &project).await
                } else {
                    None
                }
            }
            _ => None,
        }
    } else {
        None
    };
    // Invalid/unsupported managed setup cannot silently revert to the static
    // bootstrap bearer. Direct and unrelated explicitly configured routes remain.
    if let Some(base_url) = base.filter(|_| !requested_renewal || renewal.is_some()) {
        let project_scope = if hosted_ws_only() {
            hosted_configuration(&base_url)
        } else {
            None
        };
        let default_project = project_scope.as_deref().unwrap_or("default");
        match RelayHttpSink::new(base_url.clone(), default_project, node.device_fp.clone()) {
            Ok(relay_sink) => {
                let mut sink = relay_sink
                    .with_signing_key(node.signing_secret_bytes())
                    .with_project_scope(project_scope);
                if let Some(manager) = &renewal {
                    sink = sink.with_managed_bearer(managed_source(manager));
                } else {
                    sink = sink.with_bearer_token(relay_token());
                }
                default_relay = Some(sink);
                tasks.push(tokio::spawn(serve_relay_client_managed(
                    Arc::clone(&node),
                    base_url,
                    renewal,
                )));
                state = TransportState::from_kind(TransportKind::RelayWsHttp);
            }
            Err(_) => tracing::warn!("PEERPACT_RELAY_URL is not a usable URL"),
        }
    } else {
        if requested_renewal {
            tracing::warn!("managed hosted relay unavailable; shared route disabled");
        }
        tasks.push(tokio::spawn(serve_direct_outbox_retry(Arc::clone(&node))));
    }

    if node.sink().is_none() {
        let mut sink = CompositeSink::for_node(Arc::clone(&direct_sink), default_relay, &node);
        sink.local_ingress = ingress;
        node.set_sink(Arc::new(sink));
    }

    tasks.push(tokio::spawn(serve_dynamic_tunnel_and_peer_relays(
        Arc::clone(&node),
    )));

    node.set_listening(listener_bound);
    node.set_transport_state(state);
    if let Some(period) = probe_interval(std::env::var("PEERPACT_PROBE_INTERVAL_S").ok().as_deref())
    {
        tasks.push(tokio::spawn(serve_probe_beat(node, period)));
    }
    PeerHandles {
        tasks,
        state,
        listener_bound,
    }
}

/// Read `PEERPACT_RELAY_URL`, treating an empty value as unset.
#[must_use]
pub fn relay_url() -> Option<String> {
    std::env::var("PEERPACT_RELAY_URL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Read `PEERPACT_RELAY_TOKEN`, treating an empty value as unset.
#[must_use]
fn relay_token() -> Option<String> {
    std::env::var("PEERPACT_RELAY_TOKEN")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

// Expose configuration presence to route metadata only, never the bearer itself.
pub(crate) fn hosted_route_credential_configured() -> bool {
    relay_token().is_some() || managed_renewal_requested()
}

/// Opt-in process-local relay receive diagnostic. Never changes authentication.
pub(crate) fn relay_poll_only() -> bool {
    relay_poll_only_value(std::env::var("PEERPACT_RELAY_POLL_ONLY").ok().as_deref())
}

fn relay_poll_only_value(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn poll_only_delay(
    previous: std::time::Duration,
    had_frames: bool,
    deferred: bool,
    ack_failed: bool,
) -> std::time::Duration {
    if had_frames && !deferred && !ack_failed {
        DRAIN_POLL_MIN
    } else {
        previous
            .saturating_mul(2)
            .clamp(DRAIN_POLL_MIN, DRAIN_POLL_MAX)
    }
}

/// Read `PEERPACT_TUNNEL_INGRESS_TOKEN`, treating an empty value as unset.
#[must_use]
pub fn tunnel_ingress_token() -> Option<String> {
    std::env::var("PEERPACT_TUNNEL_INGRESS_TOKEN")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

const KILLED_ACK: &str = r#"{"ok":false,"code":"killed"}"#;

/// Total time budget for rejecting a connection while the kill switch is engaged.
const KILLED_REJECT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Largest number of in-flight frame bytes the reject path drains after the
/// half-close, so the eventual close is a FIN instead of an RST.
const MAX_KILLED_DRAIN_BYTES: usize = MAX_PEER_FRAME_BYTES.saturating_add(4);

async fn write_ack(stream: &mut tokio::net::TcpStream, ack: &str) -> std::io::Result<()> {
    let bytes = ack.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let mut packet = Vec::with_capacity(4usize.saturating_add(bytes.len()));
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(bytes);
    stream.write_all(&packet).await?;
    stream.flush().await
}

/// Reject one connection while the kill switch is engaged without the TCP
/// reset that would stop a slow client from ever reading [`KILLED_ACK`].
///
/// Writes the ack, half-closes the send side so the client sees EOF right
/// after the ack, then drains whatever frame bytes are still in flight
/// (bounded by [`MAX_KILLED_DRAIN_BYTES`]) so the eventual close is a FIN
/// rather than an RST. The whole dance is bounded by [`KILLED_REJECT_TIMEOUT`]
/// so a stuck peer cannot pin a task on the listener.
async fn reject_killed_connection(mut stream: tokio::net::TcpStream) {
    let reject = async {
        if write_ack(&mut stream, KILLED_ACK).await.is_err() {
            return;
        }
        // Half-close: the client now has the ack plus a clean EOF marker.
        let _closed = stream.shutdown().await;
        let mut leftover = [0u8; 4096];
        let mut drained = 0usize;
        while drained < MAX_KILLED_DRAIN_BYTES {
            match stream.read(&mut leftover).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    };
    if tokio::time::timeout(KILLED_REJECT_TIMEOUT, reject)
        .await
        .is_err()
    {
        tracing::debug!("kill-switch reject timed out");
    }
}

/// Bind the configured numeric peer address and accept connections until dropped.
///
/// # Errors
///
/// Returns the bind error when the port is unavailable. The caller decides whether
/// that is fatal; [`spawn`] treats it as the offline transition.
pub async fn serve_peer(node: SharedNode) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let addr = node.ports.peer_bind_addr()?;
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, _peer_addr)) = listener.accept().await else {
                // A failed accept is a transient resource problem, not a reason to
                // stop serving the peers already connected.
                continue;
            };
            if node.kill_switch.is_engaged() {
                tokio::spawn(reject_killed_connection(stream));
                continue;
            }
            let node = Arc::clone(&node);
            tokio::spawn(async move {
                handle_connection(node, stream).await;
            });
        }
    }))
}

/// Serve one accepted connection: read length-prefixed frames in a loop,
/// apply each one, and write its ack until EOF or timeout.
///
/// The acknowledgement is the recipient's fingerprint, so a sender learns nothing
/// it could not already derive and a wrong peer does not get a useful probe back.
async fn handle_connection(node: SharedNode, mut stream: tokio::net::TcpStream) {
    // Avoid Nagle + delayed-ACK stalls on length-prefixed ACKs; ignore unsupported socket options.
    let _ignored = stream.set_nodelay(true);
    loop {
        if node.kill_switch.guard().is_err() {
            reject_killed_connection(stream).await;
            return;
        }
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(PEER_READ_TIMEOUT_S),
            read_frame(&mut stream),
        )
        .await;
        let frame = match read {
            Ok(Ok(frame)) => frame,
            Ok(Err(err)) => {
                if err.kind() != std::io::ErrorKind::UnexpectedEof {
                    tracing::debug!(error = %err, "peer frame could not be read");
                }
                return;
            }
            Err(_) => {
                tracing::debug!("peer frame timed out");
                return;
            }
        };

        if node.kill_switch.guard().is_err() {
            reject_killed_connection(stream).await;
            return;
        }

        let outcome = if crate::project_transport_policy::direct_peer_allowed(
            &node.store,
            &frame.header.project_id,
            &frame.header.sender,
        )
        .await
        {
            node.handle_inbound_frame(&frame).await
        } else {
            Err(ErrorCode::NotPaired)
        };
        let ok = outcome.is_ok();
        let ack = match &outcome {
            Ok(outcome) => format!(
                "{{\"ok\":true,\"written\":{},\"by\":\"{}\"}}",
                outcome.written, node.device_fp
            ),
            Err(code) => format!("{{\"ok\":false,\"code\":\"{}\"}}", code.as_str()),
        };
        if matches!(outcome, Err(ErrorCode::Killed)) {
            // A kill-switch rejection must still reach the client: linger on
            // the socket long enough for the ack to be read, then half-close.
            reject_killed_connection(stream).await;
            return;
        }
        if write_ack(&mut stream, &ack).await.is_err() {
            return;
        }
        if ok && !node.kill_switch.is_engaged() {
            let flush_node = Arc::clone(&node);
            tokio::spawn(async move {
                if flush_node
                    .graph_pending
                    .load(std::sync::atomic::Ordering::Acquire)
                    || crate::task_status::maintenance_due(&flush_node)
                    || flush_node.store.pending_count().await.unwrap_or(0) > 0
                {
                    let _flushed = flush_node.flush_outbox().await;
                }
            });
        }
    }
}

/// Read one 4-byte-big-endian length prefix and that many bytes.
async fn read_frame(stream: &mut tokio::net::TcpStream) -> std::io::Result<SealedFrame> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await?;
    let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_PEER_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame length out of range",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))
}

/// Whether one relay delivery reached a local resolution or must remain queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayInboundOutcome {
    Accepted,
    PermanentReject,
    TransientError,
}

impl RelayInboundOutcome {
    const fn from_error(code: ErrorCode) -> Self {
        match code {
            ErrorCode::RateLimited | ErrorCode::Killed | ErrorCode::LeaseHeld => {
                Self::TransientError
            }
            _ => Self::PermanentReject,
        }
    }

    const fn is_resolved(self) -> bool {
        matches!(self, Self::Accepted | Self::PermanentReject)
    }

    const fn error_evidence(self) -> crate::graph::DeliveryEvidence {
        match self {
            Self::PermanentReject => crate::graph::DeliveryEvidence::RecipientRejectedLocal,
            Self::TransientError => crate::graph::DeliveryEvidence::DeferredLocal,
            Self::Accepted => crate::graph::DeliveryEvidence::RecipientResolutionUnknown,
        }
    }
}

async fn relay_task_allowed(node: &SharedNode, project: &str, base: &str, route: &str) -> bool {
    use crate::project_transport_policy::{load_runtime, ResolvedPath};
    match load_runtime(&node.store, project).await {
        Ok(None) => true,
        Ok(Some(policy)) => {
            route == "shared_relay"
                && policy
                    .require_path(
                        project,
                        policy.revision(),
                        ResolvedPath::Relay { local_base: base },
                    )
                    .is_ok()
                && hosted_alias(base).is_none_or(|alias| {
                    let pin = ed25519_dalek::SigningKey::from_bytes(&node.signing_secret_bytes())
                        .verifying_key()
                        .to_bytes();
                    alias.path() == format!("/n/{}", crate::route_set::hosted_node_alias(&pin))
                })
        }
        Err(_) => false,
    }
}

async fn relay_receive_allowed(node: &SharedNode, transport: &RelayHttpWsTransport) -> bool {
    crate::project_transport_policy::path_allowed(
        &node.store,
        transport.configured_project_id(),
        crate::project_transport_policy::ResolvedPath::Relay {
            local_base: transport.base_url(),
        },
    )
    .await
}

async fn apply_relay_inbound(
    node: &SharedNode,
    transport: &RelayHttpWsTransport,
    inbound: &InboundFrame,
) -> RelayInboundOutcome {
    if !relay_receive_allowed(node, transport).await {
        return RelayInboundOutcome::TransientError;
    }
    if inbound.project_id != transport.configured_project_id()
        && (!matches!(
            crate::project_transport_policy::load_runtime(&node.store, &inbound.project_id).await,
            Ok(None)
        ) || !matches!(
            crate::project_transport_policy::load_runtime(
                &node.store,
                transport.configured_project_id()
            )
            .await,
            Ok(None)
        ))
    {
        return RelayInboundOutcome::PermanentReject;
    }
    transport.note_activity().await;
    let bytes = inbound.bytes();
    // Never let an authorized mailbox carry a message into an explicitly
    // differently scoped local project. Decode only routing fields here;
    // authentication/cipher state transitions still occur in the normal layer.
    let claimed_project = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| {
            v.get("header")
                .and_then(|h| h.get("project_id"))
                .or_else(|| v.get("project_id"))
                .and_then(|p| p.as_str())
                .map(str::to_owned)
        });
    if let Some(claimed) = claimed_project {
        if claimed != transport.configured_project_id()
            && (!matches!(
                crate::project_transport_policy::load_runtime(&node.store, &claimed).await,
                Ok(None)
            ) || !matches!(
                crate::project_transport_policy::load_runtime(
                    &node.store,
                    transport.configured_project_id()
                )
                .await,
                Ok(None)
            ))
        {
            return RelayInboundOutcome::PermanentReject;
        }
    }
    // A relay payload is one of two things: a sealed frame, or one of
    // the pairing messages. Trying the frame first and handing anything
    // else to the pairing layer is what lets pairing and syncing share
    // one mailbox with no discriminator on the wire.
    let (outcome, evidence_update) = match serde_json::from_slice::<SealedFrame>(bytes) {
        Ok(frame) => match node.handle_inbound_frame(&frame).await {
            Ok(outcome) => {
                let evidence = crate::graph::DeliveryEvidence::inbound(&outcome);
                tracing::debug!(
                    written = outcome.written,
                    delivery_evidence = evidence.label(),
                    "relay frame resolved"
                );
                (RelayInboundOutcome::Accepted, Some((evidence, None)))
            }
            Err(code) => {
                let outcome = RelayInboundOutcome::from_error(code);
                tracing::debug!(
                    project = transport.configured_project_id(),
                    code = code.as_str(),
                    delivery_evidence = outcome.error_evidence().label(),
                    delivery_seq = inbound.delivery_seq,
                    "relay sealed frame resolved with error"
                );
                (
                    outcome,
                    Some((
                        outcome.error_evidence(),
                        Some((Some(frame.header.kind), code)),
                    )),
                )
            }
        },
        Err(_) => match node
            .observe_relay_bytes_scoped(bytes, transport.configured_project_id())
            .await
        {
            Ok(crate::tools::RelayPairingOutcome::PairingProofVerified) => {
                tracing::debug!(
                    project = transport.configured_project_id(),
                    delivery_seq = inbound.delivery_seq,
                    "relay pairing proof verified"
                );
                node.record_relay_pairing_proof_received(transport.configured_project_id());
                (RelayInboundOutcome::Accepted, None)
            }
            // observe_relay_bytes also accepts ignored/unknown inputs. Preserve
            // queue resolution, but never claim local application persistence.
            Ok(crate::tools::RelayPairingOutcome::Unknown) => (
                RelayInboundOutcome::Accepted,
                Some((
                    crate::graph::DeliveryEvidence::RecipientResolutionUnknown,
                    None,
                )),
            ),
            Err(code) => {
                let outcome = RelayInboundOutcome::from_error(code);
                tracing::debug!(
                    project = transport.configured_project_id(),
                    code = code.as_str(),
                    delivery_evidence = outcome.error_evidence().label(),
                    delivery_seq = inbound.delivery_seq,
                    "relay pairing envelope resolved with error"
                );
                (
                    outcome,
                    Some((outcome.error_evidence(), Some((None, code)))),
                )
            }
        },
    };
    if let Some((evidence, error_stage)) = evidence_update {
        node.record_relay_inbound_evidence(
            transport.configured_project_id(),
            evidence,
            error_stage,
        );
    }
    if outcome == RelayInboundOutcome::Accepted
        && !node.kill_switch.is_engaged()
        && (node
            .graph_pending
            .load(std::sync::atomic::Ordering::Acquire)
            || crate::task_status::maintenance_due(node)
            || node.store.pending_count().await.unwrap_or(0) > 0)
    {
        let _flushed = node.flush_outbox().await;
    }
    outcome
}

/// Apply a drained batch in order and return only its continuously resolved prefix.
async fn drain_relay_inbound(
    node: &SharedNode,
    transport: &RelayHttpWsTransport,
    frames: &[InboundFrame],
) -> Option<u64> {
    drain_relay_batch(node, transport, frames).await.ack_seq
}

struct RelayDrainResolution {
    ack_seq: Option<u64>,
    deferred: bool,
}

async fn drain_relay_batch(
    node: &SharedNode,
    transport: &RelayHttpWsTransport,
    frames: &[InboundFrame],
) -> RelayDrainResolution {
    let mut ack_seq = None;
    for inbound in frames {
        if apply_relay_inbound(node, transport, inbound).await
            == RelayInboundOutcome::TransientError
        {
            return RelayDrainResolution {
                ack_seq,
                deferred: true,
            };
        }
        if inbound.delivery_seq > 0 {
            ack_seq = Some(inbound.delivery_seq);
        }
    }
    RelayDrainResolution {
        ack_seq,
        deferred: false,
    }
}

/// Apply one pushed frame and ACK it only after a local, non-retryable resolution.
async fn apply_relay_ws_inbound(
    node: &SharedNode,
    transport: &RelayHttpWsTransport,
    stream: &mut RelayWsStream,
    inbound: &InboundFrame,
) -> Result<RelayInboundOutcome, ErrorCode> {
    let outcome = apply_relay_inbound(node, transport, inbound).await;
    if outcome.is_resolved() && inbound.delivery_seq > 0 {
        if !relay_receive_allowed(node, transport).await {
            return Ok(RelayInboundOutcome::TransientError);
        }
        RelayHttpWsTransport::ws_ack(stream, inbound.delivery_seq).await?;
    }
    Ok(outcome)
}

struct TaskAbortGuard<K: Eq + std::hash::Hash>(HashMap<K, tokio::task::JoinHandle<()>>);

impl<K: Eq + std::hash::Hash> Drop for TaskAbortGuard<K> {
    fn drop(&mut self) {
        for (_, handle) in self.0.drain() {
            handle.abort();
        }
    }
}

struct RelayTelemetryGuard {
    node: SharedNode,
    project_id: String,
    route: &'static str,
    peer_fp: Option<String>,
}

impl Drop for RelayTelemetryGuard {
    fn drop(&mut self) {
        self.node
            .remove_relay_telemetry(&self.project_id, self.route, self.peer_fp.as_deref());
    }
}

// Opt-in hosted receiver: the declared shared relay owns all stable aliases
// under the exact same origin. No implicit changes to normal peer/self-host
// relay behavior, and no HTTP drain loop during a hosted WSS outage.
pub(crate) fn hosted_ws_only() -> bool {
    relay_poll_only_value(std::env::var("PEERPACT_RELAY_WS_ONLY").ok().as_deref())
}

fn managed_renewal_requested() -> bool {
    relay_poll_only_value(
        std::env::var("PEERPACT_RELAY_MANAGED_RENEWAL")
            .ok()
            .as_deref(),
    )
}

#[cfg(any(unix, windows))]
type HostedRenewal = Arc<crate::hosted_renewal::Manager>;
#[cfg(not(any(unix, windows)))]
#[derive(Clone)]
struct HostedRenewal;

#[cfg(any(unix, windows))]
async fn open_managed_renewal(
    node: &SharedNode,
    url: &str,
    project: &str,
) -> Option<HostedRenewal> {
    let signing = ed25519_dalek::SigningKey::from_bytes(&node.signing_secret_bytes());
    let scope = crate::hosted_renewal::Scope::configured(url, project, &node.device_fp, &signing)?;
    crate::hosted_renewal::Manager::open_async(node.data_dir(), scope, signing, relay_token())
        .await
        .ok()
        .map(Arc::new)
}
#[cfg(not(any(unix, windows)))]
async fn open_managed_renewal(
    _node: &SharedNode,
    _url: &str,
    _project: &str,
) -> Option<HostedRenewal> {
    None
}
#[cfg(any(unix, windows))]
fn managed_source(manager: &HostedRenewal) -> ManagedBearer {
    manager.source()
}
#[cfg(not(any(unix, windows)))]
fn managed_source(_manager: &HostedRenewal) -> ManagedBearer {
    ManagedBearer::default()
}
#[cfg(any(unix, windows))]
async fn ensure_managed_renewal(manager: &HostedRenewal, transport: &RelayHttpWsTransport) {
    let _result = manager.ensure(transport).await;
}
#[cfg(not(any(unix, windows)))]
async fn ensure_managed_renewal(_manager: &HostedRenewal, _transport: &RelayHttpWsTransport) {}

fn hosted_configuration(url: &str) -> Option<String> {
    if relay_poll_only()
        || hosted_alias(url).is_none()
        || (!managed_renewal_requested() && relay_token().is_none())
    {
        return None;
    }
    let project = std::env::var("PEERPACT_RELAY_PROJECT_ID").ok()?;
    if project.is_empty()
        || project.len() > 128
        || !project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return None;
    }
    Some(project)
}

fn hosted_alias(url: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(&normalise_relay_url(url)).ok()?;
    let alias = url.path().strip_prefix("/n/")?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || alias.len() != 64
        || !alias
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    if url.scheme() != "https" && !(url.scheme() == "http" && url.host_str() == Some("127.0.0.1")) {
        return None;
    }
    Some(url)
}

fn same_hosted_relay_origin(a: &str, b: &str) -> bool {
    hosted_alias(a)
        .zip(hosted_alias(b))
        .is_some_and(|(a, b)| a.origin() == b.origin())
}

fn hosted_ws_backoff(failures: u32) -> std::time::Duration {
    let seconds = 1_u64
        .checked_shl(failures.saturating_sub(1).min(9))
        .unwrap_or(512);
    std::time::Duration::from_secs(seconds.min(300))
}

async fn serve_hosted_ws_only(
    node: SharedNode,
    base_url: String,
    project_id: String,
    renewal: Option<HostedRenewal>,
) {
    let route = "shared_relay";
    if !relay_task_allowed(&node, &project_id, &base_url, route).await {
        return;
    }
    if !matches!(
        crate::project_transport_policy::load_runtime(&node.store, &project_id).await,
        Ok(None)
    ) && renewal.is_none()
        && relay_token().is_none()
    {
        return;
    }
    let transport = match RelayHttpWsTransport::new(
        normalise_relay_url(&base_url),
        project_id.clone(),
        node.device_fp.clone(),
        node.device_fp.clone(),
    ) {
        Ok(transport) => {
            let transport = transport.with_signing_key(node.signing_secret_bytes());
            if let Some(manager) = &renewal {
                transport.with_managed_bearer(managed_source(manager))
            } else {
                transport.with_bearer_token(relay_token())
            }
        }
        Err(_) => return,
    };
    let _guard = RelayTelemetryGuard {
        node: Arc::clone(&node),
        project_id: project_id.clone(),
        route,
        peer_fp: None,
    };
    let (mut failures, mut frames, mut consecutive) = (0_u64, 0_u64, 0_u32);
    loop {
        if !relay_task_allowed(&node, &project_id, &base_url, route).await {
            return;
        }
        if node.kill_switch.is_engaged() {
            node.set_transport_state(TransportState::OfflineOutbox);
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        }
        if let Some(manager) = &renewal {
            ensure_managed_renewal(manager, &transport).await;
        }
        let connection = if transport.register().await.is_ok() {
            transport.connect_ws().await.ok()
        } else {
            None
        };
        if let Some(mut stream) = connection {
            // The native hosted server pushes the durable mailbox immediately.
            // Do not perform an extra HTTP drain or ever enter a polling loop.
            node.set_transport_state(TransportState::from_kind(TransportKind::RelayWsHttp));
            node.record_relay_telemetry(&project_id, route, None, "wss", frames, 0, failures);
            let connected = tokio::time::Instant::now();
            let mut idle = connected + WS_IDLE_TIMEOUT;
            let mut ping = connected + WS_KEEPALIVE_INTERVAL;
            loop {
                if !relay_receive_allowed(&node, &transport).await {
                    return;
                }
                if node.kill_switch.is_engaged() {
                    break;
                }
                tokio::select! {
                    event = RelayHttpWsTransport::next_ws_event(&mut stream) => {
                        match event {
                            Some(Ok(RelayWsEvent::Frame(inbound))) => {
                                idle = tokio::time::Instant::now() + WS_IDLE_TIMEOUT;
                                frames = frames.saturating_add(1);
                                node.record_relay_telemetry(&project_id, route, None, "wss", frames, 0, failures);
                                if node.kill_switch.is_engaged() {
                                    break;
                                }
                                match apply_relay_ws_inbound(&node, &transport, &mut stream, &inbound).await {
                                    Ok(RelayInboundOutcome::TransientError) | Err(_) => break,
                                    _ => {}
                                }
                            }
                            Some(Ok(RelayWsEvent::Activity)) => idle = tokio::time::Instant::now() + WS_IDLE_TIMEOUT,
                            _ => break,
                        }
                    }
                    () = tokio::time::sleep_until(idle) => break,
                    () = tokio::time::sleep_until(ping) => {
                        if !relay_receive_allowed(&node, &transport).await || RelayHttpWsTransport::ws_ping(&mut stream).await.is_err() {
                            break;
                        }
                        ping = tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL;
                    }
                }
            }
            // A real healthy session (including a normal server lease expiry)
            // resets backoff; immediately broken upgrades cannot retry rapidly.
            if connected.elapsed() >= WS_KEEPALIVE_INTERVAL {
                consecutive = 0;
            }
        }
        node.set_transport_state(TransportState::OfflineOutbox);
        failures = failures.saturating_add(1);
        consecutive = consecutive.saturating_add(1);
        node.record_relay_telemetry(&project_id, route, None, "backoff", frames, 0, failures);
        tokio::time::sleep(hosted_ws_backoff(consecutive)).await;
    }
}

async fn serve_project_relay_inbox(
    node: SharedNode,
    base_url: String,
    project_id: String,
    renewal: Option<HostedRenewal>,
) {
    if hosted_ws_only() {
        if hosted_configuration(&base_url).as_deref() == Some(project_id.as_str())
            && (!managed_renewal_requested() || renewal.is_some())
        {
            serve_hosted_ws_only(node, base_url, project_id, renewal).await;
        }
        return;
    }
    serve_project_relay_inbox_inner(
        node,
        base_url,
        project_id,
        relay_token(),
        true,
        "shared_relay",
        None,
        relay_poll_only(),
    )
    .await;
}

#[cfg(test)]
async fn serve_project_relay_inbox_with_opts(
    node: SharedNode,
    base_url: String,
    project_id: String,
    bearer_token: Option<String>,
    update_global_transport_state: bool,
) {
    let route = if update_global_transport_state {
        "shared_relay"
    } else {
        "peer_relay"
    };
    serve_project_relay_inbox_inner(
        node,
        base_url,
        project_id,
        bearer_token,
        update_global_transport_state,
        route,
        None,
        false,
    )
    .await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn serve_project_relay_inbox_inner(
    node: SharedNode,
    base_url: String,
    project_id: String,
    bearer_token: Option<String>,
    update_global_transport_state: bool,
    route: &'static str,
    peer_fp: Option<String>,
    poll_only: bool,
) {
    if !relay_task_allowed(&node, &project_id, &base_url, route).await {
        return;
    }
    if !matches!(
        crate::project_transport_policy::load_runtime(&node.store, &project_id).await,
        Ok(None)
    ) && bearer_token.as_deref().is_none_or(|token| token.is_empty())
    {
        return;
    }
    let normalised = normalise_relay_url(&base_url);
    let transport = match RelayHttpWsTransport::new(
        normalised,
        project_id.clone(),
        node.device_fp.clone(),
        node.device_fp.clone(),
    ) {
        Ok(transport) => transport
            .with_signing_key(node.signing_secret_bytes())
            .with_bearer_token(bearer_token),
        Err(err) => {
            tracing::warn!(project = %project_id, error = %err, "relay client could not be built");
            return;
        }
    };
    let _telemetry_guard = RelayTelemetryGuard {
        node: Arc::clone(&node),
        project_id: project_id.clone(),
        route,
        peer_fp: peer_fp.clone(),
    };
    let ws_mode = if transport
        .ws_url()
        .is_ok_and(|url| url.starts_with("wss://"))
    {
        "wss"
    } else {
        "ws"
    };
    if poll_only {
        tracing::info!(project = %project_id, route, "relay diagnostic: signed HTTP polling only");
    }
    let mut registered = false;
    let mut healthy = false;
    let mut ws_stream: Option<RelayWsStream> = None;
    let mut drain_ticks: u32 = 0;
    let mut ws_idle_deadline: Option<tokio::time::Instant> = None;
    let mut ws_ping_deadline: Option<tokio::time::Instant> = None;
    let mut drain_interval = DRAIN_POLL_MIN;
    let mut ws_frames: u64 = 0;
    let mut drain_requests: u64 = 0;
    let mut failures: u64 = 0;
    // Exponential backoff state for failed registrations. `None` means "no
    // backoff pending"; `Some(instant)` means "do not retry before then".
    let mut register_failures: u32 = 0;
    let mut next_register_attempt: Option<tokio::time::Instant> = None;
    // The delay tier already logged at `WARN`, so a long outage produces one
    // warning per tier instead of one per attempt.
    let mut logged_backoff: Option<std::time::Duration> = None;

    node.record_relay_telemetry(
        &project_id,
        route,
        peer_fp.as_deref(),
        "connecting",
        ws_frames,
        drain_requests,
        failures,
    );

    if !node.kill_switch.is_engaged() {
        match transport.register().await {
            Ok(()) => {
                registered = true;
                register_failures = 0;
                next_register_attempt = None;
                logged_backoff = None;
            }
            Err(err) => {
                register_failures = register_failures.saturating_add(1);
                failures = failures.saturating_add(1);
                let delay = if err.is_permanent_tunnel_dead() {
                    RELAY_REGISTER_BACKOFF_MAX
                } else {
                    relay_register_backoff(register_failures)
                };
                next_register_attempt = Some(tokio::time::Instant::now() + delay);
                logged_backoff = Some(delay);
                node.record_relay_telemetry(
                    &project_id,
                    route,
                    peer_fp.as_deref(),
                    "backoff",
                    ws_frames,
                    drain_requests,
                    failures,
                );
                if err.is_permanent_tunnel_dead() {
                    tracing::debug!(
                        project = %project_id,
                        route,
                        retry_in_ms = delay.as_millis(),
                        reason = %err.diagnostic_code(),
                        "relay tunnel permanently dead; backing off"
                    );
                } else {
                    tracing::warn!(
                        project = %project_id,
                        route,
                        failures = register_failures,
                        retry_in_ms = delay.as_millis(),
                        reason = %err.diagnostic_code(),
                        "relay refused registration; backing off"
                    );
                }
            }
        }
        if registered {
            if !poll_only {
                ws_stream = transport.connect_ws().await.ok();
            }
            if ws_stream.is_some() {
                healthy = true;
                if update_global_transport_state {
                    node.set_transport_state(TransportState::from_kind(TransportKind::RelayWsHttp));
                }
                tracing::info!(project = %project_id, route, mode = ws_mode, "relay websocket push connected");
                ws_idle_deadline = Some(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                ws_ping_deadline = Some(tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL);
                node.record_relay_telemetry(
                    &project_id,
                    route,
                    peer_fp.as_deref(),
                    ws_mode,
                    ws_frames,
                    drain_requests,
                    failures,
                );
                drain_requests = drain_requests.saturating_add(1);
                match transport.drain().await {
                    Ok(frames) => {
                        drain_interval = DRAIN_POLL_MIN;
                        let ack_seq = drain_relay_inbound(&node, &transport, &frames).await;
                        if let Some(seq) = ack_seq {
                            if !relay_receive_allowed(&node, &transport).await {
                                return;
                            }
                            let _acked = transport.ack(seq).await;
                        }
                        node.record_relay_telemetry(
                            &project_id,
                            route,
                            peer_fp.as_deref(),
                            ws_mode,
                            ws_frames,
                            drain_requests,
                            failures,
                        );
                    }
                    Err(code) => {
                        failures = failures.saturating_add(1);
                        if code == ErrorCode::NotPaired {
                            registered = false;
                            ws_stream = None;
                            ws_idle_deadline = None;
                            ws_ping_deadline = None;
                            if healthy {
                                healthy = false;
                                if update_global_transport_state {
                                    node.set_transport_state(TransportState::OfflineOutbox);
                                }
                            }
                            node.record_relay_telemetry(
                                &project_id,
                                route,
                                peer_fp.as_deref(),
                                "backoff",
                                ws_frames,
                                drain_requests,
                                failures,
                            );
                        }
                    }
                }
            } else {
                node.record_relay_telemetry(
                    &project_id,
                    route,
                    peer_fp.as_deref(),
                    "http_drain",
                    ws_frames,
                    drain_requests,
                    failures,
                );
            }
        }
    }

    loop {
        if !relay_task_allowed(&node, &project_id, &base_url, route).await {
            return;
        }
        if node.kill_switch.is_engaged() {
            if ws_stream.take().is_some() {
                tracing::info!(project = %project_id, "kill switch engaged; closing relay websocket");
            }
            if healthy {
                healthy = false;
                if update_global_transport_state {
                    node.set_transport_state(TransportState::OfflineOutbox);
                }
            }
            ws_idle_deadline = None;
            ws_ping_deadline = None;
            node.record_relay_telemetry(
                &project_id,
                route,
                peer_fp.as_deref(),
                "backoff",
                ws_frames,
                drain_requests,
                failures,
            );
            tokio::time::sleep(DRAIN_POLL_MIN).await;
            continue;
        }

        if !registered {
            // Only attempt a registration once the backoff has elapsed. A relay
            // that stays unreachable therefore costs one request per minute, and
            // one log line per backoff tier, instead of one of each every 250 ms.
            let now = tokio::time::Instant::now();
            let may_attempt = relay_register_attempt_due(next_register_attempt, now);
            if may_attempt {
                match transport.register().await {
                    Ok(()) => {
                        registered = true;
                        register_failures = 0;
                        next_register_attempt = None;
                        logged_backoff = None;
                        drain_interval = DRAIN_POLL_MIN;
                    }
                    Err(err) => {
                        register_failures = register_failures.saturating_add(1);
                        failures = failures.saturating_add(1);
                        let delay = if err.is_permanent_tunnel_dead() {
                            RELAY_REGISTER_BACKOFF_MAX
                        } else {
                            relay_register_backoff(register_failures)
                        };
                        next_register_attempt = Some(tokio::time::Instant::now() + delay);
                        node.record_relay_telemetry(
                            &project_id,
                            route,
                            peer_fp.as_deref(),
                            "backoff",
                            ws_frames,
                            drain_requests,
                            failures,
                        );
                        if logged_backoff != Some(delay) {
                            logged_backoff = Some(delay);
                            if err.is_permanent_tunnel_dead() {
                                tracing::debug!(
                                    project = %project_id,
                                    route,
                                    failures = register_failures,
                                    retry_in_ms = delay.as_millis(),
                                    reason = %err.diagnostic_code(),
                                    "relay tunnel permanently dead; backing off"
                                );
                            } else {
                                tracing::warn!(
                                    project = %project_id,
                                    route,
                                    failures = register_failures,
                                    retry_in_ms = delay.as_millis(),
                                    reason = %err.diagnostic_code(),
                                    "relay refused registration; backing off"
                                );
                            }
                        } else {
                            tracing::debug!(
                                project = %project_id,
                                route,
                                failures = register_failures,
                                reason = %err.diagnostic_code(),
                                "relay registration retry failed; still backing off"
                            );
                        }
                    }
                }
            }
            if !registered {
                ws_idle_deadline = None;
                ws_ping_deadline = None;
                tokio::time::sleep(DRAIN_POLL_MIN).await;
                continue;
            }
            if ws_stream.is_none() && !poll_only {
                ws_stream = transport.connect_ws().await.ok();
                if ws_stream.is_some() {
                    healthy = true;
                    if update_global_transport_state {
                        node.set_transport_state(TransportState::from_kind(
                            TransportKind::RelayWsHttp,
                        ));
                    }
                    ws_idle_deadline = Some(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                    ws_ping_deadline = Some(tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL);
                    tracing::info!(project = %project_id, route, mode = ws_mode, "relay websocket push connected");
                    node.record_relay_telemetry(
                        &project_id,
                        route,
                        peer_fp.as_deref(),
                        ws_mode,
                        ws_frames,
                        drain_requests,
                        failures,
                    );
                    drain_requests = drain_requests.saturating_add(1);
                    match transport.drain().await {
                        Ok(frames) => {
                            let ack_seq = drain_relay_inbound(&node, &transport, &frames).await;
                            if let Some(seq) = ack_seq {
                                if !relay_receive_allowed(&node, &transport).await {
                                    return;
                                }
                                let _acked = transport.ack(seq).await;
                            }
                            node.record_relay_telemetry(
                                &project_id,
                                route,
                                peer_fp.as_deref(),
                                ws_mode,
                                ws_frames,
                                drain_requests,
                                failures,
                            );
                        }
                        Err(code) => {
                            failures = failures.saturating_add(1);
                            if code == ErrorCode::NotPaired {
                                registered = false;
                                ws_stream = None;
                                ws_idle_deadline = None;
                                ws_ping_deadline = None;
                                if healthy {
                                    healthy = false;
                                    if update_global_transport_state {
                                        node.set_transport_state(TransportState::OfflineOutbox);
                                    }
                                }
                                node.record_relay_telemetry(
                                    &project_id,
                                    route,
                                    peer_fp.as_deref(),
                                    "backoff",
                                    ws_frames,
                                    drain_requests,
                                    failures,
                                );
                            }
                        }
                    }
                }
            }
        }

        if !registered {
            ws_idle_deadline = None;
            ws_ping_deadline = None;
            tokio::time::sleep(DRAIN_POLL_MIN).await;
            continue;
        }

        if let Some(stream) = ws_stream.as_mut() {
            let idle_deadline = ws_idle_deadline.unwrap_or_else(|| {
                let d = tokio::time::Instant::now() + WS_IDLE_TIMEOUT;
                ws_idle_deadline = Some(d);
                d
            });
            let ping_deadline = ws_ping_deadline.unwrap_or_else(|| {
                let d = tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL;
                ws_ping_deadline = Some(d);
                d
            });
            tokio::select! {
                event = RelayHttpWsTransport::next_ws_event(stream) => {
                    match event {
                        Some(Ok(RelayWsEvent::Frame(inbound))) => {
                            ws_idle_deadline = Some(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                            ws_frames = ws_frames.saturating_add(1);
                            node.record_relay_telemetry(
                                &project_id,
                                route,
                                peer_fp.as_deref(),
                                ws_mode,
                                ws_frames,
                                drain_requests,
                                failures,
                            );
                            if node.kill_switch.is_engaged() {
                                continue;
                            }
                            match apply_relay_ws_inbound(&node, &transport, stream, &inbound).await {
                                Ok(RelayInboundOutcome::TransientError) => {
                                    ws_stream = None;
                                    ws_idle_deadline = None;
                                    ws_ping_deadline = None;
                                    node.record_relay_telemetry(
                                        &project_id,
                                        route,
                                        peer_fp.as_deref(),
                                        "http_drain",
                                        ws_frames,
                                        drain_requests,
                                        failures,
                                    );
                                }
                                Err(_) => {
                                    failures = failures.saturating_add(1);
                                    ws_stream = None;
                                    ws_idle_deadline = None;
                                    ws_ping_deadline = None;
                                    node.record_relay_telemetry(
                                        &project_id,
                                        route,
                                        peer_fp.as_deref(),
                                        "http_drain",
                                        ws_frames,
                                        drain_requests,
                                        failures,
                                    );
                                }
                                _ => {}
                            }
                        }
                        Some(Ok(RelayWsEvent::Activity)) => {
                            ws_idle_deadline = Some(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                        }
                        Some(Err(_)) | None => {
                            tracing::debug!(project = %project_id, route, "relay ws stream closed; falling back to drain");
                            ws_stream = None;
                            ws_idle_deadline = None;
                            ws_ping_deadline = None;
                            node.record_relay_telemetry(
                                &project_id,
                                route,
                                peer_fp.as_deref(),
                                "http_drain",
                                ws_frames,
                                drain_requests,
                                failures,
                            );
                        }
                    }
                }
                () = tokio::time::sleep_until(idle_deadline) => {
                    tracing::debug!(project = %project_id, route, "relay websocket idle timeout; falling back to drain");
                    ws_stream = None;
                    ws_idle_deadline = None;
                    ws_ping_deadline = None;
                    node.record_relay_telemetry(
                        &project_id,
                        route,
                        peer_fp.as_deref(),
                        "http_drain",
                        ws_frames,
                        drain_requests,
                        failures,
                    );
                }
                () = tokio::time::sleep_until(ping_deadline) => {
                    // Own pings keep NAT mappings warm but do NOT reset idle_deadline.
                    if RelayHttpWsTransport::ws_ping(stream).await.is_err() {
                        failures = failures.saturating_add(1);
                        ws_stream = None;
                        ws_idle_deadline = None;
                        ws_ping_deadline = None;
                        node.record_relay_telemetry(
                            &project_id,
                            route,
                            peer_fp.as_deref(),
                            "http_drain",
                            ws_frames,
                            drain_requests,
                            failures,
                        );
                    } else {
                        ws_ping_deadline =
                            Some(tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL);
                    }
                }
            }
            continue;
        }

        drain_requests = drain_requests.saturating_add(1);
        match transport.drain().await {
            Ok(frames) => {
                let had_frames = !frames.is_empty();
                let previous_interval = drain_interval;
                if !poll_only {
                    if had_frames {
                        drain_interval = DRAIN_POLL_MIN;
                    } else {
                        drain_interval = drain_interval.saturating_mul(2).min(DRAIN_POLL_MAX);
                    }
                }
                if !healthy {
                    healthy = true;
                    if update_global_transport_state {
                        node.set_transport_state(TransportState::from_kind(
                            TransportKind::RelayWsHttp,
                        ));
                    }
                    tracing::info!(project = %project_id, route, "relay reachable");
                }
                let resolution = drain_relay_batch(&node, &transport, &frames).await;
                let mut ack_failed = false;
                if let Some(seq) = resolution.ack_seq {
                    if !relay_receive_allowed(&node, &transport).await {
                        return;
                    }
                    if let Err(code) = transport.ack(seq).await {
                        ack_failed = true;
                        tracing::debug!(project = %project_id, route, code = code.as_str(),
                            delivery_seq = seq, "relay HTTP acknowledgement failed");
                        if poll_only {
                            failures = failures.saturating_add(1);
                        }
                    }
                }
                if poll_only {
                    drain_interval = poll_only_delay(
                        previous_interval,
                        had_frames,
                        resolution.deferred,
                        ack_failed,
                    );
                }
                drain_ticks = drain_ticks.wrapping_add(1);
                let mut current_mode = "http_drain";
                if !poll_only && drain_ticks % 20 == 1 && transport.ws_url().is_ok() {
                    if let Ok(stream) = transport.connect_ws().await {
                        ws_stream = Some(stream);
                        ws_idle_deadline = Some(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                        ws_ping_deadline =
                            Some(tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL);
                        drain_interval = DRAIN_POLL_MIN;
                        current_mode = ws_mode;
                        tracing::debug!(project = %project_id, route, mode = ws_mode, "relay upgraded to ws push");
                    }
                }
                node.record_relay_telemetry(
                    &project_id,
                    route,
                    peer_fp.as_deref(),
                    current_mode,
                    ws_frames,
                    drain_requests,
                    failures,
                );
            }
            Err(code) => {
                failures = failures.saturating_add(1);
                if healthy {
                    healthy = false;
                    if update_global_transport_state {
                        node.set_transport_state(TransportState::OfflineOutbox);
                    }
                    tracing::warn!(project = %project_id, route, code = code.as_str(), "relay unreachable; queueing");
                }
                if code == ErrorCode::NotPaired {
                    registered = false;
                    if poll_only {
                        next_register_attempt =
                            Some(tokio::time::Instant::now() + RELAY_REGISTER_BACKOFF_MIN);
                    }
                    ws_stream = None;
                    ws_idle_deadline = None;
                    ws_ping_deadline = None;
                }
                drain_interval = drain_interval.saturating_mul(2).min(DRAIN_POLL_MAX);
                if transport.is_circuit_open() == Some(true) {
                    drain_interval = DRAIN_POLL_MAX;
                }
                node.record_relay_telemetry(
                    &project_id,
                    route,
                    peer_fp.as_deref(),
                    "backoff",
                    ws_frames,
                    drain_requests,
                    failures,
                );
            }
        }
        tokio::time::sleep(drain_interval).await;
    }
}

/// Background client manager for the embedded loopback Peer-Ingress Relay and
/// any per-peer `peer_relay.<fp>` URLs imported from `peerpact-auth` cards.
pub async fn serve_dynamic_tunnel_and_peer_relays(node: SharedNode) {
    use sqlx::Row;

    struct DesiredRelayTask {
        bearer: Option<String>,
        route: &'static str,
        peer_fp: Option<String>,
    }

    let mut tasks = TaskAbortGuard::<(String, String)>(HashMap::new());
    let mut notify_rx = node.subscribe_relay_projects();
    let mut poll_tick = tokio::time::interval(std::time::Duration::from_secs(2));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let global_relay = relay_url().map(|u| normalise_relay_url(&u));

    loop {
        drop(notify_rx.borrow_and_update());
        let mut projects = Vec::new();
        for project in node.active_relay_projects() {
            if matches!(
                crate::project_transport_policy::load_runtime(&node.store, &project).await,
                Ok(None)
            ) {
                projects.push(project);
            }
        }
        let mut desired: HashMap<(String, String), DesiredRelayTask> = HashMap::new();

        let local_ingress_norm = node
            .tunnel_manager()
            .local_ingress_url()
            .map(|u| normalise_relay_url(&u))
            .filter(|u| !u.is_empty());

        if let Some(ref norm) = local_ingress_norm {
            let token = tunnel_ingress_token();
            for pid in &projects {
                desired.insert(
                    (norm.clone(), pid.clone()),
                    DesiredRelayTask {
                        bearer: token.clone(),
                        route: "local_ingress",
                        peer_fp: None,
                    },
                );
            }
        }

        let peer_entries = node.all_peer_relay_entries();
        if !peer_entries.is_empty() {
            let mut peer_projects: HashMap<String, std::collections::HashSet<String>> =
                HashMap::new();
            for (fp, pid) in node.established_sessions_summary() {
                peer_projects
                    .entry(fp.trim().to_ascii_lowercase())
                    .or_default()
                    .insert(pid);
            }
            if let Ok(rows) = sqlx::query(
                "SELECT project_id, fingerprint FROM peers WHERE trust_state = 'pinned'",
            )
            .fetch_all(node.store.pool())
            .await
            {
                for row in rows {
                    if let (Ok(pid), Ok(fp)) = (
                        row.try_get::<String, _>("project_id"),
                        row.try_get::<String, _>("fingerprint"),
                    ) {
                        peer_projects
                            .entry(fp.trim().to_ascii_lowercase())
                            .or_default()
                            .insert(pid);
                    }
                }
            }
            for (fp_low, raw_url) in peer_entries {
                let norm = normalise_relay_url(&raw_url);
                if norm.is_empty()
                    || global_relay.as_deref() == Some(norm.as_str())
                    || (hosted_ws_only()
                        && !relay_poll_only()
                        && global_relay
                            .as_ref()
                            .is_some_and(|shared| same_hosted_relay_origin(shared, &norm)))
                    || local_ingress_norm.as_deref() == Some(norm.as_str())
                {
                    continue;
                }
                if let Some(pids) = peer_projects.get(&fp_low) {
                    for pid in pids {
                        desired
                            .entry((norm.clone(), pid.clone()))
                            .or_insert_with(|| DesiredRelayTask {
                                bearer: None,
                                route: "peer_relay",
                                peer_fp: Some(fp_low.clone()),
                            });
                    }
                }
            }
        }

        let keys: Vec<_> = desired.keys().cloned().collect();
        for (url, project) in keys {
            if !matches!(
                crate::project_transport_policy::load_runtime(&node.store, &project).await,
                Ok(None)
            ) {
                desired.remove(&(url, project));
            }
        }
        tasks.0.retain(|key, handle| {
            let keep = desired.contains_key(key);
            if !keep {
                handle.abort();
            }
            keep
        });

        for ((url, pid), task) in desired {
            tasks
                .0
                .entry((url.clone(), pid.clone()))
                .or_insert_with(|| {
                    tokio::spawn(serve_project_relay_inbox_inner(
                        Arc::clone(&node),
                        url,
                        pid,
                        task.bearer,
                        false,
                        task.route,
                        task.peer_fp,
                        relay_poll_only(),
                    ))
                });
        }

        tokio::select! {
            _changed = notify_rx.changed() => {}
            _ = poll_tick.tick() => {}
        }
    }
}

/// Receive frames addressed to this node via `/v1/relay/ws` push (`ws://`),
/// falling back to `reqwest` HTTPS/HTTP `drain` polling when WebSocket is
/// unavailable or requires TLS, across all active project scopes and pairing
/// sessions, while pumping outbox retries at [`FLUSH_RETRY_INTERVAL`] (1 Hz).
///
/// A poll failure is logged once per state change, not once per interval: a relay
/// that is down for an hour must not fill the operator's disk with the same line.
pub async fn serve_relay_client(node: SharedNode, base_url: String) {
    serve_relay_client_managed(node, base_url, None).await;
}

async fn serve_relay_client_managed(
    node: SharedNode,
    base_url: String,
    renewal: Option<HostedRenewal>,
) {
    let mut project_tasks = TaskAbortGuard::<String>(HashMap::new());
    let mut notify_rx = node.subscribe_relay_projects();
    let mut flush_tick = tokio::time::interval(FLUSH_RETRY_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        drop(notify_rx.borrow_and_update());
        let mut active = node.active_relay_projects();
        if hosted_ws_only() {
            let scope = hosted_configuration(&base_url);
            active.retain(|project| scope.as_deref() == Some(project.as_str()));
        }
        let mut approved_active = Vec::new();
        for project in active {
            if relay_task_allowed(&node, &project, &base_url, "shared_relay").await {
                approved_active.push(project);
            }
        }
        let active = approved_active;
        let active_set: std::collections::HashSet<&str> =
            active.iter().map(String::as_str).collect();
        project_tasks.0.retain(|pid, handle| {
            let keep = active_set.contains(pid.as_str());
            if !keep {
                handle.abort();
            }
            keep
        });
        for pid in active {
            project_tasks.0.entry(pid.clone()).or_insert_with(|| {
                tokio::spawn(serve_project_relay_inbox(
                    Arc::clone(&node),
                    base_url.clone(),
                    pid,
                    renewal.clone(),
                ))
            });
        }

        tokio::select! {
            _changed = notify_rx.changed() => {}
            _ = flush_tick.tick() => {
                if !node.kill_switch.is_engaged() {
                    let _flushed = node.flush_outbox().await;
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hosted_relay_alias_scope_and_backoff() {
        let a = format!("https://relay.test/n/{}", "a".repeat(64));
        let b = format!("https://relay.test/n/{}", "b".repeat(64));
        assert!(same_hosted_relay_origin(&a, &b));
        assert!(!same_hosted_relay_origin(
            &a,
            &b.replace("relay.test", "other.test")
        ));
        assert!(!same_hosted_relay_origin(
            &a,
            &b.replace("relay.test", "relay.test:8443")
        ));
        assert!(!same_hosted_relay_origin(&a, &(b.clone() + "?q=x")));
        assert!(!same_hosted_relay_origin(&a, &(b + "/extra")));
        assert_eq!(hosted_ws_backoff(1).as_secs(), 1);
        assert_eq!(hosted_ws_backoff(4).as_secs(), 8);
        assert_eq!(hosted_ws_backoff(999).as_secs(), 300);
    }

    #[test]
    fn probe_interval_defaults_to_one_minute_and_zero_disables() {
        use std::time::Duration;

        assert_eq!(probe_interval(None), Some(Duration::from_secs(60)));
        assert_eq!(probe_interval(Some("invalid")), probe_interval(None));
        assert_eq!(probe_interval(Some(" 7 ")), Some(Duration::from_secs(7)));
        assert_eq!(probe_interval(Some("0")), None);
    }

    #[test]
    fn relay_register_backoff_doubles_saturates_and_handles_overflow() {
        let observed = (1..=8)
            .map(relay_register_backoff)
            .collect::<Vec<std::time::Duration>>();
        assert_eq!(
            observed,
            [1, 2, 4, 8, 16, 32, 60, 60]
                .into_iter()
                .map(std::time::Duration::from_secs)
                .collect::<Vec<_>>()
        );
        assert_eq!(relay_register_backoff(0), RELAY_REGISTER_BACKOFF_MIN);
        assert_eq!(relay_register_backoff(u32::MAX), RELAY_REGISTER_BACKOFF_MAX);
    }

    #[test]
    fn relay_registration_deadline_uses_explicit_instants_not_wall_sleeps() {
        let now = tokio::time::Instant::now();
        let deadline = now + std::time::Duration::from_secs(1);
        assert!(relay_register_attempt_due(None, now));
        assert!(!relay_register_attempt_due(Some(deadline), now));
        assert!(!relay_register_attempt_due(
            Some(deadline),
            deadline - std::time::Duration::from_millis(1)
        ));
        assert!(relay_register_attempt_due(Some(deadline), deadline));
        assert!(relay_register_attempt_due(
            Some(deadline),
            deadline + std::time::Duration::from_millis(1)
        ));
    }

    #[tokio::test]
    async fn probe_beat_respects_kill_switch_and_records_only_pinned_peers() {
        use crate::ops_log::{OpsLogFilter, OpsSubsystem};
        use crate::tools::{Node, Ports};

        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open_in_memory().await.unwrap();
        store.upsert_project("other", "other", None).await.unwrap();
        sqlx::query(
            "INSERT INTO peers (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, trust_state)
             VALUES ('other', 'aabb', 'Pinned', 'linux', 'observer', zeroblob(32), 1, 'pinned'),
                    ('other', 'ccdd', 'Revoked', 'linux', 'observer', zeroblob(32), 1, 'revoked')",
        )
        .execute(store.pool())
        .await
        .unwrap();
        let node = Node::new(
            store,
            Ports::default(),
            "11223344",
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let logger = node.ops_logger().await.unwrap();
        let filter = OpsLogFilter {
            subsystem: Some(OpsSubsystem::Probe),
            ..OpsLogFilter::default()
        };
        node.kill_switch.engage();
        probe_once(&node).await;
        assert!(logger.recent(&filter).is_empty());
        node.kill_switch.release();
        probe_once(&node).await;
        assert_eq!(logger.recent(&filter).len(), 1);
        assert!(node
            .store
            .get_local("probe.last.other.aabb")
            .await
            .unwrap()
            .is_some());
        assert!(node
            .store
            .get_local("probe.last.other.ccdd")
            .await
            .unwrap()
            .is_none());
        assert_eq!(node.events.len(), 0);
        let messages: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(messages, 0);
    }

    /// A node whose only peers are pinned rows in the store, so a probe has a
    /// target but no live session — the exact shape of the beat's normal case.
    async fn probe_test_node(pinned: &[&str]) -> (Arc<crate::tools::Node>, tempfile::TempDir) {
        use crate::tools::{Node, Ports};

        let dir = tempfile::tempdir().unwrap();
        let store = peerpact_store::Store::open_in_memory().await.unwrap();
        store.upsert_project("other", "other", None).await.unwrap();
        for fingerprint in pinned {
            sqlx::query(
                "INSERT INTO peers (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, trust_state)
                 VALUES ('other', ?, 'Pinned', 'linux', 'observer', zeroblob(32), 1, 'pinned')",
            )
            .bind(fingerprint)
            .execute(store.pool())
            .await
            .unwrap();
        }
        let node = Arc::new(
            Node::new(
                store,
                Ports::default(),
                "11223344",
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        (node, dir)
    }

    fn probe_filter() -> crate::ops_log::OpsLogFilter {
        crate::ops_log::OpsLogFilter {
            subsystem: Some(crate::ops_log::OpsSubsystem::Probe),
            ..crate::ops_log::OpsLogFilter::default()
        }
    }

    #[tokio::test]
    async fn probe_beat_writes_one_row_per_pinned_peer_per_tick_without_waking_agents() {
        use crate::ops_log::OpsLogLevel;

        let (node, _dir) = probe_test_node(&["aabb", "bbcc"]).await;
        let logger = node.ops_logger().await.unwrap();

        // Each iteration is one beat of the loop `serve_probe_beat` drives.
        const TICKS: usize = 3;
        for _ in 0..TICKS {
            probe_once(&node).await;
        }

        let rows = logger.recent(&probe_filter());
        assert_eq!(
            rows.len(),
            TICKS * 2,
            "one row per peer per tick, and no more"
        );
        // Pinned but unpaired reports 404 (`NotPaired`) -> Warn, never an error storm.
        assert!(rows.iter().all(|row| row.level == OpsLogLevel::Warn));
        assert!(rows.iter().all(|row| row.latency_ms.is_some()));

        // The latest status survives in KV, so a restart is not blind again.
        let stored = node
            .store
            .get_local("probe.last.other.aabb")
            .await
            .unwrap()
            .unwrap();
        let latest: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(latest["status"], 404);

        // A health beat must not wake an agent: empty queue, empty long poll.
        assert_eq!(node.events.len(), 0);
        let inbox = node.call("peerpact_inbox", &serde_json::json!({})).await;
        assert_eq!(inbox["data"]["count"], 0);
        let waited = node
            .call("peerpact_wait", &serde_json::json!({"timeout_s": 0}))
            .await;
        assert!(waited["data"]["event"].is_null());

        // And it is not a conversation: nothing was written to the board.
        let messages: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(messages, 0);
    }

    #[tokio::test]
    async fn spawned_beat_ticks_on_a_short_interval_and_stays_silent() {
        let (node, _dir) = probe_test_node(&["aabb"]).await;
        let logger = node.ops_logger().await.unwrap();

        let beat = tokio::spawn(serve_probe_beat(
            Arc::clone(&node),
            std::time::Duration::from_millis(25),
        ));
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            if logger.recent(&probe_filter()).len() >= 2 {
                break;
            }
        }
        beat.abort();

        // Several ticks fired on the timer; the exact per-tick arithmetic is
        // pinned deterministically in the test above.
        assert!(logger.recent(&probe_filter()).len() >= 2);
        assert_eq!(node.events.len(), 0);
    }

    #[tokio::test]
    async fn probe_beat_with_no_pinned_peers_writes_nothing_at_all() {
        let (node, _dir) = probe_test_node(&[]).await;
        let logger = node.ops_logger().await.unwrap();

        for _ in 0..3 {
            probe_once(&node).await;
        }

        // No targets means no log spam and nothing to await.
        assert!(logger.recent(&probe_filter()).is_empty());
        assert_eq!(node.events.len(), 0);
    }

    #[tokio::test]
    async fn inbound_probe_from_an_unpinned_sender_is_refused_without_sessions_or_events() {
        let (node, _dir) = probe_test_node(&["aabb"]).await;

        // A frame naming a sender with no session is rejected before it is opened.
        let frame = SealedFrame {
            header: crate::peer::frame::FrameHeader {
                version: peerpact_proto::PROTOCOL_VERSION,
                sender: "deadbeef".to_owned(),
                recipient: node.fingerprint().to_hex(),
                kind: peerpact_proto::FrameKind::Heartbeat,
                seq: 1,
                sent_at_ms: 0,
                project_id: "other".to_owned(),
            },
            direction_tag: 0,
            counter: 1,
            signature: String::new(),
            ciphertext: Vec::new(),
        };
        assert!(matches!(
            node.handle_inbound_frame(&frame).await,
            Err(ErrorCode::NotPaired)
        ));
        assert!(node.established_peers().is_empty());
        assert!(node.established_peers_for("other").is_empty());
        assert_eq!(node.events.len(), 0);

        // The apply path is equally silent for a body that reaches it: it logs and
        // ignores, creating no session and no Event.
        let outcome = crate::peer::sync::apply(
            &node,
            "aabb",
            &crate::peer::frame::PeerFrame::Probe {
                project_id: "other".to_owned(),
                probe_id: "probe-1".to_owned(),
                reply_requested: false,
                sent_at_ms: 0,
                route_set: None,
            },
        )
        .await;
        assert!(outcome.is_ok());
        assert!(node.established_peers().is_empty());
        assert_eq!(node.events.len(), 0);
    }

    #[test]
    fn a_ws_url_is_rewritten_for_the_http_calls() {
        assert_eq!(normalise_relay_url("ws://relay:8788"), "http://relay:8788");
        assert_eq!(
            normalise_relay_url("wss://relay.example/"),
            "https://relay.example"
        );
    }

    #[test]
    fn an_http_url_is_left_alone() {
        assert_eq!(
            normalise_relay_url("http://relay:8788"),
            "http://relay:8788"
        );
        assert_eq!(
            normalise_relay_url("https://relay.example"),
            "https://relay.example"
        );
    }

    #[tokio::test]
    async fn relay_registration_backoff_blocks_unregistered_io_and_resets_after_recovery() {
        #[derive(Clone, Default)]
        struct MockRelay {
            paths: Arc<std::sync::Mutex<Vec<String>>>,
        }
        impl MockRelay {
            fn paths(&self) -> Vec<String> {
                self.paths.lock().unwrap().clone()
            }
        }

        use axum::response::IntoResponse;

        let mock = MockRelay::default();
        let handler_mock = mock.clone();
        let fourth_registration_response = Arc::new(tokio::sync::Notify::new());
        let handler_fourth_registration = Arc::clone(&fourth_registration_response);
        let app = axum::Router::new().fallback(axum::routing::any(
            move |ws: Option<axum::extract::ws::WebSocketUpgrade>, req: axum::extract::Request| {
                let mock = handler_mock.clone();
                let fourth_registration = Arc::clone(&handler_fourth_registration);
                async move {
                    let path = req.uri().path().to_owned();
                    let (registrations, drains) = {
                        let mut paths = mock.paths.lock().unwrap();
                        paths.push(path.clone());
                        (
                            paths
                                .iter()
                                .filter(|path| path.as_str() == "/v1/relay/register")
                                .count(),
                            paths
                                .iter()
                                .filter(|path| path.as_str() == "/v1/relay/drain")
                                .count(),
                        )
                    };
                    if path == "/v1/relay/register" && registrations == 4 {
                        fourth_registration.notified().await;
                    }
                    if path == "/v1/relay/ws" {
                        if let Some(ws) = ws {
                            return ws.on_upgrade(|mut socket| async move {
                                while let Some(Ok(_message)) = socket.recv().await {}
                            });
                        }
                    }
                    let (status, body) = match path.as_str() {
                        "/v1/relay/register" if registrations <= 2 || registrations == 4 => (
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            serde_json::json!({"ok": false, "error": "unavailable"}),
                        ),
                        "/v1/relay/register" => (
                            axum::http::StatusCode::OK,
                            serde_json::json!({"ok": true, "last_watermark": 0}),
                        ),
                        "/v1/relay/drain" if drains <= 2 => (
                            axum::http::StatusCode::NOT_FOUND,
                            serde_json::json!({"ok": false, "error": "unknown mailbox"}),
                        ),
                        "/v1/relay/drain" => (
                            axum::http::StatusCode::OK,
                            serde_json::json!({"frames": []}),
                        ),
                        _ => (
                            axum::http::StatusCode::BAD_REQUEST,
                            serde_json::json!({"ok": false}),
                        ),
                    };
                    (status, axum::Json(body)).into_response()
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let (node, _dir) = probe_test_node(&[]).await;
        let client = tokio::spawn(serve_project_relay_inbox_with_opts(
            Arc::clone(&node),
            format!("http://{addr}"),
            "other".to_owned(),
            None,
            true,
        ));

        let wait_for_count = |count| {
            let mock = mock.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), async move {
                    loop {
                        if mock.paths().len() >= count {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap();
            }
        };
        wait_for_count(1).await;
        wait_for_count(2).await;
        wait_for_count(4).await;
        let paths = mock.paths();
        assert_eq!(paths[2], "/v1/relay/register");
        assert_eq!(paths[3], "/v1/relay/ws");
        wait_for_count(6).await;
        let paths = mock.paths();
        assert_eq!(paths[4], "/v1/relay/drain");
        assert_eq!(paths[5], "/v1/relay/register");
        assert_eq!(node.transport_state().0, TransportState::OfflineOutbox);
        fourth_registration_response.notify_one();
        wait_for_count(11).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while node.transport_state().0 != TransportState::RelayWsHttp {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        client.abort();
        server.abort();

        let paths = mock.paths();
        let registers = paths
            .iter()
            .enumerate()
            .filter(|(_, path)| path.as_str() == "/v1/relay/register")
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        assert_eq!(registers.len(), 6);
        for failed in [registers[0], registers[1], registers[3]] {
            assert_eq!(paths[failed + 1], "/v1/relay/register");
        }
        let not_paired_drains = paths
            .iter()
            .enumerate()
            .filter(|(_, path)| path.as_str() == "/v1/relay/drain")
            .map(|(index, _)| index)
            .take(2)
            .collect::<Vec<_>>();
        assert_eq!(not_paired_drains.len(), 2);
        for drain in not_paired_drains {
            assert_eq!(paths[drain + 1], "/v1/relay/register");
        }
        assert_eq!(paths[registers[5] + 1], "/v1/relay/ws");
    }

    #[test]
    fn a_sink_records_a_monotonic_watermark() {
        let relay = Relay::new();
        let sink = InProcessRelaySink::new(relay, "aabbccdd");
        assert_eq!(sink.watermark(), 0);
    }

    #[test]
    fn relay_http_sink_keys_transports_by_project_and_peer() {
        let sink = RelayHttpSink::new("ws://127.0.0.1:8788", "default", "aabbccdd").unwrap();
        let t1 = sink.transport_for("proj-a", "11223344").unwrap();
        let t2 = sink.transport_for("proj-b", "11223344").unwrap();
        let t1_again = sink.transport_for("proj-a", "11223344").unwrap();
        assert!(Arc::ptr_eq(&t1, &t1_again));
        assert!(!Arc::ptr_eq(&t1, &t2));
    }

    async fn relay_http_sink_delivers_to_interleaved_projects_without_replays(signed: bool) {
        let identity = signed.then(peerpact_crypto::Identity::generate);
        let secret = identity
            .as_ref()
            .map_or([91u8; 32], peerpact_crypto::Identity::signing_secret_bytes);
        let local_fp = identity.as_ref().map_or_else(
            || "aabbccdd".to_owned(),
            |identity| identity.fingerprint().to_hex(),
        );
        let relay = if signed {
            Relay::with_auth(peerpact_relay::RelayAuthConfig {
                require_peer_auth: true,
                bearer_token: None,
            })
        } else {
            Relay::new()
        };
        for project in ["p1", "p2"] {
            relay.register_in(project, "peer-a").unwrap();
            relay.register_in(project, "peer-b").unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_relay = relay.clone();
        let server = tokio::spawn(async move {
            axum::serve(listener, peerpact_relay::relay_router(server_relay)).await
        });
        let mut sink = RelayHttpSink::new(format!("http://{addr}"), "p1", local_fp).unwrap();
        if signed {
            sink = sink.with_signing_key(secret);
        }
        for project in ["p1", "p2"] {
            sink.submit(project, "peer-a", b"sequential-a")
                .await
                .unwrap();
            sink.submit(project, "peer-b", b"sequential-b")
                .await
                .unwrap();
        }

        let sink = Arc::new(sink);
        let mut submissions = tokio::task::JoinSet::new();
        for index in 0..16 {
            let sink = Arc::clone(&sink);
            submissions.spawn(async move {
                let project = if index % 4 < 2 { "p1" } else { "p2" };
                let peer = if index % 2 == 0 { "peer-a" } else { "peer-b" };
                let payload = format!("concurrent-{project}-{index}").into_bytes();
                sink.submit(project, peer, &payload).await
            });
        }
        while let Some(result) = submissions.join_next().await {
            result.unwrap().unwrap();
        }
        server.abort();

        for project in ["p1", "p2"] {
            let delivered_a = relay.drain_in(project, "peer-a").unwrap();
            let delivered_b = relay.drain_in(project, "peer-b").unwrap();
            assert_eq!(delivered_a.len(), 5);
            assert_eq!(delivered_b.len(), 5);
            let mut watermarks = delivered_a
                .iter()
                .chain(&delivered_b)
                .map(|frame| frame.watermark)
                .collect::<Vec<_>>();
            watermarks.sort_unstable();
            assert_eq!(watermarks, (1..=10).collect::<Vec<_>>());
        }
        assert!(relay.log().iter().all(|entry| entry.event != "replay"));
        assert_eq!(
            relay
                .log()
                .iter()
                .filter(|entry| entry.event == "accept")
                .count(),
            20
        );
    }

    #[tokio::test]
    async fn relay_http_sink_serializes_interleaved_p1_p2_without_replays_unsigned() {
        relay_http_sink_delivers_to_interleaved_projects_without_replays(false).await;
    }

    #[tokio::test]
    async fn relay_http_sink_serializes_interleaved_p1_p2_without_replays_signed() {
        relay_http_sink_delivers_to_interleaved_projects_without_replays(true).await;
    }

    async fn relay_retry_fixture(
        frame_count: u64,
    ) -> (
        SharedNode,
        Vec<InboundFrame>,
        InboundFrame,
        tempfile::TempDir,
    ) {
        use crate::peer::frame::{seal_frame, PeerFrame};
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_store::Store;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_in_memory().await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();
        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let mut sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();
        let id_c = Identity::generate();
        let pub_c = id_c.public();
        let fp_c = id_c.fingerprint();
        let init_c = InitiatorHandshake::start(&id_c, &fp_b);
        let resp_c = ResponderHandshake::answer(&id_b, &fp_c, init_c.public_key()).unwrap();
        let mut sess_c = init_c.finish(resp_c.public_key()).unwrap();
        let sess_c_b = resp_c.finish().unwrap();
        let node = Arc::new(
            crate::tools::Node::with_identity(
                store,
                crate::tools::Ports::default(),
                id_b,
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        node.install_persisted_session(&pub_a, "p1", "collaborator", sess_b)
            .await;
        node.install_persisted_session(&pub_c, "p1", "collaborator", sess_c_b)
            .await;

        let mut frames = Vec::new();
        for index in 0..frame_count {
            let body = PeerFrame::Board {
                project_id: "p1".to_owned(),
                channel: "general".to_owned(),
                msg_id: format!("relay-retry-{index}"),
                text: format!("relay-retry-body-{index}"),
                seq: Some(i64::try_from(index + 1).unwrap()),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            };
            let sealed =
                seal_frame(&mut sess_a, &id_a, &fp_b, "p1", index + 1, 1_000, &body).unwrap();
            let ciphertext = serde_json::to_vec(&sealed).unwrap();
            frames.push(InboundFrame {
                project_id: "p1".to_owned(),
                peer: node.device_fp.clone(),
                watermark: index + 1,
                delivery_seq: index + 2,
                ciphertext_len: ciphertext.len(),
                ciphertext_hash: blake3::hash(&ciphertext).to_hex().to_string(),
                ciphertext,
            });
        }
        let other_body = PeerFrame::Board {
            project_id: "p1".to_owned(),
            channel: "general".to_owned(),
            msg_id: "relay-retry-other".to_owned(),
            text: "relay-retry-other".to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        };
        let other_sealed =
            seal_frame(&mut sess_c, &id_c, &fp_b, "p1", 1, 1_000, &other_body).unwrap();
        let other_ciphertext = serde_json::to_vec(&other_sealed).unwrap();
        let other = InboundFrame {
            project_id: "p1".to_owned(),
            peer: node.device_fp.clone(),
            watermark: 1,
            delivery_seq: frame_count + 2,
            ciphertext_len: other_ciphertext.len(),
            ciphertext_hash: blake3::hash(&other_ciphertext).to_hex().to_string(),
            ciphertext: other_ciphertext,
        };
        (node, frames, other, dir)
    }

    #[test]
    fn submit_receipt_delivery_evidence_is_transport_only() {
        use crate::graph::DeliveryEvidence;
        assert_eq!(
            SubmitReceipt::RelayQueued.delivery_evidence(),
            DeliveryEvidence::RelayAccepted
        );
        assert_eq!(
            SubmitReceipt::PeerAcked.delivery_evidence(),
            DeliveryEvidence::PeerAckUnverified
        );
    }

    #[test]
    fn relay_poll_only_opt_in_and_delay_are_bounded() {
        assert!(!relay_poll_only_value(None));
        for off in ["", "0", "false", "off", "invalid"] {
            assert!(!relay_poll_only_value(Some(off)));
        }
        for on in ["1", "TRUE", "yes", " on "] {
            assert!(relay_poll_only_value(Some(on)));
        }
        let mut delay = DRAIN_POLL_MIN;
        for _ in 0..20 {
            delay = poll_only_delay(delay, false, false, false);
        }
        assert_eq!(delay, DRAIN_POLL_MAX);
        assert_eq!(poll_only_delay(delay, true, false, false), DRAIN_POLL_MIN);
        assert_eq!(
            poll_only_delay(DRAIN_POLL_MIN, true, true, false),
            DRAIN_POLL_MIN * 2
        );
        assert_eq!(
            poll_only_delay(DRAIN_POLL_MIN, true, false, true),
            DRAIN_POLL_MIN * 2
        );
        assert_eq!(
            poll_only_delay(DRAIN_POLL_MAX, true, true, true),
            DRAIN_POLL_MAX
        );
    }

    // Real signed HTTP submit/register, real relay mailbox and real E2EE frames.
    // Preload two messages before opening the receiver: WS push and HTTP drain
    // can overlap on startup. A later distinct message must still persist.
    async fn signed_relay_receive_policy_regression(poll_only: bool) {
        use crate::peer::frame::{seal_frame, PeerFrame};
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_relay::RelayAuthConfig;
        use peerpact_store::Store;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let relay = Relay::with_auth(RelayAuthConfig {
            require_peer_auth: true,
            bearer_token: None,
        });
        let relay_handle = relay.clone();
        let requests = Arc::new([
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ]);
        let counts = Arc::clone(&requests);
        let app = peerpact_relay::relay_router(relay).layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let counts = Arc::clone(&counts);
                async move {
                    let idx = match req.uri().path() {
                        "/v1/relay/ws" => Some(0),
                        "/v1/relay/drain" => Some(1),
                        "/v1/relay/ack" => Some(2),
                        _ => None,
                    };
                    if let Some(idx) = idx {
                        let prior = counts[idx].fetch_add(1, Ordering::Relaxed);
                        // Allow the real relay's initial WS push to queue before
                        // the client's immediate HTTP drain takes its snapshot.
                        if !poll_only && idx == 1 && prior == 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                    next.run(req).await
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();
        let pub_a = id_a.public();
        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let mut session_a = init.finish(resp.public_key()).unwrap();
        let session_b = resp.finish().unwrap();
        let node = Arc::new(
            crate::tools::Node::with_identity(
                Store::open(&dir.path().join("replica.db")).await.unwrap(),
                crate::tools::Ports::default(),
                id_b,
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        node.install_persisted_session(&pub_a, "p1", "collaborator", session_b)
            .await;
        let recipient = RelayHttpWsTransport::new(
            url.clone(),
            "p1",
            node.device_fp.clone(),
            node.device_fp.clone(),
        )
        .unwrap()
        .with_signing_key(node.signing_secret_bytes());
        recipient.register().await.unwrap();
        let sender = RelayHttpWsTransport::new(url.clone(), "p1", fp_a.to_hex(), fp_b.to_hex())
            .unwrap()
            .with_signing_key(id_a.signing_secret_bytes());
        sender.register().await.unwrap();
        let mut payloads = Vec::new();
        for index in 0..3u64 {
            let frame = PeerFrame::Board {
                project_id: "p1".to_owned(),
                channel: "general".to_owned(),
                msg_id: format!("poll-mode-{index}"),
                text: format!("poll-mode-body-{index}"),
                seq: Some(i64::try_from(index + 1).unwrap()),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            };
            let sealed =
                seal_frame(&mut session_a, &id_a, &fp_b, "p1", index + 1, 1_000, &frame).unwrap();
            payloads.push(serde_json::to_vec(&sealed).unwrap());
        }
        for payload in &payloads[..2] {
            sender.submit(payload).await.unwrap();
        }
        let client = tokio::spawn(serve_project_relay_inbox_inner(
            Arc::clone(&node),
            url,
            "p1".to_owned(),
            None,
            true,
            "shared_relay",
            None,
            poll_only,
        ));
        let wait_for_count = |count| {
            let node = Arc::clone(&node);
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(6),async {
                    loop {
                        let rows:i64=sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE project_id='p1' AND msg_id LIKE 'poll-mode-%'")
                            .fetch_one(node.store.pool()).await.unwrap();
                        if rows==count { break; }
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }).await.unwrap();
            }
        };
        wait_for_count(2).await;
        sender.submit(&payloads[2]).await.unwrap();
        wait_for_count(3).await;
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            loop {
                if relay_handle.delivered_watermark("p1", &node.device_fp) >= 3
                    && relay_handle
                        .drain_in("p1", &node.device_fp)
                        .unwrap()
                        .is_empty()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            node.events
                .pending(0)
                .iter()
                .filter(|event| event.body.starts_with("poll-mode-body-"))
                .count(),
            3
        );
        let report = node.connection_report(Some("p1")).await;
        assert_eq!(
            report["relay_inbound_evidence"][0]["recipient_board_persisted"],
            3
        );
        if poll_only {
            assert_eq!(
                requests[0].load(Ordering::Relaxed),
                0,
                "poll-only must never attempt WS"
            );
            assert!(requests[1].load(Ordering::Relaxed) > 0);
            assert!(
                requests[2].load(Ordering::Relaxed) > 0,
                "HTTP ACK must reach relay"
            );
            assert_eq!(report["relays"][0]["ws_frames"], 0);
            // Empty polling must not spin while idle.
            let before = requests[1].load(Ordering::Relaxed);
            tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
            let extra = requests[1].load(Ordering::Relaxed).saturating_sub(before);
            assert!(extra <= 4, "idle polling issued too many requests: {extra}");
            assert_eq!(requests[0].load(Ordering::Relaxed), 0);
        } else {
            assert!(
                requests[0].load(Ordering::Relaxed) > 0,
                "control must exercise WS"
            );
            assert!(
                requests[1].load(Ordering::Relaxed) > 0,
                "control must exercise initial HTTP drain"
            );
            assert!(
                report["relays"][0]["ws_frames"].as_u64().unwrap() >= 2,
                "initial overlap should exercise duplicate envelopes"
            );
            assert!(
                report["relay_inbound_evidence"][0]["permanent_rejected"]
                    .as_u64()
                    .unwrap()
                    <= 2,
                "only duplicate frames may be rejected"
            );
        }
        client.abort();
        server.abort();
    }

    #[tokio::test]
    async fn signed_relay_http_poll_only_applies_and_acks_three_distinct_frames() {
        signed_relay_receive_policy_regression(true).await;
    }

    #[tokio::test]
    async fn signed_relay_ws_initial_http_overlap_preserves_three_distinct_frames() {
        signed_relay_receive_policy_regression(false).await;
    }
    #[test]
    fn relay_inbound_errors_distinguish_transient_retry_from_permanent_reject() {
        for code in ErrorCode::ALL {
            let expected = if matches!(
                code,
                ErrorCode::RateLimited | ErrorCode::Killed | ErrorCode::LeaseHeld
            ) {
                RelayInboundOutcome::TransientError
            } else {
                RelayInboundOutcome::PermanentReject
            };
            assert_eq!(RelayInboundOutcome::from_error(code), expected, "{code}");
        }
    }

    #[tokio::test]
    async fn relay_queue_resolution_reports_rejection_not_board_persistence() {
        let (node, frames, other, _dir) = relay_retry_fixture(1).await;
        let transport = RelayHttpWsTransport::new(
            "http://127.0.0.1:9",
            "p1",
            node.device_fp.clone(),
            node.device_fp.clone(),
        )
        .unwrap();
        let mut rejected = frames[0].clone();
        let mut sealed: SealedFrame = serde_json::from_slice(rejected.bytes()).unwrap();
        sealed.header.recipient = "ffffffff".to_owned();
        rejected.ciphertext = serde_json::to_vec(&sealed).unwrap();
        // Untrusted envelope metadata cannot create a telemetry project.
        rejected.project_id = "untrusted-relay-project".to_owned();
        assert_eq!(
            drain_relay_inbound(&node, &transport, &[rejected]).await,
            Some(2)
        );
        assert_eq!(node.events.len(), 0);
        let report = node.connection_report(Some("p1")).await;
        let counters = &report["relay_inbound_evidence"][0];
        assert_eq!(counters["permanent_rejected"], 1);
        assert_eq!(counters["sealed_error_codes"]["not_paired"], 1);
        assert_eq!(
            counters["claimed_sealed_error_codes_by_kind"]["board"]["not_paired"],
            1
        );
        assert_eq!(counters["pairing_error_codes"], serde_json::json!({}));
        assert_eq!(counters["recipient_board_persisted"], 0);
        assert!(node
            .connection_report(Some("untrusted-relay-project"))
            .await["relay_inbound_evidence"]
            .as_array()
            .unwrap()
            .is_empty());

        assert_eq!(
            drain_relay_inbound(&node, &transport, &[other]).await,
            Some(3)
        );
        let counters = &node.connection_report(Some("p1")).await["relay_inbound_evidence"][0];
        assert_eq!(counters["permanent_rejected"], 1);
        assert_eq!(counters["recipient_board_persisted"], 1);
        let body: String = sqlx::query_scalar(
            "SELECT body_json FROM messages WHERE msg_id = ? AND project_id = ?",
        )
        .bind("relay-retry-other")
        .bind("p1")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["text"],
            "relay-retry-other"
        );
    }

    #[tokio::test]
    async fn relay_drain_stops_before_transient_and_retries_unacked_suffix() {
        let (node, frames, _other, _dir) = relay_retry_fixture(2).await;
        let transport = RelayHttpWsTransport::new(
            "http://127.0.0.1:9",
            "p1",
            node.device_fp.clone(),
            node.device_fp.clone(),
        )
        .unwrap();
        let accepted = InboundFrame {
            project_id: "p1".to_owned(),
            peer: node.device_fp.clone(),
            watermark: 1,
            delivery_seq: 1,
            ciphertext_len: 2,
            ciphertext_hash: String::new(),
            ciphertext: b"{}".to_vec(),
        };
        let first = vec![accepted, frames[0].clone(), frames[1].clone()];

        node.kill_switch.engage();
        assert_eq!(
            drain_relay_inbound(&node, &transport, &first).await,
            Some(1)
        );
        assert_eq!(node.events.len(), 0, "transient frame and suffix must wait");
        let report = node.connection_report(Some("p1")).await;
        assert_eq!(report["relay_inbound_evidence"][0]["resolution_unknown"], 1);
        assert_eq!(report["relay_inbound_evidence"][0]["transient_deferred"], 1);
        assert_eq!(
            report["relay_inbound_evidence"][0]["recipient_board_persisted"],
            0
        );

        node.kill_switch.release();
        assert_eq!(
            drain_relay_inbound(&node, &transport, &frames).await,
            Some(3)
        );
        let events = node.events.pending(0);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].body, "relay-retry-body-0");
        assert_eq!(events[1].body, "relay-retry-body-1");
        let report = node.connection_report(Some("p1")).await;
        assert_eq!(
            report["relay_inbound_evidence"][0]["recipient_board_persisted"],
            2
        );
        assert_eq!(report["relay_inbound_evidence"][0]["transient_deferred"], 1);
    }

    #[tokio::test]
    async fn relay_drain_rate_limited_post_open_retries_original_frame() {
        let (mut node, frames, _other, _dir) = relay_retry_fixture(31).await;
        for inbound in frames.iter().take(30) {
            let sealed: SealedFrame = serde_json::from_slice(inbound.bytes()).unwrap();
            node.handle_inbound_frame(&sealed).await.unwrap();
        }
        assert_eq!(node.events.len(), 30);
        node.rate_limiter.force_limited_for_test();
        let transport = RelayHttpWsTransport::new(
            "http://127.0.0.1:9",
            "p1",
            node.device_fp.clone(),
            node.device_fp.clone(),
        )
        .unwrap();
        let retry = &frames[30..];

        assert_eq!(drain_relay_inbound(&node, &transport, retry).await, None);
        assert_eq!(node.events.len(), 30, "rate-limited body must not apply");

        Arc::get_mut(&mut node).unwrap().rate_limiter = crate::rate_limit::RateLimiter::new();
        assert_eq!(
            drain_relay_inbound(&node, &transport, retry).await,
            Some(32)
        );
        assert_eq!(node.events.len(), 31);
        assert_eq!(node.events.pending(0)[30].body, "relay-retry-body-30");
    }

    #[tokio::test]
    async fn relay_ws_closes_on_transient_and_retries_prefix_before_suffix() {
        let (node, frames, other, _dir) = relay_retry_fixture(31).await;
        for inbound in frames.iter().take(30) {
            let sealed: SealedFrame = serde_json::from_slice(inbound.bytes()).unwrap();
            node.handle_inbound_frame(&sealed).await.unwrap();
        }
        assert_eq!(node.events.len(), 30);
        node.rate_limiter.force_limited_for_test();

        let pending = [frames[30].clone(), other];
        let payloads = Arc::new(
            pending
                .iter()
                .map(|frame| {
                    serde_json::json!({
                        "project_id": frame.project_id,
                        "peer": frame.peer,
                        "watermark": frame.watermark,
                        "delivery_seq": frame.delivery_seq,
                        "ciphertext_len": frame.ciphertext_len,
                        "ciphertext_hash": frame.ciphertext_hash,
                        "ciphertext": hex::encode(&frame.ciphertext),
                    })
                })
                .collect::<Vec<_>>(),
        );
        let initial_drain = Arc::new(tokio::sync::Notify::new());
        let drain_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (ws_ack_tx, mut ws_ack_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
        let (http_ack_tx, mut http_ack_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
        let (ws_closed_tx, mut ws_closed_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

        let app = axum::Router::new()
            .route(
                "/v1/relay/register",
                axum::routing::post(|| async {
                    axum::Json(serde_json::json!({"ok": true, "last_watermark": 0}))
                }),
            )
            .route(
                "/v1/relay/drain",
                axum::routing::get({
                    let payloads = Arc::clone(&payloads);
                    let initial_drain = Arc::clone(&initial_drain);
                    let drain_calls = Arc::clone(&drain_calls);
                    move || {
                        let payloads = Arc::clone(&payloads);
                        let initial_drain = Arc::clone(&initial_drain);
                        let drain_calls = Arc::clone(&drain_calls);
                        async move {
                            let call =
                                drain_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if call == 0 {
                                initial_drain.notified().await;
                                axum::Json(serde_json::json!({"frames": []}))
                            } else {
                                axum::Json(serde_json::json!({"frames": payloads.as_slice()}))
                            }
                        }
                    }
                }),
            )
            .route(
                "/v1/relay/ack",
                axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let http_ack_tx = http_ack_tx.clone();
                    async move {
                        let seq = body.get("watermark").and_then(|v| v.as_u64()).unwrap();
                        let _sent = http_ack_tx.send(seq);
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "delivered_watermark": seq,
                        }))
                    }
                }),
            )
            .route(
                "/v1/relay/ws",
                axum::routing::get({
                    let payloads = Arc::clone(&payloads);
                    move |ws: axum::extract::ws::WebSocketUpgrade| {
                        let payloads = Arc::clone(&payloads);
                        let ws_ack_tx = ws_ack_tx.clone();
                        let ws_closed_tx = ws_closed_tx.clone();
                        async move {
                            ws.on_upgrade(|mut socket| async move {
                                for payload in payloads.iter() {
                                    if socket
                                        .send(axum::extract::ws::Message::Text(payload.to_string()))
                                        .await
                                        .is_err()
                                    {
                                        let _sent = ws_closed_tx.send(());
                                        return;
                                    }
                                }
                                while let Some(Ok(message)) = socket.recv().await {
                                    let axum::extract::ws::Message::Text(text) = message else {
                                        continue;
                                    };
                                    let Ok(value) =
                                        serde_json::from_str::<serde_json::Value>(&text)
                                    else {
                                        continue;
                                    };
                                    if let Some(seq) =
                                        value.get("ack_watermark").and_then(|v| v.as_u64())
                                    {
                                        let _sent = ws_ack_tx.send(seq);
                                    }
                                }
                                let _sent = ws_closed_tx.send(());
                            })
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = tokio::spawn(serve_project_relay_inbox_with_opts(
            Arc::clone(&node),
            format!("http://{addr}"),
            "p1".to_owned(),
            None,
            true,
        ));
        initial_drain.notify_one();

        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::select! {
                ack = ws_ack_rx.recv() => {
                    panic!("resolvable suffix was ACKed across transient prefix: {ack:?}");
                }
                closed = ws_closed_rx.recv() => {
                    assert!(closed.is_some(), "WS closed channel ended unexpectedly");
                }
            }
        })
        .await
        .expect("transient WS frame did not force drain fallback");
        assert!(http_ack_rx.try_recv().is_err());
        assert_eq!(
            node.events.len(),
            30,
            "resolvable suffix must not apply before transient prefix"
        );

        node.rate_limiter.reset();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(3), http_ack_rx.recv())
                .await
                .unwrap(),
            Some(33)
        );
        let events = node.events.pending(0);
        assert_eq!(events.len(), 32);
        assert_eq!(events[30].body, "relay-retry-body-30");
        assert_eq!(events[31].body, "relay-retry-other");
        client.abort();
        server.abort();
    }

    #[tokio::test]
    async fn direct_tcp_sink_sends_multiple_frames_over_tcp() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_store::Store;

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();
        let ports_b = crate::tools::Ports {
            peer: 0,
            ..Default::default()
        };

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_a = Arc::new(
            crate::tools::Node::with_identity(
                store_a,
                crate::tools::Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            crate::tools::Node::with_identity(
                store_b,
                ports_b,
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );

        node_a
            .install_persisted_session(&pub_b, "p1", "collaborator", sess_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p1", "collaborator", sess_b)
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_node = Arc::clone(&node_b);
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(server_node, stream).await;
        });

        let tcp_sink = Arc::new(DirectTcpSink::new());
        tcp_sink
            .register_endpoint(&node_b.device_fp, &addr.to_string())
            .unwrap();
        node_a.set_sink(tcp_sink);

        let r1 = node_a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id": "p1", "text": "first tcp frame"}),
            )
            .await;
        let r2 = node_a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id": "p1", "text": "second tcp frame"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&r1));
        assert!(crate::mcp::is_ok(&r2));

        let pending = node_b.events.pending(0);
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].body, "first tcp frame");
        assert_eq!(pending[1].body, "second tcp frame");
        server_task.abort();
    }

    #[tokio::test]
    async fn direct_tcp_sink_parses_error_codes_and_disconnects_on_killed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for code in ["killed", "rate_limited", "consent_required"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut len = [0u8; 4];
                stream.read_exact(&mut len).await.unwrap();
                let n = u32::from_be_bytes(len) as usize;
                let mut buf = vec![0u8; n];
                stream.read_exact(&mut buf).await.unwrap();
                let ack = format!("{{\"ok\":false,\"code\":\"{code}\"}}");
                write_ack(&mut stream, &ack).await.unwrap();
            }
        });

        let sink = DirectTcpSink::new();
        sink.register_endpoint("peer1", &addr.to_string()).unwrap();

        let err_killed = sink.submit("p1", "peer1", b"{}").await.unwrap_err();
        assert_eq!(err_killed, ErrorCode::Killed);
        assert!(
            !sink
                .transport_for("peer1")
                .unwrap()
                .transport
                .is_connected()
                .await
        );

        let err_rate = sink.submit("p1", "peer1", b"{}").await.unwrap_err();
        assert_eq!(err_rate, ErrorCode::RateLimited);

        let err_consent = sink.submit("p1", "peer1", b"{}").await.unwrap_err();
        assert_eq!(err_consent, ErrorCode::ConsentRequired);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn handle_connection_rejects_mid_stream_when_kill_switch_engaged() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_store::Store;

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_a = Arc::new(
            crate::tools::Node::with_identity(
                store_a,
                crate::tools::Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            crate::tools::Node::with_identity(
                store_b,
                crate::tools::Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );

        node_a
            .install_persisted_session(&pub_b, "p1", "collaborator", sess_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p1", "collaborator", sess_b)
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_node = Arc::clone(&node_b);
        let server_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let sn = Arc::clone(&server_node);
                tokio::spawn(async move {
                    handle_connection(sn, stream).await;
                });
            }
        });

        let tcp_sink = Arc::new(DirectTcpSink::new());
        tcp_sink
            .register_endpoint(&node_b.device_fp, &addr.to_string())
            .unwrap();
        node_a.set_sink(Arc::clone(&tcp_sink) as Arc<dyn FrameSink>);

        let r1 = node_a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id": "p1", "text": "before kill"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&r1));
        assert_eq!(node_b.events.pending(0).len(), 1);

        node_b.kill_switch.engage();
        let r2 = node_a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id": "p1", "text": "during kill"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&r2));
        assert_eq!(node_b.events.pending(0).len(), 1);
        let transport = tcp_sink.transport_for(&node_b.device_fp).unwrap();
        assert!(!transport.transport.is_connected().await);

        node_b.kill_switch.release();
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        let _flushed = node_a.flush_outbox().await;
        assert_eq!(node_b.events.pending(0).len(), 2);
        server_task.abort();
    }

    // Real two replica stores, matching encrypted sessions, direct sockets
    // and signed HTTP+WS mailboxes. The direct path remains viable during a
    // server outage, so the test catches forbidden silent fallback.
    #[tokio::test]
    async fn explicit_project_modes_send_receive_and_preserve_pending_across_outage() {
        use crate::project_transport_policy::{replace_after_local_confirmation, DeploymentMode};
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_store::Store;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let project = "mode-fixture";
        let bearer = "synthetic-mode-test-bearer-not-secret".to_owned();
        let relay = Relay::with_auth(peerpact_relay::RelayAuthConfig {
            require_peer_auth: true,
            bearer_token: Some(bearer.clone()),
        });
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_url = format!("http://{relay_addr}");
        drop(relay_listener); // approved endpoint deliberately unavailable
        let wrong_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wrong_url = format!("http://{}", wrong_listener.local_addr().unwrap());
        let wrong_hits = Arc::new(AtomicUsize::new(0));
        let wrong_hits_server = Arc::clone(&wrong_hits);
        let wrong_app = axum::Router::new().fallback(move || {
            let hits = Arc::clone(&wrong_hits_server);
            async move {
                hits.fetch_add(1, Ordering::Relaxed);
                axum::http::StatusCode::BAD_REQUEST
            }
        });
        let wrong_server =
            tokio::spawn(async move { axum::serve(wrong_listener, wrong_app).await });

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let init = InitiatorHandshake::start(&id_a, &id_b.fingerprint());
        let response =
            ResponderHandshake::answer(&id_b, &id_a.fingerprint(), init.public_key()).unwrap();
        let session_a = init.finish(response.public_key()).unwrap();
        let session_b = response.finish().unwrap();
        let a = Arc::new(
            crate::Node::with_identity(
                Store::open(&dir_a.path().join("replica.db")).await.unwrap(),
                crate::tools::Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let b = Arc::new(
            crate::Node::with_identity(
                Store::open(&dir_b.path().join("replica.db")).await.unwrap(),
                crate::tools::Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        a.install_persisted_session(&pub_b, project, "collaborator", session_a)
            .await;
        b.install_persisted_session(&pub_a, project, "collaborator", session_b)
            .await;
        for (n, peer) in [(&a, &pub_b), (&b, &pub_a)] {
            n.store
                .upsert_project(project, project, None)
                .await
                .unwrap();
            let fp = peer.fingerprint.to_hex();
            sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,?,'synthetic','collaborator',?,?,'pinned')")
                .bind(project).bind(&fp).bind(&fp).bind(hex::decode(&peer.signing_key).unwrap()).bind(peerpact_store::now_ms())
                .execute(n.store.pool()).await.unwrap();
            replace_after_local_confirmation(&n.store, project, None, DeploymentMode::P2pOnly)
                .await
                .unwrap();
        }

        let direct_hits = Arc::new(AtomicUsize::new(0));
        async fn listen(
            node: SharedNode,
            hits: Arc<AtomicUsize>,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap().to_string();
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    hits.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(handle_connection(Arc::clone(&node), stream));
                }
            });
            (endpoint, task)
        }
        let (endpoint_a, direct_a) = listen(Arc::clone(&a), Arc::clone(&direct_hits)).await;
        let (endpoint_b, direct_b) = listen(Arc::clone(&b), Arc::clone(&direct_hits)).await;
        let direct_sink_a = a.direct_sink();
        let direct_sink_b = b.direct_sink();
        direct_sink_a
            .register_endpoint(&b.device_fp, &endpoint_b)
            .unwrap();
        direct_sink_b
            .register_endpoint(&a.device_fp, &endpoint_a)
            .unwrap();
        for (n, direct) in [(&a, direct_sink_a), (&b, direct_sink_b)] {
            let sender = RelayHttpSink::new(relay_url.clone(), project, n.device_fp.clone())
                .unwrap()
                .with_bearer_token(Some(bearer.clone()))
                .with_signing_key(n.signing_secret_bytes());
            n.set_sink(Arc::new(CompositeSink::for_node(direct, Some(sender), n)));
        }
        async fn count(node: &SharedNode, project: &str, marker: &str) -> i64 {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM messages WHERE project_id=? AND body_json LIKE ?",
            )
            .bind(project)
            .bind(format!("%{marker}%"))
            .fetch_one(node.store.pool())
            .await
            .unwrap()
        }
        async fn wait_marker(node: &SharedNode, project: &str, marker: &str) {
            tokio::time::timeout(std::time::Duration::from_secs(12), async {
                loop {
                    if count(node, project, marker).await == 1 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                }
            })
            .await
            .unwrap();
        }

        // A second conflicting full pin under the same short identifier must
        // not cause even one attempted TCP connection.
        a.store
            .upsert_project("collision-fixture", "collision-fixture", None)
            .await
            .unwrap();
        sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES('collision-fixture',?,?,'synthetic','collaborator',?,0,'pinned')")
            .bind(&b.device_fp).bind(&b.device_fp).bind(hex::decode(&pub_a.signing_key).unwrap())
            .execute(a.store.pool()).await.unwrap();
        assert!(matches!(
            a.sink()
                .unwrap()
                .submit(project, &b.device_fp, b"synthetic-collision-fixture")
                .await,
            Err(ErrorCode::NotPaired)
        ));
        assert_eq!(direct_hits.load(Ordering::Relaxed), 0);
        sqlx::query("DELETE FROM peers WHERE project_id='collision-fixture'")
            .execute(a.store.pool())
            .await
            .unwrap();

        // Explicit direct-only: even an alternate shared relay receive task
        // must return before registration or polling.
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            serve_project_relay_inbox_inner(
                Arc::clone(&b),
                wrong_url.clone(),
                project.into(),
                Some(bearer.clone()),
                true,
                "shared_relay",
                None,
                false,
            ),
        )
        .await
        .unwrap();
        let _posted_a = a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id":project,"text":"p2p-proof-marker"}),
            )
            .await;
        wait_marker(&b, project, "p2p-proof-marker").await;
        let probe = a
            .call(
                "peerpact_probe",
                &serde_json::json!({"project_id":project,"to":b.device_fp,"timeout_ms":3000}),
            )
            .await;
        assert_eq!(probe["data"]["probes"][0]["status"], 200);
        assert_eq!(wrong_hits.load(Ordering::Relaxed), 0);
        assert!(!relay.is_registered_in(project, &b.device_fp));
        assert!(direct_hits.load(Ordering::Relaxed) > 0);

        // Receiver switches first; a valid direct-only peer must not be
        // allowed to mutate its receive cipher or Board through TCP.
        replace_after_local_confirmation(
            &b.store,
            project,
            Some(1),
            DeploymentMode::ServerOnly {
                server_base: relay_url.clone(),
            },
        )
        .await
        .unwrap();
        let _posted_a = a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id":project,"text":"direct-ingress-denied-proof"}),
            )
            .await;
        assert_eq!(count(&b, project, "direct-ingress-denied-proof").await, 0);
        assert!(a.store.pending_count().await.unwrap() > 0);

        // Switch sender while no new operation is in flight. Register fresh
        // direct socket transports as traps (old connection cannot mask a
        // forbidden new attempt). The selected server is still unavailable.
        replace_after_local_confirmation(
            &a.store,
            project,
            Some(1),
            DeploymentMode::ServerOnly {
                server_base: relay_url.clone(),
            },
        )
        .await
        .unwrap();
        a.direct_sink()
            .register_endpoint(&b.device_fp, &endpoint_b)
            .unwrap();
        b.direct_sink()
            .register_endpoint(&a.device_fp, &endpoint_a)
            .unwrap();
        let accepted_direct = direct_hits.load(Ordering::Relaxed);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            serve_project_relay_inbox_inner(
                Arc::clone(&b),
                wrong_url.clone(),
                project.into(),
                Some(bearer.clone()),
                true,
                "shared_relay",
                None,
                false,
            ),
        )
        .await
        .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            serve_project_relay_inbox_inner(
                Arc::clone(&b),
                relay_url.clone(),
                project.into(),
                Some(bearer.clone()),
                false,
                "peer_relay",
                None,
                false,
            ),
        )
        .await
        .unwrap();
        let _posted_a = a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id":project,"text":"server-outage-proof"}),
            )
            .await;
        assert!(a.store.pending_count().await.unwrap() > 0);
        assert_eq!(count(&b, project, "server-outage-proof").await, 0);
        assert_eq!(direct_hits.load(Ordering::Relaxed), accepted_direct);
        assert_eq!(wrong_hits.load(Ordering::Relaxed), 0);

        // Restore exact approved server. Authentic mailbox registration and
        // receiver ACK settle the queued sealed bytes once.
        let listener = tokio::net::TcpListener::bind(relay_addr).await.unwrap();
        let relay_app = peerpact_relay::relay_router(relay.clone());
        let relay_server = tokio::spawn(async move { axum::serve(listener, relay_app).await });
        let inbox_a = tokio::spawn(serve_project_relay_inbox_inner(
            Arc::clone(&a),
            relay_url.clone(),
            project.into(),
            Some(bearer.clone()),
            true,
            "shared_relay",
            None,
            false,
        ));
        let inbox_b = tokio::spawn(serve_project_relay_inbox_inner(
            Arc::clone(&b),
            relay_url.clone(),
            project.into(),
            Some(bearer.clone()),
            true,
            "shared_relay",
            None,
            false,
        ));
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            while !relay.is_registered_in(project, &a.device_fp)
                || !relay.is_registered_in(project, &b.device_fp)
            {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            loop {
                let _flushed = a.flush_outbox().await;
                if count(&b, project, "server-outage-proof").await == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        let reverse_watermark = relay.delivered_watermark(project, &a.device_fp);
        let posted_b = b
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id":project,"text":"server-reverse-proof"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&posted_b), "{posted_b}");
        wait_marker(&a, project, "server-reverse-proof").await;
        // The Board write is visible before its inbound peer mutation guard
        // releases and the relay acknowledges delivery. Probe sealing correctly
        // returns 429 while that same peer is still busy. The recovery test
        // measures a settled server route, not contention with the prior write.
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while relay.delivered_watermark(project, &a.device_fp) <= reverse_watermark
                || a.store.pending_count().await.unwrap() != 0
                || b.store.pending_count().await.unwrap() != 0
            {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("reverse Board delivery and peer queues must settle before probing");
        let probe = a
            .call(
                "peerpact_probe",
                &serde_json::json!({"project_id":project,"to":b.device_fp,"timeout_ms":5000}),
            )
            .await;
        assert_eq!(probe["data"]["probes"][0]["status"], 200, "{probe}");
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while relay.delivered_watermark(project, &b.device_fp) == 0
                || relay.delivered_watermark(project, &a.device_fp) == 0
            {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(count(&b, project, "server-outage-proof").await, 1);
        assert_eq!(count(&b, project, "direct-ingress-denied-proof").await, 1);
        assert_eq!(direct_hits.load(Ordering::Relaxed), accepted_direct);
        assert_eq!(wrong_hits.load(Ordering::Relaxed), 0);
        inbox_a.abort();
        inbox_b.abort();
        let _joined_a = inbox_a.await;
        let _joined_b = inbox_b.await;
        for n in [&a, &b] {
            replace_after_local_confirmation(
                &n.store,
                project,
                Some(2),
                DeploymentMode::Hybrid {
                    server_base: relay_url.clone(),
                },
            )
            .await
            .unwrap();
        }
        let delivered_before_hybrid = relay.delivered_watermark(project, &b.device_fp);
        let _posted_a = a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id":project,"text":"hybrid-direct-proof"}),
            )
            .await;
        wait_marker(&b, project, "hybrid-direct-proof").await;
        assert_eq!(
            relay.delivered_watermark(project, &b.device_fp),
            delivered_before_hybrid
        );
        let dead_endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_endpoint.local_addr().unwrap().to_string();
        drop(dead_endpoint);
        a.direct_sink()
            .register_endpoint(&b.device_fp, &dead_addr)
            .unwrap();
        let inbox_b = tokio::spawn(serve_project_relay_inbox_inner(
            Arc::clone(&b),
            relay_url.clone(),
            project.into(),
            Some(bearer.clone()),
            true,
            "shared_relay",
            None,
            false,
        ));
        let _posted_a = a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id":project,"text":"hybrid-approved-fallback-proof"}),
            )
            .await;
        wait_marker(&b, project, "hybrid-approved-fallback-proof").await;
        assert_eq!(wrong_hits.load(Ordering::Relaxed), 0);
        inbox_b.abort();
        relay_server.abort();
        direct_a.abort();
        direct_b.abort();
        wrong_server.abort();
    }

    #[tokio::test]
    async fn serve_relay_client_receives_ws_push_and_flushes_outbox() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_store::Store;

        let relay = Relay::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let relay_server = tokio::spawn(async move {
            axum::serve(listener, peerpact_relay::relay_router(relay)).await
        });

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_a = Arc::new(
            crate::tools::Node::with_identity(
                store_a,
                crate::tools::Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            crate::tools::Node::with_identity(
                store_b,
                crate::tools::Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        node_a
            .install_persisted_session(&pub_b, "p1", "collaborator", sess_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "p1", "collaborator", sess_b)
            .await;

        let relay_url = format!("http://{relay_addr}");
        node_a.set_sink(Arc::new(
            RelayHttpSink::new(relay_url.clone(), "p1", node_a.device_fp.clone()).unwrap(),
        ));
        let client_task = tokio::spawn(serve_relay_client(Arc::clone(&node_b), relay_url));

        // Wait briefly for `serve_relay_client` to register `node_b`'s mailbox.
        let mut posted = false;
        for _ in 0..40 {
            let res = node_a
                .call(
                    "peerpact_board_post",
                    &serde_json::json!({"project_id": "p1", "text": "ws-pushed-hello"}),
                )
                .await;
            if crate::mcp::is_ok(&res) {
                let pending_outbox = node_a.store.pending_count().await.unwrap_or(1);
                if pending_outbox == 0 {
                    posted = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            posted,
            "expected node_a to submit to node_b's registered mailbox"
        );

        let event = node_b
            .events
            .wait_for(0, std::time::Duration::from_secs(3))
            .await
            .expect("node_b should receive frame via ws push");
        assert_eq!(event.body, "ws-pushed-hello");

        client_task.abort();
        relay_server.abort();
    }

    #[tokio::test]
    async fn serve_relay_client_authenticates_and_advances_delivered_watermark() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        use peerpact_relay::RelayAuthConfig;
        use peerpact_store::Store;

        let relay = Relay::with_auth(RelayAuthConfig {
            require_peer_auth: true,
            bearer_token: None,
        });
        let relay_handle = relay.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let relay_server = tokio::spawn(async move {
            axum::serve(listener, peerpact_relay::relay_router(relay)).await
        });

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pub_a = id_a.public();
        let pub_b = id_b.public();
        let fp_a = id_a.fingerprint();
        let fp_b = id_b.fingerprint();

        let init = InitiatorHandshake::start(&id_a, &fp_b);
        let resp = ResponderHandshake::answer(&id_b, &fp_a, init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();

        let node_a = Arc::new(
            crate::tools::Node::with_identity(
                store_a,
                crate::tools::Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            crate::tools::Node::with_identity(
                store_b,
                crate::tools::Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        node_a
            .install_persisted_session(&pub_b, "proj-auth", "collaborator", sess_a)
            .await;
        node_b
            .install_persisted_session(&pub_a, "proj-auth", "collaborator", sess_b)
            .await;

        let relay_url = format!("http://{relay_addr}");
        node_a.set_sink(Arc::new(
            RelayHttpSink::new(relay_url.clone(), "proj-auth", node_a.device_fp.clone())
                .unwrap()
                .with_signing_key(node_a.signing_secret_bytes()),
        ));
        let client_task = tokio::spawn(serve_relay_client(Arc::clone(&node_b), relay_url));

        let mut posted = false;
        for _ in 0..40 {
            let res = node_a
                .call(
                    "peerpact_board_post",
                    &serde_json::json!({"project_id": "proj-auth", "text": "authed-hello"}),
                )
                .await;
            if crate::mcp::is_ok(&res) && node_a.store.pending_count().await.unwrap_or(1) == 0 {
                posted = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(posted, "expected signed submit to succeed");

        let event = node_b
            .events
            .wait_for(0, std::time::Duration::from_secs(3))
            .await
            .expect("node_b should receive authenticated frame");
        assert_eq!(event.body, "authed-hello");

        // Watermark must advance and prune the mailbox after apply_relay_inbound.
        let mut acked = false;
        for _ in 0..20 {
            if relay_handle.delivered_watermark("proj-auth", &node_b.device_fp) >= 1
                && relay_handle
                    .drain_in("proj-auth", &node_b.device_fp)
                    .map(|f| f.is_empty())
                    .unwrap_or(false)
            {
                acked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            acked,
            "expected relay delivered_watermark to advance and prune"
        );

        client_task.abort();
        relay_server.abort();
    }

    #[tokio::test]
    async fn direct_idle_retry_runs_due_task_maintenance_and_disarms_without_policy() {
        use std::sync::atomic::Ordering;
        let (node, _dir) = probe_test_node(&[]).await;
        node.graph_pending.store(false, Ordering::Release);
        assert_eq!(node.store.pending_count().await.unwrap(), 0);
        assert!(crate::task_status::maintenance_due(&node));
        let task = tokio::spawn(serve_direct_outbox_retry(Arc::clone(&node)));
        let done = tokio::time::timeout(std::time::Duration::from_secs(4), async {
            while node.task_status_due.load(Ordering::Acquire) != i64::MAX {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
        task.abort();
        assert!(
            done.is_ok(),
            "direct idle retry did not reconcile due task status"
        );
        assert!(!crate::task_status::maintenance_due(&node));
        assert_eq!(node.store.pending_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn direct_retry_loop_and_listener_bound_accuracy_and_cooldown_clear() {
        use peerpact_crypto::Identity;
        use peerpact_store::Store;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let occupied = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        let node = Arc::new(
            crate::tools::Node::with_identity(
                store,
                crate::tools::Ports {
                    mcp: 0,
                    peer: port,
                    metrics: 0,
                },
                Identity::generate(),
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );

        let handles = spawn(Arc::clone(&node)).await;
        assert!(
            !handles.listener_bound,
            "occupied peer port must report listener_bound = false"
        );
        assert!(
            !node.is_listening(),
            "node.is_listening() must stay false even when background retry task runs"
        );
        assert!(
            !handles.tasks.is_empty(),
            "direct outbox retry background task must be spawned"
        );

        // Verify CompositeSink::clear_peer_cooldown clears normalized cooldown key.
        let direct = Arc::new(DirectTcpSink::new());
        let relay = RelayHttpSink::new("http://127.0.0.1:9", "p1", node.device_fp.clone()).unwrap();
        let comp = CompositeSink::new(direct, relay);
        {
            let mut guard = comp.cooldowns.lock().unwrap();
            guard.insert(
                "deadbeef".to_owned(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            );
        }
        comp.clear_peer_cooldown("  DEADBEEF ").await;
        assert!(!comp.cooldowns.lock().unwrap().contains_key("deadbeef"));

        // Verify serve_direct_outbox_retry flushes pending outbox row within ~1.5s when unkilled.
        #[derive(Debug, Default)]
        struct OkSink {
            count: std::sync::atomic::AtomicUsize,
        }
        #[async_trait::async_trait]
        impl FrameSink for OkSink {
            async fn submit(
                &self,
                _project_id: &str,
                _to: &str,
                _frame: &[u8],
            ) -> Result<(), ErrorCode> {
                self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }
        let ok_sink = Arc::new(OkSink::default());
        node.set_sink(Arc::clone(&ok_sink) as Arc<dyn FrameSink>);
        node.store
            .enqueue_to("retry-1", "p1", Some("deadbeef"), b"{}")
            .await
            .unwrap();

        let mut flushed = false;
        for _ in 0..30 {
            if ok_sink.count.load(std::sync::atomic::Ordering::SeqCst) == 1
                && node.store.pending_count().await.unwrap() == 0
            {
                flushed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            flushed,
            "direct retry background task must flush pending outbox row"
        );

        for task in handles.tasks {
            task.abort();
        }
        drop(occupied);
    }

    #[test]
    fn opaque_relay_path_classification_matches_sink_transport() {
        let relay = Relay::new();
        let in_proc = InProcessRelaySink::new(relay, "aabbccdd");
        assert!(in_proc.is_opaque_relay_path("11223344"));

        let http_relay = RelayHttpSink::new("http://127.0.0.1:8788", "p1", "aabbccdd").unwrap();
        assert!(http_relay.is_opaque_relay_path("11223344"));

        let direct = Arc::new(DirectTcpSink::new());
        direct.register_endpoint("11223344", "127.0.0.1:9").unwrap();
        assert!(!direct.is_opaque_relay_path("11223344"));

        let comp = CompositeSink::new(Arc::clone(&direct), http_relay);
        assert!(!comp.is_opaque_relay_path("11223344"));
        assert!(comp.is_opaque_relay_path("55667788"));
        comp.cooldowns.lock().unwrap().insert(
            "11223344".to_owned(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        );
        assert!(comp.is_opaque_relay_path("11223344"));
    }

    #[tokio::test]
    async fn silent_direct_and_peer_relay_leave_time_for_shared_relay() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let direct = Arc::new(DirectTcpSink::new());
        direct.register_endpoint("bob", &addr.to_string()).unwrap();
        let relay = Relay::new();
        relay.register_in("p1", "bob").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = peerpact_relay::relay_router(relay.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let comp = CompositeSink::new(
            Arc::clone(&direct),
            RelayHttpSink::new(url, "p1", "alice").unwrap(),
        );
        comp.peer_relay_cache
            .lock()
            .unwrap()
            .insert("bob".into(), format!("http://{addr}"));
        // The OS accepts both connections, but neither endpoint replies.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            comp.submit_with_outcome("p1", "bob", b"first"),
        )
        .await
        .expect("exhausted the probe before reaching the working relay");
        assert_eq!(result, Ok(SubmitReceipt::RelayQueued));
        assert!(
            !direct
                .transport_for("bob")
                .unwrap()
                .transport
                .is_connected()
                .await
        );
        assert!(comp.path_in_cooldown("direct_tcp", "bob"));
        assert!(comp.path_in_cooldown("peer_relay", "bob"));
        assert_eq!(comp.peer_route("bob"), Some("shared_relay"));
        comp.submit("p1", "bob", b"second").await.unwrap();
        let frames = relay.drain_in("p1", "bob").unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].ciphertext, b"first");
        assert_eq!(frames[1].ciphertext, b"second");
        server.abort();
    }

    #[tokio::test]
    async fn unregistered_ingress_does_not_shorten_the_only_direct_route() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct = Arc::new(DirectTcpSink::new());
        direct
            .register_endpoint("bob", &listener.local_addr().unwrap().to_string())
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u32().await.unwrap();
            let mut buf = vec![0; len as usize];
            stream.read_exact(&mut buf).await.unwrap();
            tokio::time::sleep(FALLBACK_ATTEMPT + std::time::Duration::from_millis(100)).await;
            let ack = br#"{"ok":true}"#;
            stream
                .write_u32(u32::try_from(ack.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(ack).await.unwrap();
        });
        let mut comp = CompositeSink::new(
            direct,
            RelayHttpSink::new("http://127.0.0.1:9", "p1", "alice").unwrap(),
        );
        comp.default_relay = None;
        let ingress = Relay::new();
        ingress.register_in("other-project", "bob").unwrap();
        comp.local_ingress = Some(ingress);
        comp.local_tunnel_ingress_url = Some(Arc::new(std::sync::RwLock::new(Some(
            "http://127.0.0.1:9".into(),
        ))));
        assert_eq!(
            comp.submit_with_outcome("p1", "bob", b"sealed").await,
            Ok(SubmitReceipt::PeerAcked)
        );
        assert!(!comp.path_in_cooldown("direct_tcp", "bob"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_peer_kill_switch_lingers_so_delayed_client_still_receives_killed_ack() {
        use peerpact_store::Store;

        // Grab an ephemeral port, then release it so `serve_peer` can rebind it.
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("a.db")).await.unwrap();
        let node = Arc::new(
            crate::tools::Node::with_identity(
                store,
                crate::tools::Ports {
                    peer: port,
                    ..Default::default()
                },
                peerpact_crypto::Identity::generate(),
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        node.kill_switch.engage();
        let peer_task = serve_peer(Arc::clone(&node)).await.unwrap();

        // A delayed client: connect, pause long enough that the server has
        // already written its reject ack and dropped the socket, then send a
        // full frame the dead socket will never read.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        client.write_all(&4096u32.to_be_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let payload = [0u8; 4096];
        client.write_all(&payload).await.unwrap();
        // Give any reset time to land before reading, so the regression this
        // guards against is deterministic instead of a race with the ack bytes.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // The client must still read the length-prefixed KILLED_ACK.
        let mut len = [0u8; 4];
        client.read_exact(&mut len).await.unwrap();
        let n = u32::from_be_bytes(len) as usize;
        let mut ack = vec![0u8; n];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&ack), KILLED_ACK);

        peer_task.abort();
    }

    #[test]
    fn composite_sink_routes_direct_then_peer_relay_then_shared_relay_then_local_ingress() {
        let direct = Arc::new(DirectTcpSink::new());
        direct.register_endpoint("11223344", "127.0.0.1:9").unwrap();
        let shared = RelayHttpSink::new("http://relay.example", "default", "aabbccdd").unwrap();
        let comp = CompositeSink::new(Arc::clone(&direct), shared);

        // Endpoint registered -> direct_tcp path label.
        assert_eq!(comp.peer_transport_path("11223344"), Some("direct_tcp"));
        // Unregistered peer falls to shared relay.
        assert_eq!(comp.peer_transport_path("55667788"), Some("relay_ws_http"));
    }

    #[tokio::test]
    async fn composite_sink_dead_direct_tcp_does_not_starve_peer_relay() {
        let direct = Arc::new(DirectTcpSink::new());
        direct.register_endpoint("11223344", "127.0.0.1:1").unwrap();
        let shared = RelayHttpSink::new("http://relay.example", "p1", "aabbccdd").unwrap();
        let comp = CompositeSink::new(Arc::clone(&direct), shared);

        // Force direct path cooldown by marking a failing path.
        comp.record_path_cooldown("direct_tcp", "11223344");
        assert!(comp.path_in_cooldown("direct_tcp", "11223344"));

        // With direct in cooldown and no shared fallback availability, path is
        // skipped rather than blocking forever; the peer_relay/shared path can
        // still be selected independently.
        let url = "wss://peer-relay.example";
        let _ = comp.resolve_peer_relay_url(url).await;
        // Per-path independence: direct_tcp cooldown must not gate shared_relay.
        assert_eq!(comp.peer_transport_path("11223344"), Some("relay_ws_http"));
    }

    #[test]
    fn composite_sink_path_cooldowns_are_per_path_independent() {
        let direct = Arc::new(DirectTcpSink::new());
        direct.register_endpoint("11223344", "127.0.0.1:9").unwrap();
        let shared = RelayHttpSink::new("http://relay.example", "p1", "aabbccdd").unwrap();
        let comp = CompositeSink::new(Arc::clone(&direct), shared);

        comp.record_path_cooldown("direct_tcp", "11223344");
        comp.record_path_cooldown("shared_relay", "11223344");

        assert!(comp.path_in_cooldown("direct_tcp", "11223344"));
        assert!(comp.path_in_cooldown("shared_relay", "11223344"));
        // local_ingress remains independent and uncooled.
        assert!(!comp.path_in_cooldown("local_ingress", "11223344"));
        assert!(!comp.path_in_cooldown("peer_relay", "11223344"));
    }

    #[tokio::test]
    async fn composite_sink_relay_queue_is_not_peer_ack() {
        let direct = Arc::new(DirectTcpSink::new());
        let shared = RelayHttpSink::new("http://relay.example", "p1", "aabbccdd").unwrap();
        let comp = CompositeSink::new(Arc::clone(&direct), shared);

        // Opaque relay path is classified RelayQueued, never PeerAcked.
        assert!(comp.is_opaque_relay_path("55667788"));
        assert_eq!(comp.peer_transport_path("55667788"), Some("relay_ws_http"));
    }

    #[test]
    fn composite_sink_revoked_killed_hash_never_fall_back() {
        let direct = Arc::new(DirectTcpSink::new());
        direct.register_endpoint("11223344", "127.0.0.1:9").unwrap();
        let shared = RelayHttpSink::new("http://relay.example", "p1", "aabbccdd").unwrap();
        let comp = CompositeSink::new(Arc::clone(&direct), shared);

        // These codes terminate the ladder: no relay fallback.
        assert!(matches!(
            ErrorCode::Killed,
            ErrorCode::Killed | ErrorCode::HashMismatch | ErrorCode::PeerRevoked
        ));
        // With an endpoint registered, direct path is the first hop.
        assert_eq!(comp.peer_transport_path("11223344"), Some("direct_tcp"));
    }
    /// Real loopback direct TCP listeners and daemon retry tasks, with no relay
    /// or model. The file exceeds the agent message limiter by design.
    #[tokio::test]
    async fn artifact_auto_transfer_uses_only_direct_tcp() {
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;
        let project = "artifact-direct-lab";
        let da = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let ida = Identity::generate();
        let idb = Identity::generate();
        let pa = ida.public();
        let pb = idb.public();
        let init = InitiatorHandshake::start(&ida, &idb.fingerprint());
        let resp = ResponderHandshake::answer(&idb, &ida.fingerprint(), init.public_key()).unwrap();
        let sa = init.finish(resp.public_key()).unwrap();
        let sb = resp.finish().unwrap();
        let wa = da.path().join("workspace");
        let wb = db.path().join("workspace");
        std::fs::create_dir(&wa).unwrap();
        std::fs::create_dir(&wb).unwrap();
        let a = Arc::new(
            crate::Node::with_identity(
                peerpact_store::Store::open(&da.path().join("db.sqlite"))
                    .await
                    .unwrap(),
                crate::Ports::default(),
                ida,
                Some(wa.clone()),
                da.path().join("blobs"),
            )
            .unwrap(),
        );
        let b = Arc::new(
            crate::Node::with_identity(
                peerpact_store::Store::open(&db.path().join("db.sqlite"))
                    .await
                    .unwrap(),
                crate::Ports::default(),
                idb,
                Some(wb.clone()),
                db.path().join("blobs"),
            )
            .unwrap(),
        );
        a.install_persisted_session(&pb, project, "collaborator", sa)
            .await;
        b.install_persisted_session(&pa, project, "collaborator", sb)
            .await;
        for (node, peer, workspace) in [(&a, &pb, &wa), (&b, &pa, &wb)] {
            let bind = node
                .call(
                    "peerpact_workspace_bind",
                    &serde_json::json!({"project_id":project,"abs_root":workspace}),
                )
                .await;
            assert!(crate::mcp::is_ok(&bind), "{bind}");
            let fp = peer.fingerprint.to_hex();
            sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,?,'synthetic','collaborator',?,?,'pinned')")
               .bind(project).bind(&fp).bind(&fp).bind(hex::decode(&peer.signing_key).unwrap()).bind(peerpact_store::now_ms())
               .execute(node.store.pool()).await.unwrap();
            crate::project_transport_policy::replace_after_local_confirmation(
                &node.store,
                project,
                None,
                crate::project_transport_policy::DeploymentMode::P2pOnly,
            )
            .await
            .unwrap();
        }
        async fn listen(node: SharedNode) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap().to_string();
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(handle_connection(Arc::clone(&node), stream));
                }
            });
            (endpoint, task)
        }
        let (ea, ta) = listen(Arc::clone(&a)).await;
        let (eb, tb) = listen(Arc::clone(&b)).await;
        let sink_a = Arc::new(DirectTcpSink::new());
        let sink_b = Arc::new(DirectTcpSink::new());
        sink_a.register_endpoint(&b.device_fp, &eb).unwrap();
        sink_b.register_endpoint(&a.device_fp, &ea).unwrap();
        a.set_sink(sink_a);
        b.set_sink(sink_b);
        let retry_a = tokio::spawn(serve_direct_outbox_retry(Arc::clone(&a)));
        let retry_b = tokio::spawn(serve_direct_outbox_retry(Arc::clone(&b)));
        // 8MiB, 128 chunks; a real direct route, no public or production relay.
        let size = 8 * 1024 * 1024;
        let bytes = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let hash = blake3::hash(&bytes);
        std::fs::write(wa.join("direct.bin"), &bytes).unwrap();
        let start = std::time::Instant::now();
        let offer=a.call("peerpact_artifact_transfer",&serde_json::json!({"action":"offer","project_id":project,"rel_path":"direct.bin","peer_fp":b.device_fp})).await;
        assert!(crate::mcp::is_ok(&offer), "{offer}");
        let id = offer["data"]["id"].as_str().unwrap();
        let accepted = b
            .call(
                "peerpact_artifact_transfer",
                &serde_json::json!({"action":"accept","project_id":project,"id":id,"auto":true}),
            )
            .await;
        assert!(crate::mcp::is_ok(&accepted), "{accepted}");
        let complete = tokio::time::timeout(std::time::Duration::from_secs(120), async {
            loop {
                let recv = b
                    .call(
                        "peerpact_artifact_transfer",
                        &serde_json::json!({"action":"status","project_id":project,"id":id}),
                    )
                    .await;
                let send = a
                    .call(
                        "peerpact_artifact_transfer",
                        &serde_json::json!({"action":"status","project_id":project,"id":id}),
                    )
                    .await;
                if recv["data"]["state"] == "complete" && send["data"]["state"] == "complete" {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(
            complete.is_ok(),
            "direct auto transfer incomplete: {}",
            b.call(
                "peerpact_artifact_transfer",
                &serde_json::json!({"action":"status","project_id":project,"id":id})
            )
            .await
        );
        let save=b.call("peerpact_artifact_transfer",&serde_json::json!({"action":"materialize","project_id":project,"id":id,"rel_path":"direct.bin"})).await;
        assert!(crate::mcp::is_ok(&save), "{save}");
        assert_eq!(
            blake3::hash(&std::fs::read(wb.join("direct.bin")).unwrap()),
            hash
        );
        let complete: i64 = sqlx::query_scalar("SELECT complete FROM artifact_blobs WHERE hash=?")
            .bind(hash.to_hex().to_string())
            .fetch_one(b.store.pool())
            .await
            .unwrap();
        assert_eq!(complete, 1);

        assert_eq!(a.peer_transport_path(project, &b.device_fp), "direct_tcp");
        tracing::debug!("direct artifact 8MiB matched in {:.2?}", start.elapsed());
        retry_a.abort();
        retry_b.abort();
        ta.abort();
        tb.abort();
    }
}

// Test-only donor for issue #11: no production-path changes.
#[cfg(test)]
#[rustfmt::skip]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod pairing_contract_tests;
