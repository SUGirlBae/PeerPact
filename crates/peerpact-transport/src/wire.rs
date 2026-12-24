//! The relay's HTTP + WebSocket transport, and the direct peer paths.
//!
//! Everything in [`crate::backoff`], [`crate::resume`] and
//! [`crate::heartbeat`] is arithmetic and has no I/O. This module is the opposite:
//! it is the only place in the crate that opens a socket, and it exists because a
//! decision layer nobody wires to a real path is a simulation.
//!
//! Three concrete paths, all behind [`crate::Transport`]:
//!
//! * [`RelayHttpWsTransport`] — `POST /v1/relay/submit` plus a live
//!   `GET /v1/relay/ws` socket, falling back to `GET /v1/relay/drain` polling when
//!   the socket cannot be opened. This is the path that survives NAT.
//! * [`DirectTcpTransport`] — a length-prefixed TCP stream straight to a peer. The
//!   insurance path when UDP is blocked but TCP is not.
//! * [`UdpProbe`] — datagram heartbeat and RTT probes, capped at
//!   [`crate::DATAGRAM_MAX_BYTES`]. Datagrams carry liveness only; a frame that
//!   needs delivery goes on a stream.
//!
//! Each wrapper owns its retry state. A transport that reports a failure without
//! telling the caller *when* to try again forces every caller to invent a policy,
//! and that is how a fleet ends up synchronised on the same reconnect.
//!
//! QUIC is deliberately absent. `quinn` needs `unsafe` in its TLS backend, and the
//! workspace forbids `unsafe_code`, so a QUIC path could not be built here without
//! weakening a hard invariant. Direct TCP plus relay HTTP/WebSocket covers the
//! implemented fallback ladder.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use hyper_util::client::legacy::connect::{proxy::Tunnel, HttpConnector};
use hyper_util::client::proxy::matcher::{Intercept, Matcher};
use peerpact_proto::ErrorCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::http::Uri;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower_service::Service;

use crate::backoff::{BackoffPolicy, CircuitBreaker, OsJitter};
use crate::heartbeat::HeartbeatMonitor;
use crate::{Transport, TransportKind};

/// Timeout for one control-plane HTTP request, per spec §5.6.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for a WebSocket handshake, per spec §5.6.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// Minimum adaptive drain poll interval when the WebSocket is down.
pub const DRAIN_POLL_MIN: Duration = Duration::from_millis(250);

/// Maximum adaptive drain poll interval when the WebSocket is down.
pub const DRAIN_POLL_MAX: Duration = Duration::from_millis(2_000);

/// How often the client pings an idle relay WebSocket.
pub const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// How long a quiet relay WebSocket may be idle before it is treated as dead.
pub const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(50);

/// How long one `drain` poll waits before re-asking, when the WebSocket is down.
pub const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// A failure in a concrete transport, before it is mapped to an [`ErrorCode`].
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// The URL or address is not usable.
    #[error("bad endpoint: {0}")]
    BadEndpoint(String),
    /// The request or socket failed.
    #[error("transport io: {0}")]
    Io(String),
    /// The relay or peer answered with a non-success status.
    #[error("remote refused: {0}")]
    Refused(String),
    /// A permanent HTTP refusal on a quick-tunnel endpoint (HTTP 530 / 404).
    #[error("permanent tunnel dead: {0}")]
    PermanentTunnelDead(String),
    /// DNS lookup failure for the endpoint.
    #[error("dns lookup failure: {0}")]
    DnsFailure(String),
    /// The remote spoke something this build cannot decode.
    #[error("decode: {0}")]
    Decode(String),
}

impl WireError {
    /// A sanitized diagnostic suitable for logs. Never includes arbitrary URLs,
    /// response bodies, credentials or raw error messages.
    #[must_use]
    pub fn diagnostic_code(&self) -> String {
        match self {
            Self::BadEndpoint(_) => "bad_endpoint".to_owned(),
            Self::Decode(_) => "decode".to_owned(),
            Self::PermanentTunnelDead(_) => "tunnel_dead".to_owned(),
            Self::DnsFailure(_) => "dns".to_owned(),
            Self::Refused(message) => {
                if message == "relay mailbox unavailable" {
                    return "mailbox_unavailable".to_owned();
                }
                if let Some(code) = message
                    .strip_prefix("status ")
                    .and_then(|s| s.strip_suffix(" from relay"))
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|n| (100..=599).contains(n))
                {
                    return format!("http_{code}");
                }
                "remote_refused".to_owned()
            }
            Self::Io(message) => match message.as_str() {
                "relay_http_timeout" | "relay_http_tls" | "relay_http_dns"
                | "relay_http_connect" | "relay_http_request" => message.clone(),
                _ => "transport_io".to_owned(),
            },
        }
    }

    /// Whether this error marks the tunnel as permanently dead: HTTP 530 / 404,
    /// NXDOMAIN or any DNS lookup failure on trycloudflare-like endpoints.
    ///
    /// A transient IO error or an unknown mailbox is **not** permanent: frames
    /// must stay queued and the path retried through the fallback ladder.
    #[must_use]
    pub fn is_permanent_tunnel_dead(&self) -> bool {
        matches!(
            self,
            WireError::PermanentTunnelDead(_) | WireError::DnsFailure(_)
        ) || match self {
            WireError::Refused(message) => {
                message.contains("status 530") || message.contains("status 404")
            }
            _ => false,
        }
    }
}

impl From<WireError> for ErrorCode {
    fn from(err: WireError) -> Self {
        match err {
            WireError::BadEndpoint(_) => Self::VersionUnsupported,
            // A dead path is not a protocol error: the frame must be queued.
            WireError::Io(_) => Self::NotPaired,
            // A relay's actual quota/backpressure is not evidence that a peer
            // is unpaired. Keep the same sealed outbox frame queued and report
            // the existing rate-limit outcome (the fallback ladder may still try
            // another explicitly approved route).
            WireError::Refused(ref message) if message == "status 429 from relay" => {
                Self::RateLimited
            }
            WireError::Refused(_) => Self::NotPaired,
            WireError::PermanentTunnelDead(_) => Self::NotPaired,
            WireError::DnsFailure(_) => Self::NotPaired,
            WireError::Decode(_) => Self::HashMismatch,
        }
    }
}

/// The retry state every concrete transport carries.
#[derive(Debug)]
struct RetryState {
    backoff: BackoffPolicy,
    breaker: CircuitBreaker,
    consecutive_failures: u32,
    reset_epoch: u64,
}

impl Default for RetryState {
    fn default() -> Self {
        Self {
            backoff: BackoffPolicy::new(),
            breaker: CircuitBreaker::new(),
            consecutive_failures: 0,
            reset_epoch: 0,
        }
    }
}

impl RetryState {
    /// Whether an attempt may be made at `now_ms`, honouring the breaker.
    fn allow(&mut self, now_ms: u64) -> bool {
        self.breaker.allow(now_ms)
    }

    /// Record the outcome and return how long to wait before the next attempt.
    fn record(&mut self, ok: bool, now_ms: u64) -> Duration {
        self.breaker.record(ok, now_ms);
        if ok {
            self.consecutive_failures = 0;
            return Duration::ZERO;
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.backoff
            .next_delay_with(self.consecutive_failures.saturating_sub(1), &OsJitter)
    }

    /// Close the circuit breaker, clear consecutive failure backoff, and advance `reset_epoch`.
    fn reset(&mut self, now_ms: u64) {
        self.reset_epoch = self.reset_epoch.wrapping_add(1);
        let _wait = self.record(true, now_ms);
    }

    /// How many failures in a row have been recorded.
    fn failures(&self) -> u32 {
        self.consecutive_failures
    }
}

/// Milliseconds since the Unix epoch, saturating at zero.
fn now_ms() -> u64 {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// A monotonic watermark for the relay, starting at 1.
///
/// The relay refuses a watermark that does not advance, so the very first frame
/// must be above `0`; starting at `1` makes `0` mean "nothing sent yet".
#[derive(Debug, Default)]
struct Watermark(AtomicU64);

impl Watermark {
    /// The next watermark value.
    fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Advance the floor so the next watermark is strictly greater than `floor`.
    fn advance_to(&self, floor: u64) {
        self.0.fetch_max(floor, Ordering::SeqCst);
    }

    /// The last value handed out.
    fn last(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Shared sender watermark allocation and submission ordering for one `(project_id, from)`.
///
/// The relay keys replay protection by project and sender, not by destination.
/// Transports for different peer mailboxes in the same project must therefore share
/// this gate; independent transports can retain the backward-compatible default.
#[derive(Debug, Default)]
pub struct RelaySenderGate {
    watermark: Watermark,
    submit_lock: Mutex<()>,
}

/// One frame as the relay wire format carries it on submission.
#[derive(Debug, serde::Deserialize)]
struct SubmitAck {
    #[serde(default)]
    ciphertext_len: Option<usize>,
    #[serde(default)]
    ciphertext_hash: Option<String>,
}

impl SubmitAck {
    /// Whether the acknowledgement describes the frame that was sent.
    #[must_use]
    fn confirms(&self, ciphertext: &[u8]) -> bool {
        let len_ok = self
            .ciphertext_len
            .map(|len| len == ciphertext.len())
            .unwrap_or(true);
        let hash_ok = self
            .ciphertext_hash
            .as_deref()
            .map(|hash| hash == blake3::hash(ciphertext).to_hex().as_str())
            .unwrap_or(true);
        len_ok && hash_ok
    }
}

/// A frame the relay has queued for us.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct InboundFrame {
    /// The project the frame belongs to.
    pub project_id: String,
    /// The sender.
    pub peer: String,
    /// The sender's watermark.
    pub watermark: u64,
    /// Monotonic per-mailbox delivery sequence assigned by the relay.
    #[serde(default)]
    pub delivery_seq: u64,
    /// Ciphertext length.
    pub ciphertext_len: usize,
    /// Ciphertext digest.
    pub ciphertext_hash: String,
    /// The sealed bytes.
    #[serde(with = "hex_bytes")]
    pub ciphertext: Vec<u8>,
}

impl InboundFrame {
    /// The frame bytes to hand to the session layer.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.ciphertext
    }
}

/// An open WebSocket stream to `/v1/relay/ws`.
pub type RelayWsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// One meaningful event observed on a relay WebSocket stream.
#[derive(Debug)]
pub enum RelayWsEvent {
    /// A decoded inbound frame.
    Frame(InboundFrame),
    /// Inbound control activity (`Ping`/`Pong`/`Frame`) that counts toward idle.
    Activity,
}

/// Send a `{"ack_watermark": <u64>}` frame over an open `/v1/relay/ws` stream.
///
/// # Errors
///
/// Returns [`ErrorCode::NotPaired`] when writing to the WebSocket fails.
pub async fn ws_ack(stream: &mut RelayWsStream, watermark: u64) -> Result<(), ErrorCode> {
    RelayHttpWsTransport::ws_ack(stream, watermark).await
}

// Proxy configuration is captured per transport so WebSocket and HTTP fallback
// cannot disagree when environment values change mid-session.
fn proxy_config_error() -> WireError {
    WireError::BadEndpoint("invalid or unsupported relay proxy configuration".into())
}

fn relay_origin(url: &reqwest::Url) -> Result<Uri, WireError> {
    let scheme = match url.scheme() {
        "https" | "wss" => "https",
        "http" | "ws" => "http",
        _ => return Err(proxy_config_error()),
    };
    let host = url.host_str().ok_or_else(proxy_config_error)?;
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query("/")
        .build()
        .map_err(|_| proxy_config_error())
}

fn relay_proxy(
    url: &reqwest::Url,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<Option<Intercept>, WireError> {
    let first = |upper: &str, lower: &str| {
        env(upper)
            .or_else(|| env(lower))
            .map(|value| value.into_string().map_err(|_| proxy_config_error()))
            .transpose()
    };
    // Preserve legacy non-HTTP URL construction; it is not a relay WS path.
    if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        return Ok(None);
    }
    let origin = relay_origin(url)?;
    let no = first("NO_PROXY", "no_proxy")?.unwrap_or_default();
    // Use the library's NO_PROXY rules independently of parsing any potentially
    // invalid proxy URI, since NO_PROXY is an explicit exemption.
    let exemption = Matcher::builder()
        .all("http://proxy.invalid:80")
        .no(no)
        .build();
    if exemption.intercept(&origin).is_none() {
        return Ok(None);
    }
    let specific = if origin.scheme_str() == Some("https") {
        first("HTTPS_PROXY", "https_proxy")?
    } else {
        // An HTTP_PROXY request header must not become a CGI environment proxy.
        if env("REQUEST_METHOD").is_some() && env("HTTP_PROXY").is_some() {
            return Err(proxy_config_error());
        }
        first("HTTP_PROXY", "http_proxy")?
    };
    let selected = match specific.filter(|value| !value.is_empty()) {
        Some(value) => Some(value),
        None => first("ALL_PROXY", "all_proxy")?.filter(|value| !value.is_empty()),
    };
    let Some(raw) = selected else { return Ok(None) };
    // No plaintext relay proxying: origin signatures and credentials must not
    // escape to a proxy. HTTPS-to-proxy and SOCKS are not supported here yet.
    let parsed = reqwest::Url::parse(&raw).map_err(|_| proxy_config_error())?;
    if origin.scheme_str() != Some("https")
        || parsed.scheme() != "http"
        || parsed.host_str().is_none()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(proxy_config_error());
    }
    let matcher = Matcher::builder().all(parsed.as_str()).build();
    matcher
        .intercept(&origin)
        .map(Some)
        .ok_or_else(proxy_config_error)
}

async fn connect_proxy(proxy: &Intercept, origin: Uri) -> Result<tokio::net::TcpStream, ErrorCode> {
    let connector = HttpConnector::new();
    let mut tunnel = Tunnel::new(proxy.uri().clone(), connector);
    if let Some(auth) = proxy.basic_auth() {
        tunnel = tunnel.with_auth(auth.clone());
    }
    // Tunnel errors are intentionally not logged; proxy responses and URLs are
    // untrusted and can contain credentials. No retry via a direct socket.
    tunnel
        .call(origin)
        .await
        .map(|io| io.into_inner())
        .map_err(|_| ErrorCode::NotPaired)
}

/// Shared managed relay capability. It exposes no credential via Debug and
/// rejects expiry/unavailability instead of silently sending anonymously.
#[derive(Clone, Default)]
pub struct ManagedBearer {
    state: Arc<std::sync::RwLock<Option<(String, u64)>>>,
}
impl ManagedBearer {
    /// Publish the committed credential and its exact expiration.
    ///
    /// # Errors
    /// Rejects invalid or expired credentials and unavailable credential state.
    pub fn replace(&self, credential: String, expires_at_ms: u64) -> Result<(), WireError> {
        if credential.len() != 64
            || !credential
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(WireError::Io("invalid managed relay credential".into()));
        }
        let mut state = self
            .state
            .write()
            .map_err(|_| WireError::Io("managed relay lock".into()))?;
        *state = Some((credential, expires_at_ms));
        Ok(())
    }
    /// Fail closed until a durable current credential has been confirmed.
    pub fn clear(&self) {
        if let Ok(mut state) = self.state.write() {
            *state = None;
        }
    }
    fn current(&self) -> Result<String, WireError> {
        self.state
            .read()
            .ok()
            .and_then(|state| {
                state
                    .as_ref()
                    .filter(|(_, expires)| *expires > now_ms())
                    .map(|(token, _)| token.clone())
            })
            .ok_or_else(|| WireError::Io("managed relay credential unavailable".into()))
    }
}
impl std::fmt::Debug for ManagedBearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagedBearer(redacted)")
    }
}

/// The relay path: submit over HTTP, receive over WebSocket with a drain fallback.
pub struct RelayHttpWsTransport {
    client: reqwest::Client,
    proxy: Option<Intercept>,
    base_url: String,
    project_id: String,
    local_fp: String,
    remote_fp: String,
    signing_key: Option<SigningKey>,
    bearer_token: Option<String>,
    managed_bearer: Option<ManagedBearer>,
    sender_gate: Arc<RelaySenderGate>,
    retry: Mutex<RetryState>,
    heartbeat: Mutex<HeartbeatMonitor>,
    resume: Mutex<crate::resume::ResumeWindow>,
    queued_for_us: Mutex<Vec<InboundFrame>>,
}

impl std::fmt::Debug for RelayHttpWsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHttpWsTransport")
            .field("base_url", &self.base_url)
            .field("project_id", &self.project_id)
            .field("local_fp", &self.local_fp)
            .field("remote_fp", &self.remote_fp)
            .field("has_signing_key", &self.signing_key.is_some())
            .field(
                "has_bearer_token",
                &(self.bearer_token.is_some() || self.managed_bearer.is_some()),
            )
            .finish_non_exhaustive()
    }
}

impl RelayHttpWsTransport {
    /// Project configured for this relay subscription, independent of metadata
    /// supplied by the relay in a received frame.
    #[must_use]
    pub fn configured_project_id(&self) -> &str {
        &self.project_id
    }

    /// Build a transport for `local_fp` talking to `remote_fp` through `base_url`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BadEndpoint`] when `base_url` does not parse as a URL,
    /// or when either fingerprint is empty.
    pub fn new(
        base_url: impl Into<String>,
        project_id: impl Into<String>,
        local_fp: impl Into<String>,
        remote_fp: impl Into<String>,
    ) -> Result<Self, WireError> {
        Self::new_with_env(base_url, project_id, local_fp, remote_fp, |name| {
            std::env::var_os(name)
        })
    }

    fn new_with_env(
        base_url: impl Into<String>,
        project_id: impl Into<String>,
        local_fp: impl Into<String>,
        remote_fp: impl Into<String>,
        env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Self, WireError> {
        let base_url = base_url.into();
        let trimmed = base_url.trim_end_matches('/').to_owned();
        let parsed = reqwest::Url::parse(&trimmed)
            .map_err(|_| WireError::BadEndpoint("invalid relay URL".into()))?;
        let local_fp = local_fp.into();
        let remote_fp = remote_fp.into();
        if local_fp.is_empty() || remote_fp.is_empty() {
            return Err(WireError::BadEndpoint(
                "a fingerprint is required on both ends".to_owned(),
            ));
        }
        let proxy = relay_proxy(&parsed, env)?;
        let mut builder = reqwest::Client::builder()
            .timeout(CONTROL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if let Some(selected) = &proxy {
            let mut http_proxy = reqwest::Proxy::all(selected.uri().to_string())
                .map_err(|_| proxy_config_error())?;
            if let Some(auth) = selected.basic_auth() {
                http_proxy = http_proxy.custom_http_auth(auth.clone());
            }
            builder = builder.proxy(http_proxy);
        }
        let client = builder
            .build()
            .map_err(|_| WireError::Io("relay_http_client".into()))?;
        Ok(Self {
            client,
            proxy,
            base_url: trimmed,
            project_id: project_id.into(),
            local_fp,
            remote_fp,
            signing_key: None,
            bearer_token: None,
            managed_bearer: None,
            sender_gate: Arc::new(RelaySenderGate::default()),
            retry: Mutex::new(RetryState::default()),
            heartbeat: Mutex::new(HeartbeatMonitor::new(now_ms())),
            resume: Mutex::new(crate::resume::ResumeWindow::new()),
            queued_for_us: Mutex::new(Vec::new()),
        })
    }

    /// Attach an Ed25519 signing key (`[u8; 32]` secret bytes) for authenticated
    /// relay requests.
    #[must_use]
    pub fn with_signing_key(mut self, secret: [u8; 32]) -> Self {
        self.signing_key = Some(SigningKey::from_bytes(&secret));
        self
    }

    /// Share watermark allocation and submit ordering with other transports for
    /// the same `(project_id, local_fp)` sender.
    #[must_use]
    pub fn with_sender_gate(mut self, sender_gate: Arc<RelaySenderGate>) -> Self {
        self.sender_gate = sender_gate;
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

    /// Attach a shared native managed credential, replacing any static bearer.
    #[must_use]
    pub fn with_managed_bearer(mut self, bearer: ManagedBearer) -> Self {
        self.bearer_token = None;
        self.managed_bearer = Some(bearer);
        self
    }

    fn current_bearer(&self) -> Result<Option<String>, WireError> {
        match &self.managed_bearer {
            Some(source) => source.current().map(Some),
            None => Ok(self.bearer_token.clone()),
        }
    }

    /// Send only a typed lifecycle control request through the same verified
    /// HTTPS/CONNECT client and exact configured origin. No arbitrary URL,
    /// fallback, redirect, raw errors, or response payload logging.
    ///
    /// # Errors
    /// Invalid lifecycle action or credential, unavailable transport, or bounded response decoding failure.
    pub async fn renewal_request(
        &self,
        action: &str,
        credential: &str,
        body: &serde_json::Value,
    ) -> Result<(u16, Option<serde_json::Value>), WireError> {
        if !matches!(action, "challenge" | "rotate")
            || credential.len() != 64
            || !credential
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(WireError::Io("invalid renewal request".into()));
        }
        let url = reqwest::Url::parse(&self.base_url)
            .map_err(|_| WireError::Io("invalid renewal origin".into()))?;
        if url.scheme() != "https"
            && !(url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))
        {
            return Err(WireError::Io("invalid renewal origin".into()));
        }
        let endpoint = format!("{}/v1/relay/renew-{action}", self.base_url);
        let mut response = self
            .client
            .post(endpoint)
            .bearer_auth(credential)
            .json(body)
            .send()
            .await
            .map_err(|_| WireError::Io("renewal request interrupted".into()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Ok((status, None));
        }
        const MAX: usize = 4096;
        if response.content_length().is_some_and(|n| n > MAX as u64) {
            return Err(WireError::Decode("renewal response too large".into()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| WireError::Io("renewal response interrupted".into()))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX {
                return Err(WireError::Decode("renewal response too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        let decoded = serde_json::from_slice(&bytes)
            .map_err(|_| WireError::Decode("invalid renewal response".into()))?;
        Ok((status, Some(decoded)))
    }

    /// The base URL, without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Number of consecutive relay failures observed without blocking.
    #[must_use]
    pub fn try_consecutive_failures(&self) -> Option<u32> {
        self.retry.try_lock().ok().map(|guard| guard.failures())
    }

    /// Whether the relay circuit breaker is currently open (non-blocking).
    #[must_use]
    pub fn is_circuit_open(&self) -> Option<bool> {
        self.retry
            .try_lock()
            .ok()
            .map(|guard| guard.breaker.state(now_ms()) == crate::BreakerState::Open)
    }

    /// Approximate epoch-millisecond timestamp of the last observed heartbeat (non-blocking).
    #[must_use]
    pub fn last_heartbeat_ms(&self) -> Option<u64> {
        let now = now_ms();
        self.heartbeat
            .try_lock()
            .ok()
            .map(|guard| now.saturating_sub(guard.silence_ms(now)))
    }

    fn apply_bearer(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, WireError> {
        Ok(match self.current_bearer()? {
            Some(token) => req.bearer_auth(token),
            None => req,
        })
    }

    fn sign_headers(
        &self,
        req: reqwest::RequestBuilder,
        action: &str,
        watermark: Option<u64>,
    ) -> reqwest::RequestBuilder {
        let Some(signing) = &self.signing_key else {
            return req;
        };
        let ts = now_ms();
        let pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
        let msg = match watermark {
            Some(w) => format!(
                "peerpact-relay-{action}-v1:{}:{}:{ts}:{w}",
                self.project_id, self.local_fp
            ),
            None => format!(
                "peerpact-relay-{action}-v1:{}:{}:{ts}",
                self.project_id, self.local_fp
            ),
        };
        let sig_hex = hex_encode(&signing.sign(msg.as_bytes()).to_bytes());
        req.header("x-peerpact-pubkey", pubkey_hex)
            .header("x-peerpact-ts", ts.to_string())
            .header("x-peerpact-sig", sig_hex)
    }

    /// Derive the `ws://` or `wss://` push URL for `/v1/relay/ws?peer=<local_fp>`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] when the base URL is not `http://`,
    /// `ws://`, `https://` or `wss://`.
    pub fn ws_url(&self) -> Result<String, ErrorCode> {
        if let Some(rest) = self.base_url.strip_prefix("http://") {
            return Ok(format!("ws://{rest}/v1/relay/ws?peer={}", self.local_fp));
        }
        if let Some(rest) = self.base_url.strip_prefix("https://") {
            return Ok(format!("wss://{rest}/v1/relay/ws?peer={}", self.local_fp));
        }
        if self.base_url.starts_with("ws://") {
            return Ok(format!(
                "{}/v1/relay/ws?peer={}",
                self.base_url, self.local_fp
            ));
        }
        if self.base_url.starts_with("wss://") {
            return Ok(format!(
                "{}/v1/relay/ws?peer={}",
                self.base_url, self.local_fp
            ));
        }
        Err(ErrorCode::VersionUnsupported)
    }

    /// Open a `ws://` or `wss://` push stream to `/v1/relay/ws`.
    ///
    /// TLS is used only for `wss://` URLs, with certificate verification against
    /// built-in and OS trust roots. Redirects are disabled so no credentials can leak.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the handshake fails or times out.
    pub async fn connect_ws(&self) -> Result<RelayWsStream, ErrorCode> {
        self.connect_ws_with_connector(None).await
    }

    async fn connect_ws_with_connector(
        &self,
        tls: Option<tokio_tungstenite::Connector>,
    ) -> Result<RelayWsStream, ErrorCode> {
        let base_ws = self.ws_url()?;
        let mut url = reqwest::Url::parse(&base_ws).map_err(|_| ErrorCode::VersionUnsupported)?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("project_id", &self.project_id);
            if let Some(signing) = &self.signing_key {
                let ts = now_ms();
                let pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
                let msg = format!(
                    "peerpact-relay-ws-v1:{}:{}:{ts}",
                    self.project_id, self.local_fp
                );
                let sig_hex = hex_encode(&signing.sign(msg.as_bytes()).to_bytes());
                qp.append_pair("pubkey", &pubkey_hex);
                qp.append_pair("ts", &ts.to_string());
                qp.append_pair("sig", &sig_hex);
            }
        }
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|_| ErrorCode::VersionUnsupported)?;
        if let Some(token) = self.current_bearer().map_err(ErrorCode::from)? {
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| ErrorCode::VersionUnsupported)?;
            request.headers_mut().insert(AUTHORIZATION, value);
        }
        let connected = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            if let Some(proxy) = &self.proxy {
                // CONNECT carries the origin authority only. The signed WebSocket
                // request and bearer are sent exclusively inside origin TLS.
                let target = relay_origin(&url).map_err(|_| ErrorCode::NotPaired)?;
                let socket = connect_proxy(proxy, target).await?;
                tokio_tungstenite::client_async_tls_with_config(request, socket, None, tls)
                    .await
                    .map_err(|_| ErrorCode::NotPaired)
            } else {
                tokio_tungstenite::connect_async_tls_with_config(request, None, false, tls)
                    .await
                    .map_err(|_| ErrorCode::NotPaired)
            }
        })
        .await
        .map_err(|_| ErrorCode::NotPaired)?;
        let (stream, _response) = connected.map_err(|_| ErrorCode::NotPaired)?;
        Ok(stream)
    }

    /// Acknowledge delivery up to `watermark` over an open `/v1/relay/ws` stream.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when sending on the WebSocket fails.
    pub async fn ws_ack(stream: &mut RelayWsStream, watermark: u64) -> Result<(), ErrorCode> {
        let payload = serde_json::json!({ "ack_watermark": watermark }).to_string();
        stream
            .send(WsMessage::Text(payload))
            .await
            .map_err(|_| ErrorCode::NotPaired)
    }

    /// Read the next pushed [`InboundFrame`] from an open `/v1/relay/ws` stream.
    ///
    /// Returns `None` when the server closes the socket cleanly. Responds to
    /// server pings transparently and updates no local state on its own.
    pub async fn next_ws_frame(
        stream: &mut RelayWsStream,
    ) -> Option<Result<InboundFrame, ErrorCode>> {
        loop {
            match stream.next().await {
                Some(Ok(WsMessage::Text(text))) => {
                    return Some(
                        serde_json::from_str::<InboundFrame>(&text)
                            .map_err(|_| ErrorCode::HashMismatch),
                    );
                }
                Some(Ok(WsMessage::Binary(bytes))) => {
                    return Some(
                        serde_json::from_slice::<InboundFrame>(&bytes)
                            .map_err(|_| ErrorCode::HashMismatch),
                    );
                }
                Some(Ok(WsMessage::Ping(payload))) => {
                    let _pong = stream.send(WsMessage::Pong(payload)).await;
                }
                Some(Ok(WsMessage::Pong(_))) | Some(Ok(WsMessage::Frame(_))) => {}
                Some(Ok(WsMessage::Close(_))) | None => return None,
                Some(Err(_)) => return Some(Err(ErrorCode::NotPaired)),
            }
        }
    }

    /// Read the next meaningful event from an open `/v1/relay/ws` stream.
    ///
    /// A data `Frame` is returned immediately. Any inbound control frame
    /// (`Ping`/`Pong`) counts as activity for idle detection and is reported as
    /// [`RelayWsEvent::Activity`]; outbound pings sent by this side do not count.
    /// Returns `None` when the server closes the socket cleanly.
    pub async fn next_ws_event(
        stream: &mut RelayWsStream,
    ) -> Option<Result<RelayWsEvent, ErrorCode>> {
        match stream.next().await {
            Some(Ok(WsMessage::Text(text))) => Some(
                serde_json::from_str::<InboundFrame>(&text)
                    .map(RelayWsEvent::Frame)
                    .map_err(|_| ErrorCode::HashMismatch),
            ),
            Some(Ok(WsMessage::Binary(bytes))) => Some(
                serde_json::from_slice::<InboundFrame>(&bytes)
                    .map(RelayWsEvent::Frame)
                    .map_err(|_| ErrorCode::HashMismatch),
            ),
            Some(Ok(WsMessage::Ping(payload))) => {
                let _pong = stream.send(WsMessage::Pong(payload)).await;
                Some(Ok(RelayWsEvent::Activity))
            }
            Some(Ok(WsMessage::Pong(_))) => Some(Ok(RelayWsEvent::Activity)),
            Some(Ok(WsMessage::Frame(_))) => Some(Ok(RelayWsEvent::Activity)),
            Some(Ok(WsMessage::Close(_))) | None => None,
            Some(Err(_)) => Some(Err(ErrorCode::NotPaired)),
        }
    }

    /// Send a WebSocket `Ping` over an open `/v1/relay/ws` stream to keep an
    /// idle connection alive.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when sending on the WebSocket fails.
    pub async fn ws_ping(stream: &mut RelayWsStream) -> Result<(), ErrorCode> {
        stream
            .send(WsMessage::Ping(Vec::new()))
            .await
            .map_err(|_| ErrorCode::NotPaired)
    }

    /// Claim a mailbox for this node in `project_id`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] when the relay refuses or is unreachable.
    pub async fn register(&self) -> Result<(), WireError> {
        let url = format!("{}/v1/relay/register", self.base_url);
        let mut body = serde_json::json!({
            "peer": self.local_fp,
            "project_id": self.project_id,
        });
        if let Some(signing) = &self.signing_key {
            let ts = now_ms();
            let pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
            let msg = format!(
                "peerpact-relay-register-v1:{}:{}:{ts}",
                self.project_id, self.local_fp
            );
            let sig_hex = hex_encode(&signing.sign(msg.as_bytes()).to_bytes());
            if let Some(obj) = body.as_object_mut() {
                obj.insert("pubkey_hex".to_owned(), serde_json::json!(pubkey_hex));
                obj.insert("ts_ms".to_owned(), serde_json::json!(ts));
                obj.insert("sig_hex".to_owned(), serde_json::json!(sig_hex));
            }
        }
        let req = self.apply_bearer(self.client.post(&url).json(&body))?;
        let response = req.send().await.map_err(|err| relay_http_error(&err))?;
        let response = expect_success(response).await?;
        if let Ok(value) = response.json::<serde_json::Value>().await {
            if let Some(last) = value
                .get("last_watermark")
                .and_then(serde_json::Value::as_u64)
            {
                self.sender_gate.watermark.advance_to(last);
            }
        }
        Ok(())
    }

    /// The next watermark that will be used.
    #[must_use]
    pub fn next_watermark(&self) -> u64 {
        self.sender_gate.watermark.last() + 1
    }

    /// How many consecutive failures have been recorded.
    pub async fn consecutive_failures(&self) -> u32 {
        self.retry.lock().await.failures()
    }

    /// Clear any open circuit breaker and failure backoff state on this transport.
    pub async fn reset_retry(&self) {
        let mut retry = self.retry.lock().await;
        retry.reset(now_ms());
    }

    /// The pause a caller should observe before retrying.
    pub async fn retry_after(&self) -> Duration {
        let state = self.retry.lock().await;
        state
            .backoff
            .next_delay_with(state.failures().saturating_sub(1), &OsJitter)
    }

    async fn submit_once(
        &self,
        ciphertext: &[u8],
        watermark: u64,
    ) -> Result<reqwest::Response, WireError> {
        let url = format!("{}/v1/relay/submit", self.base_url);
        let mut body = serde_json::json!({
            "project_id": self.project_id,
            "from": self.local_fp,
            "to": self.remote_fp,
            "watermark": watermark,
            "ciphertext": hex_encode(ciphertext),
        });
        if let Some(signing) = &self.signing_key {
            let ts = now_ms();
            let pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
            let ciphertext_hash = blake3::hash(ciphertext).to_hex().to_string();
            let msg = format!(
                "peerpact-relay-submit-v1:{}:{}:{}:{watermark}:{ciphertext_hash}",
                self.project_id, self.local_fp, self.remote_fp
            );
            let sig_hex = hex_encode(&signing.sign(msg.as_bytes()).to_bytes());
            if let Some(obj) = body.as_object_mut() {
                obj.insert("pubkey_hex".to_owned(), serde_json::json!(pubkey_hex));
                obj.insert("ts_ms".to_owned(), serde_json::json!(ts));
                obj.insert("sig_hex".to_owned(), serde_json::json!(sig_hex));
            }
        }
        let req = self.apply_bearer(self.client.post(&url).json(&body))?;
        req.send()
            .await
            .map_err(|err| WireError::Io(err.to_string()))
    }

    /// Submit one sealed frame, with the breaker and backoff applied.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the path is down (and the frame
    /// should stay in the outbox), [`ErrorCode::VersionUnsupported`] when the
    /// breaker is open and no attempt is permitted yet.
    pub async fn submit(&self, ciphertext: &[u8]) -> Result<u64, ErrorCode> {
        self.submit_detailed(ciphertext)
            .await
            .map_err(ErrorCode::from)
    }

    /// Submit one sealed frame, returning the transport-level [`WireError`] so
    /// callers can classify dead tunnels (`is_permanent_tunnel_dead`) without
    /// losing the breaker/backoff semantics.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] when the path is down (and the frame
    /// should stay in the outbox), or when the breaker is open and no attempt
    /// is permitted yet.
    pub async fn submit_detailed(&self, ciphertext: &[u8]) -> Result<u64, WireError> {
        self.submit_with_timeout(ciphertext, CONTROL_TIMEOUT).await
    }

    /// Limit one submit, including waiting for the sender and resynchronising a
    /// watermark. A caller with another route can reserve time to try it.
    ///
    /// # Errors
    ///
    /// Same as [`Self::submit_detailed`]. An expired budget is a transient IO
    /// failure. The sender never reuses a watermark after an ambiguous timeout.
    pub async fn submit_with_timeout(
        &self,
        ciphertext: &[u8],
        budget: Duration,
    ) -> Result<u64, WireError> {
        let deadline = tokio::time::Instant::now() + budget;
        let _submit_guard = tokio::time::timeout_at(deadline, self.sender_gate.submit_lock.lock())
            .await
            .map_err(|_| WireError::Io("relay sender busy".to_owned()))?;
        let at = now_ms();
        let epoch_before = {
            let mut retry = self.retry.lock().await;
            if !retry.allow(at) {
                return Err(WireError::Io("breaker open".to_owned()));
            }
            retry.reset_epoch
        };
        let result = tokio::time::timeout_at(deadline, self.submit_serialized(ciphertext))
            .await
            .unwrap_or_else(|_| Err(WireError::Io("relay submit timed out".to_owned())));
        let mut retry = self.retry.lock().await;
        if result.is_ok() || retry.reset_epoch == epoch_before {
            let _wait = retry.record(result.is_ok(), at);
        }
        result
    }

    async fn submit_serialized(&self, ciphertext: &[u8]) -> Result<u64, WireError> {
        let mut watermark = self.sender_gate.watermark.next();
        let mut outcome = self.submit_once(ciphertext, watermark).await;
        if let Ok(response) = outcome {
            if response.status() == reqwest::StatusCode::CONFLICT && self.signing_key.is_some() {
                let conflict_body = response.json::<serde_json::Value>().await.ok();
                if let Some(last) = conflict_body
                    .as_ref()
                    .and_then(|value| value.get("last_watermark"))
                    .and_then(serde_json::Value::as_u64)
                {
                    if last >= watermark {
                        self.sender_gate.watermark.advance_to(last);
                        watermark = self.sender_gate.watermark.next();
                        outcome = self.submit_once(ciphertext, watermark).await;
                    } else {
                        outcome = Err(WireError::Refused("status 409 from relay".to_owned()));
                    }
                } else {
                    outcome = Err(WireError::Refused("status 409 from relay".to_owned()));
                }
            } else {
                outcome = Ok(response);
            }
        }
        // Preserve the HTTP status until route selection has classified it.
        let response = expect_success(outcome?).await?;
        let ack = response.json::<SubmitAck>().await.map_err(|err| {
            if err.is_timeout() || err.is_body() {
                WireError::Io("relay response interrupted".to_owned())
            } else {
                WireError::Decode("bad ack".to_owned())
            }
        })?;
        if ack.confirms(ciphertext) {
            Ok(watermark)
        } else {
            Err(WireError::Decode("ack mismatch".to_owned()))
        }
    }

    /// Read all unacknowledged frames the relay has queued for `(project_id, local_fp)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the relay is unreachable or refuses.
    pub async fn drain(&self) -> Result<Vec<InboundFrame>, ErrorCode> {
        let url = format!("{}/v1/relay/drain", self.base_url);
        let req = self
            .client
            .get(&url)
            .query(&[("project_id", &self.project_id), ("peer", &self.local_fp)]);
        let req = self
            .apply_bearer(self.sign_headers(req, "drain", None))
            .map_err(ErrorCode::from)?;
        let response = req
            .send()
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;
        let value = expect_success_json(response).await?;
        let frames = value
            .get("frames")
            .and_then(serde_json::Value::as_array)
            .ok_or(ErrorCode::HashMismatch)?;
        let mut out = Vec::with_capacity(frames.len());
        for frame in frames {
            let decoded: InboundFrame =
                serde_json::from_value(frame.clone()).map_err(|_| ErrorCode::HashMismatch)?;
            out.push(decoded);
        }
        if let Some(last) = out.iter().map(|frame| frame.watermark).max() {
            let mut resume = self.resume.lock().await;
            resume.record(last);
        }
        Ok(out)
    }

    /// Acknowledge delivery up to `watermark` for `(project_id, local_fp)` over HTTP.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the relay is unreachable or refuses,
    /// and [`ErrorCode::HashMismatch`] when the response cannot be decoded.
    pub async fn ack(&self, watermark: u64) -> Result<u64, ErrorCode> {
        let url = format!("{}/v1/relay/ack", self.base_url);
        let body = serde_json::json!({
            "project_id": self.project_id,
            "peer": self.local_fp,
            "watermark": watermark,
        });
        let req = self.client.post(&url).json(&body);
        let req = self
            .apply_bearer(self.sign_headers(req, "ack", Some(watermark)))
            .map_err(ErrorCode::from)?;
        let response = req
            .send()
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;
        let value = expect_success_json(response).await?;
        value
            .get("delivered_watermark")
            .and_then(serde_json::Value::as_u64)
            .ok_or(ErrorCode::HashMismatch)
    }

    /// Record that a frame arrived, for the heartbeat monitor.
    pub async fn note_activity(&self) {
        let mut heartbeat = self.heartbeat.lock().await;
        heartbeat.on_datagram(now_ms());
    }

    /// Whether the peer has gone silent past the threshold.
    pub async fn check_heartbeat(&self) -> crate::heartbeat::HeartbeatEvent {
        let mut heartbeat = self.heartbeat.lock().await;
        heartbeat.check(now_ms())
    }

    /// Push one already-decoded frame back onto the queue, for a caller that
    /// could not process it yet.
    pub async fn requeue(&self, frame: InboundFrame) {
        let mut queue = self.queued_for_us.lock().await;
        queue.push(frame);
    }
}

#[async_trait::async_trait]
impl Transport for RelayHttpWsTransport {
    async fn send(&self, frame: &[u8]) -> Result<(), ErrorCode> {
        self.submit(frame).await.map(|_watermark| ())
    }

    async fn recv(&self) -> Result<Vec<u8>, ErrorCode> {
        loop {
            {
                let mut queue = self.queued_for_us.lock().await;
                if !queue.is_empty() {
                    let frame = queue.remove(0);
                    self.note_activity().await;
                    return Ok(frame.ciphertext);
                }
            }
            let frames = self.drain().await?;
            if !frames.is_empty() {
                let max_seq = frames.iter().map(|f| f.delivery_seq).max().unwrap_or(0);
                {
                    let mut queue = self.queued_for_us.lock().await;
                    queue.extend(frames);
                }
                if max_seq > 0 {
                    let _acked = self.ack(max_seq).await;
                }
                self.note_activity().await;
                continue;
            }
            tokio::time::sleep(DRAIN_POLL_INTERVAL).await;
        }
    }

    fn kind(&self) -> TransportKind {
        TransportKind::RelayWsHttp
    }
}

/// A direct, length-prefixed TCP path to one peer.
#[derive(Debug)]
pub struct DirectTcpTransport {
    stream: Mutex<Option<tokio::net::TcpStream>>,
    endpoint: String,
    retry: Mutex<RetryState>,
    heartbeat: Mutex<HeartbeatMonitor>,
}

impl DirectTcpTransport {
    /// Build a transport for `endpoint`, e.g. `10.0.0.4:8788`.
    ///
    /// The socket is opened lazily, so a peer that is currently offline does not
    /// fail construction: the node must still start.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BadEndpoint`] when `endpoint` is not `host:port`.
    pub fn new(endpoint: impl Into<String>) -> Result<Self, WireError> {
        let endpoint = endpoint.into();
        let (host, port) = endpoint
            .rsplit_once(':')
            .ok_or_else(|| WireError::BadEndpoint(endpoint.clone()))?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return Err(WireError::BadEndpoint(endpoint));
        }
        Ok(Self {
            stream: Mutex::new(None),
            endpoint,
            retry: Mutex::new(RetryState::default()),
            heartbeat: Mutex::new(HeartbeatMonitor::new(now_ms())),
        })
    }

    /// The endpoint this transport dials.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Open the socket if it is not already open.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Io`] when the connection fails or times out.
    pub async fn connect(&self) -> Result<(), WireError> {
        let mut guard = self.stream.lock().await;
        if guard.is_some() {
            return Ok(());
        }
        let attempt = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tokio::net::TcpStream::connect(&self.endpoint),
        )
        .await
        .map_err(|_| WireError::Io(format!("{} connect timed out", self.endpoint)))?;
        let stream = attempt.map_err(|err| WireError::Io(err.to_string()))?;
        // Direct frames write their length and payload separately. Avoid Nagle
        // delaying a small prefix or acknowledgement behind unacknowledged data.
        if let Err(err) = stream.set_nodelay(true) {
            tracing::debug!(error = %err, "TCP_NODELAY unavailable");
        }
        *guard = Some(stream);
        let mut heartbeat = self.heartbeat.lock().await;
        heartbeat.on_datagram(now_ms());
        Ok(())
    }

    /// Drop the socket so the next send reconnects.
    pub async fn disconnect(&self) {
        let mut guard = self.stream.lock().await;
        *guard = None;
    }

    /// Whether a socket is currently held.
    pub async fn is_connected(&self) -> bool {
        self.stream.lock().await.is_some()
    }

    /// Number of consecutive direct-TCP failures observed without blocking.
    #[must_use]
    pub fn try_consecutive_failures(&self) -> Option<u32> {
        self.retry.try_lock().ok().map(|guard| guard.failures())
    }

    /// Clear any open circuit breaker and failure backoff state on this transport.
    pub async fn reset_retry(&self) {
        let mut retry = self.retry.lock().await;
        retry.reset(now_ms());
    }

    /// Whether the direct-TCP circuit breaker is currently open (non-blocking).
    #[must_use]
    pub fn is_circuit_open(&self) -> Option<bool> {
        self.retry
            .try_lock()
            .ok()
            .map(|guard| guard.breaker.state(now_ms()) == crate::BreakerState::Open)
    }

    /// Approximate epoch-millisecond timestamp of the last observed heartbeat (non-blocking).
    #[must_use]
    pub fn last_heartbeat_ms(&self) -> Option<u64> {
        let now = now_ms();
        self.heartbeat
            .try_lock()
            .ok()
            .map(|guard| now.saturating_sub(guard.silence_ms(now)))
    }

    /// Read one length-prefixed frame from the active TCP stream within `read_timeout`,
    /// disconnecting the socket if the read fails or times out.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] on connect/read/timeout failure and
    /// [`ErrorCode::VersionUnsupported`] if the declared length exceeds the wire bound.
    pub async fn recv_with_timeout(&self, read_timeout: Duration) -> Result<Vec<u8>, ErrorCode> {
        self.connect().await.map_err(ErrorCode::from)?;
        let outcome: Result<Vec<u8>, ErrorCode> = async {
            let mut guard = self.stream.lock().await;
            let Some(stream) = guard.as_mut() else {
                return Err(ErrorCode::NotPaired);
            };
            tokio::time::timeout(read_timeout, async {
                let mut len_bytes = [0u8; 4];
                stream
                    .read_exact(&mut len_bytes)
                    .await
                    .map_err(|_| ErrorCode::NotPaired)?;
                let declared = u32::from_be_bytes(len_bytes) as usize;
                if declared > crate::DATAGRAM_MAX_BYTES * 1024 {
                    return Err(ErrorCode::VersionUnsupported);
                }
                let mut body = vec![0u8; declared];
                stream
                    .read_exact(&mut body)
                    .await
                    .map_err(|_| ErrorCode::NotPaired)?;
                Ok(body)
            })
            .await
            .map_err(|_| ErrorCode::NotPaired)?
        }
        .await;
        if outcome.is_ok() {
            let mut heartbeat = self.heartbeat.lock().await;
            heartbeat.on_datagram(now_ms());
        } else {
            self.disconnect().await;
        }
        outcome
    }
}

#[async_trait::async_trait]
impl Transport for DirectTcpTransport {
    async fn send(&self, frame: &[u8]) -> Result<(), ErrorCode> {
        if frame.len() > crate::DATAGRAM_MAX_BYTES * 1024 {
            return Err(ErrorCode::VersionUnsupported);
        }
        let at = now_ms();
        let epoch_before = {
            let mut retry = self.retry.lock().await;
            if !retry.allow(at) {
                return Err(ErrorCode::VersionUnsupported);
            }
            retry.reset_epoch
        };
        let outcome = async {
            self.connect().await?;
            let mut guard = self.stream.lock().await;
            let Some(stream) = guard.as_mut() else {
                return Err(WireError::Io("socket vanished".to_owned()));
            };
            let len = u32::try_from(frame.len())
                .map_err(|_| WireError::BadEndpoint("frame does not fit in u32".to_owned()))?;
            tokio::time::timeout(CONTROL_TIMEOUT, async {
                stream
                    .write_all(&len.to_be_bytes())
                    .await
                    .map_err(|err| WireError::Io(err.to_string()))?;
                stream
                    .write_all(frame)
                    .await
                    .map_err(|err| WireError::Io(err.to_string()))?;
                stream
                    .flush()
                    .await
                    .map_err(|err| WireError::Io(err.to_string()))?;
                Ok(())
            })
            .await
            .map_err(|_| WireError::Io("direct tcp write timed out".to_owned()))?
        }
        .await;
        let ok = outcome.is_ok();
        if !ok {
            self.disconnect().await;
        }
        {
            let mut retry = self.retry.lock().await;
            if ok || retry.reset_epoch == epoch_before {
                let _wait = retry.record(ok, at);
            }
        }
        outcome.map_err(ErrorCode::from)
    }

    async fn recv(&self) -> Result<Vec<u8>, ErrorCode> {
        self.recv_with_timeout(CONTROL_TIMEOUT).await
    }

    fn kind(&self) -> TransportKind {
        TransportKind::TunnelWsHttp
    }
}

/// A UDP heartbeat and RTT probe, capped at [`crate::DATAGRAM_MAX_BYTES`].
///
/// Datagram payloads are liveness only. A sealed control frame is far larger than
/// 512 bytes and belongs on a stream, so this type refuses to become a data path
/// by accident.
#[derive(Debug)]
pub struct UdpProbe {
    socket: Arc<tokio::net::UdpSocket>,
    endpoint: std::net::SocketAddr,
    sent: AtomicU64,
    received: AtomicU64,
    last_rtt_ms: AtomicU64,
}

impl UdpProbe {
    /// Bind to `bind` and aim at `endpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::BadEndpoint`] when `endpoint` is not an address, and
    /// [`WireError::Io`] when the local socket cannot be bound.
    pub async fn bind(bind: &str, endpoint: &str) -> Result<Self, WireError> {
        let endpoint: std::net::SocketAddr = endpoint
            .parse()
            .map_err(|_| WireError::BadEndpoint(endpoint.to_owned()))?;
        let socket = tokio::net::UdpSocket::bind(bind)
            .await
            .map_err(|err| WireError::Io(err.to_string()))?;
        Ok(Self {
            socket: Arc::new(socket),
            endpoint,
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            last_rtt_ms: AtomicU64::new(0),
        })
    }

    /// The local address the probe is bound to.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Io`] when the socket cannot report its address.
    pub fn local_addr(&self) -> Result<std::net::SocketAddr, WireError> {
        self.socket
            .local_addr()
            .map_err(|err| WireError::Io(err.to_string()))
    }

    /// Send one probe and wait for its echo.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] for an oversized payload and
    /// [`ErrorCode::NotPaired`] when no echo arrives before `timeout`.
    pub async fn ping(&self, payload: &[u8], timeout: Duration) -> Result<u64, ErrorCode> {
        let datagram = crate::heartbeat::Datagram::new(payload)?;
        if self
            .socket
            .send_to(datagram.payload(), self.endpoint)
            .await
            .is_err()
        {
            return Err(ErrorCode::NotPaired);
        }
        self.sent.fetch_add(1, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let mut buffer = [0u8; crate::DATAGRAM_MAX_BYTES];
        let read = tokio::time::timeout(timeout, self.socket.recv_from(&mut buffer)).await;
        match read {
            Ok(Ok(_)) => {
                self.received.fetch_add(1, Ordering::Relaxed);
                let rtt = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.last_rtt_ms.store(rtt, Ordering::Relaxed);
                Ok(rtt)
            }
            _ => Err(ErrorCode::NotPaired),
        }
    }

    /// How many probes have been sent.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    /// How many echoes have arrived.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    /// The most recent round-trip time in milliseconds.
    #[must_use]
    pub fn last_rtt_ms(&self) -> u64 {
        self.last_rtt_ms.load(Ordering::Relaxed)
    }
}

/// Classify reqwest errors without preserving untrusted URLs or error messages.
fn relay_http_error(err: &reqwest::Error) -> WireError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut tls = false;
    let mut dns = false;
    while let Some(cause) = source {
        let description = cause.to_string().to_ascii_lowercase();
        tls |= description.contains("certificate")
            || description.contains("tls")
            || description.contains("unknownissuer")
            || description.contains("unknown issuer");
        dns |= description.contains("dns")
            || description.contains("name resolution")
            || description.contains("failed to lookup address");
        source = cause.source();
    }
    let code = if err.is_timeout() {
        "relay_http_timeout"
    } else if tls {
        "relay_http_tls"
    } else if dns {
        "relay_http_dns"
    } else if err.is_connect() {
        "relay_http_connect"
    } else {
        "relay_http_request"
    };
    WireError::Io(code.to_owned())
}

/// Read one HTTP response, mapping a non-success status to [`WireError::Refused`].
async fn expect_success(response: reqwest::Response) -> Result<reqwest::Response, WireError> {
    if response.status().is_success() {
        return Ok(response);
    }
    // The relay returns a JSON 404 when a peer has not registered yet. A
    // tunnel provider's missing route is a plain HTTP error. Keep retrying
    // ambiguous JSON refusals without trusting or logging arbitrary bodies.
    if response.status() == reqwest::StatusCode::NOT_FOUND
        && response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
            })
    {
        return Err(WireError::Refused("relay mailbox unavailable".to_owned()));
    }
    // The relay's refusal bodies are built from identifiers only; a status code
    // is enough here and avoids putting a body into an error string.
    Err(WireError::Refused(format!(
        "status {} from relay",
        response.status().as_u16()
    )))
}

/// Read one HTTP response as JSON, mapping both failures and bad bodies.
async fn expect_success_json(response: reqwest::Response) -> Result<serde_json::Value, ErrorCode> {
    let response = expect_success(response).await.map_err(ErrorCode::from)?;
    response
        .json::<serde_json::Value>()
        .await
        .map_err(|_| ErrorCode::HashMismatch)
}

/// Lowercase hex, so the wire format matches the protocol's own byte encoding.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _write = write!(out, "{byte:02x}");
    }
    out
}

/// Serde helper: ciphertext travels as a lowercase hex string in JSON.
///
/// Only `deserialize` exists because every direction of this type is read-only: a
/// frame is produced by the node's own sealer and consumed here, so a `serialize`
/// half would be dead code the compiler rightly flags.
mod hex_bytes {
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(de)?;
        hex::decode(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn selected_proxy(url: &str, values: &[(&str, &str)]) -> Result<Option<Intercept>, WireError> {
        relay_proxy(&reqwest::Url::parse(url).unwrap(), |name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).into())
        })
    }

    #[test]
    fn proxy_policy_honors_precedence_exemptions_and_refusals() {
        let env = [
            ("HTTPS_PROXY", "http://alice:password@proxy.example:1234"),
            ("https_proxy", "http://unused.example:1234"),
            ("ALL_PROXY", "http://fallback.example:2345"),
            ("NO_PROXY", ".internal.example,127.0.0.0/8,::1"),
        ];
        let proxy = selected_proxy("wss://relay.example/path?sig=private", &env)
            .unwrap()
            .unwrap();
        assert_eq!(proxy.uri().host(), Some("proxy.example"));
        assert_eq!(proxy.basic_auth().unwrap(), "Basic YWxpY2U6cGFzc3dvcmQ=");
        assert!(proxy.basic_auth().unwrap().is_sensitive());
        for direct in [
            "wss://one.internal.example",
            "ws://127.0.0.1:100",
            "ws://[::1]:99",
        ] {
            assert!(selected_proxy(direct, &env).unwrap().is_none());
        }
        assert!(selected_proxy("ws://remote.example", &env).is_err());
        assert!(selected_proxy(
            "wss://relay.example",
            &[("HTTPS_PROXY", "https://proxy.example")]
        )
        .is_err());
        assert!(selected_proxy(
            "wss://relay.example",
            &[
                ("HTTPS_PROXY", "not a proxy"),
                ("ALL_PROXY", "http://fallback.example")
            ]
        )
        .is_err());
        assert!(selected_proxy(
            "wss://relay.example",
            &[("HTTPS_PROXY", "malformed"), ("NO_PROXY", "*")]
        )
        .unwrap()
        .is_none());
        assert_eq!(
            selected_proxy(
                "wss://relay.example",
                &[("ALL_PROXY", "http://fallback.example")]
            )
            .unwrap()
            .unwrap()
            .uri()
            .host(),
            Some("fallback.example")
        );
        assert_eq!(
            relay_origin(&reqwest::Url::parse("wss://relay.example:1234/path?sig=secret").unwrap())
                .unwrap()
                .to_string(),
            "https://relay.example:1234/"
        );
    }

    #[tokio::test]
    async fn local_connect_proxy_refusal_never_receives_origin_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://alice:password@{}", listener.local_addr().unwrap());
        let proxy = selected_proxy(
            "wss://relay.example:4443/private?sig=secret",
            &[("HTTPS_PROXY", &proxy_url)],
        )
        .unwrap()
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                request.push(socket.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            assert_eq!(request, "CONNECT relay.example:4443 HTTP/1.1\r\nHost: relay.example:4443\r\nProxy-Authorization: Basic YWxpY2U6cGFzc3dvcmQ=\r\n\r\n");
            socket
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });
        let result = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            connect_proxy(&proxy, Uri::from_static("https://relay.example:4443/")),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(ErrorCode::NotPaired)));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn local_connect_success_still_requires_origin_tls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", listener.local_addr().unwrap());
        let transport = RelayHttpWsTransport::new_with_env(
            "https://relay.example:4443",
            "project-hidden",
            "aabbccdd",
            "11223344",
            |name| (name == "HTTPS_PROXY").then(|| proxy_url.clone().into()),
        )
        .unwrap()
        .with_signing_key([7; 32])
        .with_bearer_token(Some("test-origin-bearer".to_owned()));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 2048);
                head.push(socket.read_u8().await.unwrap());
            }
            assert_eq!(
                head,
                b"CONNECT relay.example:4443 HTTP/1.1\r\nHost: relay.example:4443\r\n\r\n"
            );
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            // The first bytes after CONNECT are a TLS ClientHello record, not
            // an HTTP upgrade carrying the signed query or origin bearer.
            let mut record = [0u8; 5];
            socket.read_exact(&mut record).await.unwrap();
            assert_eq!(record[0], 22); // handshake
            assert_eq!(record[1], 3); // TLS record protocol major version
                                      // A proxy cannot satisfy origin TLS by returning plaintext.
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });
        assert!(matches!(
            transport.connect_ws().await,
            Err(ErrorCode::NotPaired)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn explicit_proxy_failure_never_dials_origin_or_changes_http_fallback() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let transport = RelayHttpWsTransport::new_with_env(
            format!("https://{origin_addr}"),
            "project-hidden",
            "aabbccdd",
            "11223344",
            |name| (name == "HTTPS_PROXY").then(|| proxy_url.clone().into()),
        )
        .unwrap()
        .with_signing_key([7; 32])
        .with_bearer_token(Some("test-origin-bearer".to_owned()));
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = proxy.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 2048);
                    head.push(socket.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                assert!(head.starts_with(&format!("CONNECT {origin_addr} HTTP/1.1\r\n")));
                assert!(!head.contains("project-hidden"));
                assert!(!head.contains("test-origin-bearer"));
                assert!(!head.contains("sig="));
                socket
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        assert!(transport.connect_ws().await.is_err());
        assert!(transport.register().await.is_err());
        tokio::time::timeout(HANDSHAKE_TIMEOUT, server)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn local_proxy_wss_verified_tls_frame_ack_and_wrong_origin_refusal() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        let ca = CertificateDer::from(include_bytes!("../test-fixtures/wss-proxy/ca.der").to_vec());
        let cert =
            CertificateDer::from(include_bytes!("../test-fixtures/wss-proxy/server.der").to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../test-fixtures/wss-proxy/server-test-key.pk8").to_vec(),
        ));
        let server_config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        for (host, trust_ca, succeeds) in [
            ("relay.example", true, true),
            ("wrong.example", true, false),
            ("relay.example", false, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_url = format!("http://alice:password@{}", listener.local_addr().unwrap());
            let transport = RelayHttpWsTransport::new_with_env(
                format!("https://{host}:4443"),
                "project-hidden",
                "aabbccdd",
                "11223344",
                |name| (name == "HTTPS_PROXY").then(|| proxy_url.clone().into()),
            )
            .unwrap()
            .with_signing_key([7; 32])
            .with_bearer_token(Some("test-origin-bearer".to_owned()));
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config.clone());
            let task = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 2048);
                    head.push(socket.read_u8().await.unwrap());
                }
                assert_eq!(String::from_utf8(head).unwrap(), format!("CONNECT {host}:4443 HTTP/1.1\r\nHost: {host}:4443\r\nProxy-Authorization: Basic YWxpY2U6cGFzc3dvcmQ=\r\n\r\n"));
                socket
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let tls = acceptor.accept(socket).await;
                if !succeeds {
                    assert!(tls.is_err());
                    return;
                }
                let mut ws = tokio_tungstenite::accept_hdr_async(
                    tls.unwrap(),
                    |request: &Request, response: Response| {
                        assert!(!request.headers().contains_key("proxy-authorization"));
                        assert_eq!(
                            request.headers().get(AUTHORIZATION).unwrap(),
                            "Bearer test-origin-bearer"
                        );
                        let query = request.uri().query().unwrap();
                        assert!(query.contains("project_id=project-hidden"));
                        assert!(query.contains("sig="));
                        assert!(query.contains("pubkey="));
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                let frame = serde_json::json!({
                    "project_id":"project-hidden", "peer":"11223344", "watermark":7,
                    "delivery_seq":7, "ciphertext_len":2, "ciphertext_hash":blake3::hash(b"hi").to_hex().to_string(),
                    "ciphertext":"6869"
                });
                ws.send(WsMessage::Text(frame.to_string())).await.unwrap();
                let ack = ws.next().await.unwrap().unwrap().into_text().unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&ack).unwrap(),
                    serde_json::json!({"ack_watermark":7})
                );
            });
            let mut roots = rustls::RootCertStore::empty();
            if trust_ca {
                roots.add(ca.clone()).unwrap();
            }
            let test_tls = Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let result = transport
                .connect_ws_with_connector(Some(tokio_tungstenite::Connector::Rustls(test_tls)))
                .await;
            if succeeds {
                let mut ws = result.unwrap();
                let frame = tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    RelayHttpWsTransport::next_ws_frame(&mut ws),
                )
                .await
                .unwrap()
                .unwrap()
                .unwrap();
                assert_eq!(frame.bytes(), b"hi");
                assert_eq!(frame.delivery_seq, 7);
                RelayHttpWsTransport::ws_ack(&mut ws, 7).await.unwrap();
            } else {
                assert!(matches!(result, Err(ErrorCode::NotPaired)));
            }
            tokio::time::timeout(HANDSHAKE_TIMEOUT, task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn a_bad_url_is_refused_at_construction() {
        assert!(matches!(
            RelayHttpWsTransport::new("not a url", "p1", "aabbccdd", "11223344"),
            Err(WireError::BadEndpoint(_))
        ));
    }

    #[test]
    fn an_empty_fingerprint_is_refused() {
        assert!(matches!(
            RelayHttpWsTransport::new("http://127.0.0.1:8788", "p1", "", "11223344"),
            Err(WireError::BadEndpoint(_))
        ));
    }

    #[test]
    fn a_trailing_slash_is_trimmed() {
        let transport =
            RelayHttpWsTransport::new("http://127.0.0.1:8788/", "p1", "aabbccdd", "11223344")
                .unwrap();
        assert_eq!(transport.base_url(), "http://127.0.0.1:8788");
    }

    #[test]
    fn the_first_watermark_is_one() {
        let transport =
            RelayHttpWsTransport::new("http://127.0.0.1:8788", "p1", "aabbccdd", "11223344")
                .unwrap();
        assert_eq!(transport.next_watermark(), 1);
    }

    #[test]
    fn hex_encoding_is_lowercase_and_stable() {
        assert_eq!(hex_encode(&[0x00, 0x1f, 0xff]), "001fff");
    }

    #[test]
    fn a_tcp_endpoint_needs_a_port() {
        assert!(matches!(
            DirectTcpTransport::new("no-port"),
            Err(WireError::BadEndpoint(_))
        ));
    }

    #[test]
    fn a_tcp_endpoint_with_a_bad_port_is_refused() {
        assert!(matches!(
            DirectTcpTransport::new("127.0.0.1:notaport"),
            Err(WireError::BadEndpoint(_))
        ));
    }

    #[test]
    fn a_good_tcp_endpoint_is_accepted() {
        let transport = DirectTcpTransport::new("127.0.0.1:8788").unwrap();
        assert_eq!(transport.endpoint(), "127.0.0.1:8788");
    }

    #[test]
    fn registration_diagnostics_only_emit_allowlisted_values() {
        assert_eq!(
            WireError::Io("relay_http_tls".to_owned()).diagnostic_code(),
            "relay_http_tls"
        );
        assert_eq!(
            WireError::Refused("status 403 from relay".to_owned()).diagnostic_code(),
            "http_403"
        );
        assert_eq!(
            WireError::Refused("relay mailbox unavailable".to_owned()).diagnostic_code(),
            "mailbox_unavailable"
        );
        assert_eq!(
            WireError::Io("secret_url_and_token".to_owned()).diagnostic_code(),
            "transport_io"
        );
        assert_eq!(
            WireError::Refused("status 403 from relay secret".to_owned()).diagnostic_code(),
            "remote_refused"
        );
        assert_eq!(
            WireError::BadEndpoint("secret_url".to_owned()).diagnostic_code(),
            "bad_endpoint"
        );
    }

    #[test]
    fn wire_errors_map_to_the_twelve_codes() {
        assert_eq!(
            ErrorCode::from(WireError::BadEndpoint("x".into())),
            ErrorCode::VersionUnsupported
        );
        assert_eq!(
            ErrorCode::from(WireError::Io("x".into())),
            ErrorCode::NotPaired
        );
        assert_eq!(
            ErrorCode::from(WireError::Refused("x".into())),
            ErrorCode::NotPaired
        );
        assert_eq!(
            ErrorCode::from(WireError::Decode("x".into())),
            ErrorCode::HashMismatch
        );
    }

    #[tokio::test]
    async fn an_unreachable_relay_reports_not_paired() {
        // Port 1 on loopback has no listener, and a 10 s control timeout would make
        // this test slow; the connection is refused immediately.
        let transport =
            RelayHttpWsTransport::new("http://127.0.0.1:1", "p1", "aabbccdd", "11223344").unwrap();
        let outcome = transport.submit(b"sealed").await;
        assert!(outcome.is_err());
        assert!(transport.consecutive_failures().await >= 1);
    }

    #[tokio::test]
    async fn a_udp_probe_refuses_an_oversized_datagram() {
        let probe = UdpProbe::bind("127.0.0.1:0", "127.0.0.1:9").await.unwrap();
        let oversized = vec![0u8; crate::DATAGRAM_MAX_BYTES + 1];
        let err = probe
            .ping(&oversized, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(err, ErrorCode::VersionUnsupported);
        assert_eq!(probe.sent(), 0);
    }

    #[tokio::test]
    async fn a_udp_probe_times_out_as_not_paired() {
        let probe = UdpProbe::bind("127.0.0.1:0", "127.0.0.1:9").await.unwrap();
        let err = probe
            .ping(b"hb", Duration::from_millis(20))
            .await
            .unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
        assert_eq!(probe.sent(), 1);
        assert_eq!(probe.received(), 0);
    }

    #[tokio::test]
    async fn a_udp_probe_measures_a_real_round_trip() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut buffer = [0u8; 64];
            let (count, peer) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(&buffer[..count], peer).await.unwrap();
        });
        let probe = UdpProbe::bind("127.0.0.1:0", &server_addr.to_string())
            .await
            .unwrap();
        let rtt = probe
            .ping(b"hb", Duration::from_secs(2))
            .await
            .expect("echo");
        assert!(rtt < 2_000);
        assert_eq!(probe.sent(), 1);
        assert_eq!(probe.received(), 1);
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn a_tcp_pair_exchanges_a_length_prefixed_frame() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            socket.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            socket.read_exact(&mut body).await.unwrap();
            let reply = b"ack".to_vec();
            socket
                .write_all(&(reply.len() as u32).to_be_bytes())
                .await
                .unwrap();
            socket.write_all(&reply).await.unwrap();
            body
        });

        let transport = DirectTcpTransport::new(addr.to_string()).unwrap();
        transport.send(b"frame-bytes").await.expect("send");
        assert!(transport
            .stream
            .lock()
            .await
            .as_ref()
            .unwrap()
            .nodelay()
            .unwrap());
        let received = transport.recv().await.expect("recv");
        let seen = peer.await.unwrap();
        assert_eq!(seen, b"frame-bytes");
        assert_eq!(received, b"ack");
    }

    #[test]
    fn retry_state_backs_off_after_failures() {
        let mut state = RetryState::default();
        assert!(state.allow(0));
        let first = state.record(false, 0);
        assert!(
            (175..=325).contains(&first.as_millis()),
            "first backoff {}ms outside [175, 325]",
            first.as_millis()
        );
        assert_eq!(state.failures(), 1);
        let second = state.record(false, 0);
        assert!(
            (350..=650).contains(&second.as_millis()),
            "second backoff {}ms outside [350, 650]",
            second.as_millis()
        );
        let cleared = state.record(true, 0);
        assert_eq!(cleared, Duration::ZERO);
        assert_eq!(state.failures(), 0);
    }

    #[test]
    fn backoff_policy_without_jitter_doubles_deterministically() {
        use crate::backoff::NoJitter;
        let policy = BackoffPolicy::new();
        assert_eq!(
            policy.next_delay_with(0, &NoJitter),
            Duration::from_millis(250)
        );
        assert_eq!(
            policy.next_delay_with(1, &NoJitter),
            Duration::from_millis(500)
        );
        assert_eq!(
            policy.next_delay_with(2, &NoJitter),
            Duration::from_millis(1_000)
        );
    }

    #[test]
    fn ws_url_derives_ws_and_defers_https_to_reqwest_drain() {
        let http = RelayHttpWsTransport::new("http://127.0.0.1:8788", "p1", "aabbccdd", "11223344")
            .unwrap();
        assert_eq!(
            http.ws_url().unwrap(),
            "ws://127.0.0.1:8788/v1/relay/ws?peer=aabbccdd"
        );

        let https =
            RelayHttpWsTransport::new("https://relay.example", "p1", "aabbccdd", "11223344")
                .unwrap();
        assert_eq!(
            https.ws_url().unwrap(),
            "wss://relay.example/v1/relay/ws?peer=aabbccdd"
        );
    }

    #[test]
    fn ws_url_supports_all_four_scheme_mappings() {
        let cases = [
            (
                "http://relay.example",
                "ws://relay.example/v1/relay/ws?peer=aabbccdd",
            ),
            (
                "ws://relay.example",
                "ws://relay.example/v1/relay/ws?peer=aabbccdd",
            ),
            (
                "https://relay.example",
                "wss://relay.example/v1/relay/ws?peer=aabbccdd",
            ),
            (
                "wss://relay.example",
                "wss://relay.example/v1/relay/ws?peer=aabbccdd",
            ),
        ];
        for (base, expected) in cases {
            let transport =
                RelayHttpWsTransport::new_with_env(base, "p1", "aabbccdd", "11223344", |_| None)
                    .unwrap();
            assert_eq!(transport.ws_url().unwrap(), expected, "base: {base}");
        }

        for bad in ["ftp://relay.example", "relay.example", ""] {
            if let Ok(transport) = RelayHttpWsTransport::new(bad, "p1", "aabbccdd", "11223344") {
                assert_eq!(
                    transport.ws_url().unwrap_err(),
                    ErrorCode::VersionUnsupported,
                    "base: {bad}"
                );
            } // else: constructor rejected the bad scheme
        }
    }

    #[test]
    fn permanent_tunnel_dead_classifies_status_and_dns() {
        assert!(WireError::PermanentTunnelDead("x".into()).is_permanent_tunnel_dead());
        assert!(WireError::DnsFailure("x".into()).is_permanent_tunnel_dead());
        assert!(WireError::Refused("status 530 from relay".to_owned()).is_permanent_tunnel_dead());
        assert!(WireError::Refused("status 404 from relay".to_owned()).is_permanent_tunnel_dead());
        assert!(!WireError::Refused("status 502 from relay".to_owned()).is_permanent_tunnel_dead());
        assert!(!WireError::Io("eof".into()).is_permanent_tunnel_dead());
        assert!(!WireError::BadEndpoint("x".into()).is_permanent_tunnel_dead());
        assert!(!WireError::Decode("x".into()).is_permanent_tunnel_dead());
    }

    #[test]
    fn wire_error_from_maps_permanent_dead_to_not_paired() {
        assert_eq!(
            ErrorCode::from(WireError::PermanentTunnelDead("x".into())),
            ErrorCode::NotPaired
        );
        assert_eq!(
            ErrorCode::from(WireError::DnsFailure("x".into())),
            ErrorCode::NotPaired
        );
    }
    #[test]
    fn the_breaker_stops_retrying_after_five_failures() {
        let mut state = RetryState::default();
        for _ in 0..5 {
            assert!(state.allow(0));
            let _wait = state.record(false, 0);
        }
        assert!(!state.allow(1));
        // After the 60 s open window one trial is let through.
        assert!(state.allow(60_001));
    }

    #[tokio::test]
    async fn direct_tcp_recv_disconnects_on_framing_error_and_reconnects_cleanly() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            // Connection 1: send an oversized frame length to trigger VersionUnsupported,
            // plus trailing garbage bytes that would desynchronize a cached socket.
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            s1.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s1.read_exact(&mut body).await.unwrap();
            let bogus_len = (crate::DATAGRAM_MAX_BYTES * 1024 + 1) as u32;
            s1.write_all(&bogus_len.to_be_bytes()).await.unwrap();
            s1.write_all(b"stale-bytes").await.unwrap();
            drop(s1);

            // Connection 2: clean reconnect and valid ack.
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut len2 = [0u8; 4];
            s2.read_exact(&mut len2).await.unwrap();
            let mut body2 = vec![0u8; u32::from_be_bytes(len2) as usize];
            s2.read_exact(&mut body2).await.unwrap();
            let reply = b"clean-ack";
            s2.write_all(&(reply.len() as u32).to_be_bytes())
                .await
                .unwrap();
            s2.write_all(reply).await.unwrap();
            body2
        });

        let transport = DirectTcpTransport::new(addr.to_string()).unwrap();
        transport.send(b"first").await.expect("first send");
        let err = transport.recv().await.unwrap_err();
        assert_eq!(err, ErrorCode::VersionUnsupported);

        // Next send/recv must reconnect cleanly instead of reading "stale-bytes".
        transport.send(b"second").await.expect("second send");
        let ack = transport.recv().await.expect("second recv");
        assert_eq!(ack, b"clean-ack");
        assert_eq!(peer.await.unwrap(), b"second");
    }

    #[tokio::test]
    async fn direct_tcp_recv_times_out_and_disconnects_on_silent_peer() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _silent_peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            if s.read_exact(&mut len).await.is_ok() {
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                let _read = s.read_exact(&mut body).await;
            }
            // Keep socket open without replying to simulate a half-open / stalled peer.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let transport = DirectTcpTransport::new(addr.to_string()).unwrap();
        transport.send(b"hello").await.expect("send succeeds");
        let err = transport
            .recv_with_timeout(Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
        assert!(
            !transport.is_connected().await,
            "timed-out socket must be dropped cleanly"
        );
    }

    #[test]
    fn builders_set_auth_and_redact_debug() {
        let transport =
            RelayHttpWsTransport::new("http://127.0.0.1:8788", "p1", "aabbccdd", "11223344")
                .unwrap()
                .with_signing_key([7u8; 32])
                .with_bearer_token(Some("super-secret-relay-token".to_owned()));
        let rendered = format!("{transport:?}");
        assert!(rendered.contains("has_signing_key: true"));
        assert!(rendered.contains("has_bearer_token: true"));
        assert!(!rendered.contains("super-secret-relay-token"));
        assert_eq!(
            transport.ws_url().unwrap(),
            "ws://127.0.0.1:8788/v1/relay/ws?peer=aabbccdd"
        );
    }

    #[test]
    fn inbound_frame_defaults_delivery_seq_when_absent() {
        let legacy = serde_json::json!({
            "project_id": "p1",
            "peer": "aabbccdd",
            "watermark": 3,
            "ciphertext_len": 2,
            "ciphertext_hash": "abcd",
            "ciphertext": "0102"
        });
        let decoded: InboundFrame = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.delivery_seq, 0);
        assert_eq!(decoded.ciphertext, vec![1, 2]);
    }

    async fn read_http_json_request(stream: &mut tokio::net::TcpStream) -> serde_json::Value {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]);
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    val.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP body");
            buf.extend_from_slice(&tmp[..n]);
        }
        serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap()
    }

    async fn write_http_json_response(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        body: &serde_json::Value,
    ) {
        use tokio::io::AsyncWriteExt;
        let payload = body.to_string();
        let raw = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(raw.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn register_advances_watermark_from_server_last_watermark() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_json_request(&mut stream).await;
            assert_eq!(req["peer"], "aabbccdd");
            write_http_json_response(
                &mut stream,
                "200 OK",
                &serde_json::json!({"ok": true, "last_watermark": 7}),
            )
            .await;
        });

        let transport =
            RelayHttpWsTransport::new(format!("http://{addr}"), "p1", "aabbccdd", "11223344")
                .unwrap();
        assert_eq!(transport.next_watermark(), 1);
        transport.register().await.unwrap();
        assert_eq!(transport.next_watermark(), 8);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn authenticated_submit_recovers_from_409_conflict_and_resigns_once() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let secret = [42u8; 32];
        let sk = SigningKey::from_bytes(&secret);
        let pk_bytes = sk.verifying_key().to_bytes();
        let local_fp = hex_encode(&blake3::hash(&pk_bytes).as_bytes()[..4]);
        let payload = b"sealed-frame-bytes";
        let payload_hash = blake3::hash(payload).to_hex().to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_local = local_fp.clone();
        let server = tokio::spawn(async move {
            // Attempt 1: watermark 1 -> 409 Conflict with last_watermark = 5.
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1 = read_http_json_request(&mut s1).await;
            assert_eq!(req1["watermark"], 1);
            write_http_json_response(
                &mut s1,
                "409 Conflict",
                &serde_json::json!({
                    "ok": false,
                    "error": "watermark 1 is not above the last accepted 5",
                    "last_watermark": 5,
                }),
            )
            .await;

            // Attempt 2: retried at watermark 6 with fresh Ed25519 signature -> 200 OK.
            let (mut s2, _) = listener.accept().await.unwrap();
            let req2 = read_http_json_request(&mut s2).await;
            assert_eq!(req2["watermark"], 6);
            let sig_hex = req2["sig_hex"].as_str().unwrap();
            let sig_vec = hex::decode(sig_hex).unwrap();
            let sig = Signature::from_bytes(&sig_vec.try_into().unwrap());
            let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
            let msg =
                format!("peerpact-relay-submit-v1:p1:{expected_local}:11223344:6:{payload_hash}");
            vk.verify(msg.as_bytes(), &sig).expect("retried sig valid");
            write_http_json_response(
                &mut s2,
                "200 OK",
                &serde_json::json!({
                    "ok": true,
                    "watermark": 6,
                    "ciphertext_len": payload.len(),
                    "ciphertext_hash": payload_hash,
                }),
            )
            .await;
        });

        let transport =
            RelayHttpWsTransport::new(format!("http://{addr}"), "p1", local_fp, "11223344")
                .unwrap()
                .with_signing_key(secret);

        let wm = transport.submit(payload).await.expect("recovers from 409");
        assert_eq!(wm, 6);
        assert_eq!(transport.next_watermark(), 7);
        assert_eq!(transport.consecutive_failures().await, 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn submit_distinguishes_unknown_mailboxes_from_dead_ingress() {
        for (status, json, dead) in [
            ("404 Not Found", true, false),
            ("404 Not Found", false, true),
            ("530 Origin Error", false, true),
            ("502 Bad Gateway", false, false),
            ("429 Too Many Requests", true, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _request = read_http_json_request(&mut stream).await;
                if json {
                    write_http_json_response(
                        &mut stream,
                        status,
                        &serde_json::json!({"ok":false, "error":"unknown mailbox bob"}),
                    )
                    .await;
                } else {
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    stream.write_all(raw.as_bytes()).await.unwrap();
                }
            });
            let transport =
                RelayHttpWsTransport::new(format!("http://{addr}"), "proj", "alice", "bob")
                    .unwrap();
            let err = transport.submit_detailed(b"sealed").await.unwrap_err();
            assert_eq!(err.is_permanent_tunnel_dead(), dead, "{status} json={json}");
            assert_eq!(
                ErrorCode::from(err),
                if status.starts_with("429") {
                    ErrorCode::RateLimited
                } else {
                    ErrorCode::NotPaired
                }
            );
            assert_eq!(transport.consecutive_failures().await, 1);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unauthenticated_submit_does_not_retry_on_409_conflict() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1 = read_http_json_request(&mut s1).await;
            assert_eq!(req1["watermark"], 1);
            write_http_json_response(
                &mut s1,
                "409 Conflict",
                &serde_json::json!({
                    "ok": false,
                    "error": "replay",
                    "last_watermark": 5,
                }),
            )
            .await;
        });

        let transport =
            RelayHttpWsTransport::new(format!("http://{addr}"), "p1", "aabbccdd", "11223344")
                .unwrap();
        let err = transport.submit(b"sealed").await.unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
        assert_eq!(transport.consecutive_failures().await, 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_submits_preserve_monotonic_watermark_order_on_relay() {
        use std::sync::Mutex as StdMutex;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let last_seen = std::sync::Arc::new(StdMutex::new(0u64));
        let server_last = std::sync::Arc::clone(&last_seen);
        let server = tokio::spawn(async move {
            let mut handles = Vec::new();
            for _ in 0..20 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let last_seen = std::sync::Arc::clone(&server_last);
                handles.push(tokio::spawn(async move {
                    let req = read_http_json_request(&mut stream).await;
                    let wm = req["watermark"].as_u64().expect("watermark");
                    let ct = hex::decode(req["ciphertext"].as_str().expect("ciphertext"))
                        .expect("hex decode");
                    // If a concurrent caller overtook watermark 1, the relay would
                    // see 2 before 1; this delay makes that race deterministic.
                    if wm == 1 {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    }
                    let (accepted, prev_last) = {
                        let mut last = last_seen.lock().unwrap();
                        if wm <= *last {
                            (false, *last)
                        } else {
                            *last = wm;
                            (true, wm)
                        }
                    };
                    if !accepted {
                        write_http_json_response(
                            &mut stream,
                            "409 Conflict",
                            &serde_json::json!({
                                "ok": false,
                                "error": "replay",
                                "last_watermark": prev_last,
                            }),
                        )
                        .await;
                        return (wm, false);
                    }
                    let hash = blake3::hash(&ct).to_hex().to_string();
                    write_http_json_response(
                        &mut stream,
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "watermark": wm,
                            "ciphertext_len": ct.len(),
                            "ciphertext_hash": hash,
                        }),
                    )
                    .await;
                    (wm, true)
                }));
            }
            let mut seen = Vec::new();
            for handle in handles {
                seen.push(handle.await.unwrap());
            }
            seen
        });

        let transport = std::sync::Arc::new(
            RelayHttpWsTransport::new(format!("http://{addr}"), "p1", "aabbccdd", "11223344")
                .unwrap(),
        );
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..20 {
            let transport = std::sync::Arc::clone(&transport);
            tasks.spawn(async move {
                let payload = format!("burst-{i}").into_bytes();
                transport.submit(&payload).await
            });
        }
        let mut watermarks = Vec::new();
        while let Some(res) = tasks.join_next().await {
            watermarks.push(res.expect("join").expect("concurrent submit must succeed"));
        }
        watermarks.sort_unstable();
        assert_eq!(watermarks, (1..=20).collect::<Vec<u64>>());
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 20);
        assert!(seen.iter().all(|(_, ok)| *ok), "no 409 replays expected");
        assert_eq!(*last_seen.lock().unwrap(), 20);
        assert_eq!(transport.consecutive_failures().await, 0);
    }

    #[tokio::test]
    async fn direct_tcp_reset_retry_clears_open_breaker_and_ignores_stale_inflight_failure() {
        // Reserve and immediately drop an unused loopback port so connects fail fast.
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = probe.local_addr().unwrap();
        drop(probe);

        let transport = Arc::new(DirectTcpTransport::new(dead_addr.to_string()).unwrap());
        for _ in 0..5 {
            assert_eq!(
                transport.send(b"probe").await.unwrap_err(),
                ErrorCode::NotPaired
            );
        }
        assert_eq!(transport.try_consecutive_failures(), Some(5));
        assert_eq!(transport.is_circuit_open(), Some(true));
        assert_eq!(
            transport.send(b"blocked").await.unwrap_err(),
            ErrorCode::VersionUnsupported
        );

        // Reset clears the 60s breaker immediately and bumps reset_epoch.
        transport.reset_retry().await;
        assert_eq!(transport.try_consecutive_failures(), Some(0));
        assert_eq!(transport.is_circuit_open(), Some(false));
        assert_eq!(transport.retry.lock().await.reset_epoch, 1);

        // Drive 4 failures, then start a 5th concurrent `send` that pauses on `stream` lock
        // while `reset_retry()` runs mid-flight. The stale 5th failure must NOT re-open the breaker!
        for _ in 0..4 {
            assert_eq!(
                transport.send(b"pre").await.unwrap_err(),
                ErrorCode::NotPaired
            );
        }
        assert_eq!(transport.try_consecutive_failures(), Some(4));

        let stream_guard = transport.stream.lock().await;
        let t_inflight = Arc::clone(&transport);
        let inflight_task = tokio::spawn(async move { t_inflight.send(b"stale-5th").await });

        // Wait deterministically until `inflight_task` has released `retry` and parked on `stream`.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        transport.reset_retry().await;
        assert_eq!(transport.try_consecutive_failures(), Some(0));
        assert_eq!(transport.is_circuit_open(), Some(false));

        drop(stream_guard);
        assert_eq!(
            inflight_task.await.unwrap().unwrap_err(),
            ErrorCode::NotPaired
        );
        assert_eq!(
            transport.try_consecutive_failures(),
            Some(0),
            "stale pre-reset send failure must not re-open freshly reset breaker"
        );
        assert_eq!(transport.is_circuit_open(), Some(false));

        // Now bind a real listener on that address and verify immediate delivery without 60s wait.
        let listener = tokio::net::TcpListener::bind(dead_addr).await.unwrap();
        let peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            s.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut body).await.unwrap();
            body
        });
        transport.send(b"recovered-frame").await.unwrap();
        assert_eq!(peer.await.unwrap(), b"recovered-frame");
    }
}
