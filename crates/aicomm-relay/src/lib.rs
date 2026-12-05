//! The relay: a forwarding service that cannot read what it forwards.
//!
//! Peers behind NAT need a third party to carry bytes. The relay is that party,
//! and it is deliberately the least trusted component in the system: it holds
//! routing state and a watermark per sender, and nothing else.
//!
//! Three properties make that credible, and each of them is testable:
//!
//! * **Opaque.** The relay never sees a key. Frames arrive already sealed with
//!   ChaCha20-Poly1305 under the pair's session key, so the relay forwards
//!   ciphertext and the only thing it can compute about it is its length and its
//!   hash. [`Relay::submit`] records those and nothing else, which is what makes
//!   "never logs plaintext" a property of the log format rather than a promise.
//! * **Replay-resistant.** Every sender has a monotonic watermark. A frame at or
//!   below the last accepted watermark is refused with
//!   [`RelayError::Replay`], so a captured frame cannot be re-injected.
//! * **Stateless about content.** No plaintext is stored, so there is nothing to
//!   leak, subpoena or accidentally log.
//!
//! Four surfaces expose that state over HTTP, plus one WebSocket that pushes:
//!
//! | Route | Purpose |
//! | :--- | :--- |
//! | `GET  /health` | liveness for the container healthcheck |
//! | `POST /v1/relay/register` | claim a mailbox |
//! | `POST /v1/relay/submit` | hand over one sealed frame |
//! | `GET  /v1/relay/drain` | take every queued frame for a mailbox |
//! | `GET  /v1/relay/ws` | the same frames, pushed as they arrive |
//!
//! The WebSocket exists so a peer does not have to poll: [`Relay::submit`]
//! publishes the recipient on a broadcast channel, and every open socket for that
//! peer wakes and drains. The pushed payload is the same metadata a `drain` would
//! return, so a client can implement one decoder for both paths.

#![deny(missing_docs)]

pub mod watermark;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

pub use watermark::Watermark;

/// Default port the relay listens on, matching `AI_COMM_PORT_PEER`.
pub const DEFAULT_PORT: u16 = 8788;

/// How many log records the relay keeps before it drops the oldest.
///
/// The relay is a courier, not an audit service: the log exists so an operator
/// can see "frames are being accepted and replayed", not so it can be walked
/// months later. Bounding it means a hostile sender cannot grow the process.
pub const LOG_CAPACITY: usize = 4_096;

/// How many frames one mailbox may hold.
pub const MAILBOX_CAPACITY: usize = 1_024;

/// How often an idle WebSocket is pinged, in seconds.
pub const WS_PING_INTERVAL_S: u64 = 15;

/// Why a relay request was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// The frame's watermark is not above the last accepted one.
    #[error("watermark {watermark} is not above the last accepted {last} for {peer}")]
    Replay {
        /// The sender.
        peer: String,
        /// The watermark the sender presented.
        watermark: u64,
        /// The highest watermark already accepted from that sender.
        last: u64,
    },
    /// The frame carried no ciphertext.
    #[error("frame is empty")]
    Empty,
    /// The sender or project is not a well-formed identifier.
    #[error("bad identifier: {0}")]
    BadIdentifier(String),
    /// A subscriber asked for a mailbox that is not registered.
    #[error("unknown mailbox {0}")]
    UnknownMailbox(String),
}

/// One forwarded frame, as the relay sees it.
///
/// This is the delivery shape: it is what `drain` returns and what the WebSocket
/// push serialises, so it carries the sealed bytes. `ciphertext_len` is derived
/// from `ciphertext` on the way in and out, so a decoding client can size a
/// buffer before it hex-decodes the body and the two can never disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarded {
    /// The project the frame belongs to.
    pub project_id: String,
    /// The sender.
    pub peer: String,
    /// The sender's monotonic watermark.
    pub watermark: u64,
    /// BLAKE3 hex digest of the ciphertext, for correlation in logs.
    pub ciphertext_hash: String,
    /// Ciphertext length in bytes, always `ciphertext.len()`.
    pub ciphertext_len: usize,
    /// The ciphertext itself.
    pub ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct ForwardedWire {
    project_id: String,
    peer: String,
    watermark: u64,
    ciphertext_hash: String,
    #[serde(default)]
    ciphertext_len: usize,
    #[serde(with = "hex_bytes")]
    ciphertext: Vec<u8>,
}

impl Serialize for Forwarded {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = ForwardedWire {
            project_id: self.project_id.clone(),
            peer: self.peer.clone(),
            watermark: self.watermark,
            ciphertext_hash: self.ciphertext_hash.clone(),
            ciphertext_len: self.ciphertext.len(),
            ciphertext: self.ciphertext.clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Forwarded {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ForwardedWire::deserialize(deserializer)?;
        Ok(Self::new(
            wire.project_id,
            wire.peer,
            wire.watermark,
            wire.ciphertext_hash,
            wire.ciphertext,
        ))
    }
}

impl Forwarded {
    /// Build a frame from its parts, deriving the length from the ciphertext.
    #[must_use]
    pub fn new(
        project_id: String,
        peer: String,
        watermark: u64,
        ciphertext_hash: String,
        ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            project_id,
            peer,
            watermark,
            ciphertext_hash,
            ciphertext_len: ciphertext.len(),
            ciphertext,
        }
    }

    /// Length of the ciphertext in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ciphertext.len()
    }

    /// Whether the ciphertext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ciphertext.is_empty()
    }

    /// The frame as a log-ready summary, with no ciphertext in it.
    ///
    /// Every log record is built from this shape. A relay that paged its operator
    /// with payload bytes would be a plaintext store for anyone who can read the
    /// logs, so the log type cannot hold them: that is a property of the format,
    /// not a promise about the code.
    #[must_use]
    pub fn metadata(&self) -> FrameMetadata {
        FrameMetadata {
            project_id: self.project_id.clone(),
            peer: self.peer.clone(),
            watermark: self.watermark,
            ciphertext_len: self.ciphertext.len(),
            ciphertext_hash: self.ciphertext_hash.clone(),
        }
    }
}

/// What an operator or a summary sees about a frame: routing, length and digest.
///
/// This type is what a log record is built from, and it deliberately has no
/// field that could hold ciphertext or plaintext. It is *not* the wire shape a
/// client decodes: `drain` and the WebSocket push have to carry the sealed bytes,
/// so they send [`Forwarded`] with the ciphertext hex-encoded. The opacity
/// guarantee is about the log, which is where a careless relay leaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameMetadata {
    /// The project the frame belongs to.
    pub project_id: String,
    /// The sender.
    pub peer: String,
    /// The sender's monotonic watermark.
    pub watermark: u64,
    /// Ciphertext length in bytes.
    pub ciphertext_len: usize,
    /// BLAKE3 hex digest of the ciphertext.
    pub ciphertext_hash: String,
}

/// One line the relay would log.
///
/// The fields are fixed at construction from data that cannot contain plaintext:
/// identifiers, integers, and a hash of ciphertext. There is no field a caller
/// could fill with a message body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    /// What happened: `accept`, `replay`, `empty`, `bad_id`, `unknown`.
    pub event: String,
    /// The sender, when known.
    pub peer: Option<String>,
    /// The project, when known.
    pub project_id: Option<String>,
    /// The watermark, when known.
    pub watermark: Option<u64>,
    /// The ciphertext length, when known.
    pub ciphertext_len: Option<usize>,
    /// The ciphertext digest, when known.
    pub ciphertext_hash: Option<String>,
}

impl LogRecord {
    /// Render the record the way the binary logs it.
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "event={} peer={} project={} watermark={} len={} hash={}",
            self.event,
            self.peer.as_deref().unwrap_or("-"),
            self.project_id.as_deref().unwrap_or("-"),
            self.watermark
                .map(|w| w.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            self.ciphertext_len
                .map(|l| l.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            self.ciphertext_hash.as_deref().unwrap_or("-"),
        )
    }
}

/// A mailbox: the queue a peer reads from.
#[derive(Debug, Default)]
struct Mailbox {
    frames: Vec<Forwarded>,
}

#[derive(Debug, Default)]
struct RelayInner {
    watermarks: HashMap<(String, String), u64>,
    mailboxes: HashMap<String, Mailbox>,
    log: Vec<LogRecord>,
}

impl RelayInner {
    /// Append a log record, dropping the oldest once [`LOG_CAPACITY`] is reached.
    fn log(&mut self, record: LogRecord) {
        if self.log.len() >= LOG_CAPACITY {
            self.log.remove(0);
        }
        self.log.push(record);
    }
}

/// The relay state.
#[derive(Debug, Clone)]
pub struct Relay {
    inner: Arc<Mutex<RelayInner>>,
    /// Publishes the fingerprint of a mailbox that just received a frame, so an
    /// open WebSocket for that peer can push instead of waiting for a poll.
    notify: broadcast::Sender<String>,
}

impl Default for Relay {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RelayInner::default())),
            notify: broadcast::channel(256).0,
        }
    }
}

impl Relay {
    /// A relay with no senders and no mailboxes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a mailbox for `peer` so it can receive frames.
    ///
    /// Registering twice is not an error and does not clear the queue: a peer
    /// that reconnects its WebSocket must not lose frames that arrived while it
    /// was away.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BadIdentifier`] when `peer` is empty or contains a
    /// path separator.
    pub fn register(&self, peer: &str) -> Result<(), RelayError> {
        validate_ident(peer)?;
        let Ok(mut inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };
        inner.mailboxes.entry(peer.to_owned()).or_default();
        Ok(())
    }

    /// Accept a frame from `peer` and queue it for `to`.
    ///
    /// The watermark check and the enqueue happen under one lock, so two frames
    /// with the same watermark cannot both be accepted by racing.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::Replay`] when the watermark does not advance,
    /// [`RelayError::Empty`] for an empty payload, and [`RelayError::UnknownMailbox`]
    /// when the recipient has not registered.
    pub fn submit(
        &self,
        project_id: &str,
        from: &str,
        to: &str,
        watermark: u64,
        ciphertext: &[u8],
    ) -> Result<Forwarded, RelayError> {
        validate_ident(project_id)?;
        validate_ident(from)?;
        validate_ident(to)?;
        if ciphertext.is_empty() {
            self.record(LogRecord {
                event: "empty".to_owned(),
                peer: Some(from.to_owned()),
                project_id: Some(project_id.to_owned()),
                watermark: Some(watermark),
                ciphertext_len: Some(0),
                ciphertext_hash: None,
            });
            return Err(RelayError::Empty);
        }

        let hash = blake3::hash(ciphertext).to_hex().to_string();
        let key = (project_id.to_owned(), from.to_owned());
        let Ok(mut inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };

        let last = inner.watermarks.get(&key).copied().unwrap_or(0);
        if watermark <= last {
            inner.log(LogRecord {
                event: "replay".to_owned(),
                peer: Some(from.to_owned()),
                project_id: Some(project_id.to_owned()),
                watermark: Some(watermark),
                ciphertext_len: Some(ciphertext.len()),
                ciphertext_hash: Some(hash.clone()),
            });
            return Err(RelayError::Replay {
                peer: from.to_owned(),
                watermark,
                last,
            });
        }

        let Some(mailbox) = inner.mailboxes.get_mut(to) else {
            inner.log(LogRecord {
                event: "unknown".to_owned(),
                peer: Some(from.to_owned()),
                project_id: Some(project_id.to_owned()),
                watermark: Some(watermark),
                ciphertext_len: Some(ciphertext.len()),
                ciphertext_hash: Some(hash),
            });
            return Err(RelayError::UnknownMailbox(to.to_owned()));
        };
        if mailbox.frames.len() >= MAILBOX_CAPACITY {
            mailbox.frames.remove(0);
        }

        let forwarded = Forwarded::new(
            project_id.to_owned(),
            from.to_owned(),
            watermark,
            hash.clone(),
            ciphertext.to_vec(),
        );
        mailbox.frames.push(forwarded.clone());
        inner.watermarks.insert(key, watermark);
        inner.log(LogRecord {
            event: "accept".to_owned(),
            peer: Some(from.to_owned()),
            project_id: Some(project_id.to_owned()),
            watermark: Some(watermark),
            ciphertext_len: Some(ciphertext.len()),
            ciphertext_hash: Some(hash),
        });
        drop(inner);

        // Best effort: a mailbox with no open socket and no subscriber is the
        // normal case, and `send` failing just means nobody was listening.
        let _unheard = self.notify.send(to.to_owned());

        Ok(forwarded)
    }

    /// Take every queued frame for `peer`.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::UnknownMailbox`] when `peer` never registered.
    pub fn drain(&self, peer: &str) -> Result<Vec<Forwarded>, RelayError> {
        let Ok(mut inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };
        let Some(mailbox) = inner.mailboxes.get_mut(peer) else {
            return Err(RelayError::UnknownMailbox(peer.to_owned()));
        };
        Ok(std::mem::take(&mut mailbox.frames))
    }

    /// Whether a mailbox exists for `peer`.
    #[must_use]
    pub fn is_registered(&self, peer: &str) -> bool {
        self.inner
            .lock()
            .map(|inner| inner.mailboxes.contains_key(peer))
            .unwrap_or(false)
    }

    /// Subscribe to mailbox-activity notifications.
    ///
    /// Each message is the fingerprint of the mailbox that received a frame.
    /// A subscriber that falls behind gets [`broadcast::error::RecvError::Lagged`]
    /// and should drain unconditionally, which is what the WebSocket loop does.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.notify.subscribe()
    }

    /// The highest watermark accepted from `peer` in `project_id`.
    #[must_use]
    pub fn watermark(&self, project_id: &str, peer: &str) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| {
                inner
                    .watermarks
                    .get(&(project_id.to_owned(), peer.to_owned()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Every log record the relay has produced, oldest first.
    #[must_use]
    pub fn log(&self) -> Vec<LogRecord> {
        self.inner
            .lock()
            .map(|inner| inner.log.clone())
            .unwrap_or_default()
    }

    /// The rendered log, exactly as the binary would write it.
    #[must_use]
    pub fn rendered_log(&self) -> String {
        self.log()
            .iter()
            .map(LogRecord::render)
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn record(&self, record: LogRecord) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.log(record);
        }
    }
}

/// Build the relay's HTTP router, including the WebSocket push surface.
pub fn relay_router(relay: Relay) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/relay/register", post(register_handler))
        .route("/v1/relay/submit", post(submit_handler))
        .route("/v1/relay/drain", get(drain_handler))
        .route("/v1/relay/ws", get(ws_handler))
        .with_state(relay)
}

/// Build the relay's health-only router.
///
/// Kept for callers that only want liveness and should not be handed the
/// forwarding surface at all.
pub fn health_router() -> Router {
    Router::new().route("/health", get(health_handler_only))
}

async fn health_handler_only() -> impl IntoResponse {
    Json(serde_json::json!({"status": "ok", "role": "relay"}))
}

async fn health_handler(State(relay): State<Relay>) -> impl IntoResponse {
    let (log_lines, registered) = relay
        .inner
        .lock()
        .map(|inner| (inner.log.len(), inner.mailboxes.len()))
        .unwrap_or((0, 0));
    Json(serde_json::json!({
        "status": "ok",
        "role": "relay",
        "mailboxes": registered,
        "log_lines": log_lines,
    }))
}

/// A refused request, rendered without any ciphertext.
fn refusal(status: StatusCode, message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({"ok": false, "error": message})),
    )
}

/// Map a [`RelayError`] to a status code and a safe body.
///
/// The message is built from the error's own `Display`, which is constructed from
/// identifiers and integers only: no variant carries ciphertext.
fn relay_refusal(err: &RelayError) -> (StatusCode, Json<serde_json::Value>) {
    let status = match err {
        RelayError::Replay { .. } => StatusCode::CONFLICT,
        RelayError::Empty => StatusCode::BAD_REQUEST,
        RelayError::BadIdentifier(_) => StatusCode::BAD_REQUEST,
        RelayError::UnknownMailbox(_) => StatusCode::NOT_FOUND,
    };
    let message = err.to_string();
    refusal(status, &message)
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    peer: String,
}

async fn register_handler(
    State(relay): State<Relay>,
    Json(request): Json<RegisterRequest>,
) -> impl IntoResponse {
    match relay.register(&request.peer) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({"ok": true, "peer": request.peer})),
        ),
        Err(err) => relay_refusal(&err),
    }
}

#[derive(Debug, Deserialize)]
struct SubmitRequest {
    project_id: String,
    from: String,
    to: String,
    watermark: u64,
    #[serde(with = "hex_bytes")]
    ciphertext: Vec<u8>,
}

async fn submit_handler(
    State(relay): State<Relay>,
    Json(request): Json<SubmitRequest>,
) -> impl IntoResponse {
    match relay.submit(
        &request.project_id,
        &request.from,
        &request.to,
        request.watermark,
        &request.ciphertext,
    ) {
        Ok(forwarded) => {
            let metadata = forwarded.metadata();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "watermark": metadata.watermark,
                    "ciphertext_len": metadata.ciphertext_len,
                    "ciphertext_hash": metadata.ciphertext_hash,
                })),
            )
        }
        Err(err) => relay_refusal(&err),
    }
}

#[derive(Debug, Deserialize)]
struct DrainQuery {
    peer: String,
}

async fn drain_handler(
    State(relay): State<Relay>,
    Query(query): Query<DrainQuery>,
) -> impl IntoResponse {
    match relay.drain(&query.peer) {
        Ok(frames) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "count": frames.len(),
                "frames": frames,
            })),
        ),
        Err(err) => relay_refusal(&err),
    }
}

async fn ws_handler(
    State(relay): State<Relay>,
    Query(query): Query<DrainQuery>,
    upgrade: WebSocketUpgrade,
) -> axum::response::Response {
    if let Err(err) = relay.register(&query.peer) {
        return relay_refusal(&err).into_response();
    }
    let peer = query.peer;
    upgrade.on_upgrade(move |socket| ws_loop(relay, peer, socket))
}

/// Push every frame a peer's mailbox receives, until the socket closes.
///
/// The socket is push-only from the server's side; an inbound message is read and
/// ignored so a client that sends pongs (or anything else) does not break the
/// stream. Frames leave as the same hex-encoded [`Forwarded`] object `drain`
/// returns, so a client needs one decoder for both paths.
///
/// The bytes are sealed by the peers before they reach the relay, so pushing them
/// hands the client exactly what the relay was given and nothing it could read.
async fn ws_loop(relay: Relay, peer: String, mut socket: WebSocket) {
    let mut notifications = relay.subscribe();
    let mut ticks = tokio::time::interval(std::time::Duration::from_secs(WS_PING_INTERVAL_S));
    ticks.tick().await;

    loop {
        tokio::select! {
            changed = notifications.recv() => {
                match changed {
                    Ok(mailbox) if mailbox == peer => {
                        if !push_frames(&relay, &peer, &mut socket).await {
                            return;
                        }
                    }
                    Ok(_) => {}
                    // A lagged subscriber missed notifications, not frames: the
                    // mailbox is the source of truth, so draining catches up.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if !push_frames(&relay, &peer, &mut socket).await {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => return,
                    Some(Err(_)) => return,
                    Some(Ok(_)) => {}
                }
            }
            _ = ticks.tick() => {
                if socket.send(Message::Ping(Vec::new())).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Drain one mailbox into the socket. Returns `false` when the socket is gone.
async fn push_frames(relay: &Relay, peer: &str, socket: &mut WebSocket) -> bool {
    let Ok(frames) = relay.drain(peer) else {
        return true;
    };
    for frame in frames {
        let payload = match serde_json::to_string(&frame) {
            Ok(payload) => payload,
            Err(_) => return true,
        };
        if socket.send(Message::Text(payload)).await.is_err() {
            return false;
        }
    }
    true
}

/// A peer or project identifier must be a plain token: no separators, no empty
/// string. The relay uses it as a map key, never as a path.
fn validate_ident(value: &str) -> Result<(), RelayError> {
    if value.is_empty() {
        return Err(RelayError::BadIdentifier("empty".to_owned()));
    }
    if value.len() > 128 {
        return Err(RelayError::BadIdentifier(format!(
            "too long: {}",
            value.len()
        )));
    }
    if value
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(RelayError::BadIdentifier("contains a separator".to_owned()));
    }
    Ok(())
}

/// Serde helper: ciphertext travels as a lowercase hex string in JSON.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(de)?;
        hex::decode(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn relay_with_two_peers() -> Relay {
        let relay = Relay::new();
        relay.register("alice").expect("alice");
        relay.register("bob").expect("bob");
        relay
    }

    #[test]
    fn forwards_ciphertext_unchanged() {
        let relay = relay_with_two_peers();
        let ciphertext = b"\x00\x01\x02 not plaintext".to_vec();
        let forwarded = relay
            .submit("p1", "alice", "bob", 1, &ciphertext)
            .expect("accepted");
        assert_eq!(forwarded.ciphertext, ciphertext);

        let drained = relay.drain("bob").expect("drain");
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].ciphertext, ciphertext);
    }

    #[test]
    fn a_non_advancing_watermark_is_a_replay() {
        let relay = relay_with_two_peers();
        relay.submit("p1", "alice", "bob", 5, b"x").expect("first");
        assert_eq!(
            relay.submit("p1", "alice", "bob", 5, b"x"),
            Err(RelayError::Replay {
                peer: "alice".to_owned(),
                watermark: 5,
                last: 5
            })
        );
        assert_eq!(
            relay.submit("p1", "alice", "bob", 4, b"x"),
            Err(RelayError::Replay {
                peer: "alice".to_owned(),
                watermark: 4,
                last: 5
            })
        );
        assert!(relay.submit("p1", "alice", "bob", 6, b"x").is_ok());
    }

    #[test]
    fn watermarks_are_per_project_and_per_sender() {
        let relay = relay_with_two_peers();
        relay.submit("p1", "alice", "bob", 10, b"x").expect("p1");
        assert!(relay.submit("p2", "alice", "bob", 1, b"x").is_ok());
        assert!(relay.submit("p1", "bob", "alice", 1, b"x").is_ok());
        assert_eq!(relay.watermark("p1", "alice"), 10);
        assert_eq!(relay.watermark("p2", "alice"), 1);
    }

    #[test]
    fn the_log_never_contains_the_ciphertext() {
        let relay = relay_with_two_peers();
        let marker = b"PLAINTEXT-MARKER-DO-NOT-LOG";
        relay
            .submit("p1", "alice", "bob", 1, marker)
            .expect("accepted");
        let rendered = relay.rendered_log();
        assert!(
            !rendered.contains("PLAINTEXT-MARKER-DO-NOT-LOG"),
            "the relay log leaked ciphertext: {rendered}"
        );
        assert!(rendered.contains("accept"));
        assert!(rendered.contains("watermark=1"));
    }

    #[test]
    fn an_empty_frame_is_refused_and_logged() {
        let relay = relay_with_two_peers();
        assert_eq!(
            relay.submit("p1", "alice", "bob", 1, b""),
            Err(RelayError::Empty)
        );
        assert!(relay.rendered_log().contains("event=empty"));
    }

    #[test]
    fn an_unregistered_recipient_is_refused() {
        let relay = Relay::new();
        relay.register("alice").expect("alice");
        assert_eq!(
            relay.submit("p1", "alice", "nobody", 1, b"x"),
            Err(RelayError::UnknownMailbox("nobody".to_owned()))
        );
        assert_eq!(
            relay.drain("nobody"),
            Err(RelayError::UnknownMailbox("nobody".to_owned()))
        );
    }

    #[test]
    fn identifiers_with_separators_are_refused() {
        let relay = relay_with_two_peers();
        assert!(matches!(
            relay.submit("p/1", "alice", "bob", 1, b"x"),
            Err(RelayError::BadIdentifier(_))
        ));
        assert!(matches!(
            relay.submit("p1", "ali\\ce", "bob", 1, b"x"),
            Err(RelayError::BadIdentifier(_))
        ));
        assert!(matches!(
            relay.register(""),
            Err(RelayError::BadIdentifier(_))
        ));
    }

    #[test]
    fn a_full_mailbox_drops_the_oldest() {
        let relay = relay_with_two_peers();
        for watermark in 1..=(MAILBOX_CAPACITY as u64 + 3) {
            relay
                .submit("p1", "alice", "bob", watermark, b"x")
                .expect("accepted");
        }
        let drained = relay.drain("bob").expect("drain");
        assert_eq!(drained.len(), MAILBOX_CAPACITY);
        assert_eq!(drained.first().map(|f| f.watermark), Some(4));
    }

    #[test]
    fn drain_empties_the_mailbox() {
        let relay = relay_with_two_peers();
        relay
            .submit("p1", "alice", "bob", 1, b"x")
            .expect("accepted");
        assert_eq!(relay.drain("bob").expect("drain").len(), 1);
        assert!(relay.drain("bob").expect("drain").is_empty());
    }

    #[test]
    fn metadata_carries_the_digest_and_never_the_bytes() {
        let relay = relay_with_two_peers();
        let forwarded = relay
            .submit("p1", "alice", "bob", 1, b"secret-looking bytes")
            .expect("accepted");
        let metadata = forwarded.metadata();
        let json = serde_json::to_string(&metadata).expect("json");
        assert!(json.contains("\"watermark\":1"));
        assert!(!json.contains("secret-looking"));
        assert_eq!(metadata.ciphertext_len, forwarded.len());
    }

    #[test]
    fn the_log_is_bounded() {
        let relay = relay_with_two_peers();
        for watermark in 1..=(LOG_CAPACITY as u64 + 10) {
            relay
                .submit("p1", "alice", "bob", watermark, b"x")
                .expect("accepted");
        }
        assert_eq!(relay.log().len(), LOG_CAPACITY);
    }

    #[test]
    fn forwarded_serialize_and_deserialize_enforce_ciphertext_len() {
        let mut frame = Forwarded::new(
            "p1".into(),
            "alice".into(),
            1,
            "hash".into(),
            b"abcde".to_vec(),
        );
        // Even if a caller mutated ciphertext_len, serialization emits actual len.
        frame.ciphertext_len = 0;
        let json: serde_json::Value = serde_json::to_value(&frame).expect("to_value");
        assert_eq!(json["ciphertext_len"], 5);

        // A hostile wire ciphertext_len is ignored and recomputed on deserialize.
        let forged = serde_json::json!({
            "project_id": "p1",
            "peer": "alice",
            "watermark": 1,
            "ciphertext_hash": "hash",
            "ciphertext_len": 999_999,
            "ciphertext": hex::encode(b"abcde"),
        });
        let decoded: Forwarded = serde_json::from_value(forged).expect("from_value");
        assert_eq!(decoded.ciphertext_len, 5);
    }

    #[tokio::test]
    async fn a_submit_wakes_the_subscriber_for_that_mailbox() {
        let relay = relay_with_two_peers();
        let mut rx = relay.subscribe();
        relay
            .submit("p1", "alice", "bob", 1, b"x")
            .expect("accepted");
        let notified = rx.recv().await.expect("notification");
        assert_eq!(notified, "bob");
    }
}
