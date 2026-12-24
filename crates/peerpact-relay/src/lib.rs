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
//! Five HTTP surfaces and one WebSocket expose that state:
//!
//! | Route | Purpose |
//! | :--- | :--- |
//! | `GET  /health` | liveness for the container healthcheck |
//! | `POST /v1/relay/register` | claim a `(project_id, peer)` mailbox |
//! | `POST /v1/relay/submit` | hand over one sealed frame |
//! | `GET  /v1/relay/drain` | read unacknowledged frames for `(project_id, peer)` |
//! | `POST /v1/relay/ack` | advance `delivered_watermark` and prune acked frames |
//! | `GET  /v1/relay/ws` | the same frames, pushed as they arrive |
//!
//! The WebSocket exists so a peer does not have to poll: [`Relay::submit`]
//! publishes `(project_id, recipient)` on a broadcast channel, and every open
//! socket for that mailbox wakes and pushes unacknowledged frames. The pushed
//! payload is the same metadata a `drain` would return, so a client can
//! implement one decoder for both paths.

#![deny(missing_docs)]

mod archive;
pub use archive::ArchivePolicy;
pub mod watermark;

#[cfg(unix)]
mod durable;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;

pub use watermark::Watermark;

/// Default port the relay listens on, matching `PEERPACT_PORT_PEER`.
pub const DEFAULT_PORT: u16 = 8788;

/// Default project scope when omitted by legacy single-project callers.
pub const DEFAULT_PROJECT_ID: &str = "default";

/// Allowed clock skew window (`±5 minutes`) for signed relay requests.
pub const AUTH_TS_WINDOW_MS: u64 = peerpact_relay_core::AUTH_TS_WINDOW_MS;

/// How many log records the relay keeps before it drops the oldest.
///
/// The relay is a courier, not an audit service: the log exists so an operator
/// can see "frames are being accepted and replayed", not so it can be walked
/// months later. Bounding it means a hostile sender cannot grow the process.
pub const LOG_CAPACITY: usize = 4_096;

/// How many frames one mailbox may hold.
pub const MAILBOX_CAPACITY: usize = peerpact_relay_core::MAILBOX_CAPACITY;

/// How often an idle WebSocket is pinged, in seconds.
pub const WS_PING_INTERVAL_S: u64 = 15;

/// Authentication policy for [`Relay`] HTTP and WebSocket surfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayAuthConfig {
    /// Require per-peer Ed25519 proof-of-possession on `/v1/relay/*`.
    pub require_peer_auth: bool,
    /// Optional shared bearer token required on all `/v1/relay/*` routes.
    pub bearer_token: Option<String>,
}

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
    /// The registered recipient cannot accept more unacknowledged frames yet.
    #[error("mailbox is full for {0}")]
    MailboxFull(String),
    /// A durable relay has reached its configured snapshot capacity.
    #[error("durable relay storage is full")]
    StorageFull,
    /// Opaque archive admission is missing a pinned sender or recipient.
    #[error("archive project requires registered sender and recipient")]
    ArchiveAdmissionDenied,
    /// The embedded relay does not serve this explicitly configured project.
    #[error("project disabled on this relay")]
    ProjectDenied,
    /// Durable state could not be committed safely.
    #[error("durable relay storage unavailable")]
    StorageUnavailable,
    /// An ACK cannot acknowledge a delivery sequence not yet assigned.
    #[error("acknowledgement is above the highest assigned delivery sequence")]
    FutureAck,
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
    /// Monotonic per-mailbox delivery sequence (`1, 2, ...`) for `ack_in`.
    pub delivery_seq: u64,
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
    #[serde(default)]
    delivery_seq: u64,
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
            delivery_seq: self.delivery_seq,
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
        )
        .with_delivery_seq(wire.delivery_seq))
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
            delivery_seq: 0,
            ciphertext_hash,
            ciphertext_len: ciphertext.len(),
            ciphertext,
        }
    }

    /// Attach the per-mailbox monotonic delivery sequence.
    #[must_use]
    pub fn with_delivery_seq(mut self, delivery_seq: u64) -> Self {
        self.delivery_seq = delivery_seq;
        self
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

/// A mailbox: the queue a peer reads from inside one project scope.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Mailbox {
    frames: Vec<Forwarded>,
    next_delivery_seq: u64,
}

#[derive(Debug, Clone, Default)]
struct RelayInner {
    watermarks: HashMap<(String, String), u64>,
    mailboxes: HashMap<(String, String), Mailbox>,
    delivered_watermarks: HashMap<(String, String), u64>,
    pinned_pubkeys: HashMap<(String, String), [u8; 32]>,
    archive: Option<archive::ArchiveJournal>,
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
    auth: RelayAuthConfig,
    disabled_projects: Arc<HashSet<String>>,
    #[cfg(unix)]
    durable: Option<Arc<durable::DurableStore>>,
    /// Publishes `(project_id, recipient)` of a mailbox that just received a frame,
    /// so open WebSockets for that project and peer can push immediately.
    notify: broadcast::Sender<(String, String)>,
}

impl Default for Relay {
    fn default() -> Self {
        Self::with_auth(RelayAuthConfig::default())
    }
}

impl Relay {
    /// A relay with no senders, no mailboxes, and default (unauthenticated) policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A relay configured with an explicit [`RelayAuthConfig`].
    #[must_use]
    pub fn with_auth(mut config: RelayAuthConfig) -> Self {
        config.bearer_token = config
            .bearer_token
            .map(|token| token.trim().to_owned())
            .filter(|token| !token.is_empty());
        Self {
            inner: Arc::new(Mutex::new(RelayInner::default())),
            auth: config,
            disabled_projects: Arc::new(HashSet::new()),
            #[cfg(unix)]
            durable: None,
            notify: broadcast::channel(256).0,
        }
    }

    /// Restrict a freshly constructed embedded relay for local projects with
    /// explicit deployment choices. This immutable startup filter is not
    /// remote administration or a change to the standalone server profile.
    #[must_use]
    pub fn with_disabled_projects(mut self, projects: HashSet<String>) -> Self {
        self.disabled_projects = Arc::new(projects);
        self
    }

    fn check_project(&self, project: &str) -> Result<(), RelayError> {
        if self.disabled_projects.contains(project) {
            return Err(RelayError::ProjectDenied);
        }
        Ok(())
    }

    /// Open an explicitly configured private directory for durable relay state.
    ///
    /// The state is exclusively locked across relay processes. The relay must
    /// require peer proof-of-possession; the bearer token is never written.
    /// Existing invalid state is refused rather than silently reset.
    ///
    /// # Errors
    /// Returns an IO error if persistence is unsupported, unsafe, corrupt or locked.
    pub fn with_persistence(
        config: RelayAuthConfig,
        directory: &std::path::Path,
    ) -> std::io::Result<Self> {
        Self::open_persistence(config, directory, None)
    }

    /// Explicit experimental project transport archive on the same durable
    /// transaction as mailbox submit. This retains ciphertext after ACK; it
    /// cannot restore application state or decrypt pairwise frames. A locally
    /// approved policy and separately obtained participant consent are required.
    ///
    /// # Errors
    /// Unsafe or corrupt state, absent signed/bearer transport admission,
    /// unsupported platform, locked state, or changed archive policy.
    pub fn with_persistence_and_opaque_archive(
        config: RelayAuthConfig,
        directory: &std::path::Path,
        archive_policy: ArchivePolicy,
    ) -> std::io::Result<Self> {
        Self::open_persistence(config, directory, Some(archive_policy))
    }

    fn open_persistence(
        config: RelayAuthConfig,
        directory: &std::path::Path,
        archive_policy: Option<ArchivePolicy>,
    ) -> std::io::Result<Self> {
        if archive_policy.is_some()
            && config
                .bearer_token
                .as_deref()
                .is_none_or(|token| token.trim().is_empty())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "opaque archive requires transport bearer admission",
            ));
        }
        if !config.require_peer_auth {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "durable relay requires peer authentication",
            ));
        }
        #[cfg(unix)]
        {
            let (store, mut state) = durable::DurableStore::open(directory)?;
            // An archive policy, once persisted, cannot silently disappear,
            // broaden/change project retention, or discard data on restart.
            match (&state.archive, archive_policy) {
                (None, None) => {}
                (None, Some(policy)) => {
                    state.archive = Some(archive::ArchiveJournal::new(policy, now_ms())?);
                    store.save(&state).map_err(std::io::Error::other)?;
                }
                (Some(journal), Some(policy)) if journal.policy == policy => {
                    if let Some(pruned) = journal
                        .plan_prune(now_ms())
                        .map_err(std::io::Error::other)?
                    {
                        state.archive = Some(pruned);
                        store.save(&state).map_err(std::io::Error::other)?;
                    }
                }
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "persisted opaque archive policy differs; refusing implicit reset",
                    ))
                }
            }
            let mut relay = Self::with_auth(config);
            relay.inner = Arc::new(Mutex::new(state));
            relay.durable = Some(Arc::new(store));
            Ok(relay)
        }
        #[cfg(not(unix))]
        {
            let _directory = directory;
            let _archive_policy = archive_policy;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "durable relay state is not supported on this platform",
            ))
        }
    }

    /// Expire due records for the explicitly authorized transport archive.
    /// Called by the private server's bounded local maintenance timer. The
    /// normal relay without archive never mutates state here.
    ///
    /// # Errors
    /// Invalid clock or durable commit not established; no later success is
    /// implied. Unchanged archive incurs no write.
    pub fn prune_expired_opaque_archive(&self) -> Result<(), RelayError> {
        self.prune_archive_at(now_ms())
    }

    fn prune_archive_at(&self, now: u64) -> Result<(), RelayError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| RelayError::StorageUnavailable)?;
        self.check_storage()?;
        let Some(archive) = &inner.archive else {
            return Ok(());
        };
        let Some(next) = archive.plan_prune(now)? else {
            return Ok(());
        };
        let previous = self.before_mutation(&inner);
        inner.archive = Some(next);
        self.commit_mutation(&mut inner, previous)
    }

    fn check_storage(&self) -> Result<(), RelayError> {
        #[cfg(unix)]
        if let Some(store) = &self.durable {
            store.check()?;
        }
        Ok(())
    }

    fn before_mutation(&self, inner: &RelayInner) -> Option<RelayInner> {
        #[cfg(unix)]
        if self.durable.is_some() {
            return Some(inner.clone());
        }
        let _inner = inner;
        None
    }

    fn commit_mutation(
        &self,
        inner: &mut RelayInner,
        previous: Option<RelayInner>,
    ) -> Result<(), RelayError> {
        #[cfg(unix)]
        if let Some(store) = &self.durable {
            if let Err(err) = store.save(inner) {
                if let Some(previous) = previous {
                    *inner = previous;
                }
                return Err(err);
            }
        }
        let _unused = (inner, previous);
        Ok(())
    }

    /// Authentication policy active on this relay.
    #[must_use]
    pub fn auth_config(&self) -> &RelayAuthConfig {
        &self.auth
    }

    /// Register a mailbox for `(project_id, peer)` so it can receive frames.
    ///
    /// Registering twice is not an error and does not clear the queue: a peer
    /// that reconnects its WebSocket must not lose frames that arrived while it
    /// was away.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BadIdentifier`] when `project_id` or `peer` is empty
    /// or contains a path separator or control character.
    pub fn register_in(&self, project_id: &str, peer: &str) -> Result<(), RelayError> {
        self.check_project(project_id)?;
        validate_ident(project_id)?;
        validate_ident(peer)?;
        let Ok(mut inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };
        self.check_storage()?;
        let key = (project_id.to_owned(), peer.to_owned());
        if inner.mailboxes.contains_key(&key) {
            return Ok(());
        }
        let previous = self.before_mutation(&inner);
        inner.mailboxes.entry(key).or_default();
        self.commit_mutation(&mut inner, previous)
    }

    /// Register a mailbox for `peer` in the `"default"` project scope.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BadIdentifier`] when `peer` is empty or contains a
    /// path separator.
    pub fn register(&self, peer: &str) -> Result<(), RelayError> {
        self.register_in(DEFAULT_PROJECT_ID, peer)
    }

    /// Accept a frame from `from` and queue it for `(project_id, to)`.
    ///
    /// The watermark check, `delivery_seq` assignment, and enqueue happen under
    /// one lock, so two frames with the same watermark cannot race.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::Replay`] when the watermark does not advance,
    /// [`RelayError::Empty`] for an empty payload, [`RelayError::BadIdentifier`]
    /// for invalid identifiers, and [`RelayError::UnknownMailbox`] when `(project_id, to)`
    /// has not registered, or [`RelayError::MailboxFull`] when its unacknowledged
    /// queue is at capacity. A full mailbox leaves the sender watermark and
    /// delivery sequence unchanged so this submission can be retried.
    pub fn submit(
        &self,
        project_id: &str,
        from: &str,
        to: &str,
        watermark: u64,
        ciphertext: &[u8],
    ) -> Result<Forwarded, RelayError> {
        self.check_project(project_id)?;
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
        let sender_key = (project_id.to_owned(), from.to_owned());
        let mailbox_key = (project_id.to_owned(), to.to_owned());
        let Ok(mut inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };

        self.check_storage()?;
        let last = inner.watermarks.get(&sender_key).copied().unwrap_or(0);
        if !peerpact_relay_core::watermark_advances(last, watermark) {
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

        let Some(mailbox) = inner.mailboxes.get(&mailbox_key) else {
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
            inner.log(LogRecord {
                event: "mailbox_full".to_owned(),
                peer: Some(from.to_owned()),
                project_id: Some(project_id.to_owned()),
                watermark: Some(watermark),
                ciphertext_len: Some(ciphertext.len()),
                ciphertext_hash: Some(hash),
            });
            return Err(RelayError::MailboxFull(to.to_owned()));
        }

        let delivery_seq = peerpact_relay_core::next_delivery_sequence(mailbox.next_delivery_seq)
            .ok_or(RelayError::StorageFull)?;
        let forwarded = Forwarded::new(
            project_id.to_owned(),
            from.to_owned(),
            watermark,
            hash.clone(),
            ciphertext.to_vec(),
        )
        .with_delivery_seq(delivery_seq);

        // Archive only the separately opted project, and only when both
        // mailbox identities have registered full pinned signing keys. The
        // HTTP handler still verifies the sender's signed request. Neither
        // relay bearer alone nor a peer's arbitrary project claim opts in.
        // Calculate the entire mutation before advancing any counters; if
        // retention capacity or the clock refuses, nothing has been written.
        let archive_update = if let Some(journal) = inner
            .archive
            .as_ref()
            .filter(|journal| journal.policy.project_id() == project_id)
        {
            if !inner.pinned_pubkeys.contains_key(&sender_key)
                || !inner.pinned_pubkeys.contains_key(&mailbox_key)
            {
                return Err(RelayError::ArchiveAdmissionDenied);
            }
            Some(journal.plan_append(&forwarded, to, now_ms())?)
        } else {
            None
        };
        let previous = self.before_mutation(&inner);
        let mailbox = inner
            .mailboxes
            .get_mut(&mailbox_key)
            .ok_or(RelayError::StorageUnavailable)?;
        mailbox.next_delivery_seq = delivery_seq;
        mailbox.frames.push(forwarded.clone());
        inner.watermarks.insert(sender_key, watermark);
        if let Some(archive) = archive_update {
            inner.archive = Some(archive);
        }
        // A single durable snapshot commit covers mailbox, sender watermark,
        // delivery sequence and archive; ACK later only prunes the mailbox.
        self.commit_mutation(&mut inner, previous)?;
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
        let _unheard = self.notify.send((project_id.to_owned(), to.to_owned()));

        Ok(forwarded)
    }

    /// Return all unacknowledged frames (`delivery_seq > delivered_watermark`) for
    /// `(project_id, peer)` without deleting them from the mailbox.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BadIdentifier`] for malformed identifiers and
    /// [`RelayError::UnknownMailbox`] when `(project_id, peer)` has not registered.
    pub fn drain_in(&self, project_id: &str, peer: &str) -> Result<Vec<Forwarded>, RelayError> {
        self.check_project(project_id)?;
        validate_ident(project_id)?;
        validate_ident(peer)?;
        let Ok(inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };
        self.check_storage()?;
        let key = (project_id.to_owned(), peer.to_owned());
        let Some(mailbox) = inner.mailboxes.get(&key) else {
            return Err(RelayError::UnknownMailbox(peer.to_owned()));
        };
        let delivered = inner.delivered_watermarks.get(&key).copied().unwrap_or(0);
        Ok(mailbox
            .frames
            .iter()
            .filter(|frame| frame.delivery_seq > delivered)
            .cloned()
            .collect())
    }

    /// Return unacknowledged frames for `peer` in the `"default"` project scope.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::UnknownMailbox`] when `peer` never registered in `"default"`.
    pub fn drain(&self, peer: &str) -> Result<Vec<Forwarded>, RelayError> {
        self.drain_in(DEFAULT_PROJECT_ID, peer)
    }

    /// Advance `delivered_watermark` for `(project_id, peer)` to `max(current, watermark)`
    /// and prune all frames with `delivery_seq <= delivered_watermark`.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BadIdentifier`] for malformed identifiers and
    /// [`RelayError::UnknownMailbox`] when `(project_id, peer)` has not registered.
    pub fn ack_in(&self, project_id: &str, peer: &str, watermark: u64) -> Result<u64, RelayError> {
        self.check_project(project_id)?;
        validate_ident(project_id)?;
        validate_ident(peer)?;
        let Ok(mut inner) = self.inner.lock() else {
            return Err(RelayError::BadIdentifier("relay lock poisoned".to_owned()));
        };
        let key = (project_id.to_owned(), peer.to_owned());
        self.check_storage()?;
        let Some(mailbox) = inner.mailboxes.get(&key) else {
            return Err(RelayError::UnknownMailbox(peer.to_owned()));
        };
        let current = inner.delivered_watermarks.get(&key).copied().unwrap_or(0);
        let updated =
            peerpact_relay_core::acknowledged(current, mailbox.next_delivery_seq, watermark)
                .ok_or(RelayError::FutureAck)?;
        if updated == current {
            return Ok(current);
        }
        let previous = self.before_mutation(&inner);
        inner.delivered_watermarks.insert(key.clone(), updated);
        if let Some(mailbox) = inner.mailboxes.get_mut(&key) {
            mailbox.frames.retain(|frame| frame.delivery_seq > updated);
        }
        self.commit_mutation(&mut inner, previous)?;
        Ok(updated)
    }

    /// Current `delivered_watermark` for `(project_id, peer)`, or `0` if none.
    #[must_use]
    pub fn delivered_watermark(&self, project_id: &str, peer: &str) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| {
                inner
                    .delivered_watermarks
                    .get(&(project_id.to_owned(), peer.to_owned()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Whether a mailbox exists for `(project_id, peer)`.
    #[must_use]
    pub fn is_registered_in(&self, project_id: &str, peer: &str) -> bool {
        self.inner
            .lock()
            .map(|inner| {
                inner
                    .mailboxes
                    .contains_key(&(project_id.to_owned(), peer.to_owned()))
            })
            .unwrap_or(false)
    }

    /// Whether a mailbox exists for `peer` in the `"default"` project scope.
    #[must_use]
    pub fn is_registered(&self, peer: &str) -> bool {
        self.is_registered_in(DEFAULT_PROJECT_ID, peer)
    }

    /// Subscribe to mailbox-activity notifications.
    ///
    /// Each message is `(project_id, peer)` of the mailbox that received a frame.
    /// A subscriber that falls behind gets [`broadcast::error::RecvError::Lagged`]
    /// and should drain unconditionally, which is what the WebSocket loop does.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<(String, String)> {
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

/// Export one opaque transport archive from its **stopped** durable server
/// with a locally authorized private scope/destination grant file. This does
/// not activate a relay, create a project backup key, expose an HTTP admin
/// endpoint, or repair/replay a recipient session.
///
/// # Errors
/// Live lock, platform, scope/time/privacy/destination validation, storage or
/// export failure. It never overwrites an existing output.
pub fn export_local_opaque_transport_archive(
    state_dir: &std::path::Path,
    project: &str,
    grant_file: &std::path::Path,
    output: &std::path::Path,
) -> std::io::Result<usize> {
    #[cfg(unix)]
    {
        archive::local_export::export(state_dir, project, grant_file, output, now_ms())
    }
    #[cfg(not(unix))]
    {
        let _unused = (state_dir, project, grant_file, output);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "durable archive unsupported on this platform",
        ))
    }
}

/// Build the relay's HTTP router, including the WebSocket push surface.
pub fn relay_router(relay: Relay) -> Router {
    let protected = Router::new()
        .route("/v1/relay/register", post(register_handler))
        .route("/v1/relay/submit", post(submit_handler))
        .route("/v1/relay/drain", get(drain_handler))
        .route("/v1/relay/ack", post(ack_handler))
        .route("/v1/relay/ws", get(ws_handler))
        .route_layer(middleware::from_fn_with_state(
            relay.clone(),
            bearer_auth_middleware,
        ));

    Router::new()
        .route("/health", get(health_handler))
        .merge(protected)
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
    let status = if relay.check_storage().is_ok() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let (log_lines, registered) = relay
        .inner
        .lock()
        .map(|inner| (inner.log.len(), inner.mailboxes.len()))
        .unwrap_or((0, 0));
    (
        status,
        Json(serde_json::json!({
            "status": if status.is_success() { "ok" } else { "degraded" },
            "role": "relay",
            "mailboxes": registered,
            "log_lines": log_lines,
        })),
    )
}

type Refusal = (StatusCode, Json<serde_json::Value>);

/// A refused request, rendered without any ciphertext.
fn refusal(status: StatusCode, message: &str) -> Refusal {
    (
        status,
        Json(serde_json::json!({"ok": false, "error": message})),
    )
}

/// Map a [`RelayError`] to a status code and a safe body.
///
/// The message is built from the error's own `Display`, which is constructed from
/// identifiers and integers only: no variant carries ciphertext.
fn relay_refusal(err: &RelayError) -> Refusal {
    let status = match err {
        RelayError::Replay { .. } => StatusCode::CONFLICT,
        RelayError::Empty => StatusCode::BAD_REQUEST,
        RelayError::BadIdentifier(_) => StatusCode::BAD_REQUEST,
        RelayError::UnknownMailbox(_) => StatusCode::NOT_FOUND,
        RelayError::MailboxFull(_) | RelayError::StorageFull => StatusCode::TOO_MANY_REQUESTS,
        RelayError::ArchiveAdmissionDenied | RelayError::ProjectDenied => StatusCode::FORBIDDEN,
        RelayError::StorageUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        RelayError::FutureAck => StatusCode::BAD_REQUEST,
    };
    let message = err.to_string();
    match err {
        RelayError::Replay { last, .. } => (
            status,
            Json(serde_json::json!({
                "ok": false,
                "error": message,
                "last_watermark": last,
            })),
        ),
        _ => refusal(status, &message),
    }
}

async fn bearer_auth_middleware(
    State(relay): State<Relay>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(expected) = relay.auth.bearer_token.as_deref() {
        let mut headers = req.headers().get_all(AUTHORIZATION).iter();
        let token = match (headers.next(), headers.next()) {
            (None, _) => {
                return refusal(StatusCode::UNAUTHORIZED, "missing relay bearer token")
                    .into_response();
            }
            (Some(_), Some(_)) => {
                return refusal(StatusCode::FORBIDDEN, "multiple authorization headers")
                    .into_response();
            }
            (Some(value), None) => {
                let Ok(text) = value.to_str() else {
                    return refusal(StatusCode::UNAUTHORIZED, "invalid authorization header")
                        .into_response();
                };
                let Some(token) = text.strip_prefix("Bearer ") else {
                    return refusal(StatusCode::UNAUTHORIZED, "missing bearer prefix")
                        .into_response();
                };
                if token.is_empty() {
                    return refusal(StatusCode::UNAUTHORIZED, "empty relay bearer token")
                        .into_response();
                }
                token
            }
        };
        if token.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() == 0 {
            return refusal(StatusCode::FORBIDDEN, "invalid relay bearer token").into_response();
        }
    }
    next.run(req).await
}

fn default_project_id() -> String {
    DEFAULT_PROJECT_ID.to_owned()
}

fn now_ms() -> u64 {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(unix)]
fn fingerprint_from_pubkey(pk: &[u8; 32]) -> String {
    peerpact_relay_core::fingerprint_from_pubkey(pk)
}

fn verify_peer_signature(
    pubkey_hex: &str,
    ts_ms: u64,
    sig_hex: &str,
    expected_fp: &str,
    message: &str,
) -> Result<[u8; 32], Refusal> {
    peerpact_relay_core::verify_peer_signature(
        pubkey_hex,
        ts_ms,
        sig_hex,
        expected_fp,
        message,
        now_ms(),
    )
    .map_err(|message| refusal(StatusCode::FORBIDDEN, message))
}

struct PeerAuthCreds<'a> {
    pubkey_hex: &'a str,
    ts_str: &'a str,
    sig_hex: &'a str,
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Refusal> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| refusal(StatusCode::UNAUTHORIZED, &format!("missing {name} header")))
}

fn extract_header_auth(headers: &HeaderMap) -> Result<PeerAuthCreds<'_>, Refusal> {
    Ok(PeerAuthCreds {
        pubkey_hex: header_str(headers, "x-peerpact-pubkey")?,
        ts_str: header_str(headers, "x-peerpact-ts")?,
        sig_hex: header_str(headers, "x-peerpact-sig")?,
    })
}

fn verify_pinned_request(
    relay: &Relay,
    project_id: &str,
    peer: &str,
    creds: PeerAuthCreds<'_>,
    action: &str,
    watermark: Option<u64>,
) -> Result<(), Refusal> {
    validate_ident(project_id).map_err(|err| relay_refusal(&err))?;
    validate_ident(peer).map_err(|err| relay_refusal(&err))?;
    let ts_ms = creds
        .ts_str
        .trim()
        .parse::<u64>()
        .map_err(|_| refusal(StatusCode::FORBIDDEN, "invalid auth timestamp"))?;
    let msg = peerpact_relay_core::action_message(action, project_id, peer, ts_ms, watermark);
    let pk_bytes = verify_peer_signature(creds.pubkey_hex, ts_ms, creds.sig_hex, peer, &msg)?;
    let Ok(inner) = relay.inner.lock() else {
        return Err(refusal(
            StatusCode::INTERNAL_SERVER_ERROR,
            "relay lock poisoned",
        ));
    };
    let Some(pinned) = inner
        .pinned_pubkeys
        .get(&(project_id.to_owned(), peer.to_owned()))
    else {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "peer pubkey is not registered for this project",
        ));
    };
    if pinned.ct_eq(&pk_bytes).unwrap_u8() == 0 {
        return Err(refusal(
            StatusCode::FORBIDDEN,
            "peer pubkey does not match pinned key",
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    peer: String,
    #[serde(default = "default_project_id")]
    project_id: String,
    #[serde(default)]
    pubkey_hex: Option<String>,
    #[serde(default)]
    ts_ms: Option<u64>,
    #[serde(default)]
    sig_hex: Option<String>,
}

async fn register_handler(
    State(relay): State<Relay>,
    Json(request): Json<RegisterRequest>,
) -> impl IntoResponse {
    if let Err(err) = relay.check_project(&request.project_id) {
        return relay_refusal(&err);
    }
    if relay.auth.require_peer_auth {
        let Some(pubkey_hex) = request
            .pubkey_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return refusal(StatusCode::UNAUTHORIZED, "missing pubkey_hex");
        };
        let Some(ts_ms) = request.ts_ms else {
            return refusal(StatusCode::UNAUTHORIZED, "missing ts_ms");
        };
        let Some(sig_hex) = request
            .sig_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return refusal(StatusCode::UNAUTHORIZED, "missing sig_hex");
        };
        if let Err(err) = validate_ident(&request.project_id) {
            return relay_refusal(&err);
        }
        if let Err(err) = validate_ident(&request.peer) {
            return relay_refusal(&err);
        }
        let msg = peerpact_relay_core::register_message(&request.project_id, &request.peer, ts_ms);
        let pk_bytes = match verify_peer_signature(pubkey_hex, ts_ms, sig_hex, &request.peer, &msg)
        {
            Ok(pk) => pk,
            Err(resp) => return resp,
        };
        let Ok(mut inner) = relay.inner.lock() else {
            return refusal(StatusCode::INTERNAL_SERVER_ERROR, "relay lock poisoned");
        };
        if let Err(err) = relay.check_storage() {
            return relay_refusal(&err);
        }
        let key = (request.project_id.clone(), request.peer.clone());
        let previous = relay.before_mutation(&inner);
        let mut changed = false;
        if let Some(pinned) = inner.pinned_pubkeys.get(&key) {
            if pinned.ct_eq(&pk_bytes).unwrap_u8() == 0 {
                return refusal(
                    StatusCode::FORBIDDEN,
                    "peer pubkey mismatch on re-registration",
                );
            }
        } else {
            inner.pinned_pubkeys.insert(key.clone(), pk_bytes);
            changed = true;
        }
        if !inner.mailboxes.contains_key(&key) {
            inner.mailboxes.entry(key.clone()).or_default();
            changed = true;
        }
        if changed {
            if let Err(err) = relay.commit_mutation(&mut inner, previous) {
                return relay_refusal(&err);
            }
        }
        let last_watermark = inner.watermarks.get(&key).copied().unwrap_or(0);
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "project_id": request.project_id,
                "peer": request.peer,
                "last_watermark": last_watermark,
            })),
        );
    }

    match relay.register_in(&request.project_id, &request.peer) {
        Ok(()) => {
            let last_watermark = relay.watermark(&request.project_id, &request.peer);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "project_id": request.project_id,
                    "peer": request.peer,
                    "last_watermark": last_watermark,
                })),
            )
        }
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
    #[serde(default)]
    pubkey_hex: Option<String>,
    #[serde(default)]
    ts_ms: Option<u64>,
    #[serde(default)]
    sig_hex: Option<String>,
}

async fn submit_handler(
    State(relay): State<Relay>,
    Json(request): Json<SubmitRequest>,
) -> impl IntoResponse {
    if relay.auth.require_peer_auth {
        let Some(pubkey_hex) = request
            .pubkey_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return refusal(StatusCode::UNAUTHORIZED, "missing pubkey_hex");
        };
        let Some(ts_ms) = request.ts_ms else {
            return refusal(StatusCode::UNAUTHORIZED, "missing ts_ms");
        };
        let Some(sig_hex) = request
            .sig_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return refusal(StatusCode::UNAUTHORIZED, "missing sig_hex");
        };
        if let Err(err) = validate_ident(&request.project_id) {
            return relay_refusal(&err);
        }
        if let Err(err) = validate_ident(&request.from) {
            return relay_refusal(&err);
        }
        if let Err(err) = validate_ident(&request.to) {
            return relay_refusal(&err);
        }
        let ciphertext_hash = peerpact_relay_core::ciphertext_hash(&request.ciphertext);
        let msg = peerpact_relay_core::submit_message(
            &request.project_id,
            &request.from,
            &request.to,
            request.watermark,
            &ciphertext_hash,
        );
        let pk_bytes = match verify_peer_signature(pubkey_hex, ts_ms, sig_hex, &request.from, &msg)
        {
            Ok(pk) => pk,
            Err(resp) => return resp,
        };
        let Ok(inner) = relay.inner.lock() else {
            return refusal(StatusCode::INTERNAL_SERVER_ERROR, "relay lock poisoned");
        };
        if let Some(pinned) = inner
            .pinned_pubkeys
            .get(&(request.project_id.clone(), request.from.clone()))
        {
            if pinned.ct_eq(&pk_bytes).unwrap_u8() == 0 {
                return refusal(
                    StatusCode::FORBIDDEN,
                    "sender pubkey does not match pinned key",
                );
            }
        }
    }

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
                    "delivery_seq": forwarded.delivery_seq,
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
    #[serde(default = "default_project_id")]
    project_id: String,
    peer: String,
}

async fn drain_handler(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Query(query): Query<DrainQuery>,
) -> impl IntoResponse {
    if relay.auth.require_peer_auth {
        let creds = match extract_header_auth(&headers) {
            Ok(creds) => creds,
            Err(resp) => return resp,
        };
        if let Err(resp) =
            verify_pinned_request(&relay, &query.project_id, &query.peer, creds, "drain", None)
        {
            return resp;
        }
    }

    match relay.drain_in(&query.project_id, &query.peer) {
        Ok(frames) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "project_id": query.project_id,
                "count": frames.len(),
                "frames": frames,
            })),
        ),
        Err(err) => relay_refusal(&err),
    }
}

#[derive(Debug, Deserialize)]
struct AckRequest {
    #[serde(default = "default_project_id")]
    project_id: String,
    peer: String,
    watermark: u64,
}

async fn ack_handler(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(request): Json<AckRequest>,
) -> impl IntoResponse {
    if relay.auth.require_peer_auth {
        let creds = match extract_header_auth(&headers) {
            Ok(creds) => creds,
            Err(resp) => return resp,
        };
        if let Err(resp) = verify_pinned_request(
            &relay,
            &request.project_id,
            &request.peer,
            creds,
            "ack",
            Some(request.watermark),
        ) {
            return resp;
        }
    }

    match relay.ack_in(&request.project_id, &request.peer, request.watermark) {
        Ok(delivered_watermark) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "project_id": request.project_id,
                "peer": request.peer,
                "delivered_watermark": delivered_watermark,
            })),
        ),
        Err(err) => relay_refusal(&err),
    }
}

#[derive(Debug, Deserialize)]
struct WsQuery {
    #[serde(default = "default_project_id")]
    project_id: String,
    peer: String,
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default)]
    ts: Option<String>,
    #[serde(default)]
    sig: Option<String>,
}

async fn ws_handler(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Query(query): Query<WsQuery>,
    upgrade: WebSocketUpgrade,
) -> Response {
    if let Err(err) = relay.check_project(&query.project_id) {
        return relay_refusal(&err).into_response();
    }
    if relay.auth.require_peer_auth {
        let pubkey_hex = headers
            .get("x-peerpact-pubkey")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                query
                    .pubkey
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let ts_str = headers
            .get("x-peerpact-ts")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| query.ts.as_deref().map(str::trim).filter(|s| !s.is_empty()));
        let sig_hex = headers
            .get("x-peerpact-sig")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                query
                    .sig
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let (Some(pubkey_hex), Some(ts_str), Some(sig_hex)) = (pubkey_hex, ts_str, sig_hex) else {
            return refusal(StatusCode::UNAUTHORIZED, "missing peer ws auth").into_response();
        };
        if let Err(resp) = verify_pinned_request(
            &relay,
            &query.project_id,
            &query.peer,
            PeerAuthCreds {
                pubkey_hex,
                ts_str,
                sig_hex,
            },
            "ws",
            None,
        ) {
            return resp.into_response();
        }
    } else if let Err(err) = relay.register_in(&query.project_id, &query.peer) {
        return relay_refusal(&err).into_response();
    }

    let project_id = query.project_id;
    let peer = query.peer;
    upgrade.on_upgrade(move |socket| ws_loop(relay, project_id, peer, socket))
}

#[derive(Debug, Deserialize)]
struct WsAckMessage {
    ack_watermark: u64,
}

/// Push every unacknowledged frame a mailbox receives, and handle inbound
/// `{"ack_watermark": <u64>}` acknowledgements until the socket closes.
async fn ws_loop(relay: Relay, project_id: String, peer: String, mut socket: WebSocket) {
    let mut notifications = relay.subscribe();
    let mut ticks = tokio::time::interval(std::time::Duration::from_secs(WS_PING_INTERVAL_S));
    ticks.tick().await;
    let mut last_pushed_seq: u64 = 0;

    if !push_frames(
        &relay,
        &project_id,
        &peer,
        &mut last_pushed_seq,
        &mut socket,
    )
    .await
    {
        return;
    }

    loop {
        tokio::select! {
            changed = notifications.recv() => {
                match changed {
                    Ok((notified_project, notified_peer))
                        if notified_project == project_id && notified_peer == peer =>
                    {
                        if !push_frames(&relay, &project_id, &peer, &mut last_pushed_seq, &mut socket).await {
                            return;
                        }
                    }
                    Ok(_) => {}
                    // A lagged subscriber missed notifications, not frames: the
                    // mailbox is the source of truth, so draining catches up.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if !push_frames(&relay, &project_id, &peer, &mut last_pushed_seq, &mut socket).await {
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
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(ack) = serde_json::from_str::<WsAckMessage>(&text) {
                            if relay.ack_in(&project_id, &peer, ack.ack_watermark).is_err() {
                                // Do not imply an ACK was durable if storage failed.
                                return;
                            }
                        }
                    }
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

/// Push unacknowledged frames (`delivery_seq > last_pushed_seq`) into the socket.
/// Returns `false` when the socket is gone.
async fn push_frames(
    relay: &Relay,
    project_id: &str,
    peer: &str,
    last_pushed_seq: &mut u64,
    socket: &mut WebSocket,
) -> bool {
    let Ok(frames) = relay.drain_in(project_id, peer) else {
        return relay.check_storage().is_ok();
    };
    for frame in frames {
        if frame.delivery_seq <= *last_pushed_seq {
            continue;
        }
        let payload = match serde_json::to_string(&frame) {
            Ok(payload) => payload,
            Err(_) => return true,
        };
        if socket.send(Message::Text(payload)).await.is_err() {
            return false;
        }
        *last_pushed_seq = (*last_pushed_seq).max(frame.delivery_seq);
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
    #[test]
    fn embedded_relay_refuses_explicit_project_and_keeps_legacy() {
        let relay =
            Relay::new().with_disabled_projects(HashSet::from(["explicit-project".to_owned()]));
        assert!(matches!(
            relay.register_in("explicit-project", "alice"),
            Err(RelayError::ProjectDenied)
        ));
        assert!(matches!(
            relay.submit("explicit-project", "alice", "bob", 1, b"sealed"),
            Err(RelayError::ProjectDenied)
        ));
        assert!(matches!(
            relay.drain_in("explicit-project", "bob"),
            Err(RelayError::ProjectDenied)
        ));
        assert!(matches!(
            relay.ack_in("explicit-project", "bob", 1),
            Err(RelayError::ProjectDenied)
        ));
        assert!(relay.register_in("legacy-project", "alice").is_ok());
        assert!(relay.register_in("legacy-project", "bob").is_ok());
        assert!(relay
            .submit("legacy-project", "alice", "bob", 1, b"sealed")
            .is_ok());
        assert_eq!(relay.drain_in("legacy-project", "bob").unwrap().len(), 1);
    }

    use super::*;

    fn relay_with_two_peers() -> Relay {
        let relay = Relay::new();
        relay.register_in("p1", "alice").expect("alice");
        relay.register_in("p1", "bob").expect("bob");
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
        assert_eq!(forwarded.delivery_seq, 1);

        let drained = relay.drain_in("p1", "bob").expect("drain");
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].ciphertext, ciphertext);
        assert_eq!(drained[0].delivery_seq, 1);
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
    fn watermarks_and_mailboxes_are_per_project_and_per_peer() {
        let relay = relay_with_two_peers();
        relay.register_in("p2", "alice").expect("p2 alice");
        relay.register_in("p2", "bob").expect("p2 bob");
        relay
            .submit("p1", "alice", "bob", 10, b"only-p1")
            .expect("p1");
        assert!(relay.submit("p2", "alice", "bob", 1, b"only-p2").is_ok());
        assert!(relay.submit("p1", "bob", "alice", 1, b"to-alice").is_ok());
        assert_eq!(relay.watermark("p1", "alice"), 10);
        assert_eq!(relay.watermark("p2", "alice"), 1);

        let p1_bob = relay.drain_in("p1", "bob").expect("p1 bob");
        let p2_bob = relay.drain_in("p2", "bob").expect("p2 bob");
        assert_eq!(p1_bob.len(), 1);
        assert_eq!(p1_bob[0].ciphertext, b"only-p1");
        assert_eq!(p2_bob.len(), 1);
        assert_eq!(p2_bob[0].ciphertext, b"only-p2");
        assert!(matches!(
            relay.drain("bob"),
            Err(RelayError::UnknownMailbox(_))
        ));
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
        relay.register_in("p1", "alice").expect("alice");
        assert_eq!(
            relay.submit("p1", "alice", "nobody", 1, b"x"),
            Err(RelayError::UnknownMailbox("nobody".to_owned()))
        );
        assert_eq!(
            relay.drain_in("p1", "nobody"),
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
    fn a_full_mailbox_preserves_unacked_frames_and_accepts_retry_after_ack() {
        let relay = relay_with_two_peers();
        let capacity = MAILBOX_CAPACITY as u64;
        for watermark in 1..=capacity {
            relay
                .submit("p1", "alice", "bob", watermark, b"x")
                .expect("accepted");
        }
        let before = relay.drain_in("p1", "bob").expect("drain");
        assert_eq!(before.len(), MAILBOX_CAPACITY);
        assert_eq!(before.first().map(|f| f.watermark), Some(1));
        assert_eq!(before.last().map(|f| f.delivery_seq), Some(capacity));

        for _ in 0..2 {
            assert_eq!(
                relay.submit("p1", "alice", "bob", capacity + 1, b"new"),
                Err(RelayError::MailboxFull("bob".to_owned()))
            );
        }
        assert_eq!(relay.watermark("p1", "alice"), capacity);
        assert_eq!(relay.drain_in("p1", "bob").expect("still full"), before);

        relay.ack_in("p1", "bob", 1).expect("ack");
        let accepted = relay
            .submit("p1", "alice", "bob", capacity + 1, b"new")
            .expect("retry after capacity opens");
        assert_eq!(accepted.delivery_seq, capacity + 1);
        assert_eq!(relay.watermark("p1", "alice"), capacity + 1);
        assert!(matches!(
            relay.submit("p1", "alice", "bob", capacity + 1, b"new"),
            Err(RelayError::Replay { .. })
        ));
        let after = relay.drain_in("p1", "bob").expect("drain");
        assert_eq!(after.len(), MAILBOX_CAPACITY);
        assert_eq!(&after[..MAILBOX_CAPACITY - 1], &before[1..]);
        assert_eq!(after.last(), Some(&accepted));
    }

    #[test]
    fn drain_is_non_destructive_until_ack_advances_watermark() {
        let relay = relay_with_two_peers();
        let f1 = relay.submit("p1", "alice", "bob", 1, b"a").expect("f1");
        let f2 = relay.submit("p1", "alice", "bob", 2, b"b").expect("f2");
        assert_eq!(f1.delivery_seq, 1);
        assert_eq!(f2.delivery_seq, 2);
        assert_eq!(relay.delivered_watermark("p1", "bob"), 0);

        // Repeated drains return both unacked frames idempotently.
        assert_eq!(relay.drain_in("p1", "bob").expect("drain 1").len(), 2);
        assert_eq!(relay.drain_in("p1", "bob").expect("drain 2").len(), 2);

        // Acking watermark 1 prunes frame 1 and retains frame 2.
        assert_eq!(relay.ack_in("p1", "bob", 1).expect("ack 1"), 1);
        assert_eq!(relay.delivered_watermark("p1", "bob"), 1);
        let remaining = relay.drain_in("p1", "bob").expect("drain 3");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].delivery_seq, 2);

        // Acking a lower watermark never moves delivered_watermark backwards.
        assert_eq!(relay.ack_in("p1", "bob", 0).expect("ack 0"), 1);
        assert_eq!(relay.delivered_watermark("p1", "bob"), 1);

        // Acking watermark 2 empties remaining frames.
        assert_eq!(relay.ack_in("p1", "bob", 2).expect("ack 2"), 2);
        assert!(relay.drain_in("p1", "bob").expect("drain 4").is_empty());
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
            let accepted = relay
                .submit("p1", "alice", "bob", watermark, b"x")
                .expect("accepted");
            relay
                .ack_in("p1", "bob", accepted.delivery_seq)
                .expect("ack");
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
        )
        .with_delivery_seq(7);
        // Even if a caller mutated ciphertext_len, serialization emits actual len.
        frame.ciphertext_len = 0;
        let json: serde_json::Value = serde_json::to_value(&frame).expect("to_value");
        assert_eq!(json["ciphertext_len"], 5);
        assert_eq!(json["delivery_seq"], 7);

        // A hostile wire ciphertext_len is ignored and recomputed on deserialize.
        let forged = serde_json::json!({
            "project_id": "p1",
            "peer": "alice",
            "watermark": 1,
            "delivery_seq": 7,
            "ciphertext_hash": "hash",
            "ciphertext_len": 999_999,
            "ciphertext": hex::encode(b"abcde"),
        });
        let decoded: Forwarded = serde_json::from_value(forged).expect("from_value");
        assert_eq!(decoded.ciphertext_len, 5);
        assert_eq!(decoded.delivery_seq, 7);
    }

    #[tokio::test]
    async fn a_submit_wakes_the_subscriber_for_that_mailbox() {
        let relay = relay_with_two_peers();
        let mut rx = relay.subscribe();
        relay
            .submit("p1", "alice", "bob", 1, b"x")
            .expect("accepted");
        let notified = rx.recv().await.expect("notification");
        assert_eq!(notified, ("p1".to_owned(), "bob".to_owned()));
    }
}
