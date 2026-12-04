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

#![deny(missing_docs)]

pub mod watermark;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub use watermark::Watermark;

/// Default port the relay listens on, matching `AI_COMM_PORT_PEER`.
pub const DEFAULT_PORT: u16 = 8788;

/// Build the relay's health router.
///
/// The relay exposes exactly one inbound surface. It is here rather than in
/// `main.rs` so the contract test can call the same router the binary serves.
pub fn health_router() -> axum::Router {
    use axum::routing::get;
    axum::Router::new().route(
        "/health",
        get(|| async { axum::Json(serde_json::json!({"status": "ok", "role": "relay"})) }),
    )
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
}

/// One forwarded frame, as the relay sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwarded {
    /// The project the frame belongs to.
    pub project_id: String,
    /// The sender.
    pub peer: String,
    /// The sender's monotonic watermark.
    pub watermark: u64,
    /// BLAKE3 hex digest of the ciphertext, for correlation in logs.
    pub ciphertext_hash: String,
    /// The ciphertext itself.
    pub ciphertext: Vec<u8>,
}

impl Forwarded {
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
}

/// One line the relay would log.
///
/// The fields are fixed at construction from data that cannot contain plaintext:
/// identifiers, integers, and a hash of ciphertext. There is no field a caller
/// could fill with a message body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    /// What happened: `accept`, `replay`, `empty`, `bad_id`.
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

impl Mailbox {
    /// How many frames are waiting. Kept small: the relay is a courier, not a
    /// store, and a mailbox that grows without bound is a denial-of-service.
    const CAPACITY: usize = 1_024;
}

#[derive(Debug, Default)]
struct RelayInner {
    watermarks: HashMap<(String, String), u64>,
    mailboxes: HashMap<String, Mailbox>,
    log: Vec<LogRecord>,
}

/// The relay state.
#[derive(Debug, Clone, Default)]
pub struct Relay {
    inner: Arc<Mutex<RelayInner>>,
}

impl Relay {
    /// A relay with no senders and no mailboxes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a mailbox for `peer` so it can receive frames.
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
            inner.log.push(LogRecord {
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
            return Err(RelayError::UnknownMailbox(to.to_owned()));
        };
        if mailbox.frames.len() >= Mailbox::CAPACITY {
            mailbox.frames.remove(0);
        }

        let forwarded = Forwarded {
            project_id: project_id.to_owned(),
            peer: from.to_owned(),
            watermark,
            ciphertext_hash: hash.clone(),
            ciphertext: ciphertext.to_vec(),
        };
        mailbox.frames.push(forwarded.clone());
        inner.watermarks.insert(key, watermark);
        inner.log.push(LogRecord {
            event: "accept".to_owned(),
            peer: Some(from.to_owned()),
            project_id: Some(project_id.to_owned()),
            watermark: Some(watermark),
            ciphertext_len: Some(ciphertext.len()),
            ciphertext_hash: Some(hash),
        });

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
            inner.log.push(record);
        }
    }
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
        for watermark in 1..=(Mailbox::CAPACITY as u64 + 3) {
            relay
                .submit("p1", "alice", "bob", watermark, b"x")
                .expect("accepted");
        }
        let drained = relay.drain("bob").expect("drain");
        assert_eq!(drained.len(), Mailbox::CAPACITY);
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
}
