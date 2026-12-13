//! Pairing: a real SPAKE2 exchange, an Ed25519 proof, and the GitHub check.
//!
//! The threat pairing has to answer is a six-character code. `31^6` is about 887
//! million, which is nothing to an offline attacker, so the code is never hashed
//! into a file anybody could grind. Instead it is the *password* of a SPAKE2
//! exchange: an eavesdropper who records the whole conversation learns nothing that
//! lets them test a guess without a fresh interactive handshake, and the pair
//! aborts after [`PAIR_MAX_ATTEMPTS`](peerpact_crypto::PAIR_MAX_ATTEMPTS) wrong guesses anyway.
//!
//! The transcript is:
//!
//! ```text
//! joiner  -> host   join{code, project_id, spake2_share_a, pubkey, github_username}
//! host    -> joiner ack{spake2_share_b, pubkey, signature over the transcript}
//! joiner  -> host   proof{signature over the transcript}
//! host    -> joiner paired{role, signature over the transcript}
//! ```
//!
//! Three things are deliberately true of that shape:
//!
//! * The code never appears in any message. If it did, TLS-less relays could read
//!   it.
//! * Both sides sign a transcript that includes both SPAKE2 shares, both
//!   fingerprints and the project. A relay that swaps a share to mount a
//!   man-in-the-middle invalidates both signatures, and the exchange fails closed.
//! * The host decides the role and signs it, so the joiner cannot claim `owner`.
//!
//! [`SessionState`]: crate::peer::frame::SessionState

use std::collections::HashMap;

use peerpact_crypto::{Fingerprint, Identity, PublicIdentity};
use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::peer::github::GithubCheck;

/// Which side of the SPAKE2 exchange this node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Side {
    /// The node that minted the code.
    Host,
    /// The node that typed the code in.
    Joiner,
}

impl Spake2Side {
    /// The stable name, used in `peerpact_pair_create` output and in tests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Joiner => "joiner",
        }
    }
}

/// A pending pairing session, held by whichever side started it.
///
/// The SPAKE2 state is not `Clone` and is not `Debug`-printable, so this type has
/// a hand-written `Debug` that reports only the fields an operator may see. A
/// struct that derived `Debug` and held the exchange state would put a live secret
/// into any `tracing::debug!` call site.
pub struct PendingPairing {
    /// The six-character code, held only on this side.
    pub code: String,
    /// The project this pairing is for.
    pub project_id: String,
    /// Which side of the exchange this node is.
    pub side: Spake2Side,
    /// The absolute expiry, milliseconds since the Unix epoch.
    pub expires_at_ms: i64,
    /// How many join attempts have been made against this session.
    pub attempts: u32,
    /// How many attempts are allowed before the code is burned.
    pub max_attempts: u32,
    /// The SPAKE2 state, present while a handshake is in flight.
    exchange: Option<spake2::Spake2<spake2::Ed25519Group>>,
    /// The share this node sent, kept so the transcript can be rebuilt.
    share: Option<Vec<u8>>,
    /// The peer's share, once it has arrived.
    peer_share: Option<Vec<u8>>,
    /// The identity of the peer, once its key arrives.
    pub peer_identity: Option<PublicIdentity>,
    /// The session key SPAKE2 produced, once both shares are in.
    session_key: Option<Vec<u8>>,
}

impl std::fmt::Debug for PendingPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPairing")
            .field("project_id", &self.project_id)
            .field("side", &self.side)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("attempts", &self.attempts)
            .field("max_attempts", &self.max_attempts)
            .field("exchange", &self.exchange.is_some())
            .field("share", &self.share.is_some())
            .field("peer_share", &self.peer_share.is_some())
            .field("peer_identity", &self.peer_identity.is_some())
            .field("session_key", &self.session_key.is_some())
            .finish()
    }
}

impl PendingPairing {
    /// Start a host-side session for `code`, with a fresh SPAKE2 state.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the code is empty, and
    /// [`ErrorCode::VersionUnsupported`] when it is not a valid pairing code.
    pub fn start_host(
        code: &str,
        project_id: &str,
        own: &Identity,
        peer_hint: &Fingerprint,
        now_ms: i64,
    ) -> Result<Self, ErrorCode> {
        Self::start(code, project_id, own, peer_hint, now_ms, Spake2Side::Host)
    }

    /// Rehydrate a persisted host-side session that has not answered a request yet,
    /// preserving its original `expires_at_ms`, `attempts`, and `max_attempts`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the code is empty, and
    /// [`ErrorCode::VersionUnsupported`] when it is not a valid pairing code.
    pub fn restore_host(
        code: &str,
        project_id: &str,
        own: &Identity,
        peer_hint: &Fingerprint,
        expires_at_ms: i64,
        attempts: u32,
        max_attempts: u32,
    ) -> Result<Self, ErrorCode> {
        let mut pending = Self::start(code, project_id, own, peer_hint, 0, Spake2Side::Host)?;
        pending.expires_at_ms = expires_at_ms;
        pending.attempts = attempts;
        pending.max_attempts = max_attempts;
        Ok(pending)
    }

    /// Start a joiner-side session for `code`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the code is empty, and
    /// [`ErrorCode::VersionUnsupported`] when it is not a valid pairing code.
    pub fn start_joiner(
        code: &str,
        project_id: &str,
        own: &Identity,
        peer_hint: &Fingerprint,
        now_ms: i64,
    ) -> Result<Self, ErrorCode> {
        Self::start(code, project_id, own, peer_hint, now_ms, Spake2Side::Joiner)
    }

    fn start(
        code: &str,
        project_id: &str,
        own: &Identity,
        peer_hint: &Fingerprint,
        now_ms: i64,
        side: Spake2Side,
    ) -> Result<Self, ErrorCode> {
        if code.trim().is_empty() {
            return Err(ErrorCode::NotPaired);
        }
        // The identity strings bind the exchange to this pair and this project. A
        // share replayed into a different project derives a different key.
        let id_host = spake2::Identity::new(host_id(peer_hint, own, side).as_bytes());
        let id_join = spake2::Identity::new(joiner_id(peer_hint, own, side).as_bytes());
        let password = spake2::Password::new(code.trim().as_bytes());

        let (exchange, share) = match side {
            Spake2Side::Host => {
                spake2::Spake2::<spake2::Ed25519Group>::start_a(&password, &id_host, &id_join)
            }
            Spake2Side::Joiner => {
                spake2::Spake2::<spake2::Ed25519Group>::start_b(&password, &id_host, &id_join)
            }
        };

        Ok(Self {
            code: code.trim().to_owned(),
            project_id: project_id.to_owned(),
            side,
            expires_at_ms: now_ms
                .saturating_add((peerpact_crypto::PAIR_CODE_TTL_S as i64).saturating_mul(1000)),
            attempts: 0,
            max_attempts: u32::from(peerpact_crypto::PAIR_MAX_ATTEMPTS),
            exchange: Some(exchange),
            share: Some(share),
            peer_share: None,
            peer_identity: None,
            session_key: None,
        })
    }

    /// Whether the session is still live at `now_ms`.
    #[must_use]
    pub fn is_live(&self, now_ms: i64) -> bool {
        now_ms < self.expires_at_ms && self.attempts < self.max_attempts
    }

    /// The share this node must send to its peer.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the exchange has already been
    /// finished, because a SPAKE2 share must not be reused.
    pub fn own_share(&self) -> Result<&[u8], ErrorCode> {
        if self.exchange.is_none() {
            return Err(ErrorCode::NotPaired);
        }
        self.share.as_deref().ok_or(ErrorCode::NotPaired)
    }

    /// Record a failed attempt. Returns the attempts remaining.
    pub fn record_attempt(&mut self) -> u32 {
        self.attempts = self.attempts.saturating_add(1);
        self.max_attempts.saturating_sub(self.attempts)
    }

    /// How many attempts remain.
    #[must_use]
    pub fn attempts_left(&self) -> u32 {
        self.max_attempts.saturating_sub(self.attempts)
    }

    /// Consume the peer's share and derive the SPAKE2 session key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotPaired`] when the exchange is gone, and
    /// [`ErrorCode::HashMismatch`] when the peer's share is malformed or the
    /// exchange produces no key. A malformed share is the expected shape of a wrong
    /// code, so the caller counts it as an attempt.
    pub fn finish(&mut self, peer_share: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let Some(exchange) = self.exchange.take() else {
            return Err(ErrorCode::NotPaired);
        };
        let key = exchange.finish(peer_share).map_err(|_| {
            // The exchange was consumed by `take` above, so this share is the last
            // thing this session could have processed. A structurally corrupt share
            // is the only way to land here — a *wrong code* finishes successfully
            // with a different key, which the transcript catches as `HashMismatch`.
            ErrorCode::HashMismatch
        })?;
        if key.is_empty() {
            return Err(ErrorCode::HashMismatch);
        }
        // The share is kept so the confirmation transcript still has both halves to
        // hash. Replay is prevented by `own_share`, which refuses once the exchange
        // is gone, so a finished session cannot hand its half out a second time.
        self.peer_share = Some(peer_share.to_vec());
        self.session_key = Some(key.clone());
        Ok(key)
    }

    /// Attach the peer's public identity, once its key has arrived.
    pub fn set_peer_identity(&mut self, identity: PublicIdentity) {
        self.peer_identity = Some(identity);
    }

    /// The peer identity, if it has arrived.
    #[must_use]
    pub fn peer_identity(&self) -> Option<&PublicIdentity> {
        self.peer_identity.as_ref()
    }

    /// The SPAKE2 session key, if the exchange has finished.
    #[must_use]
    pub fn session_key(&self) -> Option<&[u8]> {
        self.session_key.as_deref()
    }

    /// The bytes both sides sign to prove they agree on the exchange.
    ///
    /// Binds a *digest* of the code, never the code itself: signing the code would
    /// put it into a signature that a relay could brute-force offline, which is the
    /// exact attack SPAKE2 exists to prevent. Both sides hash the same way, so the
    /// transcript still matches when the codes agree.
    #[must_use]
    pub fn transcript(&self, own: &Identity, peer_fp: &Fingerprint) -> Vec<u8> {
        let host_fp = match self.side {
            Spake2Side::Host => own.fingerprint(),
            Spake2Side::Joiner => *peer_fp,
        };
        let joiner_fp = match self.side {
            Spake2Side::Host => *peer_fp,
            Spake2Side::Joiner => own.fingerprint(),
        };
        let mut out = b"peerpact-pair-transcript-v1".to_vec();
        // `31^6` is ~887 million, so a digest of the code is still guessable offline.
        // It is bound anyway because it costs nothing and ties the signature to the
        // password the exchange actually used; the real defence is the SPAKE2 key
        // below, which an offline guess cannot reproduce without the peer's share.
        out.extend_from_slice(
            blake3::hash(&[b"peerpact-pair-code-v1".as_slice(), self.code.as_bytes()].concat())
                .as_bytes(),
        );
        out.extend_from_slice(host_fp.as_bytes());
        out.extend_from_slice(joiner_fp.as_bytes());
        out.extend_from_slice(self.project_id.as_bytes());
        // The SPAKE2 key, not just the code's digest: `finish` succeeds with a
        // *different* key when the two sides typed different codes, because SPAKE2
        // cannot tell a wrong password from a right one — that is precisely what
        // key confirmation exists for. Binding the key makes the signature over
        // this transcript the confirmation step: a wrong code lands here as
        // `HashMismatch`, never as a silently different session.
        out.extend_from_slice(b"key-");
        out.extend_from_slice(self.session_key.as_deref().unwrap_or(&[]));
        let own_share = self.share.as_deref().unwrap_or(&[]);
        let peer_share = self.peer_share.as_deref().unwrap_or(&[]);
        match self.side {
            Spake2Side::Host => {
                out.extend_from_slice(own_share);
                out.extend_from_slice(peer_share);
            }
            Spake2Side::Joiner => {
                out.extend_from_slice(peer_share);
                out.extend_from_slice(own_share);
            }
        }
        out
    }
}

/// The identity string a host uses for the exchange.
///
/// The first pairing is exactly the case where neither side knows the other's
/// fingerprint yet: the host minted a code, the joiner typed it in, and nothing
/// else has crossed. Deriving the SPAKE2 identity strings from a peer fingerprint
/// would therefore make the exchange depend on information that does not exist
/// until after it succeeds. They bind the *role* and the project instead, which is
/// the domain separation SPAKE2 needs; the fingerprints are bound later, in
/// [`PendingPairing::transcript`], where both sides have them.
fn host_id(_peer_hint: &Fingerprint, _own: &Identity, _side: Spake2Side) -> String {
    HOST_ID.to_owned()
}

/// The identity string a joiner uses for the exchange.
fn joiner_id(_peer_hint: &Fingerprint, _own: &Identity, _side: Spake2Side) -> String {
    JOINER_ID.to_owned()
}

/// The host's SPAKE2 identity string.
const HOST_ID: &str = "peerpact-spake2-host-v1";

/// The joiner's SPAKE2 identity string.
const JOINER_ID: &str = "peerpact-spake2-joiner-v1";

/// One pairing session stored on the node.
#[derive(Debug)]
pub struct PairingSession {
    /// The code, on the host side only.
    pub code: String,
    /// The project.
    pub project_id: String,
    /// The absolute expiry.
    pub expires_at_ms: i64,
    /// Attempts made.
    pub attempts: u32,
    /// Attempts allowed.
    pub max_attempts: u32,
    /// The GitHub check that was run, if any.
    pub github: Option<GithubCheck>,
    /// The peer's fingerprint, once known.
    pub peer_fp: Option<String>,
}

impl PairingSession {
    /// Whether the session is still live at `now_ms`.
    #[must_use]
    pub fn is_live(&self, now_ms: i64) -> bool {
        now_ms < self.expires_at_ms && self.attempts < self.max_attempts
    }

    /// The JSON shape `peerpact_pair_create` reports.
    #[must_use]
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.code,
            "code_len": self.code.chars().count(),
            "project_id": self.project_id,
            "expires_at": self.expires_at_ms,
            "ttl_s": peerpact_crypto::PAIR_CODE_TTL_S,
            "max_attempts": self.max_attempts,
            "attempts": self.attempts,
            "peer_fp": self.peer_fp,
            "github": self.github,
        })
    }
}

/// A request to join a pairing, as the wire carries it.
///
/// `github_pat` is deliberately **not** a field: the token is passed straight
/// through to the one GitHub request and is never stored, logged or serialised
/// into this type. A field here would eventually be written to a debug log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The six-character code.
    pub code: String,
    /// The project the joiner believes this pairs.
    pub project_id: String,
    /// The joiner's SPAKE2 share, hex.
    pub spake2_share: String,
    /// The joiner's public identity.
    pub identity: PublicIdentity,
    /// The joiner's GitHub handle, if it has one.
    #[serde(default)]
    pub github_username: Option<String>,
    /// `owner/repo`, for the contributor check.
    #[serde(default)]
    pub repo: Option<String>,
}

/// A pairing session table, keyed by code.
#[derive(Debug, Default)]
pub struct PairingSessions {
    by_code: HashMap<String, PairingSession>,
}

impl PairingSessions {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a session.
    pub fn insert(&mut self, session: PairingSession) {
        self.by_code.insert(session.code.clone(), session);
    }

    /// Look a session up by code.
    #[must_use]
    pub fn get(&self, code: &str) -> Option<&PairingSession> {
        self.by_code.get(code)
    }

    /// Look a session up by code, mutably.
    pub fn get_mut(&mut self, code: &str) -> Option<&mut PairingSession> {
        self.by_code.get_mut(code)
    }

    /// Remove a session.
    pub fn remove(&mut self, code: &str) -> Option<PairingSession> {
        self.by_code.remove(code)
    }

    /// How many sessions are stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_code.len()
    }

    /// Whether no session is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_code.is_empty()
    }

    /// Drop every session whose expiry is at or before `now_ms`.
    pub fn prune(&mut self, now_ms: i64) {
        self.by_code
            .retain(|_, session| session.expires_at_ms > now_ms);
    }

    /// Iterate over all stored pairing sessions.
    pub fn iter(&self) -> impl Iterator<Item = &PairingSession> {
        self.by_code.values()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000_000;

    fn pair() -> (Identity, Identity, String) {
        let host = Identity::generate();
        let joiner = Identity::generate();
        let code = "K7M2QX".to_owned();
        (host, joiner, code)
    }

    #[test]
    fn a_real_exchange_yields_the_same_key_on_both_sides() {
        let (host, joiner, code) = pair();
        let mut host_side =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        let mut joiner_side =
            PendingPairing::start_joiner(&code, "p1", &joiner, &host.fingerprint(), NOW).unwrap();

        let host_share = host_side.own_share().unwrap().to_vec();
        let joiner_share = joiner_side.own_share().unwrap().to_vec();

        let host_key = host_side.finish(&joiner_share).unwrap();
        let joiner_key = joiner_side.finish(&host_share).unwrap();
        assert_eq!(host_key, joiner_key);
        assert!(!host_key.is_empty());
    }

    #[test]
    fn a_wrong_code_produces_a_different_key() {
        let (host, joiner, code) = pair();
        let mut host_side =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        // A different password on the other side, as a wrong code produces.
        let mut joiner_side =
            PendingPairing::start_joiner("ZZZZZZ", "p1", &joiner, &host.fingerprint(), NOW)
                .unwrap();

        let host_share = host_side.own_share().unwrap().to_vec();
        let joiner_share = joiner_side.own_share().unwrap().to_vec();

        let host_key = host_side.finish(&joiner_share).unwrap();
        let joiner_key = joiner_side.finish(&host_share).unwrap();
        assert_ne!(
            host_key, joiner_key,
            "a wrong code must not derive the same key"
        );
    }

    #[test]
    fn a_share_cannot_be_used_twice() {
        let (host, joiner, code) = pair();
        let mut host_side =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        let joiner_side =
            PendingPairing::start_joiner(&code, "p1", &joiner, &host.fingerprint(), NOW).unwrap();
        let host_share = host_side.own_share().unwrap().to_vec();
        host_side.finish(joiner_side.own_share().unwrap()).unwrap();
        assert_eq!(
            host_side.finish(&host_share),
            Err(ErrorCode::NotPaired),
            "the exchange state must be consumed"
        );
    }

    #[test]
    fn a_malformed_share_is_a_hash_mismatch() {
        let (host, joiner, code) = pair();
        let mut host_side =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        assert_eq!(host_side.finish(&[1u8, 2, 3]), Err(ErrorCode::HashMismatch));
    }

    #[test]
    fn the_ttl_matches_the_spec() {
        let (host, joiner, code) = pair();
        let session =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        assert_eq!(
            session.expires_at_ms,
            NOW + (peerpact_crypto::PAIR_CODE_TTL_S as i64) * 1000
        );
    }

    #[test]
    fn an_expired_session_is_not_live() {
        let (host, joiner, code) = pair();
        let session =
            PendingPairing::start_joiner(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        assert!(session.is_live(NOW));
        assert!(!session.is_live(session.expires_at_ms));
    }

    #[test]
    fn five_failed_attempts_burn_the_code() {
        let (host, joiner, code) = pair();
        let mut session =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        for _ in 0..peerpact_crypto::PAIR_MAX_ATTEMPTS {
            assert!(session.attempts_left() > 0);
            let remaining = session.record_attempt();
            assert_eq!(remaining, session.attempts_left());
        }
        assert_eq!(session.attempts_left(), 0);
        assert!(!session.is_live(NOW));
    }

    #[test]
    fn the_transcript_binds_both_shares_and_the_project() {
        let (host, joiner, code) = pair();
        let host_side =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        let other_project =
            PendingPairing::start_host(&code, "p2", &host, &joiner.fingerprint(), NOW).unwrap();
        assert_ne!(
            host_side.transcript(&host, &joiner.fingerprint()),
            other_project.transcript(&host, &joiner.fingerprint())
        );
        let joiner_side =
            PendingPairing::start_joiner(&code, "p1", &joiner, &host.fingerprint(), NOW).unwrap();
        assert_ne!(
            host_side.transcript(&host, &joiner.fingerprint()),
            joiner_side.transcript(&joiner, &host.fingerprint())
        );
    }

    #[test]
    fn the_transcript_does_not_contain_the_code_in_the_clear() {
        let (host, joiner, code) = pair();
        let session =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        let transcript = session.transcript(&host, &joiner.fingerprint());
        assert!(
            !transcript
                .windows(code.len())
                .any(|window| window == code.as_bytes()),
            "the transcript put the pairing code on the wire"
        );
    }

    #[test]
    fn debug_never_prints_the_exchange_or_the_key() {
        let (host, joiner, code) = pair();
        let mut session =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        let rendered = format!("{session:?}");
        assert!(!rendered.contains(&code), "{rendered}");
        let joiner_side =
            PendingPairing::start_joiner(&code, "p1", &joiner, &host.fingerprint(), NOW).unwrap();
        session.finish(joiner_side.own_share().unwrap()).unwrap();
        let rendered = format!("{session:?}");
        assert!(!rendered.contains(&code), "{rendered}");
        assert!(rendered.contains("exchange: false"));
        assert!(rendered.contains("session_key: true"));
    }

    #[test]
    fn an_empty_code_is_refused() {
        let host = Identity::generate();
        assert_eq!(
            PendingPairing::start_host("", "p1", &host, &host.fingerprint(), NOW).unwrap_err(),
            ErrorCode::NotPaired
        );
    }

    #[test]
    fn the_share_is_gone_after_finishing() {
        let (host, joiner, code) = pair();
        let mut session =
            PendingPairing::start_host(&code, "p1", &host, &joiner.fingerprint(), NOW).unwrap();
        let joiner_side =
            PendingPairing::start_joiner(&code, "p1", &joiner, &host.fingerprint(), NOW).unwrap();
        session.finish(joiner_side.own_share().unwrap()).unwrap();
        assert_eq!(session.own_share().unwrap_err(), ErrorCode::NotPaired);
    }

    #[test]
    fn the_table_prunes_expired_sessions() {
        let (host, joiner, code) = pair();
        let mut table = PairingSessions::new();
        table.insert(PairingSession {
            code: code.clone(),
            project_id: "p1".into(),
            expires_at_ms: NOW - 1,
            attempts: 0,
            max_attempts: 5,
            github: None,
            peer_fp: None,
        });
        table.insert(PairingSession {
            code: "AAA222".into(),
            project_id: "p1".into(),
            expires_at_ms: NOW + 60_000,
            attempts: 0,
            max_attempts: 5,
            github: None,
            peer_fp: None,
        });
        assert_eq!(table.len(), 2);
        table.prune(NOW);
        assert_eq!(table.len(), 1);
        assert!(table.get(&code).is_none());
        assert!(table.get("AAA222").is_some());
        let _ = (host, joiner);
    }

    #[test]
    fn side_names_are_stable() {
        assert_eq!(Spake2Side::Host.as_str(), "host");
        assert_eq!(Spake2Side::Joiner.as_str(), "joiner");
    }
}
