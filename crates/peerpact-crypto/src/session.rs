//! Per-connection session keys and frame authentication.
//!
//! A session starts with a fresh ephemeral X25519 key pair on each side. The
//! shared secret is fed through HKDF-SHA256 with a transcript binding both
//! static fingerprints and both ephemeral public keys, so a session key can
//! never be replayed into a different pair of peers.
//!
//! Two directional keys come out of HKDF — one per direction — and every frame
//! is sealed with ChaCha20-Poly1305 under a nonce of `direction || counter`.
//! Counters are strictly increasing, so a replayed or reordered frame fails to
//! open.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::{Fingerprint, Identity, PublicIdentity};

/// Length of a derived directional key.
pub const KEY_BYTES: usize = 32;

/// Length of a ChaCha20-Poly1305 nonce.
pub const NONCE_BYTES: usize = 12;

/// Length of the Poly1305 tag.
pub const TAG_BYTES: usize = 16;

/// Which side of the conversation a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Frames sent by the initiator.
    InitiatorToResponder,
    /// Frames sent by the responder.
    ResponderToInitiator,
}

/// Deterministic send direction tie-breaker between two peers.
///
/// The peer with the lexicographically smaller fingerprint sends in
/// [`Direction::InitiatorToResponder`], and the larger sends in
/// [`Direction::ResponderToInitiator`].
#[must_use]
pub fn direction_for_pair(own: &Fingerprint, peer: &Fingerprint) -> Direction {
    if own < peer {
        Direction::InitiatorToResponder
    } else {
        Direction::ResponderToInitiator
    }
}

impl Direction {
    /// The single byte mixed into the nonce for this direction.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::InitiatorToResponder => 0x01,
            Self::ResponderToInitiator => 0x02,
        }
    }
}

/// A failure in session establishment or frame handling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The peer's ephemeral key was not 32 bytes.
    #[error("bad ephemeral key length: {0}")]
    BadEphemeralKey(usize),
    /// The peer's ephemeral key was the identity point.
    #[error("peer ephemeral key is the identity point")]
    LowOrderEphemeralKey,
    /// HKDF could not produce the requested output length.
    #[error("key derivation failed")]
    Derivation,
    /// A frame failed to open.
    #[error("frame authentication failed")]
    BadFrame,
    /// The frame counter would overflow.
    #[error("frame counter exhausted")]
    CounterExhausted,
}

/// The two directional keys of an established session.
#[derive(ZeroizeOnDrop)]
pub struct SessionKeys {
    #[zeroize(skip)]
    initiator_to_responder: [u8; KEY_BYTES],
    #[zeroize(skip)]
    responder_to_initiator: [u8; KEY_BYTES],
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKeys(<redacted>)")
    }
}

impl SessionKeys {
    /// Derive both directional keys from an X25519 shared secret.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Derivation`] if HKDF rejects the output length.
    pub fn derive(
        shared: &[u8; 32],
        initiator: &Fingerprint,
        responder: &Fingerprint,
        initiator_eph: &[u8; 32],
        responder_eph: &[u8; 32],
    ) -> Result<Self, SessionError> {
        let hk = Hkdf::<Sha256>::new(
            Some(&transcript(
                initiator,
                responder,
                initiator_eph,
                responder_eph,
            )),
            shared,
        );
        let mut okm = [0u8; KEY_BYTES * 2];
        hk.expand(b"peerpact-session-v1", &mut okm)
            .map_err(|_| SessionError::Derivation)?;
        let mut i2r = [0u8; KEY_BYTES];
        let mut r2i = [0u8; KEY_BYTES];
        i2r.copy_from_slice(&okm[..KEY_BYTES]);
        r2i.copy_from_slice(&okm[KEY_BYTES..]);
        okm.zeroize();
        Ok(Self {
            initiator_to_responder: i2r,
            responder_to_initiator: r2i,
        })
    }

    /// Derive both directional keys from an X25519 shared secret and an
    /// out-of-band salt (used for salted static ECDH fallback).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Derivation`] if HKDF rejects the output length.
    pub fn derive_salted(
        shared: &[u8; 32],
        salt: &[u8],
        initiator: &Fingerprint,
        responder: &Fingerprint,
        initiator_key: &[u8; 32],
        responder_key: &[u8; 32],
    ) -> Result<Self, SessionError> {
        let mut ikm_salt = transcript(initiator, responder, initiator_key, responder_key);
        ikm_salt.extend_from_slice(b":salt:");
        ikm_salt.extend_from_slice(salt);
        let hk = Hkdf::<Sha256>::new(Some(&ikm_salt), shared);
        let mut okm = [0u8; KEY_BYTES * 2];
        hk.expand(b"peerpact-session-salted-v1", &mut okm)
            .map_err(|_| SessionError::Derivation)?;
        let mut i2r = [0u8; KEY_BYTES];
        let mut r2i = [0u8; KEY_BYTES];
        i2r.copy_from_slice(&okm[..KEY_BYTES]);
        r2i.copy_from_slice(&okm[KEY_BYTES..]);
        okm.zeroize();
        Ok(Self {
            initiator_to_responder: i2r,
            responder_to_initiator: r2i,
        })
    }

    /// The key for a given direction.
    #[must_use]
    pub fn key(&self, direction: Direction) -> &[u8; KEY_BYTES] {
        match direction {
            Direction::InitiatorToResponder => &self.initiator_to_responder,
            Direction::ResponderToInitiator => &self.responder_to_initiator,
        }
    }
}

/// Build the HKDF transcript that binds a session to its peers and ephemerals.
fn transcript(
    initiator: &Fingerprint,
    responder: &Fingerprint,
    initiator_eph: &[u8; 32],
    responder_eph: &[u8; 32],
) -> Vec<u8> {
    let mut out = b"peerpact-session-transcript-v1".to_vec();
    out.extend_from_slice(initiator.as_bytes());
    out.extend_from_slice(responder.as_bytes());
    out.extend_from_slice(initiator_eph);
    out.extend_from_slice(responder_eph);
    out
}

/// Build the 12-byte nonce for a direction and counter.
#[must_use]
pub fn nonce_for(direction: Direction, counter: u64) -> [u8; NONCE_BYTES] {
    let mut nonce = [0u8; NONCE_BYTES];
    nonce[0] = direction.tag();
    nonce[1..9].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Seal `plaintext` under `key` with the given nonce, binding `aad`.
///
/// # Errors
///
/// Returns [`SessionError::BadFrame`] if the AEAD rejects the input.
pub fn seal(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, SessionError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SessionError::BadFrame)
}

/// Open a sealed frame.
///
/// # Errors
///
/// Returns [`SessionError::BadFrame`] if the tag does not verify.
pub fn open(
    key: &[u8; KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, SessionError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| SessionError::BadFrame)
}

/// Serializable snapshot of an established [`Session`] for persistence.
///
/// Preserves both directional keys and monotonic AEAD counters across node
/// restarts so a resumed session never reuses a `(direction, counter)` nonce.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct SessionSnapshot {
    /// Initiator-to-responder directional key.
    pub initiator_to_responder: [u8; KEY_BYTES],
    /// Responder-to-initiator directional key.
    pub responder_to_initiator: [u8; KEY_BYTES],
    /// Direction this side sends in.
    #[zeroize(skip)]
    pub send: Direction,
    /// Number of frames sent so far.
    #[zeroize(skip)]
    pub send_counter: u64,
    /// Number of frames received so far.
    #[zeroize(skip)]
    pub recv_counter: u64,
}

impl std::fmt::Debug for SessionSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSnapshot")
            .field("send", &self.send)
            .field("send_counter", &self.send_counter)
            .field("recv_counter", &self.recv_counter)
            .finish_non_exhaustive()
    }
}

/// One side of an established session.
pub struct Session {
    keys: SessionKeys,
    send: Direction,
    send_counter: u64,
    recv_counter: u64,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("send", &self.send)
            .field("send_counter", &self.send_counter)
            .field("recv_counter", &self.recv_counter)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Wrap established keys for the side that sends in `send` direction.
    #[must_use]
    pub fn new(keys: SessionKeys, send: Direction) -> Self {
        Self {
            keys,
            send,
            send_counter: 0,
            recv_counter: 0,
        }
    }

    /// The direction this side sends in.
    #[must_use]
    pub const fn send_direction(&self) -> Direction {
        self.send
    }

    /// The direction this side receives in.
    #[must_use]
    pub const fn recv_direction(&self) -> Direction {
        match self.send {
            Direction::InitiatorToResponder => Direction::ResponderToInitiator,
            Direction::ResponderToInitiator => Direction::InitiatorToResponder,
        }
    }

    /// Seal a frame, advancing the send counter.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::CounterExhausted`] when the counter would wrap,
    /// and [`SessionError::BadFrame`] if sealing fails.
    pub fn seal_frame(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SessionError> {
        if self.send_counter == u64::MAX {
            return Err(SessionError::CounterExhausted);
        }
        let nonce = nonce_for(self.send, self.send_counter);
        let out = seal(self.keys.key(self.send), &nonce, aad, plaintext)?;
        self.send_counter += 1;
        Ok(out)
    }

    /// Open the next inbound frame.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::BadFrame`] when the frame does not authenticate,
    /// which covers replays, reordering and tampering.
    pub fn open_frame(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, SessionError> {
        let nonce = nonce_for(self.recv_direction(), self.recv_counter);
        let out = open(
            self.keys.key(self.recv_direction()),
            &nonce,
            aad,
            ciphertext,
        )?;
        self.recv_counter += 1;
        Ok(out)
    }

    /// The number of frames sent so far.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.send_counter
    }

    /// The number of frames received so far.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.recv_counter
    }

    /// Export a serializable snapshot of the session's keys and counters.
    #[must_use]
    pub fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            initiator_to_responder: self.keys.initiator_to_responder,
            responder_to_initiator: self.keys.responder_to_initiator,
            send: self.send,
            send_counter: self.send_counter,
            recv_counter: self.recv_counter,
        }
    }

    /// Restore a [`Session`] from a persisted [`SessionSnapshot`].
    #[must_use]
    pub fn from_snapshot(snapshot: &SessionSnapshot) -> Self {
        Self {
            keys: SessionKeys {
                initiator_to_responder: snapshot.initiator_to_responder,
                responder_to_initiator: snapshot.responder_to_initiator,
            },
            send: snapshot.send,
            send_counter: snapshot.send_counter,
            recv_counter: snapshot.recv_counter,
        }
    }

    /// Derive a salted static X25519 fallback session between two pinned identities
    /// using the deterministic `own_fp < peer_fp` role tie-breaker.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::BadEphemeralKey`] / [`SessionError::LowOrderEphemeralKey`]
    /// if the peer's static key is invalid, or [`SessionError::Derivation`] if HKDF fails.
    pub fn establish_salted_static(
        own: &Identity,
        peer: &PublicIdentity,
        salt: &[u8],
    ) -> Result<Self, SessionError> {
        let own_fp = own.fingerprint();
        let peer_fp = peer.fingerprint;
        let peer_pub = peer
            .static_public_key()
            .map_err(|_| SessionError::BadEphemeralKey(0))?;
        let peer_bytes = check_ephemeral(peer_pub.as_bytes())?;
        let peer_pub = XPublicKey::from(peer_bytes);
        let own_pub = XPublicKey::from(own.static_secret()).to_bytes();
        let shared = own.static_secret().diffie_hellman(&peer_pub);

        let send = direction_for_pair(&own_fp, &peer_fp);
        let (initiator, responder, init_key, resp_key) = if own_fp < peer_fp {
            (&own_fp, &peer_fp, &own_pub, &peer_bytes)
        } else {
            (&peer_fp, &own_fp, &peer_bytes, &own_pub)
        };
        let keys = SessionKeys::derive_salted(
            shared.as_bytes(),
            salt,
            initiator,
            responder,
            init_key,
            resp_key,
        )?;
        Ok(Self::new(keys, send))
    }
}

/// The initiator's half of a handshake, before the responder's key arrives.
pub struct InitiatorHandshake {
    secret: EphemeralSecret,
    public: [u8; 32],
    own: Fingerprint,
    peer: Fingerprint,
}

/// The secret half is never printed, so this cannot leak a session key into a
/// log line.
impl std::fmt::Debug for InitiatorHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorHandshake")
            .field("own", &self.own.to_hex())
            .field("peer", &self.peer.to_hex())
            .finish_non_exhaustive()
    }
}

impl InitiatorHandshake {
    /// Start a handshake toward `peer`.
    #[must_use]
    pub fn start(own: &Identity, peer: &Fingerprint) -> Self {
        let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let public = XPublicKey::from(&secret).to_bytes();
        Self {
            secret,
            public,
            own: own.fingerprint(),
            peer: *peer,
        }
    }

    /// The ephemeral public key to send to the peer.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// Finish the handshake with the peer's ephemeral key.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::BadEphemeralKey`] for a wrong-length key and
    /// [`SessionError::LowOrderEphemeralKey`] for the identity point.
    pub fn finish(self, peer_eph: &[u8]) -> Result<Session, SessionError> {
        let peer_bytes = check_ephemeral(peer_eph)?;
        let peer_pub = XPublicKey::from(peer_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);
        let keys = SessionKeys::derive(
            shared.as_bytes(),
            &self.own,
            &self.peer,
            &self.public,
            &peer_bytes,
        )?;
        Ok(Session::new(keys, Direction::InitiatorToResponder))
    }
}

/// The responder's half of a handshake, given the initiator's key.
pub struct ResponderHandshake {
    secret: EphemeralSecret,
    public: [u8; 32],
    initiator_eph: [u8; 32],
    initiator: Fingerprint,
    own: Fingerprint,
}

/// The initiator's key and both fingerprints are safe to print; the ephemeral
/// secret is not.
impl std::fmt::Debug for ResponderHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderHandshake")
            .field("initiator", &self.initiator.to_hex())
            .field("own", &self.own.to_hex())
            .finish_non_exhaustive()
    }
}

impl ResponderHandshake {
    /// Answer an initiator's ephemeral key.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::BadEphemeralKey`] or
    /// [`SessionError::LowOrderEphemeralKey`] for a bad initiator key.
    pub fn answer(
        own: &Identity,
        initiator: &Fingerprint,
        initiator_eph: &[u8],
    ) -> Result<Self, SessionError> {
        let initiator_eph = check_ephemeral(initiator_eph)?;
        let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let public = XPublicKey::from(&secret).to_bytes();
        Ok(Self {
            secret,
            public,
            initiator_eph,
            initiator: *initiator,
            own: own.fingerprint(),
        })
    }

    /// The ephemeral public key to return to the initiator.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// Finish the handshake and produce the responder's session.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Derivation`] if key derivation fails.
    pub fn finish(self) -> Result<Session, SessionError> {
        let peer_pub = XPublicKey::from(self.initiator_eph);
        let shared = self.secret.diffie_hellman(&peer_pub);
        let keys = SessionKeys::derive(
            shared.as_bytes(),
            &self.initiator,
            &self.own,
            &self.initiator_eph,
            &self.public,
        )?;
        Ok(Session::new(keys, Direction::ResponderToInitiator))
    }
}

fn check_ephemeral(bytes: &[u8]) -> Result<[u8; 32], SessionError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| SessionError::BadEphemeralKey(bytes.len()))?;
    if arr == [0u8; 32] {
        return Err(SessionError::LowOrderEphemeralKey);
    }
    Ok(arr)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn paired() -> (Identity, Identity) {
        let a = Identity::generate();
        let b = Identity::generate();
        (a, b)
    }

    fn establish() -> (Session, Session) {
        let (a, b) = paired();
        let init = InitiatorHandshake::start(&a, &b.fingerprint());
        let init_pub = *init.public_key();
        let resp = ResponderHandshake::answer(&b, &a.fingerprint(), &init_pub).unwrap();
        let resp_pub = *resp.public_key();
        let s_init = init.finish(&resp_pub).unwrap();
        let s_resp = resp.finish().unwrap();
        (s_init, s_resp)
    }

    #[test]
    fn handshake_yields_matching_directional_keys() {
        let (a, b) = paired();
        let init = InitiatorHandshake::start(&a, &b.fingerprint());
        let init_pub = *init.public_key();
        let resp = ResponderHandshake::answer(&b, &a.fingerprint(), &init_pub).unwrap();
        let resp_pub = *resp.public_key();
        let s_init = init.finish(&resp_pub).unwrap();
        let s_resp = resp.finish().unwrap();
        assert_eq!(
            s_init.keys.key(Direction::InitiatorToResponder),
            s_resp.keys.key(Direction::InitiatorToResponder)
        );
        assert_eq!(
            s_init.keys.key(Direction::ResponderToInitiator),
            s_resp.keys.key(Direction::ResponderToInitiator)
        );
        assert_ne!(
            s_init.keys.key(Direction::InitiatorToResponder),
            s_init.keys.key(Direction::ResponderToInitiator)
        );
    }

    #[test]
    fn frames_roundtrip_both_ways() {
        let (mut a, mut b) = establish();
        let ct = a.seal_frame(b"hdr", b"hello").unwrap();
        assert_eq!(b.open_frame(b"hdr", &ct).unwrap(), b"hello");
        let ct = b.seal_frame(b"hdr", b"hi back").unwrap();
        assert_eq!(a.open_frame(b"hdr", &ct).unwrap(), b"hi back");
        assert_eq!(a.sent(), 1);
        assert_eq!(a.received(), 1);
    }

    #[test]
    fn replay_is_rejected() {
        let (mut a, mut b) = establish();
        let ct = a.seal_frame(b"", b"once").unwrap();
        b.open_frame(b"", &ct).unwrap();
        let err = b.open_frame(b"", &ct).unwrap_err();
        assert_eq!(err, SessionError::BadFrame);
    }

    #[test]
    fn reordering_is_rejected() {
        let (mut a, mut b) = establish();
        let first = a.seal_frame(b"", b"one").unwrap();
        let second = a.seal_frame(b"", b"two").unwrap();
        let err = b.open_frame(b"", &second).unwrap_err();
        assert_eq!(err, SessionError::BadFrame);
        b.open_frame(b"", &first).unwrap();
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (mut a, mut b) = establish();
        let mut ct = a.seal_frame(b"", b"payload").unwrap();
        ct[0] ^= 0xff;
        assert_eq!(b.open_frame(b"", &ct).unwrap_err(), SessionError::BadFrame);
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let (mut a, mut b) = establish();
        let ct = a.seal_frame(b"header-a", b"body").unwrap();
        assert_eq!(
            b.open_frame(b"header-b", &ct).unwrap_err(),
            SessionError::BadFrame
        );
    }

    #[test]
    fn sessions_from_different_handshakes_do_not_interoperate() {
        let (mut a1, _b1) = establish();
        let (_a2, mut b2) = establish();
        let ct = a1.seal_frame(b"", b"x").unwrap();
        assert_eq!(b2.open_frame(b"", &ct).unwrap_err(), SessionError::BadFrame);
    }

    #[test]
    fn initiator_and_responder_send_in_opposite_directions() {
        let (a, b) = establish();
        assert_eq!(a.send_direction(), Direction::InitiatorToResponder);
        assert_eq!(a.recv_direction(), Direction::ResponderToInitiator);
        assert_eq!(b.send_direction(), Direction::ResponderToInitiator);
        assert_eq!(b.recv_direction(), Direction::InitiatorToResponder);
    }

    #[test]
    fn nonce_layout_is_direction_then_counter() {
        let n = nonce_for(Direction::ResponderToInitiator, 0x0102);
        assert_eq!(n[0], Direction::ResponderToInitiator.tag());
        assert_eq!(&n[1..9], &0x0102u64.to_be_bytes());
        assert_eq!(&n[9..], &[0u8; 3]);
    }

    #[test]
    fn nonces_differ_by_direction() {
        assert_ne!(
            nonce_for(Direction::InitiatorToResponder, 7),
            nonce_for(Direction::ResponderToInitiator, 7)
        );
    }

    #[test]
    fn counter_exhaustion_is_reported() {
        let (_, b) = establish();
        let mut s = Session::new(b.keys, Direction::InitiatorToResponder);
        s.send_counter = u64::MAX;
        assert_eq!(
            s.seal_frame(b"", b"x").unwrap_err(),
            SessionError::CounterExhausted
        );
    }

    #[test]
    fn responder_rejects_short_initiator_key() {
        let (a, b) = paired();
        let err = ResponderHandshake::answer(&b, &a.fingerprint(), &[1u8; 10]).unwrap_err();
        assert_eq!(err, SessionError::BadEphemeralKey(10));
    }

    #[test]
    fn responder_rejects_all_zero_initiator_key() {
        let (a, b) = paired();
        let err = ResponderHandshake::answer(&b, &a.fingerprint(), &[0u8; 32]).unwrap_err();
        assert_eq!(err, SessionError::LowOrderEphemeralKey);
    }

    #[test]
    fn initiator_rejects_all_zero_responder_key() {
        let (a, b) = paired();
        let init = InitiatorHandshake::start(&a, &b.fingerprint());
        assert_eq!(
            init.finish(&[0u8; 32]).unwrap_err(),
            SessionError::LowOrderEphemeralKey
        );
    }

    #[test]
    fn transcript_binds_both_peers_and_ephemerals() {
        let a = Fingerprint::from_bytes([1u8; 4]);
        let b = Fingerprint::from_bytes([2u8; 4]);
        let e1 = [3u8; 32];
        let e2 = [4u8; 32];
        let t = transcript(&a, &b, &e1, &e2);
        assert_ne!(t, transcript(&b, &a, &e1, &e2));
        assert_ne!(t, transcript(&a, &b, &e2, &e1));
    }

    #[test]
    fn keys_are_redacted_in_debug() {
        let (a, _) = establish();
        assert_eq!(format!("{:?}", a.keys), "SessionKeys(<redacted>)");
    }

    #[test]
    fn session_snapshot_preserves_keys_and_counters() {
        let (mut a, mut b) = establish();
        let _c0 = a.seal_frame(b"aad", b"first").unwrap();
        b.open_frame(b"aad", &_c0).unwrap();

        let snap_a = a.snapshot();
        let json_a = serde_json::to_string(&snap_a).unwrap();
        let decoded_a: SessionSnapshot = serde_json::from_str(&json_a).unwrap();
        let mut restored_a = Session::from_snapshot(&decoded_a);
        assert_eq!(restored_a.sent(), 1);
        assert_eq!(restored_a.received(), 0);

        let c1 = restored_a.seal_frame(b"aad", b"second").unwrap();
        assert_eq!(restored_a.sent(), 2);
        assert_eq!(b.open_frame(b"aad", &c1).unwrap(), b"second");
    }

    #[test]
    fn salted_static_session_matches_both_sides_with_tie_breaker() {
        let (a, b) = paired();
        let salt = b"epoch-salt-16b!!";
        let mut sa = Session::establish_salted_static(&a, &b.public(), salt).unwrap();
        let mut sb = Session::establish_salted_static(&b, &a.public(), salt).unwrap();
        assert_ne!(sa.send_direction(), sb.send_direction());

        let ct = sa.seal_frame(b"hdr", b"hello-static").unwrap();
        assert_eq!(sb.open_frame(b"hdr", &ct).unwrap(), b"hello-static");

        // Changing the salt rotates the derived keys cleanly.
        let mut sa_rot = Session::establish_salted_static(&a, &b.public(), b"other-salt").unwrap();
        let ct_rot = sa_rot.seal_frame(b"hdr", b"rotated").unwrap();
        assert_eq!(
            sb.open_frame(b"hdr", &ct_rot).unwrap_err(),
            SessionError::BadFrame
        );
    }
}
