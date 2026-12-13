//! Out-of-band pairing.
//!
//! Pairing turns two unrelated identities into a pinned relationship. The
//! initiating peer mints a [`PairingTicket`] — a random 32-byte secret, a
//! fingerprint, and an expiry — and hands it to the user out of band (a short
//! code, a QR image, a copy-paste line). The responding peer echoes the secret
//! back over the wire, signed with its own long-term key, and the initiator
//! accepts only if the secret matches in constant time and the ticket has not
//! expired.
//!
//! The secret never travels over the network in the clear: only a BLAKE3 digest
//! of it is compared, and the comparison is constant time.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::identity::{Fingerprint, Identity, IdentityError, PublicIdentity};

/// Number of random bytes in a pairing secret.
pub const PAIRING_SECRET_BYTES: usize = 32;

/// Default ticket lifetime in milliseconds (10 minutes, spec §6.2).
pub const DEFAULT_TICKET_TTL_MS: i64 = (crate::code::PAIR_CODE_TTL_S as i64) * 1000;

/// A failure during pairing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    /// The ticket has passed its expiry.
    #[error("pairing ticket expired")]
    Expired,
    /// The echoed secret did not match.
    #[error("pairing secret mismatch")]
    SecretMismatch,
    /// The responder's signature over the challenge did not verify.
    #[error("pairing signature invalid")]
    SignatureInvalid,
    /// The responder's fingerprint equals the initiator's.
    #[error("cannot pair an identity with itself")]
    SelfPairing,
    /// A key failed to decode.
    #[error("bad key: {0}")]
    KeyInvalid(#[from] IdentityError),
}

/// A one-shot pairing ticket minted by the initiating peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingTicket {
    /// The initiator's fingerprint.
    pub initiator: Fingerprint,
    /// Random secret, hex. Shown to the user out of band.
    pub secret: String,
    /// Expiry, milliseconds since the Unix epoch.
    pub expires_at_ms: i64,
}

impl PairingTicket {
    /// Mint a ticket for `initiator`, valid for [`DEFAULT_TICKET_TTL_MS`].
    #[must_use]
    pub fn mint(initiator: &Identity, now_ms: i64) -> Self {
        let mut secret = [0u8; PAIRING_SECRET_BYTES];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        Self {
            initiator: initiator.fingerprint(),
            secret: hex::encode(secret),
            expires_at_ms: now_ms.saturating_add(DEFAULT_TICKET_TTL_MS),
        }
    }

    /// Mint a ticket with an explicit lifetime.
    #[must_use]
    pub fn mint_with_ttl(initiator: &Identity, now_ms: i64, ttl_ms: i64) -> Self {
        let mut secret = [0u8; PAIRING_SECRET_BYTES];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret);
        Self {
            initiator: initiator.fingerprint(),
            secret: hex::encode(secret),
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        }
    }

    /// Whether the ticket is still valid at `now_ms`.
    #[must_use]
    pub fn is_live(&self, now_ms: i64) -> bool {
        now_ms < self.expires_at_ms
    }

    /// The single-line text form a user can copy and paste.
    #[must_use]
    pub fn to_line(&self) -> String {
        format!(
            "peerpact-pair:{}:{}:{}",
            self.initiator, self.secret, self.expires_at_ms
        )
    }

    /// Parse the text form produced by [`PairingTicket::to_line`].
    ///
    /// # Errors
    ///
    /// Returns [`PairingError::KeyInvalid`] when the fingerprint or expiry is
    /// malformed.
    pub fn parse_line(line: &str) -> Result<Self, PairingError> {
        let rest = line.strip_prefix("peerpact-pair:").ok_or_else(|| {
            PairingError::KeyInvalid(IdentityError::MalformedFingerprint(
                "missing peerpact-pair: prefix".into(),
            ))
        })?;
        let mut parts = rest.splitn(3, ':');
        let fp = parts.next().ok_or_else(|| {
            PairingError::KeyInvalid(IdentityError::MalformedFingerprint(
                "missing fingerprint".into(),
            ))
        })?;
        let secret = parts.next().ok_or_else(|| {
            PairingError::KeyInvalid(IdentityError::MalformedFingerprint("missing secret".into()))
        })?;
        let expiry = parts.next().ok_or_else(|| {
            PairingError::KeyInvalid(IdentityError::MalformedFingerprint("missing expiry".into()))
        })?;
        Ok(Self {
            initiator: Fingerprint::parse(fp)?,
            secret: secret.to_owned(),
            expires_at_ms: expiry.parse().map_err(|e| {
                PairingError::KeyInvalid(IdentityError::MalformedFingerprint(format!(
                    "bad expiry: {e}"
                )))
            })?,
        })
    }
}

/// What the responding peer sends back to complete pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOffer {
    /// The responder's public identity.
    pub responder: PublicIdentity,
    /// The secret echoed from the ticket.
    pub secret_echo: String,
    /// Ed25519 signature over `BLAKE3(secret)` by the responder.
    pub signature: String,
}

impl PairingOffer {
    /// Build an offer from `responder` for `ticket`.
    #[must_use]
    pub fn build(responder: &Identity, ticket: &PairingTicket) -> Self {
        let challenge = challenge_for(&ticket.secret);
        Self {
            responder: responder.public(),
            secret_echo: ticket.secret.clone(),
            signature: hex::encode(responder.sign(&challenge)),
        }
    }
}

/// The byte string a responder signs to prove it holds the ticket secret.
#[must_use]
pub fn challenge_for(secret_hex: &str) -> Vec<u8> {
    let mut out = b"peerpact-pair-v1:".to_vec();
    out.extend_from_slice(blake3::hash(secret_hex.as_bytes()).as_bytes());
    out
}

/// Check an offer against a ticket and, on success, return the responder's
/// public identity to pin.
///
/// # Errors
///
/// Returns [`PairingError::Expired`] when the ticket is stale,
/// [`PairingError::SecretMismatch`] when the echoed secret differs,
/// [`PairingError::SelfPairing`] when the responder is the initiator, and
/// [`PairingError::SignatureInvalid`] when the signature does not verify.
pub fn accept(
    ticket: &PairingTicket,
    offer: &PairingOffer,
    now_ms: i64,
) -> Result<PublicIdentity, PairingError> {
    if !ticket.is_live(now_ms) {
        return Err(PairingError::Expired);
    }
    let expected = ticket.secret.as_bytes();
    let actual = offer.secret_echo.as_bytes();
    if expected.len() != actual.len() || !bool::from(expected.ct_eq(actual)) {
        return Err(PairingError::SecretMismatch);
    }
    if offer.responder.fingerprint.ct_eq(&ticket.initiator) {
        return Err(PairingError::SelfPairing);
    }
    let challenge = challenge_for(&ticket.secret);
    let sig = hex::decode(&offer.signature).map_err(|e| {
        PairingError::KeyInvalid(IdentityError::InvalidKey(format!("sig hex: {e}")))
    })?;
    offer
        .responder
        .verify(&challenge, &sig)
        .map_err(|_| PairingError::SignatureInvalid)?;
    Ok(offer.responder.clone())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000_000;

    fn setup() -> (Identity, PairingTicket, Identity, PairingOffer) {
        let initiator = Identity::generate();
        let responder = Identity::generate();
        let ticket = PairingTicket::mint(&initiator, NOW);
        let offer = PairingOffer::build(&responder, &ticket);
        (initiator, ticket, responder, offer)
    }

    #[test]
    fn happy_path_pins_responder() {
        let (initiator, ticket, responder, offer) = setup();
        let pinned = accept(&ticket, &offer, NOW + 1).unwrap();
        assert_eq!(pinned.fingerprint, responder.fingerprint());
        assert!(pinned.fingerprint.ct_eq(&responder.fingerprint()));
        // The ticket's initiator is who the responder thinks it is pairing with.
        assert!(ticket.initiator.ct_eq(&initiator.fingerprint()));
    }

    #[test]
    fn expired_ticket_is_rejected() {
        let (_, ticket, _, offer) = setup();
        let err = accept(&ticket, &offer, ticket.expires_at_ms).unwrap_err();
        assert_eq!(err, PairingError::Expired);
    }

    #[test]
    fn ticket_is_live_just_before_expiry() {
        let (_, ticket, _, _) = setup();
        assert!(ticket.is_live(ticket.expires_at_ms - 1));
        assert!(!ticket.is_live(ticket.expires_at_ms));
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let (_, ticket, _, mut offer) = setup();
        offer.secret_echo = "00".repeat(PAIRING_SECRET_BYTES);
        let err = accept(&ticket, &offer, NOW).unwrap_err();
        assert_eq!(err, PairingError::SecretMismatch);
    }

    #[test]
    fn truncated_secret_is_rejected() {
        let (_, ticket, _, mut offer) = setup();
        offer.secret_echo.truncate(4);
        let err = accept(&ticket, &offer, NOW).unwrap_err();
        assert_eq!(err, PairingError::SecretMismatch);
    }

    #[test]
    fn self_pairing_is_rejected() {
        let initiator = Identity::generate();
        let ticket = PairingTicket::mint(&initiator, NOW);
        let offer = PairingOffer::build(&initiator, &ticket);
        let err = accept(&ticket, &offer, NOW).unwrap_err();
        assert_eq!(err, PairingError::SelfPairing);
    }

    #[test]
    fn forged_signature_is_rejected() {
        let (_, ticket, _, mut offer) = setup();
        let impostor = Identity::generate();
        offer.signature = hex::encode(impostor.sign(&challenge_for(&ticket.secret)));
        let err = accept(&ticket, &offer, NOW).unwrap_err();
        assert_eq!(err, PairingError::SignatureInvalid);
    }

    #[test]
    fn non_hex_signature_is_rejected() {
        let (_, ticket, _, mut offer) = setup();
        offer.signature = "not-hex".into();
        assert!(matches!(
            accept(&ticket, &offer, NOW).unwrap_err(),
            PairingError::KeyInvalid(_)
        ));
    }

    #[test]
    fn ticket_line_roundtrips() {
        let (_, ticket, _, _) = setup();
        let parsed = PairingTicket::parse_line(&ticket.to_line()).unwrap();
        assert_eq!(parsed, ticket);
    }

    #[test]
    fn ticket_line_rejects_missing_prefix() {
        assert!(PairingTicket::parse_line("nope").is_err());
    }

    #[test]
    fn ticket_line_rejects_bad_expiry() {
        assert!(PairingTicket::parse_line("peerpact-pair:0011223344556677:ab:zzz").is_err());
    }

    #[test]
    fn ticket_line_rejects_short_fingerprint() {
        assert!(PairingTicket::parse_line("peerpact-pair:00:ab:123").is_err());
    }

    #[test]
    fn challenge_binds_the_secret() {
        assert_ne!(challenge_for("aa"), challenge_for("bb"));
    }

    #[test]
    fn mint_with_ttl_honours_ttl() {
        let id = Identity::generate();
        let ticket = PairingTicket::mint_with_ttl(&id, NOW, 1000);
        assert_eq!(ticket.expires_at_ms, NOW + 1000);
    }
}
