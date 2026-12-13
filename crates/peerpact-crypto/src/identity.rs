//! Long-term peer identity: an Ed25519 signing key and an X25519 static key.
//!
//! The fingerprint is the first 4 bytes of the BLAKE3 digest of the Ed25519
//! public key, rendered as 8 lowercase hex characters (spec §6.4). It is the
//! only identifier the protocol ever shows a user, and it is what pairing pins.
//!
//! The X25519 static key is carried alongside the signing key but is
//! deliberately *not* part of the fingerprint: rotating the static key must not
//! change the identity the user has pinned.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::ZeroizeOnDrop;

/// Number of bytes in a fingerprint.
pub const FINGERPRINT_BYTES: usize = 4;

/// Number of hex characters in a fingerprint.
pub const FINGERPRINT_HEX_LEN: usize = FINGERPRINT_BYTES * 2;

/// A peer fingerprint: 4 bytes, shown to users as 8 lowercase hex characters.
///
/// Serialised as the hex string a user reads, never as a byte array: a
/// fingerprint crosses the wire in `Hello`, gets written into `peers`, and is
/// pasted into support tickets, and all three have to show the same 8
/// characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Fingerprint([u8; FINGERPRINT_BYTES]);

impl From<Fingerprint> for String {
    fn from(fingerprint: Fingerprint) -> Self {
        fingerprint.to_hex()
    }
}

impl TryFrom<String> for Fingerprint {
    type Error = IdentityError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Fingerprint {
    /// Wrap raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; FINGERPRINT_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; FINGERPRINT_BYTES] {
        &self.0
    }

    /// The lowercase hex rendering.
    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    /// Parse an 8-character lowercase-or-uppercase hex fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::MalformedFingerprint`] when the input is not exactly
    /// 8 hex characters.
    pub fn parse(s: &str) -> Result<Self, IdentityError> {
        if s.len() != FINGERPRINT_HEX_LEN {
            return Err(IdentityError::MalformedFingerprint(format!(
                "expected {FINGERPRINT_HEX_LEN} hex characters, got {}",
                s.len()
            )));
        }
        let raw = hex::decode(s)
            .map_err(|e| IdentityError::MalformedFingerprint(format!("not hex: {e}")))?;
        let mut bytes = [0u8; FINGERPRINT_BYTES];
        bytes.copy_from_slice(&raw);
        Ok(Self(bytes))
    }

    /// Compare two fingerprints in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A failure in identity or key handling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The input was not a valid fingerprint.
    #[error("bad fingerprint: {0}")]
    MalformedFingerprint(String),
    /// A key had the wrong length or encoding.
    #[error("bad key encoding: {0}")]
    InvalidKey(String),
    /// A signature did not verify.
    #[error("signature verification failed")]
    SignatureRejected,
}

/// The public half of an identity, safe to publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// Ed25519 public key, hex.
    pub signing_key: String,
    /// X25519 public key, hex.
    pub static_key: String,
    /// Fingerprint derived from the signing key alone.
    pub fingerprint: Fingerprint,
}

impl PublicIdentity {
    /// Verify a signature over `message` by this identity's signing key.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidKey`] when the stored key does not decode and
    /// [`IdentityError::SignatureRejected`] when verification fails.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), IdentityError> {
        let key_bytes = decode_32(&self.signing_key)?;
        let vk = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| IdentityError::InvalidKey(format!("ed25519 public key: {e}")))?;
        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| IdentityError::SignatureRejected)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(message, &sig)
            .map_err(|_| IdentityError::SignatureRejected)
    }

    /// The X25519 static public key as a dalek type.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidKey`] when the stored key does not decode.
    pub fn static_public_key(&self) -> Result<XPublicKey, IdentityError> {
        Ok(XPublicKey::from(decode_32(&self.static_key)?))
    }
}

/// A peer's long-term secret identity.
#[derive(ZeroizeOnDrop)]
pub struct Identity {
    signing: SigningKey,
    #[zeroize(skip)]
    static_secret: StaticSecret,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generate a fresh identity from the OS RNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut csprng = rand::rngs::OsRng;
        Self {
            signing: SigningKey::generate(&mut csprng),
            static_secret: StaticSecret::random_from_rng(rand::rngs::OsRng),
        }
    }

    /// Rebuild an identity from raw secret bytes.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidKey`] when either slice has the wrong length.
    pub fn from_secret_bytes(signing: &[u8], static_secret: &[u8]) -> Result<Self, IdentityError> {
        let signing_bytes = decode_32_bytes(signing)?;
        let static_bytes = decode_32_bytes(static_secret)?;
        Ok(Self {
            signing: SigningKey::from_bytes(&signing_bytes),
            static_secret: StaticSecret::from(static_bytes),
        })
    }

    /// The 32-byte Ed25519 secret key.
    #[must_use]
    pub fn signing_secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// The 32-byte X25519 static secret.
    #[must_use]
    pub fn static_secret_bytes(&self) -> [u8; 32] {
        self.static_secret.to_bytes()
    }

    /// The X25519 static secret as a dalek type.
    #[must_use]
    pub fn static_secret(&self) -> &StaticSecret {
        &self.static_secret
    }

    /// The public half of this identity.
    #[must_use]
    pub fn public(&self) -> PublicIdentity {
        let signing_key = self.signing.verifying_key().to_bytes();
        let static_key = XPublicKey::from(&self.static_secret).to_bytes();
        PublicIdentity {
            signing_key: hex::encode(signing_key),
            static_key: hex::encode(static_key),
            fingerprint: fingerprint_of(&signing_key),
        }
    }

    /// This identity's fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.public().fingerprint
    }

    /// Sign `message` with the Ed25519 key.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Derive the fingerprint of an Ed25519 public key: the first 4 bytes of
/// `BLAKE3(pubkey)`, as 8 lowercase hex characters.
#[must_use]
pub fn fingerprint_of(signing_key: &[u8; 32]) -> Fingerprint {
    let digest = blake3::hash(signing_key);
    let mut out = [0u8; FINGERPRINT_BYTES];
    out.copy_from_slice(&digest.as_bytes()[..FINGERPRINT_BYTES]);
    Fingerprint(out)
}

fn decode_32(s: &str) -> Result<[u8; 32], IdentityError> {
    let raw = hex::decode(s).map_err(|e| IdentityError::InvalidKey(format!("not hex: {e}")))?;
    raw.try_into().map_err(|v: Vec<u8>| {
        IdentityError::InvalidKey(format!("expected 32 bytes, got {}", v.len()))
    })
}

/// Copy a raw slice into a 32-byte array, rejecting a wrong length.
fn decode_32_bytes(raw: &[u8]) -> Result<[u8; 32], IdentityError> {
    raw.try_into()
        .map_err(|_| IdentityError::InvalidKey(format!("expected 32 bytes, got {}", raw.len())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_eight_hex_chars() {
        let fp = Identity::generate().fingerprint();
        assert_eq!(fp.to_hex().len(), FINGERPRINT_HEX_LEN);
        assert_eq!(FINGERPRINT_HEX_LEN, 8);
        assert!(fp.to_hex().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn fingerprint_is_first_four_bytes_of_blake3_of_ed25519_pubkey() {
        let id = Identity::generate();
        let pubkey = hex::decode(&id.public().signing_key).unwrap();
        let digest = blake3::hash(&pubkey);
        let expected = hex::encode(&digest.as_bytes()[..4]);
        assert_eq!(id.fingerprint().to_hex(), expected);
    }

    #[test]
    fn fingerprint_is_not_derived_from_the_static_key() {
        let id = Identity::generate();
        let pubkey = hex::decode(&id.public().signing_key).unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&pubkey);
        // The fingerprint depends only on the signing key, so an identity with a
        // different static secret keeps its fingerprint.
        let other = Identity::generate();
        assert_eq!(fingerprint_of(&key), id.fingerprint());
        assert_ne!(id.fingerprint(), other.fingerprint());
    }

    #[test]
    fn fingerprint_roundtrips_through_hex() {
        let fp = Identity::generate().fingerprint();
        let parsed = Fingerprint::parse(&fp.to_hex()).unwrap();
        assert!(parsed.ct_eq(&fp));
    }

    #[test]
    fn fingerprint_parse_accepts_uppercase() {
        let fp = Fingerprint::parse("AABBCCDD").unwrap();
        assert_eq!(fp.to_hex(), "aabbccdd");
    }

    #[test]
    fn fingerprint_parse_rejects_wrong_length() {
        assert!(Fingerprint::parse("aabb").is_err());
        assert!(Fingerprint::parse("aabbccddeeff0011").is_err());
        assert!(Fingerprint::parse("").is_err());
    }

    #[test]
    fn fingerprint_parse_rejects_non_hex() {
        assert!(Fingerprint::parse("zzzzzzzz").is_err());
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::generate();
        let msg = b"pair me";
        let sig = id.sign(msg);
        id.public().verify(msg, &sig).unwrap();
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let id = Identity::generate();
        let sig = id.sign(b"original");
        let err = id.public().verify(b"tampered", &sig).unwrap_err();
        assert_eq!(err, IdentityError::SignatureRejected);
    }

    #[test]
    fn verify_rejects_truncated_signature() {
        let id = Identity::generate();
        let err = id.public().verify(b"x", &[0u8; 10]).unwrap_err();
        assert_eq!(err, IdentityError::SignatureRejected);
    }

    #[test]
    fn identity_survives_secret_roundtrip() {
        let id = Identity::generate();
        let rebuilt =
            Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes())
                .unwrap();
        assert_eq!(rebuilt.fingerprint(), id.fingerprint());
        let msg = b"roundtrip";
        let sig = rebuilt.sign(msg);
        id.public().verify(msg, &sig).unwrap();
    }

    #[test]
    fn from_secret_bytes_rejects_bad_length() {
        assert!(Identity::from_secret_bytes(&[0u8; 5], &[0u8; 32]).is_err());
    }

    #[test]
    fn public_identity_serialises_fingerprint_as_hex_string() {
        let json = serde_json::to_string(&Identity::generate().public()).unwrap();
        assert!(json.contains("\"fingerprint\":\""));
    }
}
