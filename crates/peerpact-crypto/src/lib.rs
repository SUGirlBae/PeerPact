//! Cryptographic core for PeerPact.
//!
//! Four layers, each in its own module:
//!
//! * [`identity`] — long-term Ed25519 signing key and X25519 static key, plus
//!   the 8-hex-character fingerprint derived from them.
//! * [`code`] — the six-character pairing code and its 31-character alphabet.
//! * [`pairing`] — the out-of-band pairing flow that turns two identities into
//!   a mutually authenticated, pinned relationship.
//! * [`session`] — per-connection ephemeral X25519 agreement, HKDF derivation of
//!   directional keys, and ChaCha20-Poly1305 frame authentication.
//!
//! Nothing in this crate touches the network or the filesystem; callers pass
//! bytes in and get bytes out.

#![deny(missing_docs)]

pub mod code;
pub mod identity;
pub mod membership;
pub mod pairing;
pub mod repair;
pub mod session;

pub use code::{
    generate_pair_code, InvalidPairCode, PairCode, PAIR_ALPHABET, PAIR_CODE_LEN, PAIR_CODE_TTL_S,
    PAIR_MAX_ATTEMPTS,
};
pub use identity::{
    fingerprint_of, Fingerprint, Identity, IdentityError, PublicIdentity, FINGERPRINT_BYTES,
    FINGERPRINT_HEX_LEN,
};
pub use membership::{
    MembershipError, MembershipOp, MembershipRole, MembershipTerm, SignedMembershipRecord,
};
pub use pairing::{PairingError, PairingOffer, PairingTicket};
pub use session::{Session, SessionError, SessionKeys};
