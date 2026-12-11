//! Six-character pairing codes.
//!
//! The alphabet is `A-Z` without `I`, `L` and `O`, plus `2-9`: 31 characters.
//! The five omitted characters are exactly the ones users confuse when reading a
//! code aloud or over a phone call. `31^6` is about 887 million combinations,
//! which is only safe because the code is never hashed and compared offline: it
//! is the password input to an interactive PAKE (spec §6.2), so every guess
//! costs a full handshake and the offer is destroyed after
//! [`PAIR_MAX_ATTEMPTS`] failures.

use std::fmt;
use std::str::FromStr;

use subtle::ConstantTimeEq;

/// The 31-character pairing alphabet: `A-Z` minus `I`, `L`, `O`, plus `2-9`.
pub const PAIR_ALPHABET: &[u8; 31] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// Number of characters in a pairing code.
pub const PAIR_CODE_LEN: usize = 6;

/// Lifetime of a pairing code, in seconds (spec §6.2).
pub const PAIR_CODE_TTL_S: u64 = 600;

/// Number of wrong attempts after which a code is destroyed.
pub const PAIR_MAX_ATTEMPTS: u8 = 5;

/// A validated six-character pairing code.
///
/// Construction is the only way to obtain one, so any `PairCode` in hand is
/// known to be in the alphabet and of the right length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PairCode(String);

impl PairCode {
    /// Mint a fresh code from the OS RNG.
    #[must_use]
    pub fn generate() -> Self {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut out = String::with_capacity(PAIR_CODE_LEN);
        for _ in 0..PAIR_CODE_LEN {
            let idx = rng.gen_range(0..PAIR_ALPHABET.len());
            // The index is bounded by the alphabet length, so this cannot fail.
            if let Some(byte) = PAIR_ALPHABET.get(idx) {
                out.push(char::from(*byte));
            }
        }
        Self(out)
    }

    /// The code as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Compare two codes in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl fmt::Display for PairCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Returned when a string is not a valid pairing code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a valid pairing code: {0}")]
pub struct InvalidPairCode(pub String);

impl FromStr for PairCode {
    type Err = InvalidPairCode;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != PAIR_CODE_LEN {
            return Err(InvalidPairCode(format!(
                "expected {PAIR_CODE_LEN} characters, got {}",
                s.len()
            )));
        }
        let upper = s.to_ascii_uppercase();
        for byte in upper.bytes() {
            if !PAIR_ALPHABET.contains(&byte) {
                return Err(InvalidPairCode(format!(
                    "character '{}' is not in the pairing alphabet",
                    char::from(byte)
                )));
            }
        }
        Ok(Self(upper))
    }
}

/// Mint a pairing code from the OS RNG.
#[must_use]
pub fn generate_pair_code() -> String {
    PairCode::generate().0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_has_thirty_one_characters() {
        assert_eq!(PAIR_ALPHABET.len(), 31);
        for forbidden in *b"ILO01" {
            assert!(
                !PAIR_ALPHABET.contains(&forbidden),
                "alphabet contains a confusable character"
            );
        }
    }

    #[test]
    fn generated_code_is_six_characters_from_the_alphabet() {
        for _ in 0..1_000 {
            let code = generate_pair_code();
            assert_eq!(code.len(), PAIR_CODE_LEN);
            for byte in code.bytes() {
                assert!(PAIR_ALPHABET.contains(&byte), "code escaped the alphabet");
            }
        }
    }

    #[test]
    fn parse_accepts_lowercase_and_normalises() {
        let code = PairCode::from_str("k7m2qx").unwrap();
        assert_eq!(code.as_str(), "K7M2QX");
    }

    #[test]
    fn parse_rejects_wrong_length() {
        assert!(PairCode::from_str("K7M2Q").is_err());
        assert!(PairCode::from_str("K7M2QXZ").is_err());
        assert!(PairCode::from_str("").is_err());
    }

    #[test]
    fn parse_rejects_confusable_characters() {
        for bad in ["K7M2QI", "K7M2QL", "K7M2QO", "K7M2Q0", "K7M2Q1"] {
            assert!(PairCode::from_str(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn constant_time_comparison_matches_equality() {
        let a = PairCode::from_str("K7M2QX").unwrap();
        let b = PairCode::from_str("k7m2qx").unwrap();
        let c = PairCode::from_str("K7M2QY").unwrap();
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
    }
}
