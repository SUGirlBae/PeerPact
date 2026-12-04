//! The twelve protocol error codes (spec Appendix A).
//!
//! There are exactly twelve. [`ErrorCode::ALL`] is exhaustive and is asserted
//! against in tests; adding a thirteenth is a protocol change and requires a
//! version bump.
//!
//! The set is the whole error vocabulary of the protocol: every wire-level
//! failure maps onto one of these twelve, so an agent can branch on the code
//! without knowing which layer produced it.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A protocol-level error code.
///
/// The declaration order is the order of spec Appendix A and the order of
/// [`ErrorCode::ALL`]; it is part of the protocol and must not be reordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// This node is not paired with the peer or project it was asked to act on.
    NotPaired,
    /// A path escaped its workspace binding.
    PathEscape,
    /// A symlink was refused because symlinks are not enabled for this binding.
    SymlinkRefused,
    /// The path is leased by another peer and the lease has not expired.
    LeaseHeld,
    /// The sender exceeded a message rate limit.
    RateLimited,
    /// The boost round budget or turn budget is exhausted.
    BudgetExhausted,
    /// Two paths collide on a case-insensitive filesystem, or a name is invalid on Windows.
    PathConflict,
    /// A payload, chunk or digest did not match what was announced.
    HashMismatch,
    /// The kill switch is engaged; all network activity is refused.
    Killed,
    /// The peer speaks a protocol version, frame shape or tool this node does not.
    VersionUnsupported,
    /// The operator's consent is required before the action may proceed.
    ConsentRequired,
    /// The peer has been revoked and may no longer read or write.
    PeerRevoked,
}

impl ErrorCode {
    /// Every error code, in the order given by spec Appendix A.
    pub const ALL: [Self; 12] = [
        Self::NotPaired,
        Self::PathEscape,
        Self::SymlinkRefused,
        Self::LeaseHeld,
        Self::RateLimited,
        Self::BudgetExhausted,
        Self::PathConflict,
        Self::HashMismatch,
        Self::Killed,
        Self::VersionUnsupported,
        Self::ConsentRequired,
        Self::PeerRevoked,
    ];

    /// The stable snake_case wire name for this code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotPaired => "not_paired",
            Self::PathEscape => "path_escape",
            Self::SymlinkRefused => "symlink_refused",
            Self::LeaseHeld => "lease_held",
            Self::RateLimited => "rate_limited",
            Self::BudgetExhausted => "budget_exhausted",
            Self::PathConflict => "path_conflict",
            Self::HashMismatch => "hash_mismatch",
            Self::Killed => "killed",
            Self::VersionUnsupported => "version_unsupported",
            Self::ConsentRequired => "consent_required",
            Self::PeerRevoked => "peer_revoked",
        }
    }

    /// A short operator-facing remedy, matching the "what the agent should do"
    /// column of spec Appendix A.
    #[must_use]
    pub const fn hint(self) -> &'static str {
        match self {
            Self::NotPaired => "pair with the peer or project first",
            Self::PathEscape => "stop and ask the user; do not retry",
            Self::SymlinkRefused => "use a regular file or enable symlinks explicitly",
            Self::LeaseHeld => "ask on the board, wait, or pick another path",
            Self::RateLimited => "back off; do not resend immediately",
            Self::BudgetExhausted => "conclude with what you have",
            Self::PathConflict => "ask the user which name wins",
            Self::HashMismatch => "re-fetch, at most three times",
            Self::Killed => "stop; the kill switch is on",
            Self::VersionUnsupported => "ask the user to update this node",
            Self::ConsentRequired => "show the plan and ask for consent",
            Self::PeerRevoked => "pair again if the owner allows it",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returned when a string does not name one of the twelve error codes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a known protocol error code: {0}")]
pub struct UnknownErrorCode(pub String);

impl FromStr for ErrorCode {
    type Err = UnknownErrorCode;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        for code in Self::ALL {
            if code.as_str() == s {
                return Ok(code);
            }
        }
        Err(UnknownErrorCode(s.to_owned()))
    }
}

/// A protocol failure carrying its code and a human-readable detail string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct ProtoError {
    /// The machine-readable code.
    pub code: ErrorCode,
    /// A short human-readable explanation. Never contains peer secrets.
    pub detail: String,
}

impl ProtoError {
    /// Build a new error.
    #[must_use]
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl From<ErrorCode> for ProtoError {
    fn from(code: ErrorCode) -> Self {
        Self {
            detail: code.hint().to_owned(),
            code,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn exactly_twelve_codes() {
        assert_eq!(ErrorCode::ALL.len(), 12);
    }

    #[test]
    fn all_is_in_spec_appendix_a_order() {
        let expected = [
            "not_paired",
            "path_escape",
            "symlink_refused",
            "lease_held",
            "rate_limited",
            "budget_exhausted",
            "path_conflict",
            "hash_mismatch",
            "killed",
            "version_unsupported",
            "consent_required",
            "peer_revoked",
        ];
        let actual: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn as_str_roundtrips_for_all() {
        for code in ErrorCode::ALL {
            let parsed = ErrorCode::from_str(code.as_str()).unwrap();
            assert_eq!(parsed, code);
        }
    }

    #[test]
    fn all_wire_names_are_distinct() {
        let mut names: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len());
    }

    #[test]
    fn unknown_name_is_rejected() {
        assert!(ErrorCode::from_str("teapot").is_err());
        assert!(ErrorCode::from_str("NotPaired").is_err());
    }

    #[test]
    fn retired_wire_names_are_gone() {
        for retired in [
            "bad_version",
            "bad_frame",
            "frame_too_large",
            "unknown_peer",
            "pairing_failed",
            "mac_mismatch",
            "seq_gap",
            "resume_expired",
            "kill_switch",
        ] {
            assert!(
                ErrorCode::from_str(retired).is_err(),
                "retired code {retired} is still accepted"
            );
        }
    }

    #[test]
    fn serde_uses_snake_case() {
        let json = serde_json::to_string(&ErrorCode::HashMismatch).unwrap();
        assert_eq!(json, "\"hash_mismatch\"");
        let back: ErrorCode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ErrorCode::HashMismatch);
    }

    #[test]
    fn every_code_has_a_hint() {
        for code in ErrorCode::ALL {
            assert!(!code.hint().is_empty(), "{code} has no hint");
        }
    }
}
