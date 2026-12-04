//! Peer identity and roles.
//!
//! A [`PeerIdentity`] is what a peer advertises about itself. It deliberately
//! contains no network location: the protocol never learns a peer's MAC or IP
//! address, and nothing here may be extended to carry one.

use serde::{Deserialize, Serialize};

/// The role a peer holds inside a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    /// Owns the project and may approve or revoke pairings.
    Owner,
    /// May read and write the board, tasks and files.
    Collaborator,
    /// May read only.
    Observer,
}

impl PeerRole {
    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Collaborator => "collaborator",
            Self::Observer => "observer",
        }
    }
}

/// A peer's public, non-locating identity.
///
/// There is intentionally no `mac`, `ip`, `hostname` or `listen_addr` field.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerIdentity {
    /// Human-chosen display name, e.g. `"Ada (desktop)"`.
    pub display_name: String,
    /// GitHub handle, if the peer chose to advertise one.
    pub github_username: Option<String>,
    /// Operating system and architecture, e.g. `"linux-x86_64"`.
    pub os_arch: String,
    /// Hex BLAKE3 fingerprint of the peer's Ed25519 public key: the first **4**
    /// bytes, rendered as 8 lowercase hex characters (spec §6.4).
    pub fingerprint: String,
}

impl PeerIdentity {
    /// Build an identity, normalising an empty GitHub handle to `None`.
    #[must_use]
    pub fn new(
        display_name: impl Into<String>,
        github_username: Option<String>,
        os_arch: impl Into<String>,
        fingerprint: impl Into<String>,
    ) -> Self {
        let github_username = github_username.and_then(|u| {
            let trimmed = u.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        Self {
            display_name: display_name.into(),
            github_username,
            os_arch: os_arch.into(),
            fingerprint: fingerprint.into(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn role_wire_names() {
        assert_eq!(PeerRole::Owner.as_str(), "owner");
        assert_eq!(PeerRole::Collaborator.as_str(), "collaborator");
        assert_eq!(PeerRole::Observer.as_str(), "observer");
    }

    #[test]
    fn identity_has_no_network_location_fields() {
        let id = PeerIdentity::new("Ada", Some("ada".into()), "linux-x86_64", "aabbccdd");
        let json = serde_json::to_string(&id).unwrap();
        for forbidden in ["mac", "\"ip\"", "hostname", "listen_addr"] {
            assert!(
                !json.contains(forbidden),
                "identity leaked {forbidden}: {json}"
            );
        }
    }

    #[test]
    fn empty_github_becomes_none() {
        let id = PeerIdentity::new("Ada", Some("   ".into()), "linux-x86_64", "aabbccdd");
        assert!(id.github_username.is_none());
    }

    #[test]
    fn identity_roundtrips() {
        let id = PeerIdentity::new("Ada", Some("ada".into()), "linux-x86_64", "aabbccdd");
        let json = serde_json::to_string(&id).unwrap();
        let back: PeerIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }
}
