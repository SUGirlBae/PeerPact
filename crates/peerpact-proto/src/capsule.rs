//! Handoff Capsule v2: pure data types, canonical signing bytes, and structural validation.
//!
//! This module defines the [`HandoffCapsuleV2`] data structure and its supporting
//! types. It is pure data: no I/O, no network, no clock, and no crypto beyond
//! the canonical signing-byte construction. All validation is structural and
//! time-based, using an injected `now_ms`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ProtoError};

/// Protocol version for the handoff capsule.
pub const HANDOFF_CAPSULE_VERSION: u32 = 2;

/// Maximum serialized capsule size in bytes (48 KiB).
pub const MAX_CAPSULE_BYTES: usize = 48 * 1024;

/// Maximum summary length in characters.
pub const MAX_CAPSULE_SUMMARY_CHARS: usize = 4096;

/// Maximum number of evidence references.
pub const MAX_EVIDENCE_REFS: usize = 32;

/// Maximum number of omission entries.
pub const MAX_OMISSION_ENTRIES: usize = 64;

/// Maximum capsule TTL in milliseconds (7 days).
pub const MAX_CAPSULE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Domain tag prepended to canonical signing bytes.
const SIGNING_DOMAIN_TAG: &[u8] = b"peerpact-handoff-capsule-v2\0";

/// A content-addressed reference to a piece of evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Unique reference identifier.
    pub ref_id: String,
    /// Lowercase hex SHA-256 digest of the referenced evidence.
    pub digest_sha256_hex: String,
    /// Size of the referenced evidence in bytes.
    pub size_bytes: u64,
    /// MIME media type, if known.
    pub mime: Option<String>,
}

/// A content-addressed reference to a delta blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentAddressedDeltaRef {
    /// Lowercase hex SHA-256 digest of the delta blob.
    pub digest_sha256_hex: String,
    /// Size of the delta blob in bytes.
    pub size_bytes: u64,
}

/// Why a portion of the session could not be included in the capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OmissionCategory {
    /// The peer has no native resume capability for this session.
    NoNativeResume,
    /// Tool output was missing and could not be captured.
    MissingToolOutput,
    /// Items were truncated to fit size limits.
    TruncatedItems,
    /// Items were redacted for egress safety.
    RedactedItems,
    /// Items could not be identified or categorized.
    UnknownItems,
    /// Steps could not be verified before handoff.
    UnverifiedSteps,
    /// Residual process state remains on the source machine.
    ResidualProcessState,
    /// Residual worktree state remains on the source machine.
    ResidualWorktreeState,
}

/// A single omission entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmissionEntry {
    /// The category of omission.
    pub category: OmissionCategory,
    /// Human-readable detail about what was omitted.
    pub detail: String,
}

/// A report of what was omitted from the capsule and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmissionReport {
    /// Whether the source has no native resume capability.
    pub no_native_resume: bool,
    /// Count of missing tool outputs.
    pub missing_tool_outputs: u32,
    /// Count of truncated items.
    pub truncated_items: u32,
    /// Count of redacted items.
    pub redacted_items: u32,
    /// Count of unknown items.
    pub unknown_items: u32,
    /// Steps that could not be verified.
    pub unverified_steps: Vec<String>,
    /// Description of residual process state.
    pub residual_process_state: String,
    /// Description of residual worktree state.
    pub residual_worktree_state: String,
    /// Detailed omission entries (must be non-empty).
    pub entries: Vec<OmissionEntry>,
}

/// The intended handling of the capsule at the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationIntent {
    /// Create a new local session from the capsule contents.
    CreateWithHandoff,
    /// Restart and resume the session locally on the same machine.
    RestartAndResumeLocal,
    /// Reuse an existing local session.
    ReuseLocal,
    /// Observe only; no session creation or resumption.
    ObserveOnly,
}

/// A Handoff Capsule v2: a signed, verifiable record of a peer's session state
/// intended for transfer to another node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffCapsuleV2 {
    /// Protocol version of the capsule format. Must be [`HANDOFF_CAPSULE_VERSION`].
    pub capsule_version: u32,
    /// Unique capsule identifier.
    pub capsule_id: String,
    /// Team session identifier.
    pub team_session_id: String,
    /// Task identifier.
    pub task_id: String,
    /// Fingerprint of the source machine.
    pub source_machine_fp: String,
    /// Source teammate identifier.
    pub source_teammate: String,
    /// Sanitized reference to the local session on the source machine.
    pub sanitized_local_session_ref: String,
    /// Intended handling at the destination.
    pub destination_intent: DestinationIntent,
    /// Policy generation at time of creation.
    pub policy_generation: u64,
    /// Lifecycle generation at time of creation.
    pub lifecycle_generation: u64,
    /// Human-readable summary of the handoff.
    pub summary: String,
    /// Content-addressed references to supporting evidence.
    pub evidence_refs: Vec<EvidenceRef>,
    /// Optional content-addressed delta reference.
    pub delta_ref: Option<ContentAddressedDeltaRef>,
    /// Report of what was omitted from the capsule.
    pub omission_report: OmissionReport,
    /// Idempotency key for receiver deduplication.
    pub idempotency_key: String,
    /// Creation time, milliseconds since the Unix epoch.
    pub created_at_ms: i64,
    /// Expiry time, milliseconds since the Unix epoch.
    pub expires_at_ms: i64,
    /// Lowercase hex Ed25519 signature over [`HandoffCapsuleV2::canonical_signing_bytes`].
    pub sender_signature_hex: String,
}

/// Fields serialized for signing: all [`HandoffCapsuleV2`] fields except
/// `sender_signature_hex`, in the same declaration order.
#[derive(serde::Serialize)]
struct CapsuleSigningFields<'a> {
    capsule_version: u32,
    capsule_id: &'a str,
    team_session_id: &'a str,
    task_id: &'a str,
    source_machine_fp: &'a str,
    source_teammate: &'a str,
    sanitized_local_session_ref: &'a str,
    destination_intent: DestinationIntent,
    policy_generation: u64,
    lifecycle_generation: u64,
    summary: &'a str,
    evidence_refs: &'a [EvidenceRef],
    delta_ref: Option<&'a ContentAddressedDeltaRef>,
    omission_report: &'a OmissionReport,
    idempotency_key: &'a str,
    created_at_ms: i64,
    expires_at_ms: i64,
}

/// Whether `s` is a valid lowercase-hex SHA-256 digest (exactly 64 hex chars).
#[must_use]
fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl HandoffCapsuleV2 {
    /// The canonical byte sequence used for signing and verification.
    ///
    /// This is the domain tag `b"peerpact-handoff-capsule-v2\\0"` followed by a
    /// postcard encoding of every field except `sender_signature_hex`, in
    /// declaration order.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] with [`ErrorCode::HashMismatch`] when serialisation
    /// fails.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = SIGNING_DOMAIN_TAG.to_vec();
        let fields = CapsuleSigningFields {
            capsule_version: self.capsule_version,
            capsule_id: &self.capsule_id,
            team_session_id: &self.team_session_id,
            task_id: &self.task_id,
            source_machine_fp: &self.source_machine_fp,
            source_teammate: &self.source_teammate,
            sanitized_local_session_ref: &self.sanitized_local_session_ref,
            destination_intent: self.destination_intent,
            policy_generation: self.policy_generation,
            lifecycle_generation: self.lifecycle_generation,
            summary: &self.summary,
            evidence_refs: &self.evidence_refs,
            delta_ref: self.delta_ref.as_ref(),
            omission_report: &self.omission_report,
            idempotency_key: &self.idempotency_key,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
        };
        out.extend(postcard::to_allocvec(&fields).map_err(|e| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("signing encode failed: {e}"),
            )
        })?);
        Ok(out)
    }

    /// Validate the structural and temporal invariants of the capsule.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when any structural invariant is violated:
    /// wrong version, empty required IDs, invalid timing, oversized summary,
    /// too many evidence refs, invalid digests, or an empty omission report.
    pub fn validate_structural(&self, now_ms: i64) -> Result<(), ProtoError> {
        if self.capsule_version != HANDOFF_CAPSULE_VERSION {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!(
                    "unsupported capsule version {} (expected {HANDOFF_CAPSULE_VERSION})",
                    self.capsule_version
                ),
            ));
        }

        if self.capsule_id.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "capsule_id must not be empty",
            ));
        }
        if self.team_session_id.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "team_session_id must not be empty",
            ));
        }
        if self.task_id.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "task_id must not be empty",
            ));
        }
        if self.source_machine_fp.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "source_machine_fp must not be empty",
            ));
        }
        if self.source_teammate.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "source_teammate must not be empty",
            ));
        }
        if self.idempotency_key.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "idempotency_key must not be empty",
            ));
        }

        if self.expires_at_ms <= self.created_at_ms {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "expires_at_ms must be after created_at_ms",
            ));
        }

        let ttl = self.expires_at_ms - self.created_at_ms;
        if ttl > MAX_CAPSULE_TTL_MS {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!("capsule TTL {ttl} ms exceeds maximum {MAX_CAPSULE_TTL_MS} ms"),
            ));
        }

        if now_ms > self.expires_at_ms {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!("capsule expired at {} (now {})", self.expires_at_ms, now_ms),
            ));
        }

        if self.summary.len() > MAX_CAPSULE_SUMMARY_CHARS {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "summary is {} chars, maximum {MAX_CAPSULE_SUMMARY_CHARS}",
                    self.summary.len()
                ),
            ));
        }

        if self.evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "{} evidence refs, maximum {MAX_EVIDENCE_REFS}",
                    self.evidence_refs.len()
                ),
            ));
        }

        for ev in &self.evidence_refs {
            if !is_valid_sha256_hex(&ev.digest_sha256_hex) {
                return Err(ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("invalid SHA-256 digest in evidence ref {}", ev.ref_id),
                ));
            }
        }

        if let Some(delta) = &self.delta_ref {
            if !is_valid_sha256_hex(&delta.digest_sha256_hex) {
                return Err(ProtoError::new(
                    ErrorCode::HashMismatch,
                    "invalid SHA-256 digest in delta ref",
                ));
            }
        }

        if self.omission_report.entries.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "omission report entries must not be empty",
            ));
        }

        if self.omission_report.residual_process_state.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "omission report residual_process_state must not be empty",
            ));
        }

        if self.omission_report.residual_worktree_state.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "omission report residual_worktree_state must not be empty",
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn valid_capsule() -> HandoffCapsuleV2 {
        HandoffCapsuleV2 {
            capsule_version: HANDOFF_CAPSULE_VERSION,
            capsule_id: "cap-1".into(),
            team_session_id: "ts-1".into(),
            task_id: "t-1".into(),
            source_machine_fp: "aabbccdd".into(),
            source_teammate: "ada".into(),
            sanitized_local_session_ref: "sess-1".into(),
            destination_intent: DestinationIntent::CreateWithHandoff,
            policy_generation: 1,
            lifecycle_generation: 1,
            summary: "Handoff summary".into(),
            evidence_refs: vec![EvidenceRef {
                ref_id: "ev-1".into(),
                digest_sha256_hex: "0".repeat(64),
                size_bytes: 100,
                mime: Some("text/plain".into()),
            }],
            delta_ref: None,
            omission_report: OmissionReport {
                no_native_resume: true,
                missing_tool_outputs: 0,
                truncated_items: 0,
                redacted_items: 0,
                unknown_items: 0,
                unverified_steps: Vec::new(),
                residual_process_state: "none".into(),
                residual_worktree_state: "none".into(),
                entries: vec![OmissionEntry {
                    category: OmissionCategory::NoNativeResume,
                    detail: "no native resume".into(),
                }],
            },
            idempotency_key: "idem-1".into(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_000_000 + 60_000,
            sender_signature_hex: "".into(),
        }
    }

    #[test]
    fn valid_capsule_passes_structural() {
        let cap = valid_capsule();
        assert!(cap.validate_structural(1_700_000_000_000).is_ok());
    }

    #[test]
    fn wrong_version_is_rejected() {
        let mut cap = valid_capsule();
        cap.capsule_version = 1;
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported);
    }

    #[test]
    fn empty_ids_are_rejected() {
        let mut cap = valid_capsule();
        cap.capsule_id = String::new();
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn expired_capsule_is_rejected() {
        let mut cap = valid_capsule();
        cap.expires_at_ms = 1_700_000_000_000 - 1;
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn ttl_exceeded_is_rejected() {
        let mut cap = valid_capsule();
        cap.expires_at_ms = cap.created_at_ms + MAX_CAPSULE_TTL_MS + 1;
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn empty_omission_entries_is_rejected() {
        let mut cap = valid_capsule();
        cap.omission_report.entries = Vec::new();
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn empty_residual_states_are_rejected() {
        let mut cap = valid_capsule();
        cap.omission_report.residual_process_state = String::new();
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);

        let mut cap = valid_capsule();
        cap.omission_report.residual_worktree_state = String::new();
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn invalid_digest_is_rejected() {
        let mut cap = valid_capsule();
        cap.evidence_refs[0].digest_sha256_hex = "not-hex".into();
        let err = cap.validate_structural(1_700_000_000_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn canonical_signing_bytes_excludes_signature() {
        let cap = valid_capsule();
        let bytes = cap.canonical_signing_bytes().unwrap();
        assert!(bytes.starts_with(SIGNING_DOMAIN_TAG));
        // The signature is empty, so it should not appear in signing bytes.
        assert!(!bytes.windows(20).any(|w| w == b"sender_signature_hex"));
    }

    #[test]
    fn canonical_signing_bytes_are_deterministic() {
        let cap = valid_capsule();
        let a = cap.canonical_signing_bytes().unwrap();
        let b = cap.canonical_signing_bytes().unwrap();
        assert_eq!(a, b);
    }
}
