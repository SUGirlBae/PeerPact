//! Handoff Capsule v2 node layer: signing, verification, E2EE Board transport,
//! idempotent receiver receipt, and receipt state machine.
//!
//! This module builds on the pure data types in [`peerpact_proto::capsule`]
//! and the existing peer frame sealing infrastructure in [`crate::peer::frame`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use peerpact_crypto::session::Session;
use peerpact_crypto::{Fingerprint, Identity, PublicIdentity};
use peerpact_proto::capsule::{DestinationIntent, HandoffCapsuleV2, MAX_CAPSULE_BYTES};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::egress_guard::{inspect_and_redact, EgressMode};
use crate::peer::frame::{BoardAttachment, BoardMarker, PeerFrame, SealedFrame};

/// MIME type for handoff capsule v2 board attachments.
pub const HANDOFF_CAPSULE_V2_MIME: &str = "application/vnd.peerpact.handoff-capsule+json;version=2";

/// Board marker kind used to identify handoff capsule v2 frames.
const CAPSULE_MARKER_KIND: &str = "handoff_capsule_v2";

/// Store key prefix for idempotent capsule receipts in `local_device` KV.
const RECEIPT_KEY_PREFIX: &str = "handoff_v2:receipt:";

/// A failure in the handoff capsule layer.
///
/// Note: `Eq` is not derived because some wrapped error types (`StoreError`,
/// `serde_json::Error`, `FromHexError`) do not implement `Eq`.
#[derive(Debug, Error)]
pub enum CapsuleError {
    /// A protocol error propagated from peerpact-proto.
    #[error("protocol: {0}")]
    Proto(#[from] peerpact_proto::ProtoError),
    /// An egress guard violation (fail-closed secret detection).
    #[error("egress: {0}")]
    Egress(#[from] crate::egress_guard::EgressViolation),
    /// An identity error.
    #[error("identity: {0}")]
    Identity(#[from] peerpact_crypto::IdentityError),
    /// A store error.
    #[error("store: {0}")]
    Store(#[from] peerpact_store::StoreError),
    /// A frame error code.
    #[error("frame: {0:?}")]
    Frame(ErrorCode),
    /// The frame could not be sealed.
    #[error("seal failed")]
    Seal,
    /// The frame is not a valid capsule frame.
    #[error("invalid capsule frame")]
    InvalidFrame,
    /// The attachment BLAKE3 hash did not match the content.
    #[error("attachment hash mismatch")]
    HashMismatch,
    /// No capsule attachment found on the frame.
    #[error("missing capsule attachment")]
    MissingAttachment,
    /// No capsule marker found on the frame.
    #[error("missing capsule marker")]
    MissingMarker,
    /// A duplicate receipt was detected for the idempotency key.
    #[error("duplicate receipt")]
    Duplicate,
    /// The receiver rejected the capsule.
    #[error("receiver rejected: {0}")]
    Rejected(String),
    /// A UTF-8 conversion error.
    #[error("utf8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    /// A hex decoding error.
    #[error("hex: {0}")]
    Hex(#[from] hex::FromHexError),
    /// A JSON serialisation error.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Scan every string field of a capsule for forbidden content, fail-closed.
///
/// Inspects every string field with [`crate::egress_guard::inspect_and_redact`]
/// in [`EgressMode::FailClosed`], then additionally rejects case-insensitive
/// credential/session markers and absolute host paths.
///
/// # Errors
///
/// Returns [`CapsuleError::Egress`] when the egress guard finds live secrets,
/// and [`CapsuleError::Rejected`] when a forbidden marker or path is detected.
pub fn scan_capsule_forbidden_content(capsule: &HandoffCapsuleV2) -> Result<(), CapsuleError> {
    scan_string(&capsule.capsule_id)?;
    scan_string(&capsule.team_session_id)?;
    scan_string(&capsule.task_id)?;
    scan_string(&capsule.source_machine_fp)?;
    scan_string(&capsule.source_teammate)?;
    scan_string(&capsule.sanitized_local_session_ref)?;
    scan_string(&capsule.summary)?;
    scan_string(&capsule.idempotency_key)?;
    scan_string(&capsule.sender_signature_hex)?;

    for ev in &capsule.evidence_refs {
        scan_string(&ev.ref_id)?;
        scan_string(&ev.digest_sha256_hex)?;
        if let Some(mime) = &ev.mime {
            scan_string(mime)?;
        }
    }

    for entry in &capsule.omission_report.entries {
        scan_string(&entry.detail)?;
    }

    for step in &capsule.omission_report.unverified_steps {
        scan_string(step)?;
    }

    scan_string(&capsule.omission_report.residual_process_state)?;
    scan_string(&capsule.omission_report.residual_worktree_state)?;

    // Additional case-insensitive marker and path rejection across all text.
    let all_text: String = [
        capsule.capsule_id.as_str(),
        capsule.team_session_id.as_str(),
        capsule.task_id.as_str(),
        capsule.source_machine_fp.as_str(),
        capsule.source_teammate.as_str(),
        capsule.sanitized_local_session_ref.as_str(),
        capsule.summary.as_str(),
        capsule.idempotency_key.as_str(),
        capsule.sender_signature_hex.as_str(),
        capsule.omission_report.residual_process_state.as_str(),
        capsule.omission_report.residual_worktree_state.as_str(),
        capsule.omission_report.unverified_steps.join("").as_str(),
        capsule
            .omission_report
            .entries
            .iter()
            .map(|e| e.detail.as_str())
            .collect::<Vec<_>>()
            .join("")
            .as_str(),
        capsule
            .evidence_refs
            .iter()
            .map(|e| e.ref_id.as_str())
            .collect::<Vec<_>>()
            .join("")
            .as_str(),
        capsule
            .evidence_refs
            .iter()
            .map(|e| e.digest_sha256_hex.as_str())
            .collect::<Vec<_>>()
            .join("")
            .as_str(),
    ]
    .concat();

    let lower = all_text.to_ascii_lowercase();
    let forbidden_markers: &[&str] = &[
        "authorization:",
        "cookie:",
        "set-cookie:",
        "x-api-key:",
        "ambient_env",
        "native_transcript",
        "session_history",
        "portable_session_token",
        "quota_pool",
        "raw_acp_transcript",
        "\"role\":\"system\"",
        "\"role\": \"system\"",
        "messages:[",
        "/home/",
        "/users/",
        "c:\\users\\",
        "/root/",
        "\\\\?\\",
    ];

    for marker in forbidden_markers {
        let lower_marker = marker.to_ascii_lowercase();
        if lower.contains(&lower_marker) {
            return Err(CapsuleError::Rejected(format!(
                "forbidden marker detected: {marker}"
            )));
        }
    }

    Ok(())
}

/// Scan a single string field with the egress guard in fail-closed mode.
fn scan_string(field: &str) -> Result<(), CapsuleError> {
    inspect_and_redact(field, EgressMode::FailClosed).map_err(CapsuleError::Egress)?;
    Ok(())
}

/// Sign a handoff capsule with the given identity.
///
/// Validates the capsule structurally, scans for forbidden content
/// (fail-closed), checks that `source_machine_fp` matches the identity
/// fingerprint, then signs the canonical bytes with Ed25519 and writes the
/// lowercase hex signature into `sender_signature_hex`.
///
/// # Errors
///
/// Returns [`CapsuleError`] when validation, scanning, fingerprint matching,
/// or signing fails.
pub fn sign_handoff_capsule(
    identity: &Identity,
    capsule: &mut HandoffCapsuleV2,
    now_ms: i64,
) -> Result<(), CapsuleError> {
    capsule
        .validate_structural(now_ms)
        .map_err(CapsuleError::Proto)?;
    scan_capsule_forbidden_content(capsule)?;

    let expected_fp = identity.fingerprint().to_hex();
    if capsule.source_machine_fp != expected_fp {
        return Err(CapsuleError::Rejected(format!(
            "source_machine_fp does not match identity fingerprint: expected {expected_fp}"
        )));
    }

    let signing_bytes = capsule
        .canonical_signing_bytes()
        .map_err(CapsuleError::Proto)?;
    let signature = identity.sign(&signing_bytes);
    capsule.sender_signature_hex = hex::encode(signature);

    Ok(())
}

/// Verify a handoff capsule's signature and structural invariants.
///
/// Validates structure and expiry, checks `source_machine_fp` against the
/// sender's public identity fingerprint, scans for forbidden content
/// (fail-closed), and verifies the Ed25519 signature over the canonical bytes.
///
/// # Errors
///
/// Returns [`CapsuleError`] when any check fails.
pub fn verify_handoff_capsule(
    sender_pub: &PublicIdentity,
    capsule: &HandoffCapsuleV2,
    now_ms: i64,
) -> Result<(), CapsuleError> {
    capsule
        .validate_structural(now_ms)
        .map_err(CapsuleError::Proto)?;

    let expected_fp = sender_pub.fingerprint.to_hex();
    if capsule.source_machine_fp != expected_fp {
        return Err(CapsuleError::Rejected(format!(
            "source_machine_fp does not match sender fingerprint: expected {expected_fp}"
        )));
    }

    scan_capsule_forbidden_content(capsule)?;

    let signing_bytes = capsule
        .canonical_signing_bytes()
        .map_err(CapsuleError::Proto)?;
    let signature = match hex::decode(&capsule.sender_signature_hex) {
        Ok(sig) => sig,
        Err(e) => return Err(CapsuleError::Hex(e)),
    };
    let sig_array: [u8; 64] = match signature.try_into() {
        Ok(a) => a,
        Err(_) => {
            return Err(CapsuleError::Rejected(
                "signature is not 64 bytes".to_owned(),
            ))
        }
    };
    sender_pub
        .verify(&signing_bytes, &sig_array)
        .map_err(CapsuleError::Identity)?;

    Ok(())
}

/// Build a [`PeerFrame::Board`] carrying a serialized handoff capsule.
///
/// JSON-serialises the capsule, computes a BLAKE3 digest of the bytes, and
/// attaches them as a [`BoardAttachment`] with MIME [`HANDOFF_CAPSULE_V2_MIME`]
/// plus a [`BoardMarker`] of kind `CAPSULE_MARKER_KIND`. The capsule bytes
/// must not exceed [`MAX_CAPSULE_BYTES`].
///
/// # Errors
///
/// Returns [`CapsuleError`] when the capsule is too large or serialisation fails.
pub fn build_capsule_peer_frame(
    project_id: &str,
    channel: &str,
    msg_id: &str,
    capsule: &HandoffCapsuleV2,
) -> Result<PeerFrame, CapsuleError> {
    let json = serde_json::to_vec(capsule).map_err(CapsuleError::Json)?;
    if json.len() > MAX_CAPSULE_BYTES {
        return Err(CapsuleError::Rejected(format!(
            "capsule is {} bytes, maximum {MAX_CAPSULE_BYTES}",
            json.len()
        )));
    }

    let digest = blake3::hash(&json);
    let hash_hex = hex::encode(digest.as_bytes());
    let bytes_hex = hex::encode(&json);

    let attachment = BoardAttachment {
        hash: hash_hex,
        size_bytes: json.len() as u64,
        mime: Some(HANDOFF_CAPSULE_V2_MIME.to_owned()),
        rel_path: None,
        bytes_hex: Some(bytes_hex),
    };

    let marker = BoardMarker {
        kind: CAPSULE_MARKER_KIND.to_owned(),
        goal_id: None,
        task_id: None,
    };

    Ok(PeerFrame::Board {
        project_id: project_id.to_owned(),
        channel: channel.to_owned(),
        msg_id: msg_id.to_owned(),
        text: String::new(),
        seq: None,
        mentions: Vec::new(),
        tags: Vec::new(),
        markers: vec![marker],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: vec![attachment],
    })
}

/// Seal a handoff capsule into a [`SealedFrame`] for transport.
///
/// Builds a [`PeerFrame::Board`] from the capsule via [`build_capsule_peer_frame`],
/// then seals it using [`crate::peer::frame::seal_frame`].
///
/// # Errors
///
/// Returns [`CapsuleError`] when building or sealing fails.
#[allow(clippy::too_many_arguments)]
pub fn seal_capsule_frame(
    session: &mut Session,
    identity: &Identity,
    recipient: &Fingerprint,
    project_id: &str,
    channel: &str,
    msg_id: &str,
    seq: u64,
    sent_at_ms: i64,
    capsule: &HandoffCapsuleV2,
) -> Result<SealedFrame, CapsuleError> {
    let frame = build_capsule_peer_frame(project_id, channel, msg_id, capsule)?;
    crate::peer::frame::seal_frame(
        session, identity, recipient, project_id, seq, sent_at_ms, &frame,
    )
    .map_err(CapsuleError::Frame)
}

/// Extract a handoff capsule from a [`PeerFrame::Board`], validating the
/// attachment BLAKE3 hash before JSON decode.
///
/// Returns `Ok(None)` when the frame is not a capsule frame (no matching
/// marker or attachment). Returns `Ok(Some(capsule))` when the capsule is
/// successfully extracted and its hash verified.
///
/// # Errors
///
/// Returns [`CapsuleError`] when the attachment hash mismatches or the JSON
/// is invalid.
pub fn extract_capsule_from_peer_frame(
    frame: &PeerFrame,
) -> Result<Option<HandoffCapsuleV2>, CapsuleError> {
    let PeerFrame::Board {
        markers,
        attachments,
        ..
    } = frame
    else {
        return Ok(None);
    };

    let has_capsule_marker = markers.iter().any(|m| m.kind == CAPSULE_MARKER_KIND);
    if !has_capsule_marker {
        return Ok(None);
    }

    let attachment = attachments
        .iter()
        .find(|a| a.mime.as_deref() == Some(HANDOFF_CAPSULE_V2_MIME))
        .ok_or(CapsuleError::MissingAttachment)?;

    let bytes_hex = attachment
        .bytes_hex
        .as_deref()
        .ok_or(CapsuleError::MissingAttachment)?;

    let json_bytes = match hex::decode(bytes_hex) {
        Ok(b) => b,
        Err(e) => return Err(CapsuleError::Hex(e)),
    };

    // Validate BLAKE3 hash before JSON decode.
    let digest = blake3::hash(&json_bytes);
    let digest_hex = hex::encode(digest.as_bytes());
    if digest_hex != attachment.hash {
        return Err(CapsuleError::HashMismatch);
    }

    let capsule: HandoffCapsuleV2 =
        serde_json::from_slice(&json_bytes).map_err(CapsuleError::Json)?;

    Ok(Some(capsule))
}

/// The receiver's decision about a handoff capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiverDecision {
    /// Reject the capsule with a human-readable reason.
    Reject {
        /// Human-readable rejection reason.
        reason: String,
    },
    /// Create a new local session from the capsule.
    CreateWithHandoff,
    /// Restart and resume the session locally on the same machine.
    RestartAndResumeLocal,
    /// Reuse an existing local session.
    ReuseLocal,
    /// Observe only; no session creation or resumption.
    ObserveOnly,
}

/// The durable receipt state of a received capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapsuleReceiptState {
    /// The capsule has been received and verified.
    Received,
    /// The capsule has been accepted for processing.
    Accepted,
    /// The capsule has been injected into local state.
    Injected,
    /// The capsule has been fully settled.
    Settled,
    /// The outcome is unknown (terminal fallback).
    OutcomeUnknown,
}

/// The outcome of receiving a handoff capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveCapsuleOutcome {
    /// The receiver's decision.
    pub decision: ReceiverDecision,
    /// The receipt state after processing.
    pub state: CapsuleReceiptState,
    /// Whether this was a duplicate idempotency key.
    pub duplicate: bool,
}

/// A durable receipt persisted in the local device KV store.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CapsuleReceiptRecord {
    /// The idempotency key.
    idempotency_key: String,
    /// The current receipt state.
    state: CapsuleReceiptState,
    /// The local binding that processed the capsule, if any.
    local_binding_id: Option<String>,
    /// When the record was last updated, milliseconds since the Unix epoch.
    updated_at_ms: i64,
}

/// Evaluate the receiver's decision for a capsule based on machine locality
/// and policy/capability flags.
///
/// Cross-machine (source != local) never allows native resume:
/// `ReuseLocal` and `RestartAndResumeLocal` are either rejected or downgraded
/// to `CreateWithHandoff` (requiring `omission_report.no_native_resume == true`).
///
/// # Errors
///
/// Returns [`CapsuleError::Rejected`] when policy or capability disallows
/// receipt, or when cross-machine native resume is requested without
/// `no_native_resume`.
pub fn evaluate_receiver_decision(
    capsule: &HandoffCapsuleV2,
    local_machine_fp: &str,
    policy_allowed: bool,
    capability_supported: bool,
) -> Result<ReceiverDecision, CapsuleError> {
    if !policy_allowed {
        return Err(CapsuleError::Rejected(
            "policy does not allow capsule receipt".to_owned(),
        ));
    }
    if !capability_supported {
        return Err(CapsuleError::Rejected(
            "capsule capability not supported".to_owned(),
        ));
    }

    let cross_machine = capsule.source_machine_fp != local_machine_fp;

    if cross_machine {
        match capsule.destination_intent {
            DestinationIntent::ReuseLocal | DestinationIntent::RestartAndResumeLocal => {
                if capsule.omission_report.no_native_resume {
                    Ok(ReceiverDecision::CreateWithHandoff)
                } else {
                    Err(CapsuleError::Rejected(
                        "cross-machine native resume not allowed".to_owned(),
                    ))
                }
            }
            DestinationIntent::CreateWithHandoff => {
                if !capsule.omission_report.no_native_resume {
                    Err(CapsuleError::Rejected(
                        "cross-machine CreateWithHandoff requires no_native_resume".to_owned(),
                    ))
                } else {
                    Ok(ReceiverDecision::CreateWithHandoff)
                }
            }
            DestinationIntent::ObserveOnly => Ok(ReceiverDecision::ObserveOnly),
        }
    } else {
        Ok(match capsule.destination_intent {
            DestinationIntent::CreateWithHandoff => ReceiverDecision::CreateWithHandoff,
            DestinationIntent::RestartAndResumeLocal => ReceiverDecision::RestartAndResumeLocal,
            DestinationIntent::ReuseLocal => ReceiverDecision::ReuseLocal,
            DestinationIntent::ObserveOnly => ReceiverDecision::ObserveOnly,
        })
    }
}

/// Receive and verify a handoff capsule, recording an idempotent receipt.
///
/// Verifies the capsule fail-closed, then checks for an existing receipt by
/// idempotency key in the store's `local_device` KV. If a receipt exists,
/// returns a `Duplicate` outcome without re-injecting. Otherwise persists the
/// receipt durably and evaluates the receiver decision.
///
/// # Errors
///
/// Returns [`CapsuleError`] when verification fails or the store is unavailable.
pub async fn receive_handoff_capsule(
    store: &Store,
    sender_pub: &PublicIdentity,
    local_machine_fp: &str,
    capsule: &HandoffCapsuleV2,
    policy_allowed: bool,
    capability_supported: bool,
    now_ms: i64,
) -> Result<ReceiveCapsuleOutcome, CapsuleError> {
    verify_handoff_capsule(sender_pub, capsule, now_ms)?;

    let key = format!("{RECEIPT_KEY_PREFIX}{}", capsule.idempotency_key);

    // Check for existing receipt (idempotency).
    if let Some(existing) = store.get_local(&key).await.map_err(CapsuleError::Store)? {
        let _record: CapsuleReceiptRecord =
            serde_json::from_str(&existing).map_err(CapsuleError::Json)?;
        return Ok(ReceiveCapsuleOutcome {
            decision: ReceiverDecision::Reject {
                reason: "duplicate receipt".to_owned(),
            },
            state: CapsuleReceiptState::Received,
            duplicate: true,
        });
    }

    // Evaluate receiver policy BEFORE persisting receipt so a rejected capsule
    // does not burn its idempotency key (M2 fix).
    let decision = evaluate_receiver_decision(
        capsule,
        local_machine_fp,
        policy_allowed,
        capability_supported,
    )?;

    let state = match decision {
        ReceiverDecision::Reject { .. } => CapsuleReceiptState::Received,
        ReceiverDecision::CreateWithHandoff => CapsuleReceiptState::Accepted,
        ReceiverDecision::RestartAndResumeLocal => CapsuleReceiptState::Accepted,
        ReceiverDecision::ReuseLocal => CapsuleReceiptState::Accepted,
        ReceiverDecision::ObserveOnly => CapsuleReceiptState::Received,
    };

    // Persist receipt durably with evaluated state.
    let record = CapsuleReceiptRecord {
        idempotency_key: capsule.idempotency_key.clone(),
        state,
        local_binding_id: None,
        updated_at_ms: now_ms,
    };
    let json = serde_json::to_string(&record).map_err(CapsuleError::Json)?;
    store
        .set_local(&key, &json)
        .await
        .map_err(CapsuleError::Store)?;

    Ok(ReceiveCapsuleOutcome {
        decision,
        state,
        duplicate: false,
    })
}

/// Advance a capsule receipt through monotonic states:
/// `Received -> Accepted -> Injected -> Settled | OutcomeUnknown`.
///
/// # Errors
///
/// Returns [`CapsuleError`] when the receipt is not found or the transition is
/// not monotonic.
pub async fn advance_capsule_receipt_state(
    store: &Store,
    idempotency_key: &str,
    new_state: CapsuleReceiptState,
    local_binding_id: &str,
    now_ms: i64,
) -> Result<(), CapsuleError> {
    let key = format!("{RECEIPT_KEY_PREFIX}{idempotency_key}");

    let existing: String = store
        .get_local(&key)
        .await
        .map_err(CapsuleError::Store)?
        .ok_or_else(|| CapsuleError::Rejected("receipt not found".to_owned()))?;

    let mut record: CapsuleReceiptRecord =
        serde_json::from_str(&existing).map_err(CapsuleError::Json)?;

    let allowed = matches!(
        (record.state, new_state),
        (CapsuleReceiptState::Received, CapsuleReceiptState::Accepted)
            | (CapsuleReceiptState::Accepted, CapsuleReceiptState::Injected)
            | (CapsuleReceiptState::Injected, CapsuleReceiptState::Settled)
            | (
                CapsuleReceiptState::Injected,
                CapsuleReceiptState::OutcomeUnknown
            )
    );

    if !allowed {
        return Err(CapsuleError::Rejected(format!(
            "non-monotonic receipt transition: {:?} -> {:?}",
            record.state, new_state
        )));
    }

    record.state = new_state;
    record.local_binding_id = Some(local_binding_id.to_owned());
    record.updated_at_ms = now_ms;

    let json = serde_json::to_string(&record).map_err(CapsuleError::Json)?;
    store
        .set_local(&key, &json)
        .await
        .map_err(CapsuleError::Store)?;

    Ok(())
}
