//! Experimental pure cryptographic primitives for Board recipient persistence.
//!
//! Private persistence is exercised by the real inbound handler in tests only;
//! no production capability, wire frame, route, or receipt emission exists.
//! The caller must establish current full V2 pins, authorized role,
//! conversation access, and exact committed pairing transcript independently;
//! the recipient must stage the proof atomically with the Board insertion
//! and must not emit it until both have durably committed. The sender must
//! compare to its previously durable expected scope and commit idempotently. A valid
//! signature proves a recipient attestation, not that storage really committed.
//! No transport ACK is evidence here. The attestation concerns the accepted
//! original typed wire payload and durable Board row, not byte-for-byte equality
//! with locally normalized row fields or availability of referenced attachments.
//! Persist the original exact commitment atomically with the row and proof;
//! never reconstruct it from the normalized row or attest a mismatching duplicate.
//! Receipt metadata and payload digest are private: exchange only between the
//! authorized endpoints over a confidential authenticated channel, not Graph,
//! telemetry, observer broadcasts, or logs.

use crate::peer::frame::PeerFrame;
use ed25519_dalek::{Signature, VerifyingKey};
use peerpact_crypto::{fingerprint_of, Fingerprint, Identity, PublicIdentity};
use serde::{Deserialize, Serialize};

const RECEIPT_DOMAIN: &[u8] = b"peerpact-board-persisted-v1";
const BOARD_DOMAIN: &[u8] = b"peerpact-board-wire-commitment-v1";
const MAX_FIELD: usize = 65_536;
const MAX_ID: usize = 512;
const MAX_ITEMS: usize = 256;
const MAX_RECEIPT_BYTES: usize = 16_384;
pub(crate) mod persistence;

/// Sanitized cryptographic/encoding refusal; never includes private fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Board persistence evidence rejected")]
pub struct ReceiptRejected;

type Result<T> = std::result::Result<T, ReceiptRejected>;

fn append(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    if value.len() > peerpact_proto::MAX_CONTROL_FRAME_BYTES.saturating_sub(out.len()) {
        return Err(ReceiptRejected);
    }
    out.extend_from_slice(value);
    Ok(())
}

fn field(out: &mut Vec<u8>, text: &str, max: usize) -> Result<()> {
    if text.len() > max {
        return Err(ReceiptRejected);
    }
    let len = u32::try_from(text.len()).map_err(|_| ReceiptRejected)?;
    append(out, &len.to_be_bytes())?;
    append(out, text.as_bytes())
}

fn optional_field(out: &mut Vec<u8>, value: Option<&str>, max: usize) -> Result<()> {
    match value {
        Some(v) => {
            append(out, &[1])?;
            field(out, v, max)
        }
        None => append(out, &[0]),
    }
}

fn optional_i64(out: &mut Vec<u8>, value: Option<i64>) -> Result<()> {
    match value {
        Some(v) => {
            append(out, &[1])?;
            append(out, &v.to_be_bytes())
        }
        None => append(out, &[0]),
    }
}

fn count(out: &mut Vec<u8>, n: usize, limit: usize) -> Result<()> {
    if n > limit {
        return Err(ReceiptRejected);
    }
    append(
        out,
        &u32::try_from(n).map_err(|_| ReceiptRejected)?.to_be_bytes(),
    )
}

fn valid_id(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn allowed_role(role: &str) -> bool {
    matches!(role, "owner" | "collaborator")
}

fn canonical_key(raw: &str) -> Result<[u8; 32]> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ReceiptRejected);
    }
    let mut out = [0; 32];
    hex::decode_to_slice(raw, &mut out).map_err(|_| ReceiptRejected)?;
    if out == [0; 32] {
        return Err(ReceiptRejected);
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FullPin {
    signing_key: [u8; 32],
    static_key: [u8; 32],
    fingerprint: [u8; 4],
}

impl FullPin {
    fn from_public(value: &PublicIdentity) -> Result<Self> {
        let pin = Self {
            signing_key: canonical_key(&value.signing_key)?,
            static_key: canonical_key(&value.static_key)?,
            fingerprint: *value.fingerprint.as_bytes(),
        };
        pin.validate()?;
        Ok(pin)
    }

    fn validate(&self) -> Result<()> {
        if self.signing_key == [0; 32]
            || self.static_key == [0; 32]
            || fingerprint_of(&self.signing_key).as_bytes() != &self.fingerprint
        {
            return Err(ReceiptRejected);
        }
        let _ = self.verifying_key()?;
        Ok(())
    }

    fn verifying_key(&self) -> Result<VerifyingKey> {
        let key = VerifyingKey::from_bytes(&self.signing_key).map_err(|_| ReceiptRejected)?;
        if key.is_weak() {
            return Err(ReceiptRejected);
        }
        Ok(key)
    }

    fn public(&self) -> PublicIdentity {
        PublicIdentity {
            signing_key: hex::encode(self.signing_key),
            static_key: hex::encode(self.static_key),
            fingerprint: Fingerprint::from_bytes(self.fingerprint),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        append(out, &self.signing_key)?;
        append(out, &self.static_key)?;
        append(out, &self.fingerprint)
    }
}

/// Stable commitment over the exact typed Board payload, independent of
/// envelope signature, sequence/counter, local insert sequence and route.
/// Includes all original wire fields, with explicit option tags and bounded
/// lengths. Only the digest escapes; no content is returned or logged.
/// A typed value supplied here must already have passed existing Board
/// application validation; this is not a substitute for that validation.
///
/// # Errors
/// Rejects non-Board input, malformed identifiers or oversize fields.
pub fn board_payload_commitment(frame: &PeerFrame) -> Result<[u8; 32]> {
    // Exhaustive field list: adding any Board field requires an explicit
    // protocol review of its commitment semantics, not silently ignoring it.
    let PeerFrame::Board {
        project_id,
        channel,
        msg_id,
        text,
        seq,
        mentions,
        tags,
        markers,
        ref_seq,
        ref_msg_id,
        thread_id,
        wake_target,
        attachments,
    } = frame
    else {
        return Err(ReceiptRejected);
    };
    if !valid_id(project_id, 512)
        || !valid_id(channel, MAX_ID)
        || !valid_id(msg_id, MAX_ID)
        || text.is_empty()
        || ref_msg_id.as_ref().is_some_and(|v| !valid_id(v, MAX_ID))
        || thread_id.as_ref().is_some_and(|v| !valid_id(v, MAX_ID))
    {
        return Err(ReceiptRejected);
    }
    let mut out = BOARD_DOMAIN.to_vec();
    field(&mut out, project_id, 512)?;
    field(&mut out, channel, MAX_ID)?;
    field(&mut out, msg_id, MAX_ID)?;
    field(&mut out, text, MAX_FIELD)?;
    optional_i64(&mut out, *seq)?;
    for list in [mentions, tags] {
        count(&mut out, list.len(), MAX_ITEMS)?;
        for value in list {
            field(&mut out, value, MAX_ID)?;
        }
    }
    count(&mut out, markers.len(), MAX_ITEMS)?;
    for marker in markers {
        field(&mut out, &marker.kind, MAX_ID)?;
        optional_field(&mut out, marker.goal_id.as_deref(), MAX_ID)?;
        optional_field(&mut out, marker.task_id.as_deref(), MAX_ID)?;
    }
    optional_i64(&mut out, *ref_seq)?;
    optional_field(&mut out, ref_msg_id.as_deref(), MAX_ID)?;
    optional_field(&mut out, thread_id.as_deref(), MAX_ID)?;
    match wake_target {
        None => append(&mut out, &[0])?,
        Some(target) => {
            append(&mut out, &[1])?;
            append(&mut out, &canonical_key(&target.signing_key)?)?;
            append(&mut out, &canonical_key(&target.static_key)?)?;
            field(&mut out, &target.nonce, 32)?;
        }
    }
    count(
        &mut out,
        attachments.len(),
        crate::tools::MAX_BOARD_ATTACHMENTS,
    )?;
    let mut total_size = 0u64;
    for att in attachments {
        total_size = total_size
            .checked_add(att.size_bytes)
            .ok_or(ReceiptRejected)?;
        if total_size > crate::tools::INLINE_BLOB_LIMIT as u64 {
            return Err(ReceiptRejected);
        }
        // Preserve exact wire spelling, including inline-vs-reference mode,
        // while digesting reference/attachment bytes rather than exposing them.
        field(&mut out, &att.hash, 64)?;
        append(&mut out, &att.size_bytes.to_be_bytes())?;
        optional_field(&mut out, att.mime.as_deref(), MAX_ID)?;
        optional_field(&mut out, att.rel_path.as_deref(), MAX_ID)?;
        optional_field(
            &mut out,
            att.bytes_hex.as_deref(),
            crate::tools::INLINE_BLOB_LIMIT * 2,
        )?;
    }
    Ok(*blake3::hash(&out).as_bytes())
}

/// Expected exact scope from a locally verified existing V2 pair and original
/// typed Board payload. This contains only metadata and a payload digest.
/// Debug output is entirely redacted: scope may be private conversation metadata.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardReceiptScope {
    project_id: String,
    channel: String,
    thread_id: Option<String>,
    msg_id: String,
    edge_id: String,
    author: FullPin,
    recipient: FullPin,
    bound_pair_digest: [u8; 32],
    payload_commitment: [u8; 32],
}

impl std::fmt::Debug for BoardReceiptScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoardReceiptScope(<redacted>)")
    }
}

impl BoardReceiptScope {
    /// Construct from original typed Board and independently verified full
    /// identities and committed pairing digest. Never construct expected
    /// scope with keys, project, thread, or digest obtained from an incoming
    /// receipt. The caller must establish authorization for the exact Board
    /// conversation before creating this scope, and persist it on sender
    /// before sending. The pair digest is obtained from the exact verified
    /// local committed bound transcript (BoundReply::session_salt domain).
    ///
    /// # Errors
    /// Rejects invalid typed Board, pins, pair digest or scope.
    fn from_validated_board(
        frame: &PeerFrame,
        author: &PublicIdentity,
        recipient: &PublicIdentity,
        bound_pair_digest: [u8; 32],
    ) -> Result<Self> {
        let PeerFrame::Board {
            project_id,
            channel,
            thread_id,
            msg_id,
            ..
        } = frame
        else {
            return Err(ReceiptRejected);
        };
        let payload_commitment = board_payload_commitment(frame)?;
        let author_pin = FullPin::from_public(author)?;
        let recipient_pin = FullPin::from_public(recipient)?;
        let value = Self {
            project_id: project_id.clone(),
            channel: channel.clone(),
            thread_id: thread_id.clone(),
            msg_id: msg_id.clone(),
            edge_id: crate::graph_observation::edge_id(project_id, msg_id, author, recipient),
            author: author_pin,
            recipient: recipient_pin,
            bound_pair_digest,
            payload_commitment,
        };
        value.validate()?;
        Ok(value)
    }

    /// Construct from the exact committed local V2 pairing record, verifying
    /// its original signatures and both full identities/project. The caller
    /// must load this record from authoritative local storage, not from an
    /// incoming invitation or receipt. Historical verification deliberately
    /// does not renew a card or authorize a revoked/changed membership.
    ///
    /// # Errors
    /// Rejects wrong scope/transcript, invalid signatures, malformed Board
    /// identifiers or typed payload bounds.
    pub fn from_committed_bound(
        frame: &PeerFrame,
        author: &PublicIdentity,
        recipient: &PublicIdentity,
        committed: &crate::bound_auth::BoundReply,
    ) -> Result<Self> {
        let PeerFrame::Board { project_id, .. } = frame else {
            return Err(ReceiptRejected);
        };
        let original_valid_time = committed
            .responder()
            .expires_at_ms
            .and_then(|t| t.checked_sub(1))
            .ok_or(ReceiptRejected)?;
        let (opener, responder) = committed
            .verify(original_valid_time)
            .map_err(|_| ReceiptRejected)?;
        if committed.opening().issuer().project_id != *project_id
            || !((&opener == author && &responder == recipient)
                || (&responder == author && &opener == recipient))
        {
            return Err(ReceiptRejected);
        }
        let digest: [u8; 32] = committed
            .session_salt()
            .map_err(|_| ReceiptRejected)?
            .try_into()
            .map_err(|_| ReceiptRejected)?;
        Self::from_validated_board(frame, author, recipient, digest)
    }

    /// Stable existing Board message identifier, not the transport outbox ID.
    #[must_use]
    pub fn msg_id(&self) -> &str {
        &self.msg_id
    }

    /// Existing Graph edge identifier derived from project, Board ID and full pins.
    #[must_use]
    pub fn edge_id(&self) -> &str {
        &self.edge_id
    }

    fn validate(&self) -> Result<()> {
        self.author.validate()?;
        self.recipient.validate()?;
        if !valid_id(&self.project_id, 512)
            || !valid_id(&self.channel, MAX_ID)
            || !valid_id(&self.msg_id, MAX_ID)
            || self
                .thread_id
                .as_ref()
                .is_some_and(|v| !valid_id(v, MAX_ID))
            || self.author.fingerprint == self.recipient.fingerprint
            || self.bound_pair_digest == [0; 32]
            || self.payload_commitment == [0; 32]
            || self.edge_id
                != crate::graph_observation::edge_id(
                    &self.project_id,
                    &self.msg_id,
                    &self.author.public(),
                    &self.recipient.public(),
                )
        {
            return Err(ReceiptRejected);
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        field(out, &self.project_id, 512)?;
        field(out, &self.channel, MAX_ID)?;
        optional_field(out, self.thread_id.as_deref(), MAX_ID)?;
        field(out, &self.msg_id, MAX_ID)?;
        field(out, &self.edge_id, 64)?;
        self.author.encode(out)?;
        self.recipient.encode(out)?;
        append(out, &self.bound_pair_digest)?;
        append(out, &self.payload_commitment)
    }
}

/// Recipient-signed attestation. Not integrated into PeerFrame, Board, Graph,
/// or transport. Debug output is entirely redacted to protect private metadata.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBoardReceipt {
    version: u8,
    scope: BoardReceiptScope,
    persisted_at_ms: i64,
    signature: String,
}

impl std::fmt::Debug for SignedBoardReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedBoardReceipt(<redacted>)")
    }
}

impl SignedBoardReceipt {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        if self.version != 1 || self.persisted_at_ms <= 0 {
            return Err(ReceiptRejected);
        }
        let mut out = RECEIPT_DOMAIN.to_vec();
        append(&mut out, &[self.version])?;
        self.scope.encode(&mut out)?;
        append(&mut out, &self.persisted_at_ms.to_be_bytes())?;
        Ok(out)
    }

    /// Create an attestation to stage atomically with actual Board persistence.
    /// Caller must verify current authorization and stage signed proof in the
    /// same transaction as the exact Board insert, never transmit before
    /// commit, never sign for a duplicate mismatching stored scope. The role
    /// argument is the recipient's independently verified current author role,
    /// not a role from the peer frame.
    ///
    /// # Errors
    /// Rejects wrong recipient, wrong author role, invalid scope/time.
    pub fn stage_attestation(
        recipient: &Identity,
        scope: &BoardReceiptScope,
        authorized_author_role: &str,
        persisted_at_ms: i64,
    ) -> Result<Self> {
        if !allowed_role(authorized_author_role)
            || FullPin::from_public(&recipient.public())? != scope.recipient
        {
            return Err(ReceiptRejected);
        }
        let mut receipt = Self {
            version: 1,
            scope: scope.clone(),
            persisted_at_ms,
            signature: String::new(),
        };
        receipt.signature = hex::encode(recipient.sign(&receipt.signing_bytes()?));
        Ok(receipt)
    }

    /// Parse bounded strict metadata. Parsing is NOT verification.
    ///
    /// # Errors
    /// Rejects oversized, malformed or unknown-field encodings.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() > MAX_RECEIPT_BYTES {
            return Err(ReceiptRejected);
        }
        serde_json::from_str(raw).map_err(|_| ReceiptRejected)
    }

    /// Verify against independent durable expected scope and current local
    /// author identity. Recipient role must come from current local pin
    /// authorization, not the receipt. The caller still must enforce kill,
    /// revocation, capability, conversation access and durable CAS. A replayed
    /// identical receipt verifies cryptographically; only durable storage can
    /// prevent repeated side effects. Timestamp is signed metadata, not an
    /// authorization window or a freshness proof.
    ///
    /// # Errors
    /// Rejects wrong scope, role, local author, signature or encoding.
    pub fn verify(
        &self,
        expected: &BoardReceiptScope,
        local_author: &PublicIdentity,
        authorized_recipient_role: &str,
    ) -> Result<()> {
        if !allowed_role(authorized_recipient_role) {
            return Err(ReceiptRejected);
        }
        self.verify_exact_scope_signature(expected, local_author)
    }

    fn verify_exact_scope_signature(
        &self,
        expected: &BoardReceiptScope,
        local_author: &PublicIdentity,
    ) -> Result<()> {
        if FullPin::from_public(local_author)? != expected.author
            || &self.scope != expected
            || self.signature.len() != 128
            || !self
                .signature
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ReceiptRejected);
        }
        let mut bytes = [0u8; 64];
        hex::decode_to_slice(&self.signature, &mut bytes).map_err(|_| ReceiptRejected)?;
        expected
            .recipient
            .verifying_key()?
            .verify_strict(&self.signing_bytes()?, &Signature::from_bytes(&bytes))
            .map_err(|_| ReceiptRejected)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::peer::frame::{BoardAttachment, BoardMarker, DirectWakeTarget};

    pub(super) fn frame(recipient: &PublicIdentity) -> PeerFrame {
        let bytes = b"synthetic attachment";
        PeerFrame::Board {
            project_id: "receipt-lab".into(),
            channel: "general".into(),
            msg_id: "stable-board-id".into(),
            text: "SYNTHETIC_PRIVATE_BOARD_TEXT".into(),
            seq: Some(42),
            mentions: vec!["@synthetic".into()],
            tags: vec!["test".into()],
            markers: vec![BoardMarker {
                kind: "test".into(),
                goal_id: Some("goal".into()),
                task_id: None,
            }],
            ref_seq: Some(41),
            ref_msg_id: Some("stable-parent".into()),
            thread_id: Some("shared-thread".into()),
            wake_target: Some(DirectWakeTarget {
                signing_key: recipient.signing_key.clone(),
                static_key: recipient.static_key.clone(),
                nonce: "01".repeat(16),
            }),
            attachments: vec![BoardAttachment {
                hash: blake3::hash(bytes).to_hex().to_string(),
                size_bytes: bytes.len() as u64,
                mime: Some("text/plain".into()),
                rel_path: Some("synthetic/path".into()),
                bytes_hex: Some(hex::encode(bytes)),
            }],
        }
    }

    #[test]
    fn signed_receipt_matches_only_exact_typed_stable_scope_and_leaks_no_content() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let other = Identity::generate();
        let board = frame(&recipient.public());
        let scope = BoardReceiptScope::from_validated_board(
            &board,
            &author.public(),
            &recipient.public(),
            [7; 32],
        )
        .unwrap();
        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "collaborator", 1234)
                .unwrap();
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert!(!encoded.contains("SYNTHETIC_PRIVATE_BOARD_TEXT"));
        assert!(!encoded.contains("synthetic/path"));
        assert!(!encoded.contains(&hex::encode(b"synthetic attachment")));
        let parsed = SignedBoardReceipt::parse(&encoded).unwrap();
        assert!(parsed.verify(&scope, &author.public(), "owner").is_ok());
        assert!(parsed
            .verify(&scope, &author.public(), "collaborator")
            .is_ok()); // pure duplicate
        assert!(parsed.verify(&scope, &other.public(), "owner").is_err());
        assert!(parsed.verify(&scope, &author.public(), "observer").is_err());
        assert!(
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "observer", 1234).is_err()
        );
        assert!(SignedBoardReceipt::stage_attestation(&other, &scope, "owner", 1234).is_err());
        for alternative in [
            BoardReceiptScope::from_validated_board(
                &board,
                &author.public(),
                &recipient.public(),
                [8; 32],
            )
            .unwrap(),
            BoardReceiptScope::from_validated_board(
                &board,
                &author.public(),
                &other.public(),
                [7; 32],
            )
            .unwrap(),
            BoardReceiptScope::from_validated_board(
                &board,
                &other.public(),
                &recipient.public(),
                [7; 32],
            )
            .unwrap(),
        ] {
            assert!(parsed
                .verify(&alternative, &author.public(), "owner")
                .is_err());
        }
        let mut different_static = recipient.public();
        different_static.static_key = other.public().static_key;
        let same_fp_different_full_pin = BoardReceiptScope::from_validated_board(
            &board,
            &author.public(),
            &different_static,
            [7; 32],
        )
        .unwrap();
        assert!(parsed
            .verify(&same_fp_different_full_pin, &author.public(), "owner")
            .is_err());
        assert!(BoardReceiptScope::from_validated_board(
            &board,
            &author.public(),
            &recipient.public(),
            [0; 32]
        )
        .is_err());
    }

    #[test]
    fn commitment_has_explicit_private_wire_fields_and_replay_stable_identity() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let board = frame(&recipient.public());
        let original = board_payload_commitment(&board).unwrap();
        // Typed roundtrip/re-sealing carries the same logical body.
        let roundtrip: PeerFrame =
            serde_json::from_str(&serde_json::to_string(&board).unwrap()).unwrap();
        assert_eq!(board_payload_commitment(&roundtrip).unwrap(), original);
        let scope = BoardReceiptScope::from_validated_board(
            &board,
            &author.public(),
            &recipient.public(),
            [7; 32],
        )
        .unwrap();
        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 1).unwrap();
        // Changing any of the original wire fields cannot retain the commitment.
        for (key, value) in [
            ("project_id", serde_json::json!("other-project")),
            ("channel", serde_json::json!("other-channel")),
            ("msg_id", serde_json::json!("other-board")),
            ("text", serde_json::json!("other-text")),
            ("seq", serde_json::json!(43)),
            ("mentions", serde_json::json!([])),
            ("tags", serde_json::json!([])),
            ("markers", serde_json::json!([])),
            ("ref_seq", serde_json::json!(40)),
            ("ref_msg_id", serde_json::json!("other-parent")),
            ("thread_id", serde_json::json!("other-conversation")),
            ("wake_target", serde_json::Value::Null),
            ("attachments", serde_json::json!([])),
        ] {
            let mut raw = serde_json::to_value(&board).unwrap();
            raw[key] = value;
            let different: PeerFrame = serde_json::from_value(raw).unwrap();
            let changed = BoardReceiptScope::from_validated_board(
                &different,
                &author.public(),
                &recipient.public(),
                [7; 32],
            )
            .unwrap();
            assert_ne!(board_payload_commitment(&different).unwrap(), original);
            assert!(receipt.verify(&changed, &author.public(), "owner").is_err());
        }
    }

    #[test]
    fn signature_scope_time_version_and_parse_are_fail_closed() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let scope = BoardReceiptScope::from_validated_board(
            &frame(&recipient.public()),
            &author.public(),
            &recipient.public(),
            [7; 32],
        )
        .unwrap();
        assert!(SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 0).is_err());
        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 1).unwrap();
        let mut tampered = receipt.clone();
        tampered.persisted_at_ms = 2;
        assert!(tampered.verify(&scope, &author.public(), "owner").is_err());
        tampered = receipt.clone();
        tampered.version = 2;
        assert!(tampered.verify(&scope, &author.public(), "owner").is_err());
        tampered = receipt.clone();
        tampered.signature = "00".repeat(64);
        assert!(tampered.verify(&scope, &author.public(), "owner").is_err());
        // Attacker changing expected edge/metadata alone cannot pass verification.
        tampered = receipt.clone();
        tampered.scope.edge_id = "00".repeat(32);
        assert!(tampered.verify(&scope, &author.public(), "owner").is_err());
        let mut encoded = serde_json::to_value(receipt).unwrap();
        encoded["scope"]["author"]["unexpected"] = serde_json::json!(true);
        assert!(SignedBoardReceipt::parse(&encoded.to_string()).is_err());
        assert!(SignedBoardReceipt::parse(&" ".repeat(MAX_RECEIPT_BYTES + 1)).is_err());
        let mut malformed = author.public();
        malformed.fingerprint = recipient.public().fingerprint;
        assert!(BoardReceiptScope::from_validated_board(
            &frame(&recipient.public()),
            &malformed,
            &recipient.public(),
            [7; 32]
        )
        .is_err());
    }
    pub(super) fn fixture_bound_pair(
        author: &Identity,
        recipient: &Identity,
    ) -> crate::bound_auth::BoundReply {
        use crate::bound_auth::{BoundOpening, BoundReply};
        use crate::manual_auth::ManualPeerAuthCard;
        let card = |id: &Identity, label: &str, salt: &str| {
            ManualPeerAuthCard::create_signed(
                id,
                "receipt-lab",
                label,
                None,
                "linux-x86_64",
                None,
                None,
                salt.repeat(16),
                None,
                Some(10_000),
            )
            .unwrap()
        };
        let opener_card = card(author, "synthetic-author", "01");
        let responder_card = card(recipient, "synthetic-recipient", "02");
        let mut signed = b"peerpact-bound-opening-v2:".to_vec();
        signed.extend(serde_json::to_vec(&opener_card).unwrap());
        let opening: BoundOpening = serde_json::from_value(serde_json::json!({
            "format": "peerpact-bound-opening-v2",
            "card": opener_card,
            "signature": hex::encode(author.sign(&signed)),
        }))
        .unwrap();
        let mut signed = b"peerpact-bound-reply-v2:".to_vec();
        signed.extend(serde_json::to_vec(&(&opening, &responder_card)).unwrap());
        serde_json::from_value::<BoundReply>(serde_json::json!({
            "format": "peerpact-bound-reply-v2",
            "opening": opening,
            "responder": responder_card,
            "signature": hex::encode(recipient.sign(&signed)),
        }))
        .unwrap()
    }

    #[test]
    fn committed_pair_is_cryptographically_verified_not_a_claimed_digest() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let other = Identity::generate();
        let committed = fixture_bound_pair(&author, &recipient);
        let board = frame(&recipient.public());
        let scope = BoardReceiptScope::from_committed_bound(
            &board,
            &author.public(),
            &recipient.public(),
            &committed,
        )
        .unwrap();
        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 11_000).unwrap();
        assert!(receipt.verify(&scope, &author.public(), "owner").is_ok());
        // Existing committed pairing invitation may be expired; no reimport.
        assert!(committed.verify(11_000).is_err());
        assert!(BoardReceiptScope::from_committed_bound(
            &board,
            &author.public(),
            &other.public(),
            &committed
        )
        .is_err());
        let mut raw = serde_json::to_value(&committed).unwrap();
        raw["signature"] = serde_json::json!("00".repeat(64));
        let tampered = serde_json::from_value(raw).unwrap();
        assert!(BoardReceiptScope::from_committed_bound(
            &board,
            &author.public(),
            &recipient.public(),
            &tampered
        )
        .is_err());
        let mut wrong = serde_json::to_value(&board).unwrap();
        wrong["project_id"] = serde_json::json!("wrong-project");
        let wrong_board = serde_json::from_value(wrong).unwrap();
        assert!(BoardReceiptScope::from_committed_bound(
            &wrong_board,
            &author.public(),
            &recipient.public(),
            &committed
        )
        .is_err());
        let other_pair = fixture_bound_pair(&recipient, &author);
        let opposite_pair = BoardReceiptScope::from_committed_bound(
            &board,
            &author.public(),
            &recipient.public(),
            &other_pair,
        )
        .unwrap();
        assert!(receipt
            .verify(&opposite_pair, &author.public(), "owner")
            .is_err());
    }

    #[test]
    fn weak_pin_and_noncanonical_signatures_are_rejected() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let board = frame(&recipient.public());
        // Edwards identity, a well-formed compressed point of small order.
        let mut weak_key = [0; 32];
        weak_key[0] = 1;
        let mut weak = author.public();
        weak.signing_key = hex::encode(weak_key);
        weak.fingerprint = fingerprint_of(&weak_key);
        assert!(FullPin::from_public(&weak).is_err());
        assert!(BoardReceiptScope::from_validated_board(
            &board,
            &weak,
            &recipient.public(),
            [7; 32],
        )
        .is_err());
        assert!(
            BoardReceiptScope::from_validated_board(&board, &author.public(), &weak, [7; 32],)
                .is_err()
        );
        let scope = BoardReceiptScope::from_validated_board(
            &board,
            &author.public(),
            &recipient.public(),
            [7; 32],
        )
        .unwrap();
        // Validation also runs on a scope deserialized from private storage.
        let mut weak_scope = scope.clone();
        weak_scope.recipient.signing_key = weak_key;
        weak_scope.recipient.fingerprint = *fingerprint_of(&weak_key).as_bytes();
        assert!(weak_scope.validate().is_err());

        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 1234).unwrap();
        let mut malformed = receipt.clone();
        malformed.signature = "AA".repeat(64);
        assert!(malformed.verify(&scope, &author.public(), "owner").is_err());
        malformed.signature = "00".repeat(63);
        assert!(malformed.verify(&scope, &author.public(), "owner").is_err());
        // Keep the authentic R but replace S with a noncanonical scalar.
        malformed.signature = format!("{}{}", &receipt.signature[..64], "ff".repeat(32));
        assert!(malformed.verify(&scope, &author.public(), "owner").is_err());
    }

    #[test]
    fn commitment_binds_nested_values_and_option_discriminants() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let board = frame(&recipient.public());
        let scope = BoardReceiptScope::from_validated_board(
            &board,
            &author.public(),
            &recipient.public(),
            [7; 32],
        )
        .unwrap();
        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 1234).unwrap();
        let raw = serde_json::to_value(&board).unwrap();
        let mut digest_set = std::collections::HashSet::new();
        digest_set.insert(board_payload_commitment(&board).unwrap());

        // Each mutation changes one typed field, including None versus Some,
        // not merely the list's length. These are commitment-only cases,
        // not assertions that malformed attachments pass Board validation.
        for (pointer, replacement) in [
            ("/markers/0/kind", serde_json::json!("different-kind")),
            ("/markers/0/goal_id", serde_json::Value::Null),
            (
                "/markers/0",
                serde_json::json!({"kind":"test","goal_id":"goal","task_id":""}),
            ),
            ("/mentions/0", serde_json::json!("@different")),
            ("/tags/0", serde_json::json!("different")),
            ("/seq", serde_json::Value::Null),
            ("/ref_seq", serde_json::Value::Null),
            ("/ref_msg_id", serde_json::Value::Null),
            ("/thread_id", serde_json::Value::Null),
            ("/wake_target/nonce", serde_json::json!("02".repeat(16))),
            (
                "/wake_target/signing_key",
                serde_json::json!(author.public().signing_key),
            ),
            (
                "/wake_target/static_key",
                serde_json::json!(author.public().static_key),
            ),
            ("/attachments/0/hash", serde_json::json!("12".repeat(32))),
            ("/attachments/0/size_bytes", serde_json::json!(1)),
            ("/attachments/0/mime", serde_json::Value::Null),
            ("/attachments/0/mime", serde_json::json!("")),
            ("/attachments/0/rel_path", serde_json::Value::Null),
            ("/attachments/0/bytes_hex", serde_json::Value::Null),
        ] {
            let mut changed = raw.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let typed: PeerFrame = serde_json::from_value(changed).unwrap();
            let changed_scope = BoardReceiptScope::from_validated_board(
                &typed,
                &author.public(),
                &recipient.public(),
                [7; 32],
            )
            .unwrap();
            assert!(digest_set.insert(board_payload_commitment(&typed).unwrap()));
            assert!(receipt
                .verify(&changed_scope, &author.public(), "owner")
                .is_err());
        }
    }

    #[test]
    fn original_pair_supports_true_reply_in_reverse_direction() {
        let a = Identity::generate();
        let b = Identity::generate();
        let committed = fixture_bound_pair(&a, &b);
        let initial = BoardReceiptScope::from_committed_bound(
            &frame(&b.public()),
            &a.public(),
            &b.public(),
            &committed,
        )
        .unwrap();
        let first_receipt =
            SignedBoardReceipt::stage_attestation(&b, &initial, "owner", 11_000).unwrap();

        let mut reply = serde_json::to_value(frame(&a.public())).unwrap();
        reply["msg_id"] = serde_json::json!("stable-reply-id");
        reply["ref_msg_id"] = serde_json::json!("stable-board-id");
        reply["ref_seq"] = serde_json::json!(42);
        let reply: PeerFrame = serde_json::from_value(reply).unwrap();
        let reverse =
            BoardReceiptScope::from_committed_bound(&reply, &b.public(), &a.public(), &committed)
                .unwrap();
        assert!(initial.bound_pair_digest == reverse.bound_pair_digest);
        assert!(initial.edge_id() != reverse.edge_id());
        let reverse_receipt =
            SignedBoardReceipt::stage_attestation(&a, &reverse, "collaborator", 11_001).unwrap();
        assert!(reverse_receipt
            .verify(&reverse, &b.public(), "owner")
            .is_ok());
        assert!(first_receipt
            .verify(&reverse, &b.public(), "owner")
            .is_err());
        assert!(reverse_receipt
            .verify(&initial, &a.public(), "owner")
            .is_err());
        assert!(SignedBoardReceipt::stage_attestation(&b, &reverse, "owner", 11_001).is_err());
    }

    #[test]
    fn debug_output_redacts_all_scope_and_receipt_details() {
        let author = Identity::generate();
        let recipient = Identity::generate();
        let scope = BoardReceiptScope::from_validated_board(
            &frame(&recipient.public()),
            &author.public(),
            &recipient.public(),
            [7; 32],
        )
        .unwrap();
        let receipt =
            SignedBoardReceipt::stage_attestation(&recipient, &scope, "owner", 1234).unwrap();
        // Exact constant output leaves no room for identities, scope fields,
        // commitment, signature, timestamp, or original payload information.
        assert_eq!(format!("{scope:?}"), "BoardReceiptScope(<redacted>)");
        assert_eq!(format!("{scope:#?}"), "BoardReceiptScope(<redacted>)");
        assert_eq!(format!("{receipt:?}"), "SignedBoardReceipt(<redacted>)");
        assert_eq!(format!("{receipt:#?}"), "SignedBoardReceipt(<redacted>)");
    }
}
