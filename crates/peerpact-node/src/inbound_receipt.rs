//! Durable, bounded receipt store for idempotent acknowledgment of already-committed
//! inbound peer frames.
//!
//! When a direct TCP peer ACK is dropped after the receiver has opened a frame
//! (advancing `recv_counter` from `C` to `C + 1`), committed its row in SQLite,
//! and persisted `recv_counter = C + 1`, a retry of the exact same sealed frame
//! fails `open_frame` with [`ErrorCode::HashMismatch`].
//!
//! This module does **not** weaken anti-replay or modify `open_frame`. Instead,
//! it stores a one-way cryptographic receipt keyed by canonical frame digest and
//! directional receive-key commitment inside `local_device` (zero schema migration),
//! and allows a retransmission to return an idempotent zero-write acknowledgment
//! only after every binding, current pin, role, durable storage proof, and rate
//! limit check succeeds.

use peerpact_crypto::session::{Direction, Session};
use peerpact_crypto::{Fingerprint, PublicIdentity};
use peerpact_proto::{ErrorCode, FrameKind, PROTOCOL_VERSION};
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::peer::frame::{PeerFrame, SealedFrame};
use crate::rate_limit::RateLimiter;
use crate::tools::PeerRole;

/// Maximum number of committed frame receipts retained per peer in `local_device`.
pub const MAX_COMMITTED_RECEIPTS_PER_PEER: usize = 256;

const FRAME_DIGEST_DOMAIN: &[u8] = b"peerpact-inbound-commit-v1:";
const KEY_COMMITMENT_DOMAIN: &[u8] = b"peerpact-inbound-commit-key-v1:";
const LOCAL_KEY_PREFIX: &str = "inbound_commit.v1.";

/// Durable metadata committing to one successfully applied non-`Hello` inbound frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedFrameReceipt {
    /// Domain-separated canonical BLAKE3 digest of the sealed frame (64 lowercase hex chars).
    pub frame_digest: String,
    /// Lowercase sender fingerprint.
    pub sender_fp: String,
    /// Lowercase recipient fingerprint (the receiving node).
    pub recipient_fp: String,
    /// Project scope authenticated by both frame header and session.
    pub project_id: String,
    /// Lowercase hex of the pinned Ed25519 verifying key at commit time.
    pub peer_signing_key: String,
    /// One-way BLAKE3 commitment to the matched directional receive session key.
    pub session_key_digest: String,
    /// Wire nonce counter of the committed frame.
    pub counter: u64,
    /// Wire frame kind.
    pub kind: FrameKind,
    /// Set for `PeerFrame::Board` when non-empty text was persisted in `messages`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_board_msg_id: Option<String>,
    /// Set for `PeerFrame::Task` persisted in `tasks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_task_id: Option<String>,
    /// Local commit time in milliseconds since the Unix epoch.
    pub committed_at_ms: i64,
}

/// Build the `local_device` key holding a peer's bounded receipt array.
#[must_use]
pub fn receipt_storage_key(sender_fp: &str) -> String {
    format!(
        "{LOCAL_KEY_PREFIX}{}",
        sender_fp.trim().to_ascii_lowercase()
    )
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) -> Result<(), ErrorCode> {
    let len = u64::try_from(bytes.len()).map_err(|_| ErrorCode::HashMismatch)?;
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Compute the domain-separated, length-prefixed canonical BLAKE3 digest of a wire frame.
///
/// Covers every bit of `frame.header.aad()?`, `frame.direction_tag`, `frame.counter`,
/// lowercased `frame.signature`, and `frame.ciphertext`.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] when header AAD encoding fails or a field
/// length cannot be represented as `u64`.
pub fn committed_frame_digest(frame: &SealedFrame) -> Result<String, ErrorCode> {
    let aad = frame.header.aad()?;
    let sig_lower = frame.signature.to_ascii_lowercase();
    let mut hasher = blake3::Hasher::new();
    hasher.update(FRAME_DIGEST_DOMAIN);
    hash_len_prefixed(&mut hasher, &aad)?;
    hash_len_prefixed(&mut hasher, &[frame.direction_tag])?;
    hash_len_prefixed(&mut hasher, &frame.counter.to_be_bytes())?;
    hash_len_prefixed(&mut hasher, sig_lower.as_bytes())?;
    hash_len_prefixed(&mut hasher, &frame.ciphertext)?;
    Ok(hasher.finalize().to_hex().to_string())
}

/// Compute a one-way BLAKE3 commitment to `session`'s directional receive key.
///
/// Takes a [`peerpact_crypto::session::SessionSnapshot`] (auto-zeroized on drop via
/// `ZeroizeOnDrop`) and never returns or stores raw key bytes.
#[must_use]
pub fn session_recv_key_commitment(session: &Session) -> String {
    let snap = session.snapshot();
    let recv_key = match snap.send {
        Direction::InitiatorToResponder => &snap.responder_to_initiator,
        Direction::ResponderToInitiator => &snap.initiator_to_responder,
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_COMMITMENT_DOMAIN);
    hasher.update(&[session.recv_direction().tag()]);
    hasher.update(recv_key);
    hasher.finalize().to_hex().to_string()
}

/// Extract the durable SQLite row identifiers associated with an applied frame body.
#[must_use]
pub fn durable_ids_for_frame(body: &PeerFrame) -> (Option<String>, Option<String>) {
    match body {
        PeerFrame::Board { msg_id, text, .. } if !text.is_empty() => (Some(msg_id.clone()), None),
        PeerFrame::Task { task_id, .. } => (None, Some(task_id.clone())),
        _ => (None, None),
    }
}

/// Check whether `role` still authorizes retransmission acknowledgment for `kind`.
///
/// Because `PeerFrame::Telemetry` and `PeerFrame::MemberTags` share
/// [`FrameKind::Telemetry`] with `NodeProfile`, an `Observer` is rejected for every
/// non-`Heartbeat` kind so a downgraded observer can never acknowledge `Board`,
/// `Task`, `Boost`, `Chunk`, or `Telemetry` frames.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] when `role` is [`PeerRole::Observer`] and
/// `kind` is not [`FrameKind::Heartbeat`].
pub fn role_authorizes_frame_kind(role: PeerRole, kind: FrameKind) -> Result<(), ErrorCode> {
    if role == PeerRole::Observer && kind != FrameKind::Heartbeat {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(())
}

/// Load committed frame receipts for `sender_fp`.
///
/// Corrupt JSON fails closed as an empty list with a warning log.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] if reading `local_device` fails.
pub(crate) async fn load_committed_receipts(
    store: &Store,
    sender_fp: &str,
) -> Result<Vec<CommittedFrameReceipt>, ErrorCode> {
    let key = receipt_storage_key(sender_fp);
    let Some(raw) = store
        .get_local(&key)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?
    else {
        return Ok(Vec::new());
    };
    match serde_json::from_str::<Vec<CommittedFrameReceipt>>(&raw) {
        Ok(receipts) => Ok(receipts),
        Err(err) => {
            tracing::warn!(error = %err, key = %key, "corrupt inbound commit receipt store; failing closed");
            Ok(Vec::new())
        }
    }
}

/// Append a committed frame receipt to `sender_fp`'s bounded FIFO array in `local_device`.
///
/// Callers must hold the per-peer `inbound_peer_lock` for `receipt.sender_fp` to
/// serialize read-modify-write updates. [`FrameKind::Hello`] frames are never stored.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] if JSON serialization or SQLite write fails.
pub(crate) async fn record_committed_receipt(
    store: &Store,
    receipt: CommittedFrameReceipt,
) -> Result<(), ErrorCode> {
    if receipt.kind == FrameKind::Hello
        || (receipt.durable_board_msg_id.is_some() && receipt.kind != FrameKind::Board)
        || (receipt.durable_task_id.is_some() && receipt.kind != FrameKind::Task)
    {
        return Ok(());
    }
    let key = receipt_storage_key(&receipt.sender_fp);
    let mut receipts = load_committed_receipts(store, &receipt.sender_fp).await?;
    if receipts
        .iter()
        .any(|existing| ct_eq_str(&existing.frame_digest, &receipt.frame_digest))
    {
        return Ok(());
    }
    receipts.push(receipt);
    if receipts.len() > MAX_COMMITTED_RECEIPTS_PER_PEER {
        let excess = receipts.len() - MAX_COMMITTED_RECEIPTS_PER_PEER;
        receipts.drain(..excess);
    }
    let encoded = serde_json::to_string(&receipts).map_err(|_| ErrorCode::HashMismatch)?;
    store
        .set_local(&key, &encoded)
        .await
        .map_err(|_| ErrorCode::HashMismatch)
}

/// Verify all 11 bindings required to acknowledge a retransmitted committed frame.
///
/// # Errors
///
/// * [`ErrorCode::NotPaired`] when header recipient or sender mismatches.
/// * [`ErrorCode::VersionUnsupported`] when header protocol version mismatches.
/// * [`ErrorCode::ConsentRequired`] when the current role no longer authorizes `frame.header.kind`.
/// * [`ErrorCode::RateLimited`] when the duplicate retry exceeds the rate limiter budget.
/// * [`ErrorCode::HashMismatch`] for any digest, binding, pin, session key, or durable row mismatch.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_committed_receipt(
    store: &Store,
    frame: &SealedFrame,
    own: &Fingerprint,
    peer_identity: &PublicIdentity,
    role_str: &str,
    session_project: &str,
    candidate_key_digests: &[String],
    rate_limiter: &RateLimiter,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    if frame.header.kind == FrameKind::Hello || candidate_key_digests.is_empty() {
        return Err(ErrorCode::HashMismatch);
    }
    if !frame.header.recipient.eq_ignore_ascii_case(&own.to_hex()) {
        return Err(ErrorCode::NotPaired);
    }
    if !frame
        .header
        .sender
        .eq_ignore_ascii_case(&peer_identity.fingerprint.to_hex())
    {
        return Err(ErrorCode::NotPaired);
    }
    if frame.header.version != PROTOCOL_VERSION {
        return Err(ErrorCode::VersionUnsupported);
    }
    if frame.header.project_id != session_project {
        return Err(ErrorCode::HashMismatch);
    }

    let digest = committed_frame_digest(frame)?;
    let sender_lower = frame.header.sender.trim().to_ascii_lowercase();
    let own_lower = own.to_hex().to_ascii_lowercase();
    let peer_fp_lower = peer_identity.fingerprint.to_hex().to_ascii_lowercase();
    let pinned_signing_lower = peer_identity.signing_key.trim().to_ascii_lowercase();
    if pinned_signing_lower.is_empty() {
        return Err(ErrorCode::HashMismatch);
    }

    let receipts = load_committed_receipts(store, &sender_lower).await?;
    let Some(receipt) = receipts
        .iter()
        .find(|r| r.frame_digest.len() == 64 && ct_eq_str(&r.frame_digest, &digest))
    else {
        return Err(ErrorCode::HashMismatch);
    };

    // (1) Exact canonical frame digest.
    if receipt.frame_digest.len() != 64 || !ct_eq_str(&receipt.frame_digest, &digest) {
        return Err(ErrorCode::HashMismatch);
    }
    // (2) Exact sender fingerprint matching header and pinned peer identity.
    if receipt.sender_fp != sender_lower || sender_lower != peer_fp_lower {
        return Err(ErrorCode::HashMismatch);
    }
    // (3) Exact recipient fingerprint.
    if !receipt.recipient_fp.eq_ignore_ascii_case(&own_lower) {
        return Err(ErrorCode::HashMismatch);
    }
    // (4) Exact project scope matching both header and session.
    if receipt.project_id != frame.header.project_id || receipt.project_id != session_project {
        return Err(ErrorCode::HashMismatch);
    }
    // (5) Exact current pinned Ed25519 signing key.
    let receipt_signing_lower = receipt.peer_signing_key.to_ascii_lowercase();
    if receipt_signing_lower.is_empty() || !ct_eq_str(&receipt_signing_lower, &pinned_signing_lower)
    {
        return Err(ErrorCode::HashMismatch);
    }
    // (6) Matched directional receive key commitment from an established session with counter < recv_counter.
    if !candidate_key_digests
        .iter()
        .any(|cand| cand.len() == 64 && ct_eq_str(&receipt.session_key_digest, cand))
    {
        return Err(ErrorCode::HashMismatch);
    }
    // (7) Exact wire counter.
    if receipt.counter != frame.counter {
        return Err(ErrorCode::HashMismatch);
    }
    // (8) Exact wire frame kind, consistent with any durable row binding.
    if receipt.kind != frame.header.kind
        || (receipt.durable_board_msg_id.is_some() && receipt.kind != FrameKind::Board)
        || (receipt.durable_task_id.is_some() && receipt.kind != FrameKind::Task)
    {
        return Err(ErrorCode::HashMismatch);
    }
    // (9) Current role and project-scoped timed membership still authorize this frame kind.
    crate::roster::enforce_identity_membership_at(store, session_project, peer_identity, now_ms)
        .await?;
    let role = PeerRole::parse(role_str)?;
    role_authorizes_frame_kind(role, frame.header.kind)?;
    // (10) Durable SQLite storage proof for Board and Task rows.
    if let Some(ref msg_id) = receipt.durable_board_msg_id {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE project_id = ? AND msg_id = ? AND LOWER(author_fp) = LOWER(?)",
        )
        .bind(&receipt.project_id)
        .bind(msg_id)
        .bind(&receipt.sender_fp)
        .fetch_one(store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        if count != 1 {
            return Err(ErrorCode::HashMismatch);
        }
    }
    if let Some(ref task_id) = receipt.durable_task_id {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE project_id = ? AND task_id = ?")
                .bind(&receipt.project_id)
                .bind(task_id)
                .fetch_one(store.pool())
                .await
                .map_err(|_| ErrorCode::HashMismatch)?;
        if count != 1 {
            return Err(ErrorCode::HashMismatch);
        }
    }
    // (11) Rate limiter still caps duplicate retry floods.
    rate_limiter
        .admit(&frame.header.sender, session_project, now_ms)
        .map_err(|_| ErrorCode::RateLimited)?;

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::peer::frame::seal_frame;
    use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
    use peerpact_crypto::Identity;

    fn sample_board(project_id: &str, msg_id: &str, text: &str) -> PeerFrame {
        PeerFrame::Board {
            project_id: project_id.to_owned(),
            channel: "general".to_owned(),
            msg_id: msg_id.to_owned(),
            text: text.to_owned(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            attachments: Vec::new(),
            wake_target: None,
        }
    }

    fn paired_sessions() -> (Identity, Identity, Session, Session) {
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let init = InitiatorHandshake::start(&id_a, &id_b.fingerprint());
        let resp =
            ResponderHandshake::answer(&id_b, &id_a.fingerprint(), init.public_key()).unwrap();
        let sess_a = init.finish(resp.public_key()).unwrap();
        let sess_b = resp.finish().unwrap();
        (id_a, id_b, sess_a, sess_b)
    }

    #[test]
    fn committed_frame_digest_covers_every_wire_field_and_normalizes_signature_case() {
        let (id_a, id_b, mut sess_a, _sess_b) = paired_sessions();
        let body = sample_board("p1", "m1", "hello");
        let frame = seal_frame(
            &mut sess_a,
            &id_a,
            &id_b.fingerprint(),
            "p1",
            1,
            1000,
            &body,
        )
        .unwrap();
        let base = committed_frame_digest(&frame).unwrap();
        assert_eq!(base.len(), 64);

        let mut upper_sig = frame.clone();
        upper_sig.signature = upper_sig.signature.to_ascii_uppercase();
        assert_eq!(committed_frame_digest(&upper_sig).unwrap(), base);

        let mut flipped_ct = frame.clone();
        flipped_ct.ciphertext[0] ^= 0x01;
        assert_ne!(committed_frame_digest(&flipped_ct).unwrap(), base);

        let mut flipped_sig = frame.clone();
        let replacement = if flipped_sig.signature.starts_with('0') {
            "1"
        } else {
            "0"
        };
        flipped_sig.signature.replace_range(0..1, replacement);
        assert_ne!(committed_frame_digest(&flipped_sig).unwrap(), base);

        let mut flipped_ts = frame.clone();
        flipped_ts.header.sent_at_ms += 1;
        assert_ne!(committed_frame_digest(&flipped_ts).unwrap(), base);

        let mut flipped_seq = frame.clone();
        flipped_seq.header.seq += 1;
        assert_ne!(committed_frame_digest(&flipped_seq).unwrap(), base);

        let mut flipped_project = frame.clone();
        flipped_project.header.project_id = "p2".to_owned();
        assert_ne!(committed_frame_digest(&flipped_project).unwrap(), base);

        let mut flipped_dir = frame.clone();
        flipped_dir.direction_tag ^= 0x03;
        assert_ne!(committed_frame_digest(&flipped_dir).unwrap(), base);

        let mut flipped_counter = frame.clone();
        flipped_counter.counter += 1;
        assert_ne!(committed_frame_digest(&flipped_counter).unwrap(), base);
    }

    #[test]
    fn session_recv_key_commitment_is_one_way_directional_and_rotation_sensitive() {
        let (_id_a, _id_b, sess_a, sess_b) = paired_sessions();
        let commit_a = session_recv_key_commitment(&sess_a);
        let commit_b = session_recv_key_commitment(&sess_b);
        assert_eq!(commit_a.len(), 64);
        assert_eq!(commit_b.len(), 64);
        assert_ne!(commit_a, commit_b);
        assert_eq!(commit_b, session_recv_key_commitment(&sess_b));

        let snap_b = sess_b.snapshot();
        let raw_i2r = hex::encode(snap_b.initiator_to_responder);
        let raw_r2i = hex::encode(snap_b.responder_to_initiator);
        assert_ne!(commit_b, raw_i2r);
        assert_ne!(commit_b, raw_r2i);

        let (_, _, _, sess_b_rotated) = paired_sessions();
        assert_ne!(commit_b, session_recv_key_commitment(&sess_b_rotated));
    }

    #[test]
    fn role_authorizes_frame_kind_blocks_observer_except_heartbeat() {
        for kind in [
            FrameKind::Board,
            FrameKind::Task,
            FrameKind::Boost,
            FrameKind::Chunk,
            FrameKind::Telemetry,
            FrameKind::Hello,
            FrameKind::Pair,
            FrameKind::PairAck,
            FrameKind::ChunkAck,
            FrameKind::Resume,
            FrameKind::Bye,
        ] {
            assert_eq!(
                role_authorizes_frame_kind(PeerRole::Observer, kind),
                Err(ErrorCode::ConsentRequired),
                "observer must not authorize {kind:?}"
            );
        }
        assert_eq!(
            role_authorizes_frame_kind(PeerRole::Observer, FrameKind::Heartbeat),
            Ok(())
        );
        assert_eq!(
            role_authorizes_frame_kind(PeerRole::Collaborator, FrameKind::Board),
            Ok(())
        );
        assert_eq!(
            role_authorizes_frame_kind(PeerRole::Owner, FrameKind::Telemetry),
            Ok(())
        );
    }

    #[tokio::test]
    async fn receipt_store_enforces_fifo_cap_dedup_hello_exclusion_and_corrupt_json_fail_closed() {
        let store = Store::open_in_memory().await.unwrap();
        let sender = "deadbeef";
        let make_receipt = |idx: u64, kind: FrameKind| CommittedFrameReceipt {
            frame_digest: format!("{idx:064x}"),
            sender_fp: sender.to_owned(),
            recipient_fp: "cafebabe".to_owned(),
            project_id: "p1".to_owned(),
            peer_signing_key: "ab".repeat(32),
            session_key_digest: "cd".repeat(32),
            counter: idx,
            kind,
            durable_board_msg_id: None,
            durable_task_id: None,
            committed_at_ms: i64::try_from(idx).unwrap(),
        };

        // Hello receipts are never persisted.
        record_committed_receipt(&store, make_receipt(9999, FrameKind::Hello))
            .await
            .unwrap();
        assert!(load_committed_receipts(&store, sender)
            .await
            .unwrap()
            .is_empty());

        // Write 266 distinct receipts; oldest 10 are evicted.
        let total = (MAX_COMMITTED_RECEIPTS_PER_PEER + 10) as u64;
        for idx in 0..total {
            record_committed_receipt(&store, make_receipt(idx, FrameKind::Board))
                .await
                .unwrap();
        }
        // Re-recording an existing digest does not duplicate or evict.
        record_committed_receipt(&store, make_receipt(total - 1, FrameKind::Board))
            .await
            .unwrap();

        let stored = load_committed_receipts(&store, sender).await.unwrap();
        assert_eq!(stored.len(), MAX_COMMITTED_RECEIPTS_PER_PEER);
        assert_eq!(stored.first().unwrap().counter, 10);
        assert_eq!(stored.last().unwrap().counter, total - 1);

        // Corrupt JSON fails closed on load and recovers on next valid write.
        store
            .set_local(&receipt_storage_key(sender), "{not-valid-json")
            .await
            .unwrap();
        assert!(load_committed_receipts(&store, sender)
            .await
            .unwrap()
            .is_empty());
        record_committed_receipt(&store, make_receipt(777, FrameKind::Board))
            .await
            .unwrap();
        let recovered = load_committed_receipts(&store, sender).await.unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].counter, 777);
    }

    #[test]
    fn durable_ids_for_frame_tracks_non_empty_board_and_task_only() {
        let board = sample_board("p1", "msg-1", "hello");
        assert_eq!(
            durable_ids_for_frame(&board),
            (Some("msg-1".to_owned()), None)
        );

        let empty_board = sample_board("p1", "msg-empty", "");
        assert_eq!(durable_ids_for_frame(&empty_board), (None, None));

        let task = PeerFrame::Task {
            project_id: "p1".to_owned(),
            task_id: "task-1".to_owned(),
            title: "do thing".to_owned(),
            state: "proposed".to_owned(),
            contract_json: "{}".to_owned(),
        };
        assert_eq!(
            durable_ids_for_frame(&task),
            (None, Some("task-1".to_owned()))
        );

        let hello = PeerFrame::Hello {
            project_id: "p1".to_owned(),
            ephemeral_key: "11".repeat(32),
            signature: "22".repeat(64),
        };
        assert_eq!(durable_ids_for_frame(&hello), (None, None));
    }
}
