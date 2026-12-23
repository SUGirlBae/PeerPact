//! Signed, sealed peer frames.
//!
//! Two independent protections, deliberately layered:
//!
//! * **Authenticity.** Every frame carries an Ed25519 signature over its own
//!   header plus its payload, made with the sender's long-term key. That signature
//!   outlives the session: a frame captured yesterday still proves who wrote it
//!   today, which is what lets the receiver reject `HashMismatch` rather than
//!   "something went wrong".
//! * **Confidentiality.** The same header and payload are sealed with
//!   ChaCha20-Poly1305 under the pair's session key, one directional key per
//!   direction and a strictly increasing counter per frame. A replayed or
//!   reordered frame fails to open, so the relay cannot re-inject one.
//!
//! The signature covers the *plaintext* header and payload rather than the
//! ciphertext, so the receiver can verify authorship after decryption and can
//! still tell "authentic but not for me" from "forged".
//!
//! A [`SealedFrame`] is the only thing that crosses a socket. It carries the
//! sender's fingerprint, its monotonic sequence number, the nonce counter and the
//! ciphertext — and nothing an operator could read a message out of.

use peerpact_crypto::session::{nonce_for, open, Direction, Session, SessionSnapshot};
use peerpact_crypto::{Fingerprint, Identity, PublicIdentity};
use peerpact_proto::{ErrorCode, FrameKind};
use serde::{Deserialize, Serialize};

/// Bytes of the Ed25519 signature attached to every frame.
pub const SIGNATURE_BYTES: usize = 64;

/// What a session knows about the peer on the other end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// A SPAKE2 exchange has not started.
    Unpaired,
    /// The exchange completed and the peer is pinned.
    Established,
    /// The peer was revoked; nothing further is accepted or sent.
    Revoked,
}

impl SessionState {
    /// The stable name used in `peerpact_status` and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpaired => "unpaired",
            Self::Established => "established",
            Self::Revoked => "revoked",
        }
    }
}

/// Structured machine-readable marker attached to a board post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardMarker {
    /// Marker kind, e.g. `"done"`, `"stall"`, `"swarm_brief"`.
    pub kind: String,
    /// Associated goal identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    /// Associated task identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Explicit signed, recipient-bound request for a local review wake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectWakeTarget {
    /// Exact recipient Ed25519 public key, lowercase hex.
    pub signing_key: String,
    /// Exact recipient X25519 public key, lowercase hex.
    pub static_key: String,
    /// Sender-generated unique per-request nonce, lowercase hex.
    pub nonce: String,
}

/// Content-addressed blob attachment carried on a board post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardAttachment {
    /// BLAKE3 hex digest of the attachment bytes.
    pub hash: String,
    /// Size of the raw attachment bytes.
    pub size_bytes: u64,
    /// Optional MIME media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Optional validated workspace-relative path hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    /// Optional lowercase hex bytes for inline delivery (`<= 64 KiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_hex: Option<String>,
}

/// The application body carried inside a sealed frame.
///
/// Kept as a tagged enum so a receiver can dispatch on `type` without guessing
/// from field presence, and so an unknown tag is a decode error rather than a
/// silently ignored message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PeerFrame {
    /// A board message.
    Board {
        /// Project the message belongs to.
        project_id: String,
        /// Channel name, without the `project:` prefix.
        channel: String,
        /// Unique message id, chosen by the author.
        msg_id: String,
        /// Plaintext body.
        text: String,
        /// Sequence number the author assigned, if any.
        seq: Option<i64>,
        /// Extracted or explicit resolved mentions.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mentions: Vec<String>,
        /// Validated lowercase tags.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tags: Vec<String>,
        /// Structured machine-readable markers.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        markers: Vec<BoardMarker>,
        /// Parent sequence number this message replies to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ref_seq: Option<i64>,
        /// Stable parent id. Local sequence numbers can diverge across peers.
        /// Omitted by older senders, which use only `ref_seq` and `thread_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ref_msg_id: Option<String>,
        /// Root thread identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread_id: Option<String>,
        /// Explicit direct wake request. Ordinary text and resolved mentions never qualify.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_target: Option<DirectWakeTarget>,
        /// Optional content-addressed blob attachments (`<= 64 KiB` total inline).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<BoardAttachment>,
    },
    /// A task state change or proposal.
    Task {
        /// Project the task belongs to.
        project_id: String,
        /// Task id.
        task_id: String,
        /// Title, for a proposal.
        #[serde(default)]
        title: String,
        /// New state.
        state: String,
        /// Contract body, JSON.
        #[serde(default)]
        contract_json: String,
    },
    /// A boost session turn.
    Boost {
        /// Project the boost belongs to.
        project_id: String,
        /// Boost id.
        boost_id: String,
        /// Question or round text.
        text: String,
        /// New state.
        state: String,
        /// Round index (1-based on round frames).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        round_index: Option<i64>,
        /// Maximum rounds allowed (`1..=8`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rounds: Option<i64>,
        /// Maximum turn budget allowed (`1..=30`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turn_budget: Option<i64>,
        /// Cumulative turns used across the session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turns_used: Option<i64>,
        /// Optional conclusion text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conclusion: Option<String>,
    },
    /// A telemetry event.
    Telemetry {
        /// Project the event belongs to.
        project_id: String,
        /// One of the eight spec kinds.
        kind: String,
        /// Severity: `info`, `warn`, `error` or `critical`.
        severity: String,
        /// Free-form detail, JSON.
        #[serde(default)]
        detail_json: String,
    },
    /// A file announcement whose bytes are in a blob, plus an inline blob body
    /// when the file fits in one frame.
    Blob {
        /// Project the blob belongs to.
        project_id: String,
        /// BLAKE3 hex digest of the bytes.
        hash: String,
        /// Relative path inside the workspace.
        rel_path: String,
        /// Size in bytes.
        size_bytes: u64,
        /// Lowercase hex payload, for a small file.
        #[serde(default)]
        bytes_hex: String,
    },
    /// A consent-gated artifact transfer packet.
    Artifact {
        /// Project scope.
        project_id: String,
        /// Artifact offer, pull, data or cancellation.
        packet: crate::artifact_transfer::Packet,
    },
    /// A node-only reachability check that does not wake an agent.
    Probe {
        /// Project bound to the authenticated peer session.
        project_id: String,
        /// Correlation id chosen by the probing node.
        probe_id: String,
        /// Whether the recipient should return a single acknowledgment.
        #[serde(default)]
        reply_requested: bool,
        /// Sender clock, milliseconds since the Unix epoch.
        sent_at_ms: i64,
        /// Optional signed, model-independent route capability and declaration.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        route_set: Option<crate::route_set::SignedRouteSet>,
    },
    /// A node-only response to a reachability check.
    ProbeAck {
        /// Project of the original probe.
        project_id: String,
        /// Correlation id echoed from the original probe.
        probe_id: String,
        /// HTTP-style result code reported by the peer.
        status: u16,
        /// Human-readable explanation of the result.
        detail: String,
        /// Time the peer received the probe, milliseconds since the Unix epoch.
        received_at_ms: i64,
        /// Optional declaration returned only to an authenticated capable peer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        route_set: Option<crate::route_set::SignedRouteSet>,
    },
    /// Ephemeral X25519 re-key announcement between pinned peers.
    Hello {
        /// Project the session belongs to.
        project_id: String,
        /// Ephemeral X25519 public key, lowercase hex (32 bytes = 64 hex chars).
        ephemeral_key: String,
        /// Ed25519 signature over the re-key transcript, hex.
        signature: String,
    },
    /// A goal or autonomous workflow announcement (`teamwork` / `swarm` / `boost`).
    Goal {
        /// Project the goal belongs to.
        project_id: String,
        /// Unique goal id.
        goal_id: String,
        /// Optional parent goal id.
        #[serde(default)]
        parent_goal_id: Option<String>,
        /// Workflow mode (`teamwork`, `swarm`, or `boost`).
        workflow_mode: String,
        /// Short title.
        title: String,
        /// Full description.
        #[serde(default)]
        description: String,
        /// Serialized JSON array of subtasks.
        #[serde(default)]
        subtasks_json: String,
        /// Goal state (`open`, `active`, `completed`, `failed`, `cancelled`).
        state: String,
        /// Optional assigned peer fingerprint.
        #[serde(default)]
        assigned_to: Option<String>,
    },
    /// A local Git repository change bundle/patch announcement.
    GitSync {
        /// Project the repository belongs to.
        project_id: String,
        /// Repository name.
        repo_name: String,
        /// Source branch name.
        branch: String,
        /// Head commit OID.
        head_commit: String,
        /// Optional base commit OID.
        #[serde(default)]
        base_commit: Option<String>,
        /// BLAKE3 hex digest of the bundle/patch bytes.
        bundle_hash: String,
        /// Summary of changes.
        #[serde(default)]
        patch_summary: String,
        /// Optional inline patch when small (`<= 64 KiB`).
        #[serde(default)]
        inline_patch: Option<String>,
    },
    /// Self-declared member tags for a peer within a project.
    MemberTags {
        /// Project the tags are scoped to.
        project_id: String,
        /// Author's fingerprint (must match authenticated frame sender).
        fingerprint: String,
        /// Validated lowercase tags (max 16).
        #[serde(default)]
        tags: Vec<String>,
        /// Sender-monotonic update timestamp, milliseconds since Unix epoch.
        updated_at_ms: i64,
    },
    /// Self-reported AI model, provider, and agent adapter metadata.
    NodeProfile {
        /// Project the profile update is scoped to.
        project_id: String,
        /// Author's fingerprint (must match authenticated frame sender).
        fingerprint: String,
        /// Active AI model identifier.
        ai_model: String,
        /// Optional AI provider label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ai_provider: Option<String>,
        /// Optional agent adapter label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adapter: Option<String>,
        /// Sender-monotonic update timestamp, milliseconds since Unix epoch.
        updated_at_ms: i64,
        /// Protocol extensions understood by the sender (for example `v0.2`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        proto_caps: Vec<String>,
        /// Optional dynamic `@role(Agent)` identity.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role_callsign: Option<String>,
        /// Verified, transitive same-project mesh introductions.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mesh_vouchers: Vec<crate::mesh::MeshPeerVoucher>,
        /// Optional opaque continuation capsule for v0.2-capable peers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_capsule: Option<crate::mesh::MeshSessionCapsule>,
    },
}

impl PeerFrame {
    /// The frame kind this body travels as.
    #[must_use]
    pub const fn kind(&self) -> FrameKind {
        match self {
            Self::Board { .. } => FrameKind::Board,
            Self::Task { .. } | Self::Goal { .. } => FrameKind::Task,
            Self::Boost { .. } => FrameKind::Boost,
            Self::Telemetry { .. } | Self::MemberTags { .. } | Self::NodeProfile { .. } => {
                FrameKind::Telemetry
            }
            Self::Blob { .. } | Self::Artifact { .. } | Self::GitSync { .. } => FrameKind::Chunk,
            Self::Probe { .. } | Self::ProbeAck { .. } => FrameKind::Heartbeat,
            Self::Hello { .. } => FrameKind::Hello,
        }
    }

    /// The project the frame belongs to.
    #[must_use]
    pub fn project_id(&self) -> &str {
        match self {
            Self::Board { project_id, .. }
            | Self::Task { project_id, .. }
            | Self::Boost { project_id, .. }
            | Self::Telemetry { project_id, .. }
            | Self::Blob { project_id, .. }
            | Self::Artifact { project_id, .. }
            | Self::Probe { project_id, .. }
            | Self::ProbeAck { project_id, .. }
            | Self::Hello { project_id, .. }
            | Self::Goal { project_id, .. }
            | Self::GitSync { project_id, .. }
            | Self::MemberTags { project_id, .. }
            | Self::NodeProfile { project_id, .. } => project_id,
        }
    }

    /// Encode the body for sealing.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when serialisation fails.
    pub fn encode(&self) -> Result<Vec<u8>, ErrorCode> {
        serde_json::to_vec(self).map_err(|_| ErrorCode::HashMismatch)
    }

    /// Decode a body that has already been opened.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when the bytes are not a known frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ErrorCode> {
        serde_json::from_slice(bytes).map_err(|_| ErrorCode::HashMismatch)
    }
}

/// The header that is both signed and authenticated as associated data.
///
/// It is a separate type because it must be byte-identical on both sides of the
/// seal: a field added to the frame but not to the AAD would be editable by anyone
/// who can rewrite a packet, and the tag would still verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameHeader {
    /// Protocol version.
    pub version: u16,
    /// Sender fingerprint, hex.
    pub sender: String,
    /// Recipient fingerprint, hex.
    pub recipient: String,
    /// What the payload is.
    pub kind: FrameKind,
    /// Per-session monotonic sequence number.
    pub seq: u64,
    /// Sender clock, milliseconds since the Unix epoch.
    pub sent_at_ms: i64,
    /// Project the frame belongs to, so the relay can route without decrypting.
    pub project_id: String,
}

impl FrameHeader {
    /// The bytes signed and bound as AAD.
    ///
    /// The encoding is this workspace's struct serialisation, which is stable
    /// because every field is a fixed-shape scalar or an enum with a stable rename.
    /// It is *not* a canonical form for arbitrary values and must not be reused as
    /// one.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when serialisation fails.
    pub fn aad(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut out = b"peerpact-frame-v1:".to_vec();
        let body = serde_json::to_vec(self).map_err(|_| ErrorCode::HashMismatch)?;
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// A frame on the wire: header, counter, ciphertext and signature.
///
/// The signature is over `aad || plaintext`, not over the ciphertext, so the
/// receiver can attribute the frame after opening it. The AAD includes the header,
/// so any edit to the routing fields fails the AEAD tag before the signature is
/// even consulted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedFrame {
    /// Routing and authentication fields, in the clear.
    pub header: FrameHeader,
    /// Which direction's key sealed this frame.
    pub direction_tag: u8,
    /// The nonce counter used for this frame.
    pub counter: u64,
    /// Ed25519 signature over `aad || plaintext`, hex.
    pub signature: String,
    /// The sealed body, hex.
    #[serde(with = "hex_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Seal a frame for `recipient`, signing with `identity`.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] when encoding fails, and
/// [`ErrorCode::NotPaired`] when the session cannot seal (counter exhausted).
pub fn seal_frame(
    session: &mut Session,
    identity: &Identity,
    recipient: &Fingerprint,
    project_id: &str,
    seq: u64,
    sent_at_ms: i64,
    body: &PeerFrame,
) -> Result<SealedFrame, ErrorCode> {
    let plaintext = body.encode()?;
    let header = FrameHeader {
        version: peerpact_proto::PROTOCOL_VERSION,
        sender: identity.fingerprint().to_hex(),
        recipient: recipient.to_hex(),
        kind: body.kind(),
        seq,
        sent_at_ms,
        project_id: project_id.to_owned(),
    };
    let aad = header.aad()?;

    // Sign the plaintext, not the ciphertext: authorship has to survive a
    // re-encryption, and the receiver verifies it after opening.
    let mut signed = aad.clone();
    signed.extend_from_slice(&plaintext);
    let signature = identity.sign(&signed);

    let direction = session.send_direction();
    let counter = session.sent();
    let ciphertext = session
        .seal_frame(&aad, &plaintext)
        .map_err(|_| ErrorCode::NotPaired)?;

    Ok(SealedFrame {
        header,
        direction_tag: direction.tag(),
        counter,
        signature: hex::encode(signature),
        ciphertext,
    })
}

/// What opening a frame produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedFrame {
    /// The authenticated header.
    pub header: FrameHeader,
    /// The decoded application body.
    pub body: PeerFrame,
}

/// Open a frame, verifying both the AEAD tag and the Ed25519 signature.
///
/// `peer` is the pinned identity of the sender. It is passed in rather than looked
/// up so a caller cannot accidentally verify a frame against whatever key the
/// frame itself claimed: the pin is the input, and a mismatch is a failure.
///
/// # Errors
///
/// * [`ErrorCode::PeerRevoked`] when the session is revoked.
/// * [`ErrorCode::NotPaired`] when the session is unpaired, or the header names
///   someone other than the pinned peer or this node.
/// * [`ErrorCode::VersionUnsupported`] when the frame's protocol version is
///   not [`peerpact_proto::PROTOCOL_VERSION`].
/// * [`ErrorCode::HashMismatch`] when the tag, the signature or the body fails.
pub fn open_frame(
    session: &mut Session,
    state: SessionState,
    peer: &PublicIdentity,
    own: &Fingerprint,
    frame: &SealedFrame,
) -> Result<OpenedFrame, ErrorCode> {
    match state {
        SessionState::Revoked => return Err(ErrorCode::PeerRevoked),
        SessionState::Unpaired => return Err(ErrorCode::NotPaired),
        SessionState::Established => {}
    }
    if !frame.header.recipient.eq_ignore_ascii_case(&own.to_hex()) {
        return Err(ErrorCode::NotPaired);
    }
    if !frame
        .header
        .sender
        .eq_ignore_ascii_case(&peer.fingerprint.to_hex())
    {
        // The frame claims a sender that is not the pinned peer. That is either a
        // misdelivery or an impostor; neither may be processed.
        return Err(ErrorCode::NotPaired);
    }
    if frame.header.version != peerpact_proto::PROTOCOL_VERSION {
        return Err(ErrorCode::VersionUnsupported);
    }
    if frame.direction_tag != session.recv_direction().tag() {
        return Err(ErrorCode::HashMismatch);
    }

    let aad = frame.header.aad()?;
    let snap = session.snapshot();
    let plaintext = session
        .open_frame(&aad, &frame.ciphertext)
        .map_err(|_| ErrorCode::HashMismatch)?;

    let signature = match hex::decode(&frame.signature) {
        Ok(sig) => sig,
        Err(_) => {
            *session = Session::from_snapshot(&snap);
            return Err(ErrorCode::HashMismatch);
        }
    };
    let mut signed = aad;
    signed.extend_from_slice(&plaintext);
    if peer.verify(&signed, &signature).is_err() {
        *session = Session::from_snapshot(&snap);
        return Err(ErrorCode::HashMismatch);
    }

    match PeerFrame::decode(&plaintext) {
        Ok(body) => Ok(OpenedFrame {
            header: frame.header.clone(),
            body,
        }),
        Err(code) => {
            *session = Session::from_snapshot(&snap);
            Err(code)
        }
    }
}

/// Open an inbound frame, additionally allowing a bounded forward counter jump (`<= 8`)
/// strictly for authentic `PeerFrame::Hello` frames when an earlier pre-pair `Hello`
/// from the peer failed before this node pinned the peer.
///
/// # Errors
///
/// Returns the same [`ErrorCode`] contract as [`open_frame`].
pub fn open_frame_allow_hello_forward_gap(
    session: &mut Session,
    state: SessionState,
    peer: &PublicIdentity,
    own: &Fingerprint,
    frame: &SealedFrame,
) -> Result<OpenedFrame, ErrorCode> {
    match open_frame(session, state, peer, own, frame) {
        Err(ErrorCode::HashMismatch)
            if frame.header.kind == FrameKind::Hello
                && state == SessionState::Established
                && frame.counter > session.received()
                && frame.counter - session.received() <= 8 =>
        {
            let mut probe_snap = session.snapshot();
            probe_snap.recv_counter = frame.counter;
            let mut probe = Session::from_snapshot(&probe_snap);
            let opened = open_frame(&mut probe, state, peer, own, frame)?;
            if !matches!(opened.body, PeerFrame::Hello { .. }) {
                return Err(ErrorCode::HashMismatch);
            }
            *session = probe;
            Ok(opened)
        }
        other => other,
    }
}

/// Recover a [`PeerFrame`] previously sealed by this node under `snap` without
/// mutating any session counter, verifying both the AEAD tag and own Ed25519 signature.
#[must_use]
pub fn recover_own_sealed_frame(
    snap: &SessionSnapshot,
    own_pub: &PublicIdentity,
    frame: &SealedFrame,
) -> Option<PeerFrame> {
    if !frame
        .header
        .sender
        .eq_ignore_ascii_case(&own_pub.fingerprint.to_hex())
    {
        return None;
    }
    if frame.direction_tag != snap.send.tag() {
        return None;
    }
    let key = match snap.send {
        Direction::InitiatorToResponder => &snap.initiator_to_responder,
        Direction::ResponderToInitiator => &snap.responder_to_initiator,
    };
    let nonce = nonce_for(snap.send, frame.counter);
    let aad = frame.header.aad().ok()?;
    let plaintext = open(key, &nonce, &aad, &frame.ciphertext).ok()?;
    let sig_bytes = hex::decode(&frame.signature).ok()?;
    let mut signed = Vec::with_capacity(aad.len() + plaintext.len());
    signed.extend_from_slice(&aad);
    signed.extend_from_slice(&plaintext);
    own_pub.verify(&signed, &sig_bytes).ok()?;
    PeerFrame::decode(&plaintext).ok()
}

/// The nonce a frame with `counter` used, exposed for diagnostics and tests.
#[must_use]
pub fn nonce_for_frame(direction_tag: u8, counter: u64) -> [u8; 12] {
    let direction = if direction_tag == Direction::InitiatorToResponder.tag() {
        Direction::InitiatorToResponder
    } else {
        Direction::ResponderToInitiator
    };
    nonce_for(direction, counter)
}

/// Serde helper: byte vectors travel as lowercase hex strings in JSON.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(de)?;
        hex::decode(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};

    const NOW: i64 = 1_700_000_000_000;

    /// Two sessions plus both identities, as a completed handshake produces.
    fn established() -> (Session, Identity, Session, Identity) {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let init = InitiatorHandshake::start(&alice, &bob.fingerprint());
        let init_pub = *init.public_key();
        let resp = ResponderHandshake::answer(&bob, &alice.fingerprint(), &init_pub).unwrap();
        let resp_pub = *resp.public_key();
        let alice_session = init.finish(&resp_pub).unwrap();
        let bob_session = resp.finish().unwrap();
        (alice_session, alice, bob_session, bob)
    }

    fn board(text: &str) -> PeerFrame {
        PeerFrame::Board {
            project_id: "p1".into(),
            channel: "general".into(),
            msg_id: "m1".into(),
            text: text.into(),
            seq: Some(1),
            mentions: Vec::new(),
            tags: Vec::new(),
            markers: Vec::new(),
            ref_seq: None,
            ref_msg_id: None,
            thread_id: None,
            wake_target: None,
            attachments: Vec::new(),
        }
    }

    #[test]
    fn a_sealed_frame_opens_with_the_pinned_peer_key() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("hello"),
        )
        .unwrap();
        let opened = open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap();
        assert_eq!(opened.body, board("hello"));
        assert_eq!(opened.header.seq, 1);
    }

    #[test]
    fn a_replayed_frame_is_a_hash_mismatch() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("once"),
        )
        .unwrap();
        open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap();
        let err = open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::HashMismatch);
    }

    #[test]
    fn a_tampered_ciphertext_is_a_hash_mismatch() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let mut frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("hello"),
        )
        .unwrap();
        frame.ciphertext[0] ^= 0xff;
        let err = open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::HashMismatch);
    }

    #[test]
    fn a_tampered_header_is_a_hash_mismatch() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let mut frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("hello"),
        )
        .unwrap();
        frame.header.project_id = "p2".into();
        let err = open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::HashMismatch);
    }

    #[test]
    fn an_impostor_signature_is_a_hash_mismatch() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let impostor = Identity::generate();
        let mut frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("hello"),
        )
        .unwrap();
        // Re-sign the same plaintext as somebody else: the classic "valid tag,
        // wrong author" attack.
        let mut signed = frame.header.aad().unwrap();
        signed.extend_from_slice(&board("hello").encode().unwrap());
        frame.signature = hex::encode(impostor.sign(&signed));
        let err = open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::HashMismatch);
    }

    #[test]
    fn a_revoked_session_accepts_nothing() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("hello"),
        )
        .unwrap();
        let err = open_frame(
            &mut bob,
            SessionState::Revoked,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::PeerRevoked);
    }

    #[test]
    fn an_unpaired_session_accepts_nothing() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("hello"),
        )
        .unwrap();
        let err = open_frame(
            &mut bob,
            SessionState::Unpaired,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &frame,
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
    }

    #[test]
    fn a_frame_for_somebody_else_is_not_paired() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let other = Identity::generate();
        let err = open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &other.fingerprint(),
            &seal_frame(
                &mut alice,
                &alice_id,
                &bob_id.fingerprint(),
                "p1",
                1,
                NOW,
                &board("hello"),
            )
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
    }

    #[test]
    fn a_frame_claiming_another_sender_is_not_paired() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let other = Identity::generate();
        let err = open_frame(
            &mut bob,
            SessionState::Established,
            &other.public(),
            &bob_id.fingerprint(),
            &seal_frame(
                &mut alice,
                &alice_id,
                &bob_id.fingerprint(),
                "p1",
                1,
                NOW,
                &board("hello"),
            )
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
    }

    #[test]
    fn the_ciphertext_does_not_contain_the_plaintext() {
        let (mut alice, alice_id, _bob, bob_id) = established();
        let marker = "PLAINTEXT-MARKER-frame-7a2b";
        let frame = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board(marker),
        )
        .unwrap();
        assert!(
            !frame
                .ciphertext
                .windows(marker.len())
                .any(|window| window == marker.as_bytes()),
            "the sealed payload leaked its plaintext"
        );
    }

    #[test]
    fn the_aad_covers_every_routing_field() {
        let header = FrameHeader {
            version: 1,
            sender: "aabbccdd".into(),
            recipient: "11223344".into(),
            kind: FrameKind::Board,
            seq: 1,
            sent_at_ms: NOW,
            project_id: "p1".into(),
        };
        let base = header.aad().unwrap();
        for modified in [
            FrameHeader {
                project_id: "p2".into(),
                ..header.clone()
            },
            FrameHeader {
                seq: 2,
                ..header.clone()
            },
            FrameHeader {
                recipient: "99887766".into(),
                ..header.clone()
            },
            FrameHeader {
                kind: FrameKind::Task,
                ..header.clone()
            },
        ] {
            assert_ne!(base, modified.aad().unwrap());
        }
    }

    #[test]
    fn every_frame_variant_round_trips() {
        let variants = vec![
            board("x"),
            PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t1".into(),
                title: "Build".into(),
                state: "proposed".into(),
                contract_json: "{}".into(),
            },
            PeerFrame::Boost {
                project_id: "p1".into(),
                boost_id: "b1".into(),
                text: "why".into(),
                state: "open".into(),
                round_index: None,
                max_rounds: None,
                turn_budget: None,
                turns_used: None,
                conclusion: None,
            },
            PeerFrame::Telemetry {
                project_id: "p1".into(),
                kind: "quota_low".into(),
                severity: "warn".into(),
                detail_json: "{}".into(),
            },
            PeerFrame::Blob {
                project_id: "p1".into(),
                hash: "deadbeef".into(),
                rel_path: "a.txt".into(),
                size_bytes: 3,
                bytes_hex: "616263".into(),
            },
            PeerFrame::Hello {
                project_id: "p1".into(),
                ephemeral_key: "11".repeat(32),
                signature: "22".repeat(64),
            },
            PeerFrame::Goal {
                project_id: "p1".into(),
                goal_id: "g1".into(),
                parent_goal_id: None,
                workflow_mode: "teamwork".into(),
                title: "Ship M1".into(),
                description: "Fix build".into(),
                subtasks_json: "[]".into(),
                state: "open".into(),
                assigned_to: Some("aabbccdd".into()),
            },
            PeerFrame::GitSync {
                project_id: "p1".into(),
                repo_name: "PeerPact".into(),
                branch: "main".into(),
                head_commit: "abc123".into(),
                base_commit: Some("def456".into()),
                bundle_hash: "00".repeat(32),
                patch_summary: "1 file changed".into(),
                inline_patch: Some("diff --git a/x b/x".into()),
            },
        ];
        for variant in variants {
            assert_eq!(variant.project_id(), "p1");
            let bytes = variant.encode().unwrap();
            assert_eq!(PeerFrame::decode(&bytes).unwrap(), variant);
        }
    }

    #[test]
    fn frame_kinds_line_up_with_the_protocol() {
        assert_eq!(board("x").kind(), FrameKind::Board);
        assert_eq!(
            PeerFrame::Telemetry {
                project_id: "p".into(),
                kind: "k".into(),
                severity: "info".into(),
                detail_json: String::new(),
            }
            .kind(),
            FrameKind::Telemetry
        );
        assert_eq!(
            PeerFrame::Blob {
                project_id: "p".into(),
                hash: "h".into(),
                rel_path: "r".into(),
                size_bytes: 0,
                bytes_hex: String::new(),
            }
            .kind(),
            FrameKind::Chunk
        );
        assert_eq!(
            PeerFrame::Hello {
                project_id: "p".into(),
                ephemeral_key: String::new(),
                signature: String::new(),
            }
            .kind(),
            FrameKind::Hello
        );
        assert_eq!(
            PeerFrame::Goal {
                project_id: "p".into(),
                goal_id: "g".into(),
                parent_goal_id: None,
                workflow_mode: "swarm".into(),
                title: "t".into(),
                description: String::new(),
                subtasks_json: String::new(),
                state: "open".into(),
                assigned_to: None,
            }
            .kind(),
            FrameKind::Task
        );
        assert_eq!(
            PeerFrame::GitSync {
                project_id: "p".into(),
                repo_name: "r".into(),
                branch: "main".into(),
                head_commit: "h".into(),
                base_commit: None,
                bundle_hash: "b".into(),
                patch_summary: String::new(),
                inline_patch: None,
            }
            .kind(),
            FrameKind::Chunk
        );
        let member_tags = PeerFrame::MemberTags {
            project_id: "p-tags".into(),
            fingerprint: "aabbccdd".into(),
            tags: vec!["rust".into(), "team:core".into()],
            updated_at_ms: 42,
        };
        assert_eq!(member_tags.kind(), FrameKind::Telemetry);
        assert_eq!(member_tags.project_id(), "p-tags");
        let encoded = member_tags.encode().unwrap();
        let decoded = PeerFrame::decode(&encoded).unwrap();
        assert_eq!(decoded, member_tags);
    }

    #[test]
    fn an_unknown_tag_is_a_hash_mismatch() {
        assert_eq!(
            PeerFrame::decode(br#"{"type":"nope"}"#).unwrap_err(),
            ErrorCode::HashMismatch
        );
    }

    #[test]
    fn session_state_names_are_stable() {
        assert_eq!(SessionState::Unpaired.as_str(), "unpaired");
        assert_eq!(SessionState::Established.as_str(), "established");
        assert_eq!(SessionState::Revoked.as_str(), "revoked");
    }

    #[test]
    fn frames_in_each_direction_open_only_on_the_other_side() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let from_alice = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("a->b"),
        )
        .unwrap();
        // Alice's frame is addressed to Bob, so opening it on Alice's *own* session
        // must fail on the direction tag and not on the recipient: `own` is Bob's
        // fingerprint because that is who the frame names. Passing Alice's here
        // would trip the recipient guard first and quietly test nothing about
        // direction.
        assert_eq!(
            open_frame(
                &mut alice,
                SessionState::Established,
                &alice_id.public(),
                &bob_id.fingerprint(),
                &from_alice,
            ),
            Err(ErrorCode::HashMismatch)
        );
        open_frame(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &from_alice,
        )
        .unwrap();
    }

    #[test]
    fn recover_own_sealed_frame_recovers_in_any_order_and_rejects_tamper_or_wrong_sender() {
        let (mut alice, alice_id, _bob, bob_id) = established();
        let initial_snap = alice.snapshot();
        let f0 = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &board("first"),
        )
        .unwrap();
        let f1 = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            2,
            NOW + 1,
            &board("second"),
        )
        .unwrap();

        // Out-of-order recovery using the snapshot before sealing succeeds without mutating anything.
        assert_eq!(
            recover_own_sealed_frame(&initial_snap, &alice_id.public(), &f1),
            Some(board("second"))
        );
        assert_eq!(
            recover_own_sealed_frame(&initial_snap, &alice_id.public(), &f0),
            Some(board("first"))
        );

        // Wrong identity or tampered signature/ciphertext is rejected.
        assert_eq!(
            recover_own_sealed_frame(&initial_snap, &bob_id.public(), &f0),
            None
        );
        let mut bad_sig = f0.clone();
        bad_sig.signature = "00".repeat(SIGNATURE_BYTES);
        assert_eq!(
            recover_own_sealed_frame(&initial_snap, &alice_id.public(), &bad_sig),
            None
        );
    }

    #[test]
    fn open_frame_allow_hello_forward_gap_accepts_forward_hello_and_rejects_replay_and_board() {
        let (mut alice, alice_id, mut bob, bob_id) = established();
        let hello = |n: &str| PeerFrame::Hello {
            project_id: "p1".to_owned(),
            ephemeral_key: "11".repeat(32),
            signature: format!("v2:reply:{n}:{}", "22".repeat(64)),
        };

        // Alice seals counter=0 (missed), counter=1 (missed), counter=2 (arrives at Bob).
        let _missed0 = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            1,
            NOW,
            &hello("n0"),
        )
        .unwrap();
        let missed1 = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            2,
            NOW + 1,
            &hello("n1"),
        )
        .unwrap();
        let arrived2 = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            3,
            NOW + 2,
            &hello("n2"),
        )
        .unwrap();

        // Bob opens counter=2 via forward gap and advances recv_counter to 3.
        let opened = open_frame_allow_hello_forward_gap(
            &mut bob,
            SessionState::Established,
            &alice_id.public(),
            &bob_id.fingerprint(),
            &arrived2,
        )
        .unwrap();
        assert!(matches!(opened.body, PeerFrame::Hello { .. }));
        assert_eq!(bob.received(), 3);

        // Earlier counter=1 or replayed counter=2 MUST still fail HashMismatch.
        assert_eq!(
            open_frame_allow_hello_forward_gap(
                &mut bob,
                SessionState::Established,
                &alice_id.public(),
                &bob_id.fingerprint(),
                &missed1,
            ),
            Err(ErrorCode::HashMismatch)
        );
        assert_eq!(
            open_frame_allow_hello_forward_gap(
                &mut bob,
                SessionState::Established,
                &alice_id.public(),
                &bob_id.fingerprint(),
                &arrived2,
            ),
            Err(ErrorCode::HashMismatch)
        );

        // Non-Hello (Board) at forward gap MUST fail HashMismatch without advancing recv_counter.
        let _skipped_board = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            4,
            NOW + 3,
            &board("skipped"),
        )
        .unwrap();
        let gap_board = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            5,
            NOW + 4,
            &board("gap"),
        )
        .unwrap();
        assert_eq!(
            open_frame_allow_hello_forward_gap(
                &mut bob,
                SessionState::Established,
                &alice_id.public(),
                &bob_id.fingerprint(),
                &gap_board,
            ),
            Err(ErrorCode::HashMismatch)
        );
        assert_eq!(bob.received(), 3);

        // Hello beyond bounded gap (> 8) is rejected.
        for seq in 6..=14 {
            let _ = seal_frame(
                &mut alice,
                &alice_id,
                &bob_id.fingerprint(),
                "p1",
                seq,
                NOW + i64::try_from(seq).unwrap(),
                &hello("skip"),
            )
            .unwrap();
        }
        let too_far = seal_frame(
            &mut alice,
            &alice_id,
            &bob_id.fingerprint(),
            "p1",
            15,
            NOW + 20,
            &hello("far"),
        )
        .unwrap();
        assert_eq!(
            open_frame_allow_hello_forward_gap(
                &mut bob,
                SessionState::Established,
                &alice_id.public(),
                &bob_id.fingerprint(),
                &too_far,
            ),
            Err(ErrorCode::HashMismatch)
        );
    }
}
