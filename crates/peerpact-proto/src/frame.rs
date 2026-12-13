//! Envelope framing and the message payload types carried inside it.
//!
//! A frame on the wire is a 4-byte big-endian length prefix followed by that
//! many bytes of `postcard`-encoded [`Envelope`]. The length prefix is checked
//! against [`crate::MAX_CONTROL_FRAME_BYTES`] *before* any allocation.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ProtoError};
use crate::limits::{MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION};

/// Length of the big-endian length prefix in front of every frame.
pub const LEN_PREFIX_BYTES: usize = 4;

/// What kind of payload an [`Envelope`] carries.
///
/// Twelve kinds, matching the frame table of the design plan. The set is closed:
/// an unknown kind is a protocol change and is rejected at decode time by
/// `postcard` before any payload is interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    /// Session handshake: version, identity, capabilities.
    Hello,
    /// Pairing request carrying the SPAKE2 share.
    Pair,
    /// Pairing response carrying the peer's SPAKE2 share and identity.
    PairAck,
    /// A board message.
    Board,
    /// A task contract state transition.
    Task,
    /// A boost (question/answer) exchange turn.
    Boost,
    /// A telemetry event.
    Telemetry,
    /// A file or blob chunk.
    Chunk,
    /// A chunk acknowledgement naming the chunks received.
    ChunkAck,
    /// A request for a resume from a sequence number.
    Resume,
    /// Heartbeat, used to keep the session alive and measure RTT.
    Heartbeat,
    /// A clean shutdown notice.
    Bye,
}

impl FrameKind {
    /// Every frame kind, in the order of the design plan.
    pub const ALL: [Self; 12] = [
        Self::Hello,
        Self::Pair,
        Self::PairAck,
        Self::Board,
        Self::Task,
        Self::Boost,
        Self::Telemetry,
        Self::Chunk,
        Self::ChunkAck,
        Self::Resume,
        Self::Heartbeat,
        Self::Bye,
    ];

    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Pair => "pair",
            Self::PairAck => "pair_ack",
            Self::Board => "board",
            Self::Task => "task",
            Self::Boost => "boost",
            Self::Telemetry => "telemetry",
            Self::Chunk => "chunk",
            Self::ChunkAck => "chunk_ack",
            Self::Resume => "resume",
            Self::Heartbeat => "heartbeat",
            Self::Bye => "bye",
        }
    }
}

/// The authenticated outer frame.
///
/// The `mac` covers the serialised header fields plus `payload`; verification
/// happens in the transport layer, which owns the session keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Protocol version of the sender. Must equal [`PROTOCOL_VERSION`].
    pub version: u16,
    /// Sender's fingerprint (8 hex characters).
    pub sender: String,
    /// Recipient's fingerprint, or `None` for a broadcast to the project.
    pub recipient: Option<String>,
    /// What the payload is.
    pub kind: FrameKind,
    /// Monotonic per-session sequence number.
    pub seq: u64,
    /// Milliseconds since the Unix epoch, sender clock.
    pub sent_at_ms: i64,
    /// 16-byte frame authentication tag. Empty on unauthenticated frames.
    #[serde(with = "hex_bytes")]
    pub mac: Vec<u8>,
    /// The opaque payload.
    #[serde(with = "hex_bytes")]
    pub payload: Vec<u8>,
}

impl Envelope {
    /// Build an envelope with an empty MAC and empty payload.
    #[must_use]
    pub fn new(sender: impl Into<String>, kind: FrameKind, seq: u64, sent_at_ms: i64) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            sender: sender.into(),
            recipient: None,
            kind,
            seq,
            sent_at_ms,
            mac: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// Attach a payload.
    #[must_use]
    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = payload;
        self
    }

    /// Attach a recipient.
    #[must_use]
    pub fn with_recipient(mut self, recipient: impl Into<String>) -> Self {
        self.recipient = Some(recipient.into());
        self
    }
}

/// A post on the project board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardMessage {
    /// Unique message id (UUIDv7 as text).
    pub msg_id: String,
    /// Channel the message belongs to.
    pub channel: String,
    /// Author fingerprint.
    pub author_fp: String,
    /// Short human-readable kind tag, e.g. `"status"` or `"question"`.
    pub kind: String,
    /// Markdown body.
    pub body: String,
    /// Sequence number, assigned by the sequencer. `None` until assigned.
    pub seq: Option<u64>,
    /// Sequence number this message replies to, if any.
    pub ref_seq: Option<u64>,
    /// Files attached to the message.
    pub attachments: Vec<Attachment>,
    /// Creation time, milliseconds since the Unix epoch.
    pub created_at_ms: i64,
}

/// A reference to a blob attached to a board message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// BLAKE3 hex digest of the blob contents.
    pub hash: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// MIME type, if known.
    pub mime: Option<String>,
    /// Suggested relative path inside the project.
    pub rel_path: Option<String>,
}

/// The lifecycle of a task contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    /// Author has published the contract; nobody has responded.
    Proposed,
    /// Assignee accepted.
    Accepted,
    /// Assignee declined.
    Declined,
    /// Assignee is working.
    Active,
    /// Assignee is blocked.
    Blocked,
    /// Assignee submitted for verification.
    Submitted,
    /// Verifier approved.
    Verified,
    /// Verifier rejected; back to the assignee.
    Rejected,
    /// Author withdrew the contract.
    Cancelled,
}

impl TaskState {
    /// Every state, in lifecycle order.
    pub const ALL: [Self; 9] = [
        Self::Proposed,
        Self::Accepted,
        Self::Declined,
        Self::Active,
        Self::Blocked,
        Self::Submitted,
        Self::Verified,
        Self::Rejected,
        Self::Cancelled,
    ];

    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Accepted => "accepted",
            Self::Declined => "declined",
            Self::Active => "active",
            Self::Blocked => "blocked",
            Self::Submitted => "submitted",
            Self::Verified => "verified",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    /// Whether `next` is a legal transition from `self`.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Proposed, Self::Accepted)
                | (Self::Proposed, Self::Declined)
                | (Self::Proposed, Self::Cancelled)
                | (Self::Accepted, Self::Active)
                | (Self::Accepted, Self::Cancelled)
                | (Self::Active, Self::Blocked)
                | (Self::Active, Self::Submitted)
                | (Self::Active, Self::Cancelled)
                | (Self::Blocked, Self::Active)
                | (Self::Blocked, Self::Cancelled)
                | (Self::Submitted, Self::Verified)
                | (Self::Submitted, Self::Rejected)
                | (Self::Rejected, Self::Active)
                | (Self::Rejected, Self::Cancelled)
        )
    }
}

/// A task contract: what is to be done, by whom, verified by whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskContract {
    /// Unique task id.
    pub task_id: String,
    /// Short title.
    pub title: String,
    /// Full description, markdown.
    pub body: String,
    /// Fingerprint of the author.
    pub author_fp: String,
    /// Fingerprint of the assignee, once accepted.
    pub assignee_fp: Option<String>,
    /// Fingerprint of the verifier.
    pub verifier_fp: Option<String>,
    /// Current state.
    pub state: TaskState,
    /// Free-form acceptance criteria.
    pub acceptance_criteria: Vec<String>,
}

/// The lifecycle of a boost session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoostState {
    /// Requested, awaiting the responder.
    Open,
    /// In progress.
    Active,
    /// Concluded with a result.
    Concluded,
    /// The responder declined.
    Declined,
    /// The round or turn budget ran out.
    BudgetExhausted,
}

impl BoostState {
    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Active => "active",
            Self::Concluded => "concluded",
            Self::Declined => "declined",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }
}

/// A request for another peer to spend its own quota on a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoostRequest {
    /// Unique boost id.
    pub boost_id: String,
    /// Fingerprint of the peer asking for help.
    pub requester_fp: String,
    /// Fingerprint of the peer being asked.
    pub responder_fp: String,
    /// The question, markdown.
    pub question: String,
    /// Maximum number of question/answer rounds. Protocol cap is 8.
    pub max_rounds: u8,
    /// Maximum number of turns the responder may spend. Protocol cap is 30.
    pub turn_budget: u16,
    /// Current state.
    pub state: BoostState,
}

/// The eight telemetry event kinds (spec §9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryKind {
    /// The local agent's quota is running low.
    QuotaLow,
    /// The local agent has no quota left.
    QuotaExhausted,
    /// The network path has degraded.
    NetworkDegraded,
    /// A peer stopped responding.
    PeerDisconnected,
    /// A peer came back.
    PeerReconnected,
    /// A task has made no progress for longer than the stall threshold.
    TaskStalled,
    /// A task failed.
    TaskError,
    /// The two peers' environments disagree in a way that matters.
    EnvMismatch,
}

impl TelemetryKind {
    /// All eight kinds, in spec order.
    pub const ALL: [Self; 8] = [
        Self::QuotaLow,
        Self::QuotaExhausted,
        Self::NetworkDegraded,
        Self::PeerDisconnected,
        Self::PeerReconnected,
        Self::TaskStalled,
        Self::TaskError,
        Self::EnvMismatch,
    ];

    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuotaLow => "quota_low",
            Self::QuotaExhausted => "quota_exhausted",
            Self::NetworkDegraded => "network_degraded",
            Self::PeerDisconnected => "peer_disconnected",
            Self::PeerReconnected => "peer_reconnected",
            Self::TaskStalled => "task_stalled",
            Self::TaskError => "task_error",
            Self::EnvMismatch => "env_mismatch",
        }
    }
}

/// Encode an envelope as `[u32 big-endian length][postcard body]`.
///
/// # Errors
///
/// Returns [`ErrorCode::VersionUnsupported`] when the encoded body does not fit
/// in the wire length field or exceeds [`MAX_CONTROL_FRAME_BYTES`], and
/// [`ErrorCode::HashMismatch`] when serialisation fails.
pub fn encode_frame(envelope: &Envelope) -> Result<Vec<u8>, ProtoError> {
    let body = postcard_encode(envelope)?;
    if body.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!(
                "frame body is {} bytes, limit {MAX_CONTROL_FRAME_BYTES}",
                body.len()
            ),
        ));
    }
    let len = u32::try_from(body.len()).map_err(|_| {
        ProtoError::new(
            ErrorCode::VersionUnsupported,
            "frame body does not fit in u32",
        )
    })?;
    let mut out = Vec::with_capacity(LEN_PREFIX_BYTES + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a frame produced by [`encode_frame`].
///
/// The declared length is validated against [`MAX_CONTROL_FRAME_BYTES`] before
/// the body is read, so a hostile length prefix cannot force a large
/// allocation.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] when the buffer is truncated or the body
/// is not a valid envelope, and [`ErrorCode::VersionUnsupported`] when the
/// declared length exceeds [`MAX_CONTROL_FRAME_BYTES`] or the envelope announces
/// a version this build does not speak.
pub fn decode_frame(bytes: &[u8]) -> Result<Envelope, ProtoError> {
    if bytes.len() < LEN_PREFIX_BYTES {
        return Err(ProtoError::new(
            ErrorCode::HashMismatch,
            "buffer shorter than the length prefix",
        ));
    }
    let mut len_bytes = [0u8; LEN_PREFIX_BYTES];
    len_bytes.copy_from_slice(&bytes[..LEN_PREFIX_BYTES]);
    let declared = u32::from_be_bytes(len_bytes) as usize;
    if declared > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("declared length {declared} exceeds limit {MAX_CONTROL_FRAME_BYTES}"),
        ));
    }
    let body = bytes
        .get(LEN_PREFIX_BYTES..LEN_PREFIX_BYTES + declared)
        .ok_or_else(|| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "declared length {declared} but only {} bytes follow the prefix",
                    bytes.len() - LEN_PREFIX_BYTES
                ),
            )
        })?;
    let envelope: Envelope = postcard_decode(body)?;
    if envelope.version != PROTOCOL_VERSION {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!(
                "peer speaks protocol version {}, this build speaks {PROTOCOL_VERSION}",
                envelope.version
            ),
        ));
    }
    Ok(envelope)
}

fn postcard_encode(envelope: &Envelope) -> Result<Vec<u8>, ProtoError> {
    postcard::to_allocvec(envelope)
        .map_err(|e| ProtoError::new(ErrorCode::HashMismatch, format!("frame encode failed: {e}")))
}

fn postcard_decode(body: &[u8]) -> Result<Envelope, ProtoError> {
    postcard::from_bytes(body)
        .map_err(|e| ProtoError::new(ErrorCode::HashMismatch, format!("frame decode failed: {e}")))
}

/// Serde helper: byte vectors travel as lowercase hex strings in JSON.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(de)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample() -> Envelope {
        Envelope::new("aabbccdd", FrameKind::Board, 7, 1_700_000_000_000)
            .with_recipient("11223344")
            .with_payload(vec![1, 2, 3, 4])
    }

    #[test]
    fn frame_roundtrip() {
        let env = sample();
        let bytes = encode_frame(&env).unwrap();
        let back = decode_frame(&bytes).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn rejects_len_above_max_control_frame() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((MAX_CONTROL_FRAME_BYTES + 1) as u32).to_be_bytes());
        let err = decode_frame(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported);
    }

    #[test]
    fn rejects_truncated_body() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&64u32.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 8]);
        let err = decode_frame(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn rejects_short_buffer() {
        let err = decode_frame(&[0u8, 1]).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn rejects_wrong_version() {
        let mut env = sample();
        env.version = PROTOCOL_VERSION + 1;
        let bytes = encode_frame(&env).unwrap();
        let err = decode_frame(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported);
    }

    #[test]
    fn frame_kind_has_twelve_variants() {
        assert_eq!(FrameKind::ALL.len(), 12);
        let names: Vec<&str> = FrameKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "hello",
                "pair",
                "pair_ack",
                "board",
                "task",
                "boost",
                "telemetry",
                "chunk",
                "chunk_ack",
                "resume",
                "heartbeat",
                "bye",
            ]
        );
    }

    #[test]
    fn header_with_declared_len_above_max_is_rejected_before_allocation() {
        // 1_048_577 declared bytes, no body at all: must fail on the length check.
        let mut bytes = vec![0u8, 0, 0, 0];
        bytes[..4].copy_from_slice(&1_048_577u32.to_be_bytes());
        let err = decode_frame(&bytes).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported);
    }

    #[test]
    fn task_state_has_nine_variants() {
        assert_eq!(TaskState::ALL.len(), 9);
    }

    #[test]
    fn telemetry_has_eight_kinds() {
        assert_eq!(TelemetryKind::ALL.len(), 8);
    }

    #[test]
    fn telemetry_wire_names_match_spec() {
        let expected = [
            "quota_low",
            "quota_exhausted",
            "network_degraded",
            "peer_disconnected",
            "peer_reconnected",
            "task_stalled",
            "task_error",
            "env_mismatch",
        ];
        let actual: Vec<&str> = TelemetryKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn legal_task_transitions() {
        assert!(TaskState::Proposed.can_transition_to(TaskState::Accepted));
        assert!(TaskState::Submitted.can_transition_to(TaskState::Verified));
        assert!(TaskState::Rejected.can_transition_to(TaskState::Active));
        assert!(!TaskState::Verified.can_transition_to(TaskState::Active));
        assert!(!TaskState::Proposed.can_transition_to(TaskState::Verified));
    }

    #[test]
    fn board_message_roundtrips() {
        let msg = BoardMessage {
            msg_id: "018f".into(),
            channel: "general".into(),
            author_fp: "aabbccdd".into(),
            kind: "status".into(),
            body: "hello".into(),
            seq: Some(3),
            ref_seq: None,
            attachments: vec![Attachment {
                hash: "deadbeef".into(),
                size_bytes: 12,
                mime: Some("text/plain".into()),
                rel_path: Some("notes/a.txt".into()),
            }],
            created_at_ms: 1_700_000_000_000,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let back: BoardMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(back, msg);
    }

    #[test]
    fn task_contract_roundtrips() {
        let contract = TaskContract {
            task_id: "t1".into(),
            title: "Build it".into(),
            body: "Do the thing".into(),
            author_fp: "aabbccdd".into(),
            assignee_fp: Some("11223344".into()),
            verifier_fp: None,
            state: TaskState::Active,
            acceptance_criteria: vec!["tests pass".into()],
        };
        let json = serde_json::to_string(&contract).unwrap();
        let back: TaskContract = serde_json::from_str(&json).unwrap();
        assert_eq!(back, contract);
    }

    #[test]
    fn boost_request_roundtrips() {
        let req = BoostRequest {
            boost_id: "b1".into(),
            requester_fp: "aabbccdd".into(),
            responder_fp: "11223344".into(),
            question: "Why?".into(),
            max_rounds: 8,
            turn_budget: 30,
            state: BoostState::Open,
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: BoostRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }
}
