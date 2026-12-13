//! Protocol constants, wire types and error codes for PeerPact.
//!
//! This crate is pure data: it has no I/O, no network and no clock. Every
//! type here is serialisable so that the transport layer can treat frames as
//! opaque byte strings and the store layer can persist them verbatim.

#![deny(missing_docs)]

pub mod chunk;
pub mod error;
pub mod frame;
pub mod identity;
pub mod lease;
pub mod limits;

pub use chunk::{chunk_hash, split_blob, ChunkHeader};
pub use error::{ErrorCode, ProtoError, UnknownErrorCode};
pub use frame::{
    decode_frame, encode_frame, Attachment, BoardMessage, BoostRequest, BoostState, Envelope,
    FrameKind, TaskContract, TaskState, TelemetryKind,
};
pub use identity::{PeerIdentity, PeerRole};
pub use lease::{
    canonical_lease_key, glob_match, is_windows_reserved, normalize_portable_segments,
    DEFAULT_SECRET_PATTERNS, WINDOWS_FORBIDDEN, WINDOWS_RESERVED,
};
pub use limits::{
    CHUNK_BYTES, DATAGRAM_MAX_BYTES, MAX_CHUNK_BYTES, MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION,
};
