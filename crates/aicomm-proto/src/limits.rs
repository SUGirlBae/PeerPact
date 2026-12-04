//! Fixed protocol limits.
//!
//! These are contract values, not tuning knobs: changing any of them is a
//! protocol version bump. They are re-exported at the crate root.

/// Wire protocol version carried in every [`crate::Envelope`].
pub const PROTOCOL_VERSION: u16 = 1;

/// Upper bound for a single control frame, in bytes (1 MiB).
///
/// A frame whose declared length exceeds this is rejected before any
/// allocation is attempted.
pub const MAX_CONTROL_FRAME_BYTES: usize = 1_048_576;

/// Size of one blob chunk, in bytes (1 MiB).
pub const CHUNK_BYTES: usize = 1_048_576;

/// Upper bound for a single binary chunk payload, in bytes (1 MiB).
///
/// This is [`CHUNK_BYTES`] under the name the chunk codec uses.
pub const MAX_CHUNK_BYTES: usize = CHUNK_BYTES;

/// Maximum size of a QUIC datagram payload, in bytes.
///
/// Kept small on purpose: datagrams are used for heartbeats and small control
/// messages only, never for bulk transfer.
pub const DATAGRAM_MAX_BYTES: usize = 512;
