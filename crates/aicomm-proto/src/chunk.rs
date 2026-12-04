//! Chunk framing for file and blob transfer.
//!
//! A blob is split into chunks of at most [`crate::MAX_CHUNK_BYTES`]. Each
//! chunk carries a header naming the blob, its index, the total chunk count and
//! the chunk's own BLAKE3 digest, so a receiver can verify chunks out of order
//! and resume a partial transfer without re-reading what it already has.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ProtoError};
use crate::limits::MAX_CHUNK_BYTES;

/// Header that precedes each chunk payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkHeader {
    /// BLAKE3 hex digest of the whole blob.
    pub blob_hash: String,
    /// Zero-based index of this chunk.
    pub index: u32,
    /// Total number of chunks in the blob.
    pub total: u32,
    /// BLAKE3 hex digest of this chunk's payload.
    pub chunk_hash: String,
    /// Length of this chunk's payload in bytes.
    pub len: u32,
}

impl ChunkHeader {
    /// Validate that the header is internally consistent.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when `index` is not below `total`,
    /// when `len` does not match the payload, or when the chunk digest does not
    /// match the payload, and [`ErrorCode::VersionUnsupported`] when `len`
    /// exceeds [`MAX_CHUNK_BYTES`].
    pub fn validate(&self, payload: &[u8]) -> Result<(), ProtoError> {
        if self.total == 0 {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                "chunk header declares zero chunks in the blob",
            ));
        }
        if self.index >= self.total {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "chunk index {} is not below total {}",
                    self.index, self.total
                ),
            ));
        }
        let len = self.len as usize;
        if len > MAX_CHUNK_BYTES {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!("chunk length {len} exceeds limit {MAX_CHUNK_BYTES}"),
            ));
        }
        if len != payload.len() {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "chunk length {len} does not match payload {}",
                    payload.len()
                ),
            ));
        }
        let actual = chunk_hash(payload);
        if actual != self.chunk_hash {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "chunk digest {actual} does not match header {}",
                    self.chunk_hash
                ),
            ));
        }
        Ok(())
    }
}

/// The BLAKE3 hex digest of a chunk payload.
#[must_use]
pub fn chunk_hash(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

/// Split `blob` into chunks, returning the header and payload of each.
///
/// The last chunk may be shorter than [`MAX_CHUNK_BYTES`]. An empty blob yields
/// exactly one empty chunk so that the receiver always sees `total >= 1`.
#[must_use]
pub fn split_blob(blob: &[u8]) -> Vec<(ChunkHeader, Vec<u8>)> {
    let blob_hash = blake3::hash(blob).to_hex().to_string();
    if blob.is_empty() {
        let payload = Vec::new();
        return vec![(
            ChunkHeader {
                blob_hash,
                index: 0,
                total: 1,
                chunk_hash: chunk_hash(&payload),
                len: 0,
            },
            payload,
        )];
    }
    let chunks: Vec<&[u8]> = blob.chunks(MAX_CHUNK_BYTES).collect();
    let total = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, payload)| {
            let index = u32::try_from(i).unwrap_or(u32::MAX);
            let header = ChunkHeader {
                blob_hash: blob_hash.clone(),
                index,
                total,
                chunk_hash: chunk_hash(payload),
                len: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            };
            (header, payload.to_vec())
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn empty_blob_yields_one_empty_chunk() {
        let parts = split_blob(&[]);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].0.total, 1);
        assert_eq!(parts[0].0.len, 0);
        assert!(parts[0].0.validate(&[]).is_ok());
    }

    #[test]
    fn small_blob_is_one_chunk() {
        let parts = split_blob(b"hello");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].0.index, 0);
        assert_eq!(parts[0].0.total, 1);
        assert_eq!(parts[0].1, b"hello");
    }

    #[test]
    fn every_chunk_validates() {
        let blob = vec![7u8; MAX_CHUNK_BYTES * 2 + 13];
        let parts = split_blob(&blob);
        assert_eq!(parts.len(), 3);
        for (header, payload) in &parts {
            header.validate(payload).unwrap();
        }
        let rejoined: Vec<u8> = parts.iter().flat_map(|(_, p)| p.clone()).collect();
        assert_eq!(rejoined, blob);
    }

    #[test]
    fn corrupted_payload_is_rejected() {
        let parts = split_blob(b"hello");
        let (header, mut payload) = parts.into_iter().next().unwrap();
        payload[0] ^= 0xff;
        let err = header.validate(&payload).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn index_beyond_total_is_rejected() {
        let header = ChunkHeader {
            blob_hash: "00".into(),
            index: 2,
            total: 2,
            chunk_hash: chunk_hash(b"x"),
            len: 1,
        };
        let err = header.validate(b"x").unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn declared_length_mismatch_is_rejected() {
        let header = ChunkHeader {
            blob_hash: "00".into(),
            index: 0,
            total: 1,
            chunk_hash: chunk_hash(b"xy"),
            len: 2,
        };
        let err = header.validate(b"x").unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn zero_total_is_rejected() {
        let header = ChunkHeader {
            blob_hash: "00".into(),
            index: 0,
            total: 0,
            chunk_hash: chunk_hash(b""),
            len: 0,
        };
        let err = header.validate(b"").unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }
}
