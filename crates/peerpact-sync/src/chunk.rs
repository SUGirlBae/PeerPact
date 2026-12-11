//! Reassembly of a blob from 1 MiB chunks (spec §7.4, E4).
//!
//! The receiver holds a bitmap of what it has and asks for the rest. When the
//! last chunk lands it reassembles. Two things can go wrong at that point and
//! both must fail loudly:
//!
//! * **A duplicate index.** Two different payloads claiming chunk 3 means one of
//!   them is from a different file. Quietly keeping either one produces a file
//!   that is a chimera and hashes to nothing.
//! * **A missing index.** Concatenating what is present produces a *shorter*
//!   file with a valid-looking prefix. Hash verification catches it, but only if
//!   someone remembers to run it; refusing at assembly time catches it always.
//!
//! `chunk_index` is authoritative, not arrival order: chunks may arrive out of
//! order on independent streams and be perfectly valid.

use peerpact_proto::{chunk_hash, ErrorCode, ProtoError, CHUNK_BYTES};

/// Reassemble a blob from `(index, payload)` pairs.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] when an index appears twice, when an index
/// is missing, when the count does not match `total_chunks`, when `total_chunks`
/// is zero, or when an index is not below `total_chunks`. Returns
/// [`ErrorCode::VersionUnsupported`] when a chunk is larger than [`CHUNK_BYTES`].
pub fn assemble(chunks: &[(u32, Vec<u8>)], total_chunks: u32) -> Result<Vec<u8>, ProtoError> {
    assemble_inner(chunks, total_chunks, None, None)
}

/// Reassemble and verify every chunk against its announced BLAKE3 digest.
///
/// # Errors
///
/// Returns everything [`assemble`] does, plus [`ErrorCode::HashMismatch`] when
/// `chunk_hashes` does not have one entry per chunk or a digest does not match
/// its payload.
pub fn assemble_with_chunk_hashes(
    chunks: &[(u32, Vec<u8>)],
    total_chunks: u32,
    chunk_hashes: &[String],
) -> Result<Vec<u8>, ProtoError> {
    assemble_inner(chunks, total_chunks, Some(chunk_hashes), None)
}

/// Reassemble and verify the finished blob against the manifest digest.
///
/// # Errors
///
/// Returns everything [`assemble`] does, plus [`ErrorCode::HashMismatch`] when the
/// joined bytes do not hash to `expected_blob_hash`.
pub fn assemble_verified(
    chunks: &[(u32, Vec<u8>)],
    total_chunks: u32,
    expected_blob_hash: &str,
) -> Result<Vec<u8>, ProtoError> {
    assemble_inner(chunks, total_chunks, None, Some(expected_blob_hash))
}

fn assemble_inner(
    chunks: &[(u32, Vec<u8>)],
    total_chunks: u32,
    chunk_hashes: Option<&[String]>,
    expected_blob_hash: Option<&str>,
) -> Result<Vec<u8>, ProtoError> {
    if total_chunks == 0 {
        return Err(ProtoError::new(
            ErrorCode::HashMismatch,
            "cannot assemble a blob that declares zero chunks",
        ));
    }

    let total = usize::try_from(total_chunks).map_err(|_| {
        ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("chunk count {total_chunks} does not fit in memory"),
        )
    })?;

    if chunks.len() != total {
        return Err(ProtoError::new(
            ErrorCode::HashMismatch,
            format!("expected {total_chunks} chunks, received {}", chunks.len()),
        ));
    }

    if let Some(hashes) = chunk_hashes {
        if hashes.len() != total {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!(
                    "expected {total_chunks} chunk digests, received {}",
                    hashes.len()
                ),
            ));
        }
    }

    // `taken[i]` is set when chunk i arrived. It is the duplicate detector and
    // the missing-index detector at the same time.
    let mut taken = vec![false; total];
    let mut ordered: Vec<Option<&[u8]>> = vec![None; total];

    for (index, payload) in chunks {
        let slot = usize::try_from(*index).map_err(|_| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("chunk index {index} is not usable"),
            )
        })?;
        let Some(is_taken) = taken.get_mut(slot) else {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!("chunk index {index} is not below total {total_chunks}"),
            ));
        };
        if *is_taken {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!("chunk index {index} arrived more than once"),
            ));
        }
        *is_taken = true;

        if payload.len() > CHUNK_BYTES {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!(
                    "chunk {index} carries {} bytes, limit {CHUNK_BYTES}",
                    payload.len()
                ),
            ));
        }

        if let Some(hashes) = chunk_hashes {
            let Some(expected) = hashes.get(slot) else {
                return Err(ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("no digest for chunk {index}"),
                ));
            };
            let actual = chunk_hash(payload);
            if &actual != expected {
                return Err(ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("chunk {index} digest {actual} does not match {expected}"),
                ));
            }
        }

        if let Some(cell) = ordered.get_mut(slot) {
            *cell = Some(payload.as_slice());
        }
    }

    if let Some(missing) = taken.iter().position(|flag| !flag) {
        return Err(ProtoError::new(
            ErrorCode::HashMismatch,
            format!("chunk {missing} is missing from the transfer"),
        ));
    }

    let capacity: usize = ordered.iter().flatten().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(capacity);
    for (index, payload) in ordered.iter().enumerate() {
        match payload {
            Some(bytes) => out.extend_from_slice(bytes),
            None => {
                return Err(ProtoError::new(
                    ErrorCode::HashMismatch,
                    format!("chunk {index} is missing from the transfer"),
                ))
            }
        }
    }

    if let Some(expected) = expected_blob_hash {
        let actual = chunk_hash(&out);
        if actual != expected {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!("assembled blob digest {actual} does not match {expected}"),
            ));
        }
    }

    Ok(out)
}

/// Split a blob into `(index, payload)` chunks; the inverse of [`assemble`].
#[must_use]
pub fn split(bytes: &[u8]) -> Vec<(u32, Vec<u8>)> {
    if bytes.is_empty() {
        return vec![(0, Vec::new())];
    }
    bytes
        .chunks(CHUNK_BYTES)
        .enumerate()
        .map(|(index, payload)| (u32::try_from(index).unwrap_or(u32::MAX), payload.to_vec()))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn split_then_assemble_roundtrips() {
        let blob = vec![3u8; CHUNK_BYTES * 2 + 17];
        let parts = split(&blob);
        assert_eq!(parts.len(), 3);
        let joined = assemble(&parts, 3).unwrap();
        assert_eq!(joined, blob);
    }

    #[test]
    fn empty_blob_is_one_empty_chunk() {
        let parts = split(&[]);
        assert_eq!(parts, vec![(0, Vec::new())]);
        assert!(assemble(&parts, 1).unwrap().is_empty());
    }

    #[test]
    fn duplicate_index_is_rejected() {
        let err = assemble(
            &[
                (0, b"a".to_vec()),
                (1, b"b".to_vec()),
                (1, b"b2".to_vec()),
                (3, b"d".to_vec()),
            ],
            4,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn missing_index_is_rejected() {
        let err = assemble(
            &[(0, b"a".to_vec()), (2, b"c".to_vec()), (3, b"d".to_vec())],
            4,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn index_beyond_total_is_rejected() {
        let err = assemble(&[(0, b"a".to_vec()), (4, b"e".to_vec())], 2).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn out_of_order_arrival_is_fine() {
        let joined = assemble(
            &[(2, b"c".to_vec()), (0, b"a".to_vec()), (1, b"b".to_vec())],
            3,
        )
        .unwrap();
        assert_eq!(joined, b"abc");
    }

    #[test]
    fn zero_total_is_rejected() {
        let err = assemble(&[], 0).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }
}
