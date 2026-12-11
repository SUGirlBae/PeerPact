//! Chunk order and reassembly tests (spec M5 step 1, E4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::{chunk_hash, ErrorCode, CHUNK_BYTES};
use peerpact_sync::{assemble, assemble_verified, assemble_with_chunk_hashes, chunk::split};

#[test]
fn reassembles_identical_bytes() {
    let blob: Vec<u8> = (0..(CHUNK_BYTES * 2 + 9))
        .map(|i| (i % 251) as u8)
        .collect();
    let parts = split(&blob);
    assert_eq!(parts.len(), 3);
    assert_eq!(assemble(&parts, 3).unwrap(), blob);
}

#[test]
fn duplicate_and_missing_index_detected() {
    // The E4 case: right bytes, wrong chunk index, plus a gap.
    let chunks = vec![
        (0u32, b"a".to_vec()),
        (1u32, b"b".to_vec()),
        (1u32, b"b2".to_vec()),
        (3u32, b"d".to_vec()),
    ];
    let err = assemble(&chunks, 4).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);

    // A pure gap, with no duplicate.
    let gapped = vec![(0u32, b"a".to_vec()), (2u32, b"c".to_vec())];
    let err = assemble(&gapped, 3).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);
}

#[test]
fn chunk_hash_mismatch_detected() {
    let blob = vec![7u8; CHUNK_BYTES + 5];
    let parts = split(&blob);
    let mut hashes: Vec<String> = parts.iter().map(|(_, p)| chunk_hash(p)).collect();
    hashes[0] = chunk_hash(b"something else");

    let err = assemble_with_chunk_hashes(&parts, 2, &hashes).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);
}

#[test]
fn matching_chunk_hashes_pass() {
    let blob = vec![1u8; CHUNK_BYTES + 1];
    let parts = split(&blob);
    let hashes: Vec<String> = parts.iter().map(|(_, p)| chunk_hash(p)).collect();
    assert_eq!(
        assemble_with_chunk_hashes(&parts, 2, &hashes).unwrap(),
        blob
    );
}

#[test]
fn blob_hash_is_verified_end_to_end() {
    let blob = b"hello world".to_vec();
    let parts = split(&blob);
    let good = chunk_hash(&blob);
    assert_eq!(assemble_verified(&parts, 1, &good).unwrap(), blob);

    let bad = chunk_hash(b"hello worlds");
    let err = assemble_verified(&parts, 1, &bad).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);
}

#[test]
fn out_of_order_chunks_are_ordered_by_index() {
    let chunks = vec![
        (2u32, b"c".to_vec()),
        (0u32, b"a".to_vec()),
        (1u32, b"b".to_vec()),
    ];
    assert_eq!(assemble(&chunks, 3).unwrap(), b"abc");
}

#[test]
fn count_mismatch_is_rejected() {
    let chunks = vec![(0u32, b"a".to_vec())];
    let err = assemble(&chunks, 2).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);
}
