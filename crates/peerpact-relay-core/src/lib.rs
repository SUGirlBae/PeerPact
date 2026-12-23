//! Runtime-independent signed relay wire and opaque mailbox invariants.
//! No networking, Tokio, filesystem or Cloudflare dependencies. Both the
//! standalone relay and hosted adapter share these exact protocol decisions.
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

/// Allowed clock skew for signed peer requests.
pub const AUTH_TS_WINDOW_MS: u64 = 300_000;
/// Maximum unacknowledged frames per mailbox in the native relay.
pub const MAILBOX_CAPACITY: usize = 1024;

/// Existing eight-character BLAKE3 fingerprint of a public signing key.
#[must_use]
pub fn fingerprint_from_pubkey(pk: &[u8; 32]) -> String {
    hex::encode(&blake3::hash(pk).as_bytes()[..4])
}
/// Canonical existing register proof.
#[must_use]
pub fn register_message(project: &str, peer: &str, ts: u64) -> String {
    format!("peerpact-relay-register-v1:{project}:{peer}:{ts}")
}
/// Canonical existing submit proof over the opaque ciphertext digest.
#[must_use]
pub fn submit_message(
    project: &str,
    from: &str,
    to: &str,
    watermark: u64,
    ciphertext_hash: &str,
) -> String {
    format!("peerpact-relay-submit-v1:{project}:{from}:{to}:{watermark}:{ciphertext_hash}")
}
/// Canonical existing drain, WS and ACK proof.
#[must_use]
pub fn action_message(
    action: &str,
    project: &str,
    peer: &str,
    ts: u64,
    watermark: Option<u64>,
) -> String {
    match watermark {
        Some(w) => format!("peerpact-relay-{action}-v1:{project}:{peer}:{ts}:{w}"),
        None => format!("peerpact-relay-{action}-v1:{project}:{peer}:{ts}"),
    }
}
/// Verify exactly the existing peer proof and fingerprint, against a caller
/// provided wall clock. The caller must separately enforce membership/pinning.
/// # Errors
/// Returns only static refusal text (never input material).
pub fn verify_peer_signature(
    pubkey_hex: &str,
    ts_ms: u64,
    sig_hex: &str,
    expected_fp: &str,
    message: &str,
    now: u64,
) -> Result<[u8; 32], &'static str> {
    if ts_ms.abs_diff(now) > AUTH_TS_WINDOW_MS {
        return Err("timestamp outside allowed window");
    }
    let pk_vec = hex::decode(pubkey_hex.trim()).map_err(|_| "invalid pubkey hex")?;
    let pk_bytes: [u8; 32] = pk_vec.try_into().map_err(|_| "pubkey must be 32 bytes")?;
    let key = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid ed25519 pubkey")?;
    if fingerprint_from_pubkey(&pk_bytes) != expected_fp {
        return Err("pubkey fingerprint does not match peer");
    }
    let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| "invalid signature hex")?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "signature must be 64 bytes")?;
    key.verify(message.as_bytes(), &Signature::from_bytes(&sig_bytes))
        .map_err(|_| "signature verification failed")?;
    Ok(pk_bytes)
}
/// Monotonic sender watermark acceptance.
#[must_use]
pub fn watermark_advances(last: u64, offered: u64) -> bool {
    offered > last
}
/// Next per-recipient delivery sequence, rejecting overflow.
#[must_use]
pub fn next_delivery_sequence(next: u64) -> Option<u64> {
    next.checked_add(1)
}
/// Monotonic cumulative ACK bounded by assigned delivery sequence.
#[must_use]
pub fn acknowledged(current: u64, assigned: u64, offered: u64) -> Option<u64> {
    (offered <= assigned).then_some(current.max(offered))
}
/// Existing case-sensitive BLAKE3 ciphertext hash.
#[must_use]
pub fn ciphertext_hash(ciphertext: &[u8]) -> String {
    blake3::hash(ciphertext).to_hex().to_string()
}

#[cfg(feature = "wasm")]
mod hosted;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn canonical_wire_and_real_signature() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let peer = fingerprint_from_pubkey(&pubkey);
        let ts = 1_800_000_000_000;
        let message = register_message("p", &peer, ts);
        assert_eq!(message, format!("peerpact-relay-register-v1:p:{peer}:{ts}"));
        let sig = hex::encode(key.sign(message.as_bytes()).to_bytes());
        assert_eq!(
            verify_peer_signature(&hex::encode(pubkey), ts, &sig, &peer, &message, ts),
            Ok(pubkey)
        );
        assert!(verify_peer_signature(
            &hex::encode(pubkey),
            ts,
            &sig,
            &peer,
            &message,
            ts + 300_001
        )
        .is_err());
        assert!(
            verify_peer_signature(&hex::encode(pubkey), ts, &sig, "deadbeef", &message, ts)
                .is_err()
        );
        assert_eq!(
            submit_message("p", "a", "b", 3, "hash"),
            "peerpact-relay-submit-v1:p:a:b:3:hash"
        );
        assert_eq!(
            action_message("ack", "p", "b", ts, Some(4)),
            format!("peerpact-relay-ack-v1:p:b:{ts}:4")
        );
    }
    #[test]
    fn replay_overflow_future_ack_and_idempotence() {
        assert!(!watermark_advances(5, 5));
        assert!(!watermark_advances(5, 4));
        assert!(watermark_advances(5, 6));
        assert_eq!(next_delivery_sequence(u64::MAX), None);
        assert_eq!(acknowledged(2, 4, 5), None);
        assert_eq!(acknowledged(2, 4, 1), Some(2));
        assert_eq!(acknowledged(2, 4, 4), Some(4));
    }
}
