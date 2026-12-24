//! Experimental cryptographic primitives for an operator-approved pinned-session repair.
//!
//! A proposal, reply and confirmation authenticate fresh ephemeral agreement, independently
//! of the old traffic session. These primitives do NOT authorize membership, consent,
//! revocation, replay persistence, or installation of a traffic session. A caller must
//! enforce those policies with an atomic durable journal and a fenced transport before
//! using any candidate. No network or persistence entry point is provided here.

use crate::identity::{fingerprint_of, Identity, PublicIdentity};
use crate::session::{direction_for_pair, open, seal, Session, SessionKeys, SessionSnapshot};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

const MAX_TTL_MS: u64 = 600_000;
const ZERO_NONCE: [u8; 12] = [0; 12];

mod commit;
mod protected;
pub use commit::{RepairCommitBinding, RepairCommitReceipt};
pub use protected::{
    ProtectedInitiatorStage, ProtectedProposalBinding, ProtectedRepairBytes, ProtectedReplyBinding,
    ProtectedResponderStage,
};

/// Failure of authentication, freshness, or key confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("repair authentication rejected")]
pub struct RepairRejected;

/// The exact identities and project pinned by the operator, in proposal/reply order.
/// This must come from authoritative local state, never from received envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairScope {
    project: String,
    initiator: PublicIdentity,
    responder: PublicIdentity,
    bound_pair_digest: [u8; 32],
}

impl RepairScope {
    /// Construct scope from independently verified existing local pin and pairing data.
    /// Does not itself grant any permissions.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when scope identifiers, identities, or digest are invalid.
    pub fn new(
        project: String,
        initiator: PublicIdentity,
        responder: PublicIdentity,
        bound_pair_digest: [u8; 32],
    ) -> Result<Self, RepairRejected> {
        let scope = Self {
            project,
            initiator,
            responder,
            bound_pair_digest,
        };
        scope.validate()?;
        Ok(scope)
    }

    fn validate(&self) -> Result<(), RepairRejected> {
        if self.project.is_empty()
            || self.project.len() > 256
            || self.initiator.fingerprint == self.responder.fingerprint
            || self.bound_pair_digest == [0; 32]
        {
            return Err(RepairRejected);
        }
        for identity in [&self.initiator, &self.responder] {
            let signing = canonical_key(&identity.signing_key)?;
            let _ = strict_verifying_key(identity)?;
            let _ = canonical_key(&identity.static_key)?;
            if fingerprint_of(&signing) != identity.fingerprint {
                return Err(RepairRejected);
            }
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RepairRejected> {
        self.validate()?;
        out.extend_from_slice(&(self.project.len() as u32).to_be_bytes());
        out.extend_from_slice(self.project.as_bytes());
        for identity in [&self.initiator, &self.responder] {
            out.extend_from_slice(identity.fingerprint.as_bytes());
            out.extend_from_slice(&canonical_key(&identity.signing_key)?);
            out.extend_from_slice(&canonical_key(&identity.static_key)?);
        }
        out.extend_from_slice(&self.bound_pair_digest);
        Ok(())
    }
}

fn canonical_key(s: &str) -> Result<[u8; 32], RepairRejected> {
    if s.len() != 64 || s.bytes().any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RepairRejected);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|_| RepairRejected)?;
    Ok(out)
}

fn strict_verifying_key(identity: &PublicIdentity) -> Result<VerifyingKey, RepairRejected> {
    let encoded = canonical_key(&identity.signing_key)?;
    let key = VerifyingKey::from_bytes(&encoded).map_err(|_| RepairRejected)?;
    if key.is_weak() {
        return Err(RepairRejected);
    }
    Ok(key)
}

fn sign(identity: &Identity, bytes: &[u8]) -> String {
    hex::encode(identity.sign(bytes))
}

fn verify(identity: &PublicIdentity, bytes: &[u8], signature: &str) -> Result<(), RepairRejected> {
    if signature.len() != 128
        || signature
            .bytes()
            .any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RepairRejected);
    }
    let mut raw = [0u8; 64];
    hex::decode_to_slice(signature, &mut raw).map_err(|_| RepairRejected)?;
    strict_verifying_key(identity)?
        .verify_strict(bytes, &Signature::from_bytes(&raw))
        .map_err(|_| RepairRejected)
}

fn check_time(created: u64, expires: u64, now: u64) -> Result<(), RepairRejected> {
    if created > now || now >= expires || expires.saturating_sub(created) > MAX_TTL_MS {
        return Err(RepairRejected);
    }
    Ok(())
}

fn random_nonce() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// A signed repair proposal. Only public data is serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairProposal {
    scope: RepairScope,
    nonce: [u8; 32],
    initiator_generation: u64,
    initiator_ephemeral: [u8; 32],
    created_ms: u64,
    expires_ms: u64,
    signature: String,
}

impl RepairProposal {
    fn unsigned_bytes(&self) -> Result<Vec<u8>, RepairRejected> {
        let mut out = b"peerpact-pinned-repair-proposal-v1".to_vec();
        self.scope.encode(&mut out)?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.initiator_generation.to_be_bytes());
        out.extend_from_slice(&self.initiator_ephemeral);
        out.extend_from_slice(&self.created_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_ms.to_be_bytes());
        Ok(out)
    }

    fn verify(&self, scope: &RepairScope, floor: u64, now: u64) -> Result<(), RepairRejected> {
        if &self.scope != scope || self.nonce == [0; 32] || self.initiator_generation <= floor {
            return Err(RepairRejected);
        }
        check_time(self.created_ms, self.expires_ms, now)?;
        verify(&scope.initiator, &self.unsigned_bytes()?, &self.signature)
    }

    fn digest(&self) -> Result<[u8; 32], RepairRejected> {
        let mut bytes = self.unsigned_bytes()?;
        bytes.extend_from_slice(self.signature.as_bytes());
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

/// A signed reply bound to the exact proposal, with responder key confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairReply {
    proposal_digest: [u8; 32],
    responder_nonce: [u8; 32],
    responder_generation: u64,
    responder_ephemeral: [u8; 32],
    signature: String,
    confirmation: [u8; 16],
}

impl RepairReply {
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut out = b"peerpact-pinned-repair-reply-v1".to_vec();
        out.extend_from_slice(&self.proposal_digest);
        out.extend_from_slice(&self.responder_nonce);
        out.extend_from_slice(&self.responder_generation.to_be_bytes());
        out.extend_from_slice(&self.responder_ephemeral);
        out
    }

    fn digest(&self) -> [u8; 32] {
        let mut bytes = self.unsigned_bytes();
        bytes.extend_from_slice(self.signature.as_bytes());
        *blake3::hash(&bytes).as_bytes()
    }
}

/// Initiator key confirmation. Not proof of remote durable commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairConfirmation {
    transcript_digest: [u8; 32],
    confirmation: [u8; 16],
    signature: String,
}

impl RepairConfirmation {
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut out = b"peerpact-pinned-repair-confirm-v1".to_vec();
        out.extend_from_slice(&self.transcript_digest);
        out.extend_from_slice(&self.confirmation);
        out
    }
}

/// Volatile initiator handshaking state. Never serialize or log the secret.
pub struct RepairInitiator {
    proposal: RepairProposal,
    secret: EphemeralSecret,
}

impl std::fmt::Debug for RepairInitiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepairInitiator(<redacted>)")
    }
}

/// Volatile responder staging state. Never serialize or log confirmation keys.
pub struct RepairResponder {
    scope: RepairScope,
    transcript: [u8; 32],
    created_ms: u64,
    expires_ms: u64,
    confirmation_key: Zeroizing<[u8; 32]>,
    candidate: RepairCandidate,
}

impl std::fmt::Debug for RepairResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepairResponder(<redacted>)")
    }
}

/// Authenticated *candidate* traffic state. It is not an active session.
/// The caller must commit it through a future durable fenced repair protocol.
pub struct RepairCandidate {
    snapshot: SessionSnapshot,
    commit_binding: Option<RepairCommitBinding>,
    commit_confirmation: Option<RepairConfirmation>,
}

impl std::fmt::Debug for RepairCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepairCandidate(<redacted>)")
    }
}

impl RepairCandidate {
    /// Borrow candidate state for atomic protected persistence, not direct installation.
    pub fn snapshot(&self) -> &SessionSnapshot {
        &self.snapshot
    }
}

struct Derived {
    i_confirm: Zeroizing<[u8; 32]>,
    r_confirm: Zeroizing<[u8; 32]>,
    keys: SessionKeys,
    transcript: [u8; 32],
}

fn derive(
    secret: EphemeralSecret,
    remote_eph: [u8; 32],
    proposal: &RepairProposal,
    reply: &RepairReply,
) -> Result<Derived, RepairRejected> {
    let shared = secret.diffie_hellman(&PublicKey::from(remote_eph));
    derive_shared(shared.as_bytes(), proposal, reply)
}

// Shared by the original consumed EphemeralSecret API and the isolated,
// explicitly protected one-attempt stage. Keep the exact transcript/KDF.
fn derive_shared(
    shared: &[u8; 32],
    proposal: &RepairProposal,
    reply: &RepairReply,
) -> Result<Derived, RepairRejected> {
    if bool::from(shared.ct_eq(&[0; 32])) {
        return Err(RepairRejected);
    }
    let mut transcript = blake3::Hasher::new();
    transcript.update(b"peerpact-pinned-repair-transcript-v1");
    transcript.update(&proposal.digest()?);
    transcript.update(&reply.digest());
    let transcript = *transcript.finalize().as_bytes();
    let scope = &proposal.scope;
    let keys = SessionKeys::derive_salted(
        shared,
        &transcript,
        &scope.initiator.fingerprint,
        &scope.responder.fingerprint,
        &proposal.initiator_ephemeral,
        &reply.responder_ephemeral,
    )
    .map_err(|_| RepairRejected)?;
    let hkdf = Hkdf::<Sha256>::new(Some(&transcript), shared);
    let mut i_confirm = Zeroizing::new([0u8; 32]);
    let mut r_confirm = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"peerpact-pinned-repair-confirm-i-v1", &mut *i_confirm)
        .map_err(|_| RepairRejected)?;
    hkdf.expand(b"peerpact-pinned-repair-confirm-r-v1", &mut *r_confirm)
        .map_err(|_| RepairRejected)?;
    Ok(Derived {
        i_confirm,
        r_confirm,
        keys,
        transcript,
    })
}

// One AEAD tag per independent, transcript- and direction-specific key. No traffic
// key, raw derived key or old counter is used. A deterministic retry returns the
// same bytes for the same transcript, never a different plaintext under this key.
fn confirm_tag(key: &[u8; 32], transcript: &[u8; 32]) -> Result<[u8; 16], RepairRejected> {
    seal(key, &ZERO_NONCE, transcript, &[])
        .map_err(|_| RepairRejected)?
        .try_into()
        .map_err(|_| RepairRejected)
}

fn verify_tag(key: &[u8; 32], transcript: &[u8; 32], tag: &[u8; 16]) -> Result<(), RepairRejected> {
    let plaintext = open(key, &ZERO_NONCE, transcript, tag).map_err(|_| RepairRejected)?;
    if !plaintext.is_empty() {
        return Err(RepairRejected);
    }
    Ok(())
}

fn candidate(keys: SessionKeys, own: &PublicIdentity, other: &PublicIdentity) -> RepairCandidate {
    let session = Session::new(
        keys,
        direction_for_pair(&own.fingerprint, &other.fingerprint),
    );
    RepairCandidate {
        snapshot: session.snapshot(),
        commit_binding: None,
        commit_confirmation: None,
    }
}

impl RepairInitiator {
    /// Start a volatile proposal for an explicitly authorized existing pair.
    /// The caller reserves generation durably before export. Expiry is at most ten minutes.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when scope, identity, generation, or lifetime is invalid.
    pub fn propose(
        own: &Identity,
        scope: RepairScope,
        generation: u64,
        now: u64,
        expires: u64,
    ) -> Result<(Self, RepairProposal), RepairRejected> {
        scope.validate()?;
        if own.public() != scope.initiator || generation == 0 {
            return Err(RepairRejected);
        }
        check_time(now, expires, now)?;
        let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let mut proposal = RepairProposal {
            scope,
            nonce: random_nonce(),
            initiator_generation: generation,
            initiator_ephemeral: PublicKey::from(&secret).to_bytes(),
            created_ms: now,
            expires_ms: expires,
            signature: String::new(),
        };
        proposal.signature = sign(own, &proposal.unsigned_bytes()?);
        Ok((
            Self {
                proposal: proposal.clone(),
                secret,
            },
            proposal,
        ))
    }

    /// Authenticate reply and generate initiator key confirmation.
    /// The caller supplies the durable responder generation high-water mark.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when authentication, generation floor, or expiry fails.
    pub fn confirm(
        self,
        own: &Identity,
        reply: &RepairReply,
        remote_floor: u64,
        now: u64,
    ) -> Result<(RepairCandidate, RepairConfirmation), RepairRejected> {
        let scope = &self.proposal.scope;
        if own.public() != scope.initiator
            || reply.proposal_digest != self.proposal.digest()?
            || reply.responder_nonce == [0; 32]
            || reply.responder_generation <= remote_floor
        {
            return Err(RepairRejected);
        }
        check_time(self.proposal.created_ms, self.proposal.expires_ms, now)?;
        verify(&scope.responder, &reply.unsigned_bytes(), &reply.signature)?;
        let derived = derive(
            self.secret,
            reply.responder_ephemeral,
            &self.proposal,
            reply,
        )?;
        verify_tag(&derived.r_confirm, &derived.transcript, &reply.confirmation)?;
        let mut confirmation = RepairConfirmation {
            transcript_digest: derived.transcript,
            confirmation: confirm_tag(&derived.i_confirm, &derived.transcript)?,
            signature: String::new(),
        };
        confirmation.signature = sign(own, &confirmation.unsigned_bytes());
        Ok((
            candidate(derived.keys, &scope.initiator, &scope.responder),
            confirmation,
        ))
    }
}

impl RepairResponder {
    /// Respond only after separately authenticated local operator consent.
    /// Scope and the remote generation high-water mark come from durable local state.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when proposal verification or local identity fails.
    pub fn respond(
        own: &Identity,
        expected_scope: &RepairScope,
        proposal: &RepairProposal,
        remote_floor: u64,
        own_generation: u64,
        now: u64,
    ) -> Result<(Self, RepairReply), RepairRejected> {
        if own.public() != expected_scope.responder || own_generation == 0 {
            return Err(RepairRejected);
        }
        proposal.verify(expected_scope, remote_floor, now)?;
        let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let mut reply = RepairReply {
            proposal_digest: proposal.digest()?,
            responder_nonce: random_nonce(),
            responder_generation: own_generation,
            responder_ephemeral: PublicKey::from(&secret).to_bytes(),
            signature: String::new(),
            confirmation: [0; 16],
        };
        reply.signature = sign(own, &reply.unsigned_bytes());
        let derived = derive(secret, proposal.initiator_ephemeral, proposal, &reply)?;
        reply.confirmation = confirm_tag(&derived.r_confirm, &derived.transcript)?;
        Ok((
            Self {
                scope: expected_scope.clone(),
                transcript: derived.transcript,
                created_ms: proposal.created_ms,
                expires_ms: proposal.expires_ms,
                confirmation_key: derived.i_confirm,
                candidate: candidate(
                    derived.keys,
                    &expected_scope.responder,
                    &expected_scope.initiator,
                ),
            },
            reply,
        ))
    }

    /// Authenticate initiator confirmation and obtain a staged candidate.
    /// This volatile phase must not be used as a durable commit decision.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when confirmation signature, tag, or expiry fails.
    pub fn finish(
        self,
        confirmation: &RepairConfirmation,
        now: u64,
    ) -> Result<RepairCandidate, RepairRejected> {
        check_time(self.created_ms, self.expires_ms, now)?;
        if confirmation.transcript_digest != self.transcript {
            return Err(RepairRejected);
        }
        verify(
            &self.scope.initiator,
            &confirmation.unsigned_bytes(),
            &confirmation.signature,
        )?;
        verify_tag(
            &self.confirmation_key,
            &self.transcript,
            &confirmation.confirmation,
        )?;
        Ok(self.candidate)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn fixture() -> (Identity, Identity, RepairScope) {
        let a = Identity::generate();
        let b = Identity::generate();
        let scope =
            RepairScope::new("synthetic-project".into(), a.public(), b.public(), [3; 32]).unwrap();
        (a, b, scope)
    }

    #[test]
    fn independent_of_mismatched_old_traffic() {
        let (a, b, scope) = fixture();
        let mut old_a = Session::from_snapshot(&SessionSnapshot {
            initiator_to_responder: [1; 32],
            responder_to_initiator: [2; 32],
            send: direction_for_pair(&a.fingerprint(), &b.fingerprint()),
            send_counter: 16,
            recv_counter: 14,
        });
        let mut old_b = Session::from_snapshot(&SessionSnapshot {
            initiator_to_responder: [4; 32],
            responder_to_initiator: [5; 32],
            send: direction_for_pair(&b.fingerprint(), &a.fingerprint()),
            send_counter: 999_999,
            recv_counter: 16,
        });
        let old_packet = old_a.seal_frame(b"board", b"old").unwrap();
        assert!(old_b.open_frame(b"board", &old_packet).is_err());
        let old_a_before = old_a.snapshot();
        let old_b_before = old_b.snapshot();
        let (initiator, proposal) =
            RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
        let (responder, reply) =
            RepairResponder::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
        let (candidate_a, confirm) = initiator.confirm(&a, &reply, 20, 130).unwrap();
        let candidate_b = responder.finish(&confirm, 140).unwrap();
        assert_eq!(old_a.snapshot(), old_a_before);
        assert_eq!(old_b.snapshot(), old_b_before);
        assert_eq!(candidate_a.snapshot().send_counter, 0);
        assert_eq!(candidate_b.snapshot().recv_counter, 0);
        let mut new_a = Session::from_snapshot(candidate_a.snapshot());
        let mut new_b = Session::from_snapshot(candidate_b.snapshot());
        assert!(new_b.open_frame(b"board", &old_packet).is_err());
        let msg = new_a.seal_frame(b"board", b"new").unwrap();
        assert_eq!(new_b.open_frame(b"board", &msg).unwrap(), b"new");
        assert!(new_b.open_frame(b"board", &msg).is_err());
        let reply = new_b.seal_frame(b"board", b"reply").unwrap();
        assert_eq!(new_a.open_frame(b"board", &reply).unwrap(), b"reply");
    }

    #[test]
    fn rejects_wrong_scope_pins_generation_and_time() {
        let (a, b, scope) = fixture();
        let (_state, proposal) = RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
        let mut changed = scope.clone();
        changed.project = "different".into();
        assert!(RepairResponder::respond(&b, &changed, &proposal, 6, 1, 120).is_err());
        changed = scope.clone();
        changed.bound_pair_digest[0] ^= 1;
        assert!(RepairResponder::respond(&b, &changed, &proposal, 6, 1, 120).is_err());
        changed = scope.clone();
        changed.initiator.static_key = Identity::generate().public().static_key;
        assert!(RepairResponder::respond(&b, &changed, &proposal, 6, 1, 120).is_err());
        assert!(RepairResponder::respond(&a, &scope, &proposal, 6, 1, 120).is_err());
        assert!(RepairResponder::respond(&b, &scope, &proposal, 7, 1, 120).is_err());
        assert!(RepairResponder::respond(&b, &scope, &proposal, 6, 1, 500).is_err());
        assert!(RepairResponder::respond(&b, &scope, &proposal, 6, 1, 99).is_err());
        assert!(RepairInitiator::propose(&a, scope, 7, 100, 600_101).is_err());
    }

    #[test]
    fn rejects_tampered_proposal_nonce_and_low_order_even_when_signed() {
        let (a, b, scope) = fixture();
        let (_state, mut proposal) =
            RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
        proposal.nonce[0] ^= 1;
        assert!(RepairResponder::respond(&b, &scope, &proposal, 6, 1, 120).is_err());
        proposal.initiator_ephemeral = [0; 32];
        proposal.signature = sign(&a, &proposal.unsigned_bytes().unwrap());
        assert!(RepairResponder::respond(&b, &scope, &proposal, 6, 1, 120).is_err());
        proposal.initiator_ephemeral[0] = 1;
        proposal.signature = sign(&a, &proposal.unsigned_bytes().unwrap());
        assert!(RepairResponder::respond(&b, &scope, &proposal, 6, 1, 120).is_err());
    }

    #[test]
    fn rejects_replayed_reply_and_invalid_responder_confirmation() {
        let (a, b, scope) = fixture();
        let (state, _proposal) = RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
        let (_other, new_proposal) =
            RepairInitiator::propose(&a, scope.clone(), 8, 100, 500).unwrap();
        let (_responder, reply) =
            RepairResponder::respond(&b, &scope, &new_proposal, 6, 21, 120).unwrap();
        assert!(state.confirm(&a, &reply, 20, 130).is_err());

        let (state, proposal) = RepairInitiator::propose(&a, scope.clone(), 9, 100, 500).unwrap();
        let (_responder, reply) =
            RepairResponder::respond(&b, &scope, &proposal, 8, 21, 120).unwrap();
        assert!(state.confirm(&a, &reply, 21, 130).is_err());

        let (state, proposal) = RepairInitiator::propose(&a, scope.clone(), 9, 100, 500).unwrap();
        let (_responder, mut reply) =
            RepairResponder::respond(&b, &scope, &proposal, 8, 22, 120).unwrap();
        reply.confirmation[0] ^= 1;
        assert!(state.confirm(&a, &reply, 21, 130).is_err());
    }

    #[test]
    fn rejects_initiator_confirmation_even_if_bad_tag_is_signed() {
        let (a, b, scope) = fixture();
        let (state, proposal) = RepairInitiator::propose(&a, scope.clone(), 9, 100, 500).unwrap();
        let (responder, reply) =
            RepairResponder::respond(&b, &scope, &proposal, 8, 22, 120).unwrap();
        let (_candidate, mut confirmation) = state.confirm(&a, &reply, 21, 130).unwrap();
        confirmation.confirmation[0] ^= 1;
        confirmation.signature = sign(&a, &confirmation.unsigned_bytes());
        assert!(responder.finish(&confirmation, 140).is_err());
    }

    #[test]
    fn rejects_weak_signing_identity_in_scope() {
        let (a, _b, mut scope) = fixture();
        // Compressed Edwards identity: a valid curve point of small order.
        let mut weak_key = [0; 32];
        weak_key[0] = 1;
        scope.responder.signing_key = hex::encode(weak_key);
        scope.responder.fingerprint = fingerprint_of(&weak_key);
        assert!(strict_verifying_key(&scope.responder).is_err());
        assert!(RepairScope::new(
            scope.project,
            a.public(),
            scope.responder,
            scope.bound_pair_digest,
        )
        .is_err());
    }

    #[test]
    fn rejects_signed_low_order_responder_ephemeral() {
        let (a, b, scope) = fixture();
        for low_order in [[0; 32], {
            let mut point = [0; 32];
            point[0] = 1;
            point
        }] {
            let (state, proposal) =
                RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
            let (_responder, mut reply) =
                RepairResponder::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
            reply.responder_ephemeral = low_order;
            reply.signature = sign(&b, &reply.unsigned_bytes());
            // Signature succeeds; the initiator must nevertheless reject the response.
            assert!(verify(&scope.responder, &reply.unsigned_bytes(), &reply.signature).is_ok());
            let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
            assert!(derive(secret, low_order, &proposal, &reply).is_err());
            assert!(state.confirm(&a, &reply, 20, 130).is_err());
        }
    }

    #[test]
    fn rejects_confirmation_outside_proposal_window() {
        let (a, b, scope) = fixture();
        for now in [99, 500, 501] {
            let (state, proposal) =
                RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
            let (responder, reply) =
                RepairResponder::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
            let (_candidate, confirmation) = state.confirm(&a, &reply, 20, 130).unwrap();
            assert!(responder.finish(&confirmation, now).is_err());
        }
        for now in [99, 500] {
            let (state, proposal) =
                RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
            let (_responder, reply) =
                RepairResponder::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
            assert!(state.confirm(&a, &reply, 20, now).is_err());
        }
    }

    #[test]
    fn public_wire_roundtrip_and_signature_tampering() {
        let (a, b, scope) = fixture();
        let (state, proposal) = RepairInitiator::propose(&a, scope.clone(), 7, 100, 500).unwrap();
        let wire = serde_json::to_vec(&proposal).unwrap();
        let decoded: RepairProposal = serde_json::from_slice(&wire).unwrap();
        assert_eq!(proposal, decoded);
        for bad in ["00".repeat(63), "GG".repeat(64), "00".repeat(64)] {
            let mut tampered = decoded.clone();
            tampered.signature = bad;
            assert!(RepairResponder::respond(&b, &scope, &tampered, 6, 21, 120).is_err());
        }
        let (responder, reply) =
            RepairResponder::respond(&b, &scope, &decoded, 6, 21, 120).unwrap();
        let decoded_reply: RepairReply =
            serde_json::from_slice(&serde_json::to_vec(&reply).unwrap()).unwrap();
        assert_eq!(reply, decoded_reply);
        let (candidate_a, confirmation) = state.confirm(&a, &decoded_reply, 20, 130).unwrap();
        let decoded_confirmation: RepairConfirmation =
            serde_json::from_slice(&serde_json::to_vec(&confirmation).unwrap()).unwrap();
        assert_eq!(confirmation, decoded_confirmation);
        let candidate_b = responder.finish(&decoded_confirmation, 499).unwrap();
        let mut new_a = Session::from_snapshot(candidate_a.snapshot());
        let mut new_b = Session::from_snapshot(candidate_b.snapshot());
        let frame = new_a.seal_frame(b"wire", b"verified").unwrap();
        assert_eq!(new_b.open_frame(b"wire", &frame).unwrap(), b"verified");
        for bad in ["00".repeat(63), "GG".repeat(64), "00".repeat(64)] {
            let (state, proposal) =
                RepairInitiator::propose(&a, scope.clone(), 8, 100, 500).unwrap();
            let (_responder, mut reply) =
                RepairResponder::respond(&b, &scope, &proposal, 7, 22, 120).unwrap();
            reply.signature = bad.clone();
            assert!(state.confirm(&a, &reply, 21, 130).is_err());

            let (state, proposal) =
                RepairInitiator::propose(&a, scope.clone(), 8, 100, 500).unwrap();
            let (responder, reply) =
                RepairResponder::respond(&b, &scope, &proposal, 7, 22, 120).unwrap();
            let (_candidate, mut confirmation) = state.confirm(&a, &reply, 21, 130).unwrap();
            confirmation.signature = bad;
            assert!(responder.finish(&confirmation, 140).is_err());
        }
    }
}
