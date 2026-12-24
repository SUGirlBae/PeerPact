//! Explicit protected, single-attempt repair stages.
//!
//! The ordinary volatile APIs are unchanged. A fresh X25519 StaticSecret is
//! used only to allow the *same* ephemeral agreement to survive an offline
//! process restart. It is never a node static key. Ownership is consumed
//! on export or confirmation. Across restarts, the caller MUST enforce a
//! durable one-attempt CAS journal, including the exact reply envelope digest
//! BEFORE initiator confirmation. No filesystem or network entry point exists.
//!
//! The fixed blob is SECRET material, not an Auth Card, request, response,
//! public journal, or log. The caller must use independently reviewed protected
//! storage with confidentiality, integrity, strict ACL, rollback prevention,
//! atomic phase binding and terminal secret removal. This module deliberately
//! provides no generic Serialize/Deserialize, Clone, Debug, or display trait
//! for stages/blob. Zeroization is best effort memory hygiene, not a disk eraser.

use super::*;
use x25519_dalek::StaticSecret;

const MAGIC: &[u8; 8] = b"PPREPR01";
const INITIATOR: u8 = 1;
const RESPONDER: u8 = 2;
const STAGE_BYTES: usize = 113;
const SCALAR_OFFSET: usize = 81;

/// Canonical signed proposal binding. Public metadata only.
/// Must be obtained independently from the durable authorized journal on restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedProposalBinding {
    /// Digest of the complete canonical signed proposal, including pins/project.
    pub digest: [u8; 32],
    /// Exact initiator generation already reserved in the journal.
    pub generation: u64,
}

/// Canonical reply envelope binding, including the responder confirmation tag.
/// Public metadata, not an authorization capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedReplyBinding {
    /// Domain-separated digest of the exact signed reply and confirmation tag.
    pub digest: [u8; 32],
    /// Exact responder generation already authorized in the journal.
    pub generation: u64,
}

impl RepairProposal {
    /// Signed proposal expiration, for the operator's tighter local reservation check.
    /// This accessor alone does not verify the proposal or confer authorization.
    pub fn protected_expires_at_ms(&self) -> u64 {
        self.expires_ms
    }

    /// Compute metadata for the exact proposal journal record.
    /// Does not verify signature, consent, membership, or generation freshness.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when proposal encoding or validation fails.
    pub fn protected_binding(&self) -> Result<ProtectedProposalBinding, RepairRejected> {
        Ok(ProtectedProposalBinding {
            digest: self.digest()?,
            generation: self.initiator_generation,
        })
    }
}

impl RepairReply {
    /// Compute metadata for the exact reply envelope, including its confirmation
    /// tag. This is distinct from the key derivation transcript digest.
    pub fn protected_binding(&self) -> ProtectedReplyBinding {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"peerpact-pinned-repair-protected-reply-v1");
        hasher.update(&self.digest());
        hasher.update(&self.confirmation);
        ProtectedReplyBinding {
            digest: *hasher.finalize().as_bytes(),
            generation: self.responder_generation,
        }
    }
}

/// Secret, fixed-size stage blob with zeroizing memory and no generic serialization.
/// It may be borrowed only by a separately reviewed protected storage adapter.
pub struct ProtectedRepairBytes {
    bytes: Zeroizing<[u8; STAGE_BYTES]>,
}

impl std::fmt::Debug for ProtectedRepairBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtectedRepairBytes(<redacted>)")
    }
}

impl ProtectedRepairBytes {
    /// Borrow the exact secret blob for protected storage only. Never print,
    /// log, place in a public envelope or save to an unauthenticated journal.
    pub fn as_bytes_for_protected_storage(&self) -> &[u8] {
        &self.bytes[..]
    }
}

fn encode_stage(
    role: u8,
    proposal: ProtectedProposalBinding,
    reply: Option<ProtectedReplyBinding>,
    secret: StaticSecret,
) -> Result<ProtectedRepairBytes, RepairRejected> {
    let (reply_digest, local_generation) = match (role, reply) {
        (INITIATOR, None) => ([0; 32], proposal.generation),
        (RESPONDER, Some(reply)) => (reply.digest, reply.generation),
        _ => return Err(RepairRejected),
    };
    if proposal.digest == [0; 32]
        || proposal.generation == 0
        || local_generation == 0
        || (role == RESPONDER && reply_digest == [0; 32])
        || bool::from(secret.as_bytes().ct_eq(&[0; 32]))
    {
        return Err(RepairRejected);
    }
    let mut bytes = Zeroizing::new([0u8; STAGE_BYTES]);
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8] = role;
    bytes[9..41].copy_from_slice(&proposal.digest);
    bytes[41..73].copy_from_slice(&reply_digest);
    bytes[73..81].copy_from_slice(&local_generation.to_be_bytes());
    bytes[SCALAR_OFFSET..].copy_from_slice(secret.as_bytes());
    // StaticSecret is zeroized on drop by the enabled dalek dependency.
    drop(secret);
    Ok(ProtectedRepairBytes { bytes })
}

fn decode_stage(
    role: u8,
    proposal: ProtectedProposalBinding,
    reply: Option<ProtectedReplyBinding>,
    blob: &[u8],
) -> Result<StaticSecret, RepairRejected> {
    let (reply_digest, local_generation) = match (role, reply) {
        (INITIATOR, None) => ([0; 32], proposal.generation),
        (RESPONDER, Some(reply)) => (reply.digest, reply.generation),
        _ => return Err(RepairRejected),
    };
    if blob.len() != STAGE_BYTES
        || proposal.digest == [0; 32]
        || proposal.generation == 0
        || local_generation == 0
        || (role == RESPONDER && reply_digest == [0; 32])
        || &blob[..8] != MAGIC
        || blob[8] != role
        || blob[9..41] != proposal.digest
        || blob[41..73] != reply_digest
        || blob[73..81] != local_generation.to_be_bytes()
    {
        return Err(RepairRejected);
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(&blob[SCALAR_OFFSET..]);
    if bool::from((*raw).ct_eq(&[0; 32])) {
        return Err(RepairRejected);
    }
    Ok(StaticSecret::from(*raw))
}

fn verify_exact_proposal(
    scope: &RepairScope,
    proposal: &RepairProposal,
    binding: ProtectedProposalBinding,
    now: u64,
) -> Result<(), RepairRejected> {
    if proposal.protected_binding()? != binding || binding.generation == 0 {
        return Err(RepairRejected);
    }
    // Exact durable generation here, rather than treating a persisted attempt as
    // a new proposal. Acceptance of a new proposal still requires remote floor
    // validation at the separate local authorization step.
    proposal.verify(scope, binding.generation - 1, now)
}

fn verify_exact_reply(
    proposal: &RepairProposal,
    reply: &RepairReply,
    binding: ProtectedReplyBinding,
    remote_floor: Option<u64>,
) -> Result<(), RepairRejected> {
    if reply.protected_binding() != binding
        || reply.proposal_digest != proposal.digest()?
        || reply.responder_nonce == [0; 32]
        || reply.responder_generation == 0
        || remote_floor.is_some_and(|floor| reply.responder_generation <= floor)
    {
        return Err(RepairRejected);
    }
    verify(
        &proposal.scope.responder,
        &reply.unsigned_bytes(),
        &reply.signature,
    )
}

fn verify_scalar_public(secret: &StaticSecret, expected: &[u8; 32]) -> Result<(), RepairRejected> {
    if bool::from(secret.as_bytes().ct_eq(&[0; 32]))
        || !bool::from(PublicKey::from(secret).to_bytes().ct_eq(expected))
    {
        return Err(RepairRejected);
    }
    Ok(())
}

fn derive_protected(
    secret: &StaticSecret,
    remote: [u8; 32],
    proposal: &RepairProposal,
    reply: &RepairReply,
) -> Result<Derived, RepairRejected> {
    let shared = secret.diffie_hellman(&PublicKey::from(remote));
    // Shared exact KDF and all-zero DH rejection from the hardened volatile API.
    derive_shared(shared.as_bytes(), proposal, reply)
}

/// Initiator's protected one-attempt ephemeral stage. Not Clone; redacted Debug.
/// Must be exported/consumed exactly once per durable phase.
pub struct ProtectedInitiatorStage {
    proposal: RepairProposal,
    secret: StaticSecret,
}

impl std::fmt::Debug for ProtectedInitiatorStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtectedInitiatorStage(<redacted>)")
    }
}

impl ProtectedInitiatorStage {
    /// Create a fresh proposal and protected ephemeral stage. The caller must
    /// have reserved this generation; persist exact proposal and stage blob
    /// atomically BEFORE sending the proposal. Never repeat for the same attempt.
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
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let mut proposal = RepairProposal {
            scope,
            nonce: random_nonce(),
            initiator_generation: generation,
            initiator_ephemeral: PublicKey::from(&secret).to_bytes(),
            created_ms: now,
            expires_ms: expires,
            signature: String::new(),
        };
        if proposal.nonce == [0; 32] {
            return Err(RepairRejected);
        }
        verify_scalar_public(&secret, &proposal.initiator_ephemeral)?;
        proposal.signature = sign(own, &proposal.unsigned_bytes()?);
        Ok((
            Self {
                proposal: proposal.clone(),
                secret,
            },
            proposal,
        ))
    }

    /// Consume this phase's stage and return its secret protected blob.
    /// No ordinary JSON serialization or raw secret accessor is provided.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when stage validation or encoding fails.
    pub fn into_protected_bytes(self) -> Result<ProtectedRepairBytes, RepairRejected> {
        encode_stage(
            INITIATOR,
            self.proposal.protected_binding()?,
            None,
            self.secret,
        )
    }

    /// Restore an exact still-authorized proposal stage using authoritative
    /// scoped pins and durable binding, not fields supplied by an incoming message.
    /// The reconstructed scalar must match the signed ephemeral public key.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when identity, proposal, binding, or blob fails verification.
    pub fn restore(
        own: &Identity,
        expected_scope: &RepairScope,
        proposal: &RepairProposal,
        expected: ProtectedProposalBinding,
        blob: &[u8],
        now: u64,
    ) -> Result<Self, RepairRejected> {
        if own.public() != expected_scope.initiator {
            return Err(RepairRejected);
        }
        verify_exact_proposal(expected_scope, proposal, expected, now)?;
        let secret = decode_stage(INITIATOR, expected, None, blob)?;
        verify_scalar_public(&secret, &proposal.initiator_ephemeral)?;
        Ok(Self {
            proposal: proposal.clone(),
            secret,
        })
    }

    /// Consume a restored (or still-volatile protected) proposal stage and
    /// authenticate exactly one response. The caller MUST have durably bound
    /// the exact expected reply envelope digest/generation before this call.
    /// The floor is the prior responder high-water before that accepted reply.
    /// Persist candidate and exact confirmation atomically before export.
    /// Do not restore this stage against a different reply after consumption.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when reply verification, confirmation tag, or expiry fails.
    pub fn confirm(
        self,
        own: &Identity,
        reply: &RepairReply,
        expected_reply: ProtectedReplyBinding,
        remote_floor: u64,
        now: u64,
    ) -> Result<(RepairCandidate, RepairConfirmation), RepairRejected> {
        if own.public() != self.proposal.scope.initiator {
            return Err(RepairRejected);
        }
        check_time(self.proposal.created_ms, self.proposal.expires_ms, now)?;
        verify_exact_reply(&self.proposal, reply, expected_reply, Some(remote_floor))?;
        let derived = derive_protected(
            &self.secret,
            reply.responder_ephemeral,
            &self.proposal,
            reply,
        )?;
        drop(self.secret);
        verify_tag(&derived.r_confirm, &derived.transcript, &reply.confirmation)?;
        let mut confirmation = RepairConfirmation {
            transcript_digest: derived.transcript,
            confirmation: confirm_tag(&derived.i_confirm, &derived.transcript)?,
            signature: String::new(),
        };
        confirmation.signature = sign(own, &confirmation.unsigned_bytes());
        Ok((
            candidate(
                derived.keys,
                &self.proposal.scope.initiator,
                &self.proposal.scope.responder,
            )
            .bind_commit(&self.proposal, reply, derived.transcript, &confirmation)?,
            confirmation,
        ))
    }
}

/// Responder's exact proposal/reply protected stage. Re-derives the same
/// candidate and confirmation key after restart instead of serializing them
/// unbound. The ephemeral scalar cannot be used through another agreement API.
pub struct ProtectedResponderStage {
    proposal: RepairProposal,
    reply: RepairReply,
    secret: StaticSecret,
}

impl std::fmt::Debug for ProtectedResponderStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtectedResponderStage(<redacted>)")
    }
}

impl ProtectedResponderStage {
    /// Generate one responder stage after verified local consent and generation
    /// reservation. Atomically persist the exact reply and protected stage before
    /// export; duplicate proposals must return the cached signed reply, not rerun.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when identity, proposal, floor, or generation fails.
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
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let mut reply = RepairReply {
            proposal_digest: proposal.digest()?,
            responder_nonce: random_nonce(),
            responder_generation: own_generation,
            responder_ephemeral: PublicKey::from(&secret).to_bytes(),
            signature: String::new(),
            confirmation: [0; 16],
        };
        if reply.responder_nonce == [0; 32] {
            return Err(RepairRejected);
        }
        verify_scalar_public(&secret, &reply.responder_ephemeral)?;
        reply.signature = sign(own, &reply.unsigned_bytes());
        let derived = derive_protected(&secret, proposal.initiator_ephemeral, proposal, &reply)?;
        reply.confirmation = confirm_tag(&derived.r_confirm, &derived.transcript)?;
        // Only the bound ephemeral scalar is retained; derived candidate and
        // confirmation material are dropped/zeroized until exact confirmation.
        Ok((
            Self {
                proposal: proposal.clone(),
                reply: reply.clone(),
                secret,
            },
            reply,
        ))
    }

    /// Consume the exact responder stage into its protected blob.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when stage encoding or validation fails.
    pub fn into_protected_bytes(self) -> Result<ProtectedRepairBytes, RepairRejected> {
        encode_stage(
            RESPONDER,
            self.proposal.protected_binding()?,
            Some(self.reply.protected_binding()),
            self.secret,
        )
    }

    /// Restore the responder phase from exact authoritative durable bindings.
    /// The caller must have reserved both generations and persisted exactly this
    /// proposal/reply before export. No other reply/transcript may use this scalar.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when identity, bindings, or stage blob fails verification.
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        own: &Identity,
        expected_scope: &RepairScope,
        proposal: &RepairProposal,
        expected_proposal: ProtectedProposalBinding,
        reply: &RepairReply,
        expected_reply: ProtectedReplyBinding,
        blob: &[u8],
        now: u64,
    ) -> Result<Self, RepairRejected> {
        if own.public() != expected_scope.responder {
            return Err(RepairRejected);
        }
        verify_exact_proposal(expected_scope, proposal, expected_proposal, now)?;
        verify_exact_reply(proposal, reply, expected_reply, None)?;
        let secret = decode_stage(RESPONDER, expected_proposal, Some(expected_reply), blob)?;
        verify_scalar_public(&secret, &reply.responder_ephemeral)?;
        Ok(Self {
            proposal: proposal.clone(),
            reply: reply.clone(),
            secret,
        })
    }

    /// Consume the exact same responder stage and verify initiator key
    /// confirmation. A duplicate after commitment must return cached durable
    /// receipt from journal, NOT rerun this method. Expiry before commitment
    /// rejects; unknown remote commit outcome remains fenced at the caller.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when confirmation, tag, or expiry fails.
    pub fn finish(
        self,
        confirmation: &RepairConfirmation,
        now: u64,
    ) -> Result<RepairCandidate, RepairRejected> {
        check_time(self.proposal.created_ms, self.proposal.expires_ms, now)?;
        let derived = derive_protected(
            &self.secret,
            self.proposal.initiator_ephemeral,
            &self.proposal,
            &self.reply,
        )?;
        drop(self.secret);
        // Re-derive and authenticate our cached responder tag to reject replaced
        // staged material even when the proposal/reply signatures are genuine.
        verify_tag(
            &derived.r_confirm,
            &derived.transcript,
            &self.reply.confirmation,
        )?;
        RepairResponder {
            scope: self.proposal.scope.clone(),
            transcript: derived.transcript,
            created_ms: self.proposal.created_ms,
            expires_ms: self.proposal.expires_ms,
            confirmation_key: derived.i_confirm,
            candidate: candidate(
                derived.keys,
                &self.proposal.scope.responder,
                &self.proposal.scope.initiator,
            )
            .bind_commit(
                &self.proposal,
                &self.reply,
                derived.transcript,
                confirmation,
            )?,
        }
        .finish(confirmation, now)
    }
}

#[cfg(test)]
mod tests;
