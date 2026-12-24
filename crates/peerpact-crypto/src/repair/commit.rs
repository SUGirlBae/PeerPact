//! Public authenticated correlation for durable repair commits.
//! A signature proves issuance by the pinned identity, not storage by itself.
//! A caller MUST atomically save the matching session and signed receipt
//! before letting the receipt escape. Never sign arbitrary received metadata.
use super::*;

/// Exact public agreement metadata for correlating durable commit receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairCommitBinding {
    scope: RepairScope,
    proposal_digest: [u8; 32],
    initiator_generation: u64,
    reply_digest: [u8; 32],
    responder_generation: u64,
    transcript: [u8; 32],
    confirmation_digest: [u8; 32],
}

fn confirmation_digest(confirmation: &RepairConfirmation) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"peerpact-pinned-repair-confirmation-envelope-v1");
    h.update(&confirmation.unsigned_bytes());
    h.update(confirmation.signature.as_bytes());
    *h.finalize().as_bytes()
}

impl RepairCommitBinding {
    /// Recheck the exact signed public confirmation cached with this binding.
    /// This does not recreate candidate secrets or verify its AEAD tag by itself;
    /// the protected stage already checked the tag before returning a candidate.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when transcript, digest, or signature fails.
    pub fn verify_confirmation(
        &self,
        confirmation: &RepairConfirmation,
    ) -> Result<(), RepairRejected> {
        if confirmation.transcript_digest != self.transcript
            || confirmation_digest(confirmation) != self.confirmation_digest
        {
            return Err(RepairRejected);
        }
        verify(
            &self.scope.initiator,
            &confirmation.unsigned_bytes(),
            &confirmation.signature,
        )
    }
    /// Original pinned project, role and both identities.
    pub fn scope(&self) -> &RepairScope {
        &self.scope
    }
    /// Exact signed proposal digest and initiator generation.
    pub fn proposal_binding(&self) -> ProtectedProposalBinding {
        ProtectedProposalBinding {
            digest: self.proposal_digest,
            generation: self.initiator_generation,
        }
    }
    /// Exact signed reply digest and responder generation.
    pub fn reply_binding(&self) -> ProtectedReplyBinding {
        ProtectedReplyBinding {
            digest: self.reply_digest,
            generation: self.responder_generation,
        }
    }
    fn issuer_code(&self, issuer: &PublicIdentity) -> Result<u8, RepairRejected> {
        if issuer == &self.scope.initiator {
            Ok(1)
        } else if issuer == &self.scope.responder {
            Ok(2)
        } else {
            Err(RepairRejected)
        }
    }
    fn signed_bytes(&self, issuer: &PublicIdentity) -> Result<Vec<u8>, RepairRejected> {
        if self.initiator_generation == 0
            || self.responder_generation == 0
            || [
                self.proposal_digest,
                self.reply_digest,
                self.transcript,
                self.confirmation_digest,
            ]
            .contains(&[0; 32])
        {
            return Err(RepairRejected);
        }
        let mut out = b"peerpact-pinned-repair-durable-commit-v1".to_vec();
        self.scope.encode(&mut out)?;
        out.extend_from_slice(&self.proposal_digest);
        out.extend_from_slice(&self.initiator_generation.to_be_bytes());
        out.extend_from_slice(&self.reply_digest);
        out.extend_from_slice(&self.responder_generation.to_be_bytes());
        out.extend_from_slice(&self.transcript);
        out.extend_from_slice(&self.confirmation_digest);
        out.push(self.issuer_code(issuer)?);
        Ok(out)
    }
}

/// Cached public receipt bound to a single exact authenticated agreement.
/// Replays are valid only as evidence for that same durable attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairCommitReceipt {
    binding: RepairCommitBinding,
    issuer: PublicIdentity,
    signature: String,
}

impl RepairCommitReceipt {
    /// Verify the exact expected agreement and independently pinned issuer.
    /// This verifies issuance, not storage without the durable journal.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when binding, issuer, or signature does not match.
    pub fn verify_from(
        &self,
        expected: &RepairCommitBinding,
        issuer: &PublicIdentity,
    ) -> Result<(), RepairRejected> {
        if &self.binding != expected || &self.issuer != issuer {
            return Err(RepairRejected);
        }
        verify(issuer, &expected.signed_bytes(issuer)?, &self.signature)
    }
}

impl RepairCandidate {
    pub(super) fn bind_commit(
        mut self,
        proposal: &RepairProposal,
        reply: &RepairReply,
        transcript: [u8; 32],
        confirmation: &RepairConfirmation,
    ) -> Result<Self, RepairRejected> {
        let proposal_binding = proposal.protected_binding()?;
        let reply_binding = reply.protected_binding();
        self.commit_binding = Some(RepairCommitBinding {
            scope: proposal.scope.clone(),
            proposal_digest: proposal_binding.digest,
            initiator_generation: proposal_binding.generation,
            reply_digest: reply_binding.digest,
            responder_generation: reply_binding.generation,
            transcript,
            confirmation_digest: confirmation_digest(confirmation),
        });
        self.commit_binding()?.verify_confirmation(confirmation)?;
        self.commit_confirmation = Some(confirmation.clone());
        Ok(self)
    }
    /// Only the protected, exact-bound agreement creates this metadata.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when no protected commit binding is attached.
    pub fn commit_binding(&self) -> Result<&RepairCommitBinding, RepairRejected> {
        self.commit_binding.as_ref().ok_or(RepairRejected)
    }

    /// Exact public authenticated confirmation for durable retransmission.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when no protected commit confirmation is attached.
    pub fn commit_confirmation(&self) -> Result<&RepairConfirmation, RepairRejected> {
        self.commit_confirmation.as_ref().ok_or(RepairRejected)
    }

    /// Create a receipt for the candidate's matching local direction only.
    /// This must be held private until atomic FULL persistence completes.
    ///
    /// # Errors
    ///
    /// Returns [`RepairRejected`] when commit binding, direction, or issuer mismatches.
    pub fn prepare_commit_receipt(
        &self,
        own: &Identity,
    ) -> Result<RepairCommitReceipt, RepairRejected> {
        let binding = self.commit_binding()?;
        let issuer = own.public();
        let other = if issuer == binding.scope.initiator {
            &binding.scope.responder
        } else if issuer == binding.scope.responder {
            &binding.scope.initiator
        } else {
            return Err(RepairRejected);
        };
        if self.snapshot.send != direction_for_pair(&issuer.fingerprint, &other.fingerprint) {
            return Err(RepairRejected);
        }
        let signature = sign(own, &binding.signed_bytes(&issuer)?);
        Ok(RepairCommitReceipt {
            binding: binding.clone(),
            issuer,
            signature,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn protected_commit_receipts_bind_exact_confirmation_transcript_and_issuer() {
        let a = Identity::generate();
        let b = Identity::generate();
        let s = RepairScope::new("synthetic".into(), a.public(), b.public(), [4; 32]).unwrap();
        let (i, p) = ProtectedInitiatorStage::propose(&a, s.clone(), 1, 100, 500).unwrap();
        let (r, reply) = ProtectedResponderStage::respond(&b, &s, &p, 0, 2, 110).unwrap();
        let (ca, c) = i
            .confirm(&a, &reply, reply.protected_binding(), 0, 120)
            .unwrap();
        let cb = r.finish(&c, 130).unwrap();
        let binding = ca.commit_binding().unwrap();
        assert_eq!(binding, cb.commit_binding().unwrap());
        assert_eq!(
            ca.commit_confirmation().unwrap(),
            cb.commit_confirmation().unwrap()
        );
        let ra = ca.prepare_commit_receipt(&a).unwrap();
        let rb = cb.prepare_commit_receipt(&b).unwrap();
        ra.verify_from(binding, &a.public()).unwrap();
        rb.verify_from(binding, &b.public()).unwrap();
        assert!(ra.verify_from(binding, &b.public()).is_err());
        assert!(ca.prepare_commit_receipt(&b).is_err());
        let mut altered = rb.clone();
        altered.signature = "00".repeat(64);
        assert!(altered.verify_from(binding, &b.public()).is_err());
        let mut altered_confirmation = c.clone();
        altered_confirmation.signature = "00".repeat(64);
        assert!(binding.verify_confirmation(&altered_confirmation).is_err());

        let (i, p) = ProtectedInitiatorStage::propose(&a, s.clone(), 3, 140, 500).unwrap();
        let (_r, reply) = ProtectedResponderStage::respond(&b, &s, &p, 1, 4, 145).unwrap();
        let (ca2, _c) = i
            .confirm(&a, &reply, reply.protected_binding(), 2, 150)
            .unwrap();
        assert!(rb
            .verify_from(ca2.commit_binding().unwrap(), &b.public())
            .is_err());

        let (i, p) = RepairInitiator::propose(&a, s.clone(), 5, 160, 500).unwrap();
        let (_r, reply) = RepairResponder::respond(&b, &s, &p, 3, 6, 170).unwrap();
        let (legacy, _c) = i.confirm(&a, &reply, 4, 180).unwrap();
        assert!(legacy.prepare_commit_receipt(&a).is_err());
    }
}
