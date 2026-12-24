#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn fixture() -> (Identity, Identity, RepairScope) {
    let a = Identity::generate();
    let b = Identity::generate();
    let scope = RepairScope::new(
        "protected-stage-fixture".into(),
        a.public(),
        b.public(),
        [3; 32],
    )
    .unwrap();
    (a, b, scope)
}

fn verify_new_pair(a: RepairCandidate, b: RepairCandidate) {
    assert_eq!(a.snapshot().send_counter, 0);
    assert_eq!(b.snapshot().recv_counter, 0);
    let mut a = Session::from_snapshot(a.snapshot());
    let mut b = Session::from_snapshot(b.snapshot());
    let packet = a.seal_frame(b"test-only", b"hello").unwrap();
    assert_eq!(b.open_frame(b"test-only", &packet).unwrap(), b"hello");
    assert!(b.open_frame(b"test-only", &packet).is_err());
    let reply = b.seal_frame(b"test-only", b"reply").unwrap();
    assert_eq!(a.open_frame(b"test-only", &reply).unwrap(), b"reply");
}

#[test]
fn both_protected_stages_restart_before_confirmation() {
    let (a, b, scope) = fixture();
    let (initiator, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let proposal_binding = proposal.protected_binding().unwrap();
    let a_blob = initiator.into_protected_bytes().unwrap();
    assert_eq!(a_blob.as_bytes_for_protected_storage().len(), STAGE_BYTES);
    let (responder, reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    let reply_binding = reply.protected_binding();
    let b_blob = responder.into_protected_bytes().unwrap();

    // Both original stages were consumed. Recreate only from intentionally
    // protected bytes plus independent expected durable public bindings.
    let initiator = ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &proposal,
        proposal_binding,
        a_blob.as_bytes_for_protected_storage(),
        130,
    )
    .unwrap();
    // Exact reply binding represents a CAS-reserved journal decision in this test.
    let (candidate_a, confirm) = initiator
        .confirm(&a, &reply, reply_binding, 20, 131)
        .unwrap();
    let responder = ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        proposal_binding,
        &reply,
        reply_binding,
        b_blob.as_bytes_for_protected_storage(),
        132,
    )
    .unwrap();
    let candidate_b = responder.finish(&confirm, 133).unwrap();
    verify_new_pair(candidate_a, candidate_b);
}

#[test]
fn protected_and_volatile_agreement_interoperate() {
    let (a, b, scope) = fixture();
    let (initiator, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let (responder, reply) = RepairResponder::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    let (candidate_a, confirm) = initiator
        .confirm(&a, &reply, reply.protected_binding(), 20, 130)
        .unwrap();
    verify_new_pair(candidate_a, responder.finish(&confirm, 140).unwrap());

    let (initiator, proposal) = RepairInitiator::propose(&a, scope.clone(), 8, 100, 500).unwrap();
    let (responder, reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 7, 22, 120).unwrap();
    let (candidate_a, confirm) = initiator.confirm(&a, &reply, 21, 130).unwrap();
    verify_new_pair(candidate_a, responder.finish(&confirm, 140).unwrap());
}

#[test]
fn initiator_restore_requires_exact_signed_full_scope_generation_digest_and_time() {
    let (a, _, scope) = fixture();
    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let binding = proposal.protected_binding().unwrap();
    let blob = stage.into_protected_bytes().unwrap();
    let raw = blob.as_bytes_for_protected_storage();
    let mut wrong = scope.clone();
    wrong.project = "another".into();
    assert!(ProtectedInitiatorStage::restore(&a, &wrong, &proposal, binding, raw, 120).is_err());
    let mut wrong = scope.clone();
    wrong.responder.static_key = Identity::generate().public().static_key;
    assert!(ProtectedInitiatorStage::restore(&a, &wrong, &proposal, binding, raw, 120).is_err());
    let mut wrong = scope.clone();
    wrong.bound_pair_digest[0] ^= 1;
    assert!(ProtectedInitiatorStage::restore(&a, &wrong, &proposal, binding, raw, 120).is_err());
    assert!(ProtectedInitiatorStage::restore(
        &Identity::generate(),
        &scope,
        &proposal,
        binding,
        raw,
        120
    )
    .is_err());
    let mut wrong = binding;
    wrong.generation += 1;
    assert!(ProtectedInitiatorStage::restore(&a, &scope, &proposal, wrong, raw, 120).is_err());
    let mut wrong = binding;
    wrong.digest[0] ^= 1;
    assert!(ProtectedInitiatorStage::restore(&a, &scope, &proposal, wrong, raw, 120).is_err());
    assert!(ProtectedInitiatorStage::restore(&a, &scope, &proposal, binding, raw, 99).is_err());
    assert!(ProtectedInitiatorStage::restore(&a, &scope, &proposal, binding, raw, 500).is_err());
    let mut forged = proposal.clone();
    forged.signature.replace_range(..2, "00");
    if forged.signature == proposal.signature {
        forged.signature.replace_range(..2, "01");
    }
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &forged,
        forged.protected_binding().unwrap(),
        raw,
        120
    )
    .is_err());
}

#[test]
fn blob_malformed_role_cross_attempt_and_scalar_mismatch_rejected() {
    let (a, b, scope) = fixture();
    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let binding = proposal.protected_binding().unwrap();
    let mut blob = stage.into_protected_bytes().unwrap();
    let raw = blob.as_bytes_for_protected_storage();
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &proposal,
        binding,
        &raw[..raw.len() - 1],
        120
    )
    .is_err());
    let (_, other) = ProtectedInitiatorStage::propose(&a, scope.clone(), 8, 100, 500).unwrap();
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &other,
        other.protected_binding().unwrap(),
        raw,
        120
    )
    .is_err());
    let (resp, reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    let responder_blob = resp.into_protected_bytes().unwrap();
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &proposal,
        binding,
        responder_blob.as_bytes_for_protected_storage(),
        120
    )
    .is_err());
    assert!(ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        binding,
        &reply,
        reply.protected_binding(),
        raw,
        120
    )
    .is_err());
    blob.bytes[0] ^= 1;
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &proposal,
        binding,
        blob.as_bytes_for_protected_storage(),
        120
    )
    .is_err());
    blob.bytes[0] ^= 1;
    blob.bytes[SCALAR_OFFSET + 12] ^= 1;
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &proposal,
        binding,
        blob.as_bytes_for_protected_storage(),
        120
    )
    .is_err());
    blob.bytes[SCALAR_OFFSET..].fill(0);
    assert!(ProtectedInitiatorStage::restore(
        &a,
        &scope,
        &proposal,
        binding,
        blob.as_bytes_for_protected_storage(),
        120
    )
    .is_err());
}

#[test]
fn responder_stage_cannot_be_swapped_across_signed_replies_or_wrong_generation() {
    let (a, b, scope) = fixture();
    let (_, proposal) = ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let proposal_binding = proposal.protected_binding().unwrap();
    let (stage, reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    let blob = stage.into_protected_bytes().unwrap();
    // Deliberate competing synthetic second reply; real journal must never issue both.
    let (_, other) = ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    assert!(ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        proposal_binding,
        &other,
        other.protected_binding(),
        blob.as_bytes_for_protected_storage(),
        130
    )
    .is_err());
    let mut wrong = reply.protected_binding();
    wrong.generation += 1;
    assert!(ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        proposal_binding,
        &reply,
        wrong,
        blob.as_bytes_for_protected_storage(),
        130
    )
    .is_err());
    let mut tampered = reply.clone();
    tampered.confirmation[0] ^= 1;
    assert!(ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        proposal_binding,
        &tampered,
        tampered.protected_binding(),
        blob.as_bytes_for_protected_storage(),
        130
    )
    .is_err());
    assert!(ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        proposal_binding,
        &reply,
        reply.protected_binding(),
        blob.as_bytes_for_protected_storage(),
        500
    )
    .is_err());
}

#[test]
fn initiator_must_accept_exact_bound_reply_and_rejects_bad_key_confirmation() {
    let (a, b, scope) = fixture();
    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let (_, reply) = ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    let (_, other) = ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    assert!(stage
        .confirm(&a, &other, reply.protected_binding(), 20, 130)
        .is_err());

    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 8, 100, 500).unwrap();
    let (_, mut reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 7, 22, 120).unwrap();
    let expected = reply.protected_binding();
    reply.confirmation[0] ^= 1;
    assert!(stage.confirm(&a, &reply, expected, 21, 130).is_err());

    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 9, 100, 500).unwrap();
    let (_, mut reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 8, 23, 120).unwrap();
    reply.confirmation[0] ^= 1;
    // Even an incorrectly accepted digest cannot bypass the independent DH tag.
    assert!(stage
        .confirm(&a, &reply, reply.protected_binding(), 22, 130)
        .is_err());
}

#[test]
fn protected_agreement_rejects_signed_low_order_public_keys_and_replay_floor() {
    let (a, b, scope) = fixture();
    let (_, mut proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    proposal.initiator_ephemeral = [0; 32];
    proposal.initiator_ephemeral[0] = 1;
    proposal.signature = sign(&a, &proposal.unsigned_bytes().unwrap());
    assert!(ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).is_err());

    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 8, 100, 500).unwrap();
    let (_, mut reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 7, 21, 120).unwrap();
    reply.responder_ephemeral = [0; 32];
    reply.responder_ephemeral[0] = 1;
    reply.signature = sign(&b, &reply.unsigned_bytes());
    assert!(stage
        .confirm(&a, &reply, reply.protected_binding(), 20, 130)
        .is_err());

    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 9, 100, 500).unwrap();
    assert!(ProtectedResponderStage::respond(&b, &scope, &proposal, 9, 21, 120).is_err());
    let (_, reply) = ProtectedResponderStage::respond(&b, &scope, &proposal, 8, 21, 120).unwrap();
    assert!(stage
        .confirm(&a, &reply, reply.protected_binding(), 21, 130)
        .is_err());
}

#[test]
fn responder_rederived_confirmation_rejects_authentic_signature_over_bad_tag() {
    let (a, b, scope) = fixture();
    let (stage, proposal) =
        ProtectedInitiatorStage::propose(&a, scope.clone(), 7, 100, 500).unwrap();
    let (responder, reply) =
        ProtectedResponderStage::respond(&b, &scope, &proposal, 6, 21, 120).unwrap();
    let blob = responder.into_protected_bytes().unwrap();
    let (_, mut confirm) = stage
        .confirm(&a, &reply, reply.protected_binding(), 20, 130)
        .unwrap();
    confirm.confirmation[0] ^= 1;
    confirm.signature = sign(&a, &confirm.unsigned_bytes());
    let restored = ProtectedResponderStage::restore(
        &b,
        &scope,
        &proposal,
        proposal.protected_binding().unwrap(),
        &reply,
        reply.protected_binding(),
        blob.as_bytes_for_protected_storage(),
        131,
    )
    .unwrap();
    assert!(restored.finish(&confirm, 132).is_err());
}
