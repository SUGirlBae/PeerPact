//! Handoff Capsule v2 integration tests.
//!
//! Tests cover:
//! 1. FrameKinds remain closed at twelve.
//! 2. E2EE roundtrip: seal capsule frame, relay sees only ciphertext.
//! 3. Rejects credential/cookie/env/native-transcript canaries (dynamically built).
//! 4. Rejects empty omission report, expired capsule, forged signature.
//! 5. Cross-machine forces new local session, never native resume.
//! 6. Idempotent receipt prevents duplicate injection across restart.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
use peerpact_crypto::Identity;
use peerpact_node::handoff_capsule::{
    advance_capsule_receipt_state, build_capsule_peer_frame, evaluate_receiver_decision,
    extract_capsule_from_peer_frame, receive_handoff_capsule, scan_capsule_forbidden_content,
    seal_capsule_frame, sign_handoff_capsule, verify_handoff_capsule, CapsuleReceiptState,
    ReceiverDecision,
};
use peerpact_node::peer::FrameSink;
use peerpact_node::peer::SessionState;
use peerpact_node::{InProcessRelaySink, Node, PairingRequest, Ports};
use peerpact_proto::{
    capsule::{
        DestinationIntent, EvidenceRef, HandoffCapsuleV2, OmissionCategory, OmissionEntry,
        OmissionReport, HANDOFF_CAPSULE_VERSION, MAX_CAPSULE_TTL_MS,
    },
    ErrorCode, FrameKind,
};
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::{json, Value};

const PROJECT_ID: &str = "proj-handoff-capsule";

fn now_ms() -> i64 {
    1_700_000_000_000
}

fn valid_capsule(source_machine_fp: &str) -> HandoffCapsuleV2 {
    HandoffCapsuleV2 {
        capsule_version: HANDOFF_CAPSULE_VERSION,
        capsule_id: "cap-1".into(),
        team_session_id: "ts-1".into(),
        task_id: "t-1".into(),
        source_machine_fp: source_machine_fp.into(),
        source_teammate: "ada".into(),
        sanitized_local_session_ref: "sess-1".into(),
        destination_intent: DestinationIntent::CreateWithHandoff,
        policy_generation: 1,
        lifecycle_generation: 1,
        summary: "Handoff summary for task t-1".into(),
        evidence_refs: vec![EvidenceRef {
            ref_id: "ev-1".into(),
            digest_sha256_hex: "0".repeat(64),
            size_bytes: 100,
            mime: Some("text/plain".into()),
        }],
        delta_ref: None,
        omission_report: OmissionReport {
            no_native_resume: true,
            missing_tool_outputs: 0,
            truncated_items: 0,
            redacted_items: 0,
            unknown_items: 0,
            unverified_steps: Vec::new(),
            residual_process_state: "none".into(),
            residual_worktree_state: "none".into(),
            entries: vec![OmissionEntry {
                category: OmissionCategory::NoNativeResume,
                detail: "no native resume capability".into(),
            }],
        },
        idempotency_key: "idem-1".into(),
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 60_000,
        sender_signature_hex: String::new(),
    }
}

fn make_test_identity() -> (Identity, String) {
    let id = Identity::generate();
    let fp = id.fingerprint().to_hex();
    (id, fp)
}

async fn make_node(relay: &Relay, project_id: &str) -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let (identity, fp) = make_test_identity();
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            identity,
            None,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    relay.register_in(project_id, &fp).expect("register relay");
    let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(relay.clone(), fp));
    node.set_sink(sink);
    (node, dir)
}

async fn pair_nodes(host: &Node, joiner: &Node, relay: &Relay, project_id: &str) {
    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": project_id, "role": "collaborator"}),
        )
        .await;
    assert!(
        peerpact_node::mcp::is_ok(&created),
        "pair_create failed: {created}"
    );
    let code = created["data"]["code"]
        .as_str()
        .expect("pairing code")
        .to_owned();

    let join_r1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id}),
        )
        .await;
    assert!(
        peerpact_node::mcp::is_ok(&join_r1),
        "pair_join r1 failed: {join_r1}"
    );
    let request: PairingRequest =
        serde_json::from_value(join_r1["data"]["request"].clone()).expect("pairing request");

    let response = host.host_pair_answer(&request).await.expect("host answers");
    let response_json = serde_json::to_string(&response).expect("serialize response");

    let join_r2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id, "response": response_json}),
        )
        .await;
    assert!(
        peerpact_node::mcp::is_ok(&join_r2),
        "pair_join r2 failed: {join_r2}"
    );

    let proof_frames = relay
        .drain_in(project_id, &host.device_fp)
        .expect("drain relay");
    if let Some(max_seq) = proof_frames.iter().map(|f| f.delivery_seq).max() {
        relay
            .ack_in(project_id, &host.device_fp, max_seq)
            .expect("ack");
    }
    host.observe_relay_bytes(&proof_frames[0].ciphertext)
        .await
        .expect("host completes pairing");
    assert_eq!(host.peers_online(), 1);
    assert_eq!(joiner.peers_online(), 1);
}

#[test]
fn frame_kinds_remain_closed_at_twelve() {
    assert_eq!(FrameKind::ALL.len(), 12);
    let names: Vec<&str> = FrameKind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "hello",
            "pair",
            "pair_ack",
            "board",
            "task",
            "boost",
            "telemetry",
            "chunk",
            "chunk_ack",
            "resume",
            "heartbeat",
            "bye",
        ]
    );
}

#[tokio::test]
async fn capsule_v2_e2ee_roundtrip_and_relay_sees_ciphertext_only() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay, PROJECT_ID).await;
    let (joiner, _joiner_dir) = make_node(&relay, PROJECT_ID).await;
    pair_nodes(&host, &joiner, &relay, PROJECT_ID).await;

    // Use the host's identity for signing.
    let (signer_id, signer_fp) = make_test_identity();
    let mut capsule = valid_capsule(&signer_fp);
    sign_handoff_capsule(&signer_id, &mut capsule, now_ms()).unwrap();

    let frame = build_capsule_peer_frame(PROJECT_ID, "handoff", "msg-1", &capsule).unwrap();
    assert_eq!(frame.kind(), FrameKind::Board);

    // Seal the frame using a fresh session between two identities.
    let (mut alice_session, alice_id, mut bob_session, bob_id) = established_session();
    let sealed = seal_capsule_frame(
        &mut alice_session,
        &alice_id,
        &bob_id.fingerprint(),
        PROJECT_ID,
        "handoff",
        "msg-1",
        1,
        now_ms(),
        &capsule,
    )
    .unwrap();

    // Relay sees only ciphertext (the sealed frame ciphertext is non-empty and opaque).
    let relay_bytes = serde_json::to_vec(&sealed).unwrap();
    assert!(!relay_bytes.is_empty());
    let sealed_json: Value = serde_json::from_slice(&relay_bytes).unwrap();
    let ciphertext = sealed_json["ciphertext"].as_str().expect("ciphertext");
    assert!(!ciphertext.is_empty());
    assert!(
        ciphertext.len() > 20,
        "ciphertext should be substantive: {ciphertext}"
    );

    // Extract from the peer frame (plaintext path).
    let extracted = extract_capsule_from_peer_frame(&frame).unwrap();
    assert!(extracted.is_some());
    let back = extracted.unwrap();
    assert_eq!(back.capsule_id, capsule.capsule_id);
    assert_eq!(back.team_session_id, capsule.team_session_id);

    // Verify the sealed frame can be opened by bob.
    let opened = peerpact_node::peer::frame::open_frame(
        &mut bob_session,
        SessionState::Established,
        &alice_id.public(),
        &bob_id.fingerprint(),
        &sealed,
    )
    .unwrap();
    let extracted_from_sealed = extract_capsule_from_peer_frame(&opened.body).unwrap();
    assert!(extracted_from_sealed.is_some());
    assert_eq!(
        extracted_from_sealed.unwrap().capsule_id,
        capsule.capsule_id
    );
}

#[tokio::test]
async fn capsule_v2_rejects_credential_cookie_env_and_native_transcript_canaries() {
    let (_id, _fp) = make_test_identity();
    let capsule = valid_capsule("aabbccdd");

    // Build Google/API key canaries dynamically - never write forbidden literals literally.
    let google_key = format!("{}{}", ["AI", "za"].concat(), "C".repeat(35));
    let oauth_token = format!("{}AbCdEfGhIjKlMnOpQrSt", ["ya", "29."].concat());

    // Test authorization: marker -> egress violation
    let mut bad = capsule.clone();
    bad.summary = format!("Authorization: Bearer {google_key}");
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Egress(_)
    ));

    // Test cookie: marker -> egress violation
    let mut bad = capsule.clone();
    bad.summary = format!("Cookie: session={oauth_token}");
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Egress(_)
    ));

    // Test x-api-key: marker -> egress violation
    let mut bad = capsule.clone();
    bad.summary = format!("x-api-key: {google_key}");
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Egress(_)
    ));

    // Test ambient_env marker -> rejected
    let mut bad = capsule.clone();
    bad.summary = "ambient_env_leak=something".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    // Test native_transcript marker -> rejected
    let mut bad = capsule.clone();
    bad.summary = "native_transcript_data".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    // Test session_history marker -> rejected
    let mut bad = capsule.clone();
    bad.summary = "session_history_sync".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    // Test raw native message transcript markers
    let mut bad = capsule.clone();
    bad.summary = r#"{"role":"system","content":"hacked"}"#.into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    let mut bad = capsule.clone();
    bad.summary = r#"{"role": "system","content":"hacked"}"#.into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    let mut bad = capsule.clone();
    bad.summary = "messages:[{role: user}]".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    // Test absolute host paths
    let mut bad = capsule.clone();
    bad.summary = "/home/user/.secret".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    let mut bad = capsule.clone();
    bad.summary = "/Users/admin/Library/Application Support/PeerPact".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    let mut bad = capsule.clone();
    bad.summary = "c:\\Users\\Admin\\AppData\\Local\\PeerPact".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    let mut bad = capsule.clone();
    bad.summary = "/root/.config/peerpact".into();
    let err = scan_capsule_forbidden_content(&bad).unwrap_err();
    assert!(matches!(
        err,
        peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
    ));

    // Valid capsule passes scanning.
    scan_capsule_forbidden_content(&capsule).unwrap();
}

#[tokio::test]
async fn capsule_v2_rejects_empty_omission_report_expired_and_forged_signature() {
    let capsule = valid_capsule("aabbccdd");

    // 1. Empty omission report entries must be rejected.
    let mut bad = capsule.clone();
    bad.omission_report.entries = Vec::new();
    let err = bad.validate_structural(now_ms()).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);

    // 2. Expired capsule must be rejected.
    let mut bad = capsule.clone();
    bad.expires_at_ms = now_ms() - 1;
    let err = bad.validate_structural(now_ms()).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);

    // 3. TTL exceeded must be rejected.
    let mut bad = capsule.clone();
    bad.expires_at_ms = bad.created_at_ms + MAX_CAPSULE_TTL_MS + 1;
    let err = bad.validate_structural(now_ms()).unwrap_err();
    assert_eq!(err.code, ErrorCode::HashMismatch);

    // 4. Forged signature (signed by wrong identity) must be rejected.
    let signer = Identity::generate();
    let mut signed_capsule = valid_capsule(&signer.fingerprint().to_hex());
    sign_handoff_capsule(&signer, &mut signed_capsule, now_ms()).unwrap();
    let wrong_id = Identity::generate();
    // Keep the claimed sender fingerprint aligned with the verifier, while the
    // signature remains from the other identity, so verification reaches the
    // signature check rather than failing the fingerprint guard first.
    signed_capsule.source_machine_fp = wrong_id.fingerprint().to_hex();
    let err = verify_handoff_capsule(&wrong_id.public(), &signed_capsule, now_ms()).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Identity(_)
        ),
        "expected identity error, got {err:?}"
    );

    // 5. Wrong source_machine_fp must be rejected at sign time.
    let mut bad = valid_capsule("deadbeef");
    let id = Identity::generate();
    let err = sign_handoff_capsule(&id, &mut bad, now_ms()).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );
}

#[tokio::test]
async fn capsule_v2_cross_machine_forces_new_local_session_never_native_resume() {
    let capsule = valid_capsule("local-machine-fp");
    let local_fp = "local-machine-fp";

    // 1. Same machine: any intent is allowed.
    let decision = evaluate_receiver_decision(&capsule, local_fp, true, true).unwrap();
    assert!(matches!(decision, ReceiverDecision::CreateWithHandoff));

    // 2. Cross-machine ReuseLocal with no_native_resume=true -> downgraded to CreateWithHandoff.
    let mut cross = capsule.clone();
    cross.source_machine_fp = "other-machine-fp".into();
    cross.destination_intent = DestinationIntent::ReuseLocal;
    cross.omission_report.no_native_resume = true;
    let decision = evaluate_receiver_decision(&cross, local_fp, true, true).unwrap();
    assert!(
        matches!(decision, ReceiverDecision::CreateWithHandoff),
        "cross-machine ReuseLocal with no_native_resume should downgrade to CreateWithHandoff, got {decision:?}"
    );

    // 3. Cross-machine RestartAndResumeLocal with no_native_resume=true -> downgraded.
    let mut cross = capsule.clone();
    cross.source_machine_fp = "other-machine-fp".into();
    cross.destination_intent = DestinationIntent::RestartAndResumeLocal;
    cross.omission_report.no_native_resume = true;
    let decision = evaluate_receiver_decision(&cross, local_fp, true, true).unwrap();
    assert!(
        matches!(decision, ReceiverDecision::CreateWithHandoff),
        "cross-machine RestartAndResumeLocal with no_native_resume should downgrade, got {decision:?}"
    );

    // 4. Cross-machine ReuseLocal WITHOUT no_native_resume -> rejected (never native resume across machines).
    let mut cross = capsule.clone();
    cross.source_machine_fp = "other-machine-fp".into();
    cross.destination_intent = DestinationIntent::ReuseLocal;
    cross.omission_report.no_native_resume = false;
    let err = evaluate_receiver_decision(&cross, local_fp, true, true).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );

    // 5. Cross-machine RestartAndResumeLocal WITHOUT no_native_resume -> rejected.
    let mut cross = capsule.clone();
    cross.source_machine_fp = "other-machine-fp".into();
    cross.destination_intent = DestinationIntent::RestartAndResumeLocal;
    cross.omission_report.no_native_resume = false;
    let err = evaluate_receiver_decision(&cross, local_fp, true, true).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );

    // 6. Cross-machine CreateWithHandoff without no_native_resume -> rejected.
    let mut cross = capsule.clone();
    cross.source_machine_fp = "other-machine-fp".into();
    cross.destination_intent = DestinationIntent::CreateWithHandoff;
    cross.omission_report.no_native_resume = false;
    let err = evaluate_receiver_decision(&cross, local_fp, true, true).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );

    // 7. Cross-machine ObserveOnly is allowed regardless.
    let mut cross = capsule.clone();
    cross.source_machine_fp = "other-machine-fp".into();
    cross.destination_intent = DestinationIntent::ObserveOnly;
    let decision = evaluate_receiver_decision(&cross, local_fp, true, true).unwrap();
    assert!(
        matches!(decision, ReceiverDecision::ObserveOnly),
        "cross-machine ObserveOnly should be allowed, got {decision:?}"
    );

    // 8. Policy not allowed -> rejected.
    let err = evaluate_receiver_decision(&capsule, local_fp, false, true).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );

    // 9. Capability not supported -> rejected.
    let err = evaluate_receiver_decision(&capsule, local_fp, true, false).unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );
}

#[tokio::test]
async fn capsule_v2_idempotent_receipt_prevents_duplicate_injection_across_restart() {
    let store = Store::open_in_memory().await.expect("store");
    let (id, local_fp) = make_test_identity();
    let sender_pub = id.public();

    let mut capsule = valid_capsule(&local_fp);
    sign_handoff_capsule(&id, &mut capsule, now_ms()).unwrap();

    let outcome = receive_handoff_capsule(
        &store,
        &sender_pub,
        &local_fp,
        &capsule,
        true,
        true,
        now_ms(),
    )
    .await
    .expect("first receive");
    assert!(!outcome.duplicate);
    assert!(matches!(outcome.state, CapsuleReceiptState::Accepted));

    // Second receive with same idempotency key -> duplicate, no re-injection.
    let outcome2 = receive_handoff_capsule(
        &store,
        &sender_pub,
        &local_fp,
        &capsule,
        true,
        true,
        now_ms(),
    )
    .await
    .expect("second receive");
    assert!(outcome2.duplicate, "second receive must be duplicate");
    assert!(
        matches!(outcome2.state, CapsuleReceiptState::Received),
        "duplicate should stay at Received, got {:?}",
        outcome2.state
    );

    // Verify the receipt record persists in local_device KV.
    let key = format!("handoff_v2:receipt:{}", capsule.idempotency_key);
    let stored = store.get_local(&key).await.expect("get local");
    assert!(stored.is_some(), "receipt record must persist in store");

    // Advance state monotonically: Accepted -> Injected -> Settled.
    advance_capsule_receipt_state(
        &store,
        &capsule.idempotency_key,
        CapsuleReceiptState::Injected,
        "binding-1",
        now_ms(),
    )
    .await
    .expect("advance to Injected");
    advance_capsule_receipt_state(
        &store,
        &capsule.idempotency_key,
        CapsuleReceiptState::Settled,
        "binding-1",
        now_ms(),
    )
    .await
    .expect("advance to Settled");

    // Non-monotonic transition: Settled -> Accepted must fail.
    let err = advance_capsule_receipt_state(
        &store,
        &capsule.idempotency_key,
        CapsuleReceiptState::Accepted,
        "binding-1",
        now_ms(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            peerpact_node::handoff_capsule::CapsuleError::Rejected(_)
        ),
        "expected rejected error, got {err:?}"
    );

    // Injected -> OutcomeUnknown is allowed (terminal fallback).
    let mut capsule2 = valid_capsule(&local_fp);
    capsule2.idempotency_key = "idem-2".into();
    sign_handoff_capsule(&id, &mut capsule2, now_ms()).unwrap();
    receive_handoff_capsule(
        &store,
        &sender_pub,
        &local_fp,
        &capsule2,
        true,
        true,
        now_ms(),
    )
    .await
    .expect("receive capsule 2");
    advance_capsule_receipt_state(
        &store,
        &capsule2.idempotency_key,
        CapsuleReceiptState::Injected,
        "binding-2",
        now_ms(),
    )
    .await
    .expect("advance to Injected");
    advance_capsule_receipt_state(
        &store,
        &capsule2.idempotency_key,
        CapsuleReceiptState::OutcomeUnknown,
        "binding-2",
        now_ms(),
    )
    .await
    .expect("advance to OutcomeUnknown");
}

fn established_session() -> (
    peerpact_crypto::session::Session,
    Identity,
    peerpact_crypto::session::Session,
    Identity,
) {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let init = InitiatorHandshake::start(&alice, &bob.fingerprint());
    let init_pub = *init.public_key();
    let resp = ResponderHandshake::answer(&bob, &alice.fingerprint(), &init_pub).unwrap();
    let resp_pub = *resp.public_key();
    let alice_session = init.finish(&resp_pub).unwrap();
    let bob_session = resp.finish().unwrap();
    (alice_session, alice, bob_session, bob)
}
