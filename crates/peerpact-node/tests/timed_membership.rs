//! Real-node integration tests for project-scoped timed membership,
//! authority pinning, local-vs-project-wide revocation, self-leave,
//! outbox purging, and re-admission boundaries.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use peerpact_crypto::Identity;
use peerpact_node::bound_auth::{
    import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions,
};
use peerpact_node::manual_auth::{
    export_peer_auth, import_peer_auth, AuthExportOptions, AuthFormat, AuthImportOptions,
};
use peerpact_node::peer::frame::PeerFrame;
use peerpact_node::roster::{
    apply_node_membership_record_at, enforce_node_boundary_at, evaluate_identity_membership_at,
    pin_project_authority, revoke_local_trust, MembershipApplyOutcome, MembershipRole,
    MembershipState, MembershipTerm, SignedMembershipRecord, MEMBERSHIP_RECORD_KIND,
};
use peerpact_node::{FrameSink, InProcessRelaySink, Node, Ports, SealedFrame};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::json;

const PROJECT: &str = "timed-membership-lab";

struct TestNode {
    node: Arc<Node>,
    id: Identity,
    _dir: tempfile::TempDir,
}

async fn make_node(relay: &Relay) -> TestNode {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::generate();
    let own =
        Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes()).unwrap();
    let node = Arc::new(
        Node::with_identity(
            Store::open(&dir.path().join("replica.db")).await.unwrap(),
            Ports::default(),
            own,
            None,
            dir.path().join("blobs"),
        )
        .unwrap(),
    );
    relay.register_in(PROJECT, &node.device_fp).unwrap();
    let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(
        relay.clone(),
        node.device_fp.clone(),
    ));
    node.set_sink(sink);
    TestNode {
        node,
        id,
        _dir: dir,
    }
}

async fn restart_node(test: &mut TestNode) {
    let sink = test.node.sink().unwrap();
    let own = Identity::from_secret_bytes(
        &test.id.signing_secret_bytes(),
        &test.id.static_secret_bytes(),
    )
    .unwrap();
    let new = Arc::new(
        Node::with_identity(
            Store::open(&test._dir.path().join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            own,
            None,
            test._dir.path().join("blobs"),
        )
        .unwrap(),
    );
    new.restore_persisted_sessions().await.unwrap();
    new.set_sink(sink);
    test.node = new;
}

fn bound_opts() -> BoundAuthOptions {
    BoundAuthOptions {
        project_id: PROJECT.to_owned(),
        display_name: "timed-peer".to_owned(),
        peer_endpoint: None,
        relay_url: None,
        ttl_secs: 600,
    }
}

async fn pair_bound(authority: &TestNode, member: &TestNode) {
    let opening = open_bound_auth(&member.node, bound_opts()).await.unwrap();
    let reply = reply_bound_auth(&authority.node, &opening, bound_opts(), "collaborator")
        .await
        .unwrap();
    import_bound_reply(&member.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
}

async fn deliver_board(
    relay: &Relay,
    from: &TestNode,
    to: &TestNode,
    text: &str,
) -> Result<String, ErrorCode> {
    let response = from
        .node
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT, "to": to.node.device_fp, "text": text}),
        )
        .await;
    assert_eq!(response["ok"], true, "{response}");
    let frames = relay.drain_in(PROJECT, &to.node.device_fp).unwrap();
    assert_eq!(frames.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
    let result = to.node.handle_inbound_frame(&sealed).await;
    relay
        .ack_in(PROJECT, &to.node.device_fp, frames[0].delivery_seq)
        .unwrap();
    result.map(|o| o.event.expect("board persisted").body)
}

#[tokio::test]
async fn timed_membership_gates_pairing_inbound_telemetry_sync_and_persists_eject() {
    let relay = Relay::new();
    let mut authority = make_node(&relay).await;
    let mut member = make_node(&relay).await;
    let now = peerpact_store::now_ms();

    pin_project_authority(&authority.node.store, PROJECT, &authority.id.public(), now)
        .await
        .unwrap();
    pin_project_authority(&member.node.store, PROJECT, &authority.id.public(), now)
        .await
        .unwrap();

    // Without an authority grant, bound pairing is refused in a timed-policy project.
    let opening_denied = open_bound_auth(&member.node, bound_opts()).await.unwrap();
    assert!(reply_bound_auth(
        &authority.node,
        &opening_denied,
        bound_opts(),
        "collaborator"
    )
    .await
    .is_err());

    // Grant 15d membership for member on both nodes; pairing succeeds.
    let t_grant = peerpact_store::now_ms();
    let grant_m = SignedMembershipRecord::create_grant(
        &authority.id,
        PROJECT,
        member.id.public(),
        1,
        t_grant,
        MembershipTerm::Days15,
        MembershipRole::Collaborator,
    )
    .unwrap();
    assert_eq!(
        apply_node_membership_record_at(&authority.node, &grant_m, t_grant)
            .await
            .unwrap(),
        MembershipApplyOutcome::Applied
    );
    assert_eq!(
        apply_node_membership_record_at(&member.node, &grant_m, t_grant)
            .await
            .unwrap(),
        MembershipApplyOutcome::Applied
    );

    pair_bound(&authority, &member).await;
    assert_eq!(
        deliver_board(&relay, &member, &authority, "hello-active")
            .await
            .unwrap(),
        "hello-active"
    );

    // Authority ejects member at generation 2 and delivers via PeerFrame::Telemetry.
    let t_eject = peerpact_store::now_ms().max(t_grant + 50);
    let eject = SignedMembershipRecord::create_revoke(
        &authority.id,
        PROJECT,
        member.id.public(),
        2,
        t_eject,
        MembershipRole::Collaborator,
    )
    .unwrap();
    let eject_frame = PeerFrame::Telemetry {
        project_id: PROJECT.to_owned(),
        kind: MEMBERSHIP_RECORD_KIND.to_owned(),
        severity: "info".to_owned(),
        detail_json: serde_json::to_string(&eject).unwrap(),
    };
    authority
        .node
        .send_frame_to(PROJECT, &member.node.device_fp, &eject_frame)
        .await
        .unwrap();
    let frames = relay.drain_in(PROJECT, &member.node.device_fp).unwrap();
    assert_eq!(frames.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
    member.node.handle_inbound_frame(&sealed).await.unwrap();
    relay
        .ack_in(PROJECT, &member.node.device_fp, frames[0].delivery_seq)
        .unwrap();

    // Apply ejection on authority node too, purging any pending outbox and revoking live session.
    apply_node_membership_record_at(&authority.node, &eject, t_eject)
        .await
        .unwrap();

    // Restart both nodes: ejection persists and blocks sessions, inbound, and legacy re-import.
    restart_node(&mut authority).await;
    restart_node(&mut member).await;

    let t_after = peerpact_store::now_ms().max(t_eject + 50);
    let status = evaluate_identity_membership_at(
        &authority.node.store,
        PROJECT,
        &member.id.public(),
        t_after,
    )
    .await
    .unwrap();
    assert_eq!(status.state, MembershipState::RevokedByAuthority);
    assert!(status.project_wide_ejection);
    assert!(!status.local_revocation_only);
    assert!(!status.can_communicate);

    assert_eq!(
        enforce_node_boundary_at(&authority.node, PROJECT, &member.id.public(), t_after).await,
        Err(ErrorCode::PeerRevoked)
    );

    // Legacy v1 card cannot re-admit the ejected member.
    let card = export_peer_auth(
        &member.node,
        &member.id,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(PROJECT.to_owned()),
            ttl_secs: Some(600),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(import_peer_auth(
        &authority.node,
        &authority.id,
        AuthImportOptions {
            content: Some(card.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .is_err());

    // Local history remains readable locally even after ejection/expiry.
    let msgs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM messages WHERE project_id = ? AND body_json LIKE ?",
    )
    .bind(PROJECT)
    .bind("%hello-active%")
    .fetch_one(authority.node.store.pool())
    .await
    .unwrap();
    assert_eq!(msgs, 1);
}

#[tokio::test]
async fn local_trust_revocation_is_distinguished_from_project_wide_ejection() {
    let relay = Relay::new();
    let authority = make_node(&relay).await;
    let member = make_node(&relay).await;
    let now = peerpact_store::now_ms();

    pin_project_authority(&authority.node.store, PROJECT, &authority.id.public(), now)
        .await
        .unwrap();
    let grant = SignedMembershipRecord::create_grant(
        &authority.id,
        PROJECT,
        member.id.public(),
        1,
        now,
        MembershipTerm::NoExpiry,
        MembershipRole::Collaborator,
    )
    .unwrap();
    apply_node_membership_record_at(&authority.node, &grant, now)
        .await
        .unwrap();
    pair_bound(&authority, &member).await;

    // Local node revokes trust locally without an authority-signed project-wide revoke.
    let local_status = revoke_local_trust(&authority.node, PROJECT, &member.node.device_fp)
        .await
        .unwrap();
    assert!(local_status.local_revocation_only);
    assert!(!local_status.project_wide_ejection);
    assert!(!local_status.self_left);
    assert!(!local_status.can_communicate);
    assert_eq!(local_status.local_trust_state.as_deref(), Some("revoked"));
    // Member's project membership record is still Grant at gen 1, not a distributed revoke.
    assert_eq!(local_status.state, MembershipState::Active);

    // Subject self-leave sets self_left=true and is distinct from local-only or authority revoke.
    let t_leave = peerpact_store::now_ms().max(now + 20);
    let leave = SignedMembershipRecord::create_leave(
        &member.id,
        &authority.id.public().signing_key,
        PROJECT,
        2,
        t_leave,
        MembershipRole::Collaborator,
    )
    .unwrap();
    apply_node_membership_record_at(&authority.node, &leave, t_leave)
        .await
        .unwrap();
    let left_status = evaluate_identity_membership_at(
        &authority.node.store,
        PROJECT,
        &member.id.public(),
        t_leave,
    )
    .await
    .unwrap();
    assert_eq!(left_status.state, MembershipState::LeftBySubject);
    assert!(left_status.self_left);
    assert!(!left_status.project_wide_ejection);
    assert!(!left_status.local_revocation_only);
    assert!(!left_status.can_communicate);

    // Legacy unconfigured project still works identically without pinning an authority.
    let legacy_store = Store::open_in_memory().await.unwrap();
    let legacy_status =
        evaluate_identity_membership_at(&legacy_store, "legacy-proj", &member.id.public(), now)
            .await
            .unwrap();
    assert_eq!(legacy_status.state, MembershipState::LegacyUnconfigured);
    assert!(!legacy_status.timed_policy_enabled);
    assert!(legacy_status.can_communicate);
}
