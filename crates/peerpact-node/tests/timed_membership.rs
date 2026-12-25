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

#[tokio::test]
async fn multi_peer_flush_outbox_under_concurrent_watermark_updates_drops_zero_rows() {
    use peerpact_node::roster::apply_node_membership_record;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct ConcurrentBumpSink {
        inner: InProcessRelaySink,
        authority_node: Arc<Node>,
        authority_id: Identity,
        observer_pub: peerpact_crypto::PublicIdentity,
        hold: AtomicBool,
        bump_once: AtomicBool,
        future_bump_ms: std::sync::atomic::AtomicI64,
        grant_gen: std::sync::atomic::AtomicU64,
    }

    #[async_trait::async_trait]
    impl FrameSink for ConcurrentBumpSink {
        async fn submit(&self, project_id: &str, to: &str, frame: &[u8]) -> Result<(), ErrorCode> {
            if self.hold.load(Ordering::Acquire) {
                return Err(ErrorCode::NotPaired);
            }
            if self.bump_once.swap(false, Ordering::AcqRel) {
                let gen = self.grant_gen.fetch_add(1, Ordering::AcqRel);
                let jump = self.future_bump_ms.load(Ordering::Acquire);
                if jump > 0 {
                    // Simulate another writer advancing __project_clock__ ahead while Row 0 is in flight.
                    let future_ts = peerpact_store::now_ms() + jump;
                    let rec = SignedMembershipRecord::create_grant(
                        &self.authority_id,
                        project_id,
                        self.observer_pub.clone(),
                        gen,
                        future_ts,
                        MembershipTerm::Days30,
                        MembershipRole::Observer,
                    )
                    .unwrap();
                    apply_node_membership_record_at(&self.authority_node, &rec, future_ts)
                        .await
                        .unwrap();
                } else {
                    // Concurrent live watermark update while Row 0 is awaiting sink delivery.
                    let rec = SignedMembershipRecord::create_grant(
                        &self.authority_id,
                        project_id,
                        self.observer_pub.clone(),
                        gen,
                        peerpact_store::now_ms(),
                        MembershipTerm::Days30,
                        MembershipRole::Observer,
                    )
                    .unwrap();
                    apply_node_membership_record(&self.authority_node, &rec)
                        .await
                        .unwrap();
                }
            }
            self.inner.submit(project_id, to, frame).await
        }

        fn is_opaque_relay_path(&self, to: &str) -> bool {
            self.inner.is_opaque_relay_path(to)
        }
    }

    let relay = Relay::new();
    let authority = make_node(&relay).await;
    let peer_a = make_node(&relay).await;
    let peer_b = make_node(&relay).await;
    let observer = Identity::generate();

    let t0 = peerpact_store::now_ms();
    for target in [&authority, &peer_a, &peer_b] {
        pin_project_authority(&target.node.store, PROJECT, &authority.id.public(), t0)
            .await
            .unwrap();
        for (id_pub, role) in [
            (authority.id.public(), MembershipRole::Owner),
            (peer_a.id.public(), MembershipRole::Collaborator),
            (peer_b.id.public(), MembershipRole::Collaborator),
            (observer.public(), MembershipRole::Observer),
        ] {
            let grant = SignedMembershipRecord::create_grant(
                &authority.id,
                PROJECT,
                id_pub,
                1,
                t0,
                MembershipTerm::Days30,
                role,
            )
            .unwrap();
            apply_node_membership_record_at(&target.node, &grant, t0)
                .await
                .unwrap();
        }
    }

    pair_bound(&authority, &peer_a).await;
    pair_bound(&authority, &peer_b).await;

    // Scenario A: Multi-peer flush while a concurrent live watermark update runs during Row 0's submit.
    let sink_a = Arc::new(ConcurrentBumpSink {
        inner: InProcessRelaySink::new(relay.clone(), authority.node.device_fp.clone()),
        authority_node: authority.node.clone(),
        authority_id: Identity::from_secret_bytes(
            &authority.id.signing_secret_bytes(),
            &authority.id.static_secret_bytes(),
        )
        .unwrap(),
        observer_pub: observer.public(),
        hold: AtomicBool::new(true),
        bump_once: AtomicBool::new(true),
        future_bump_ms: std::sync::atomic::AtomicI64::new(0),
        grant_gen: std::sync::atomic::AtomicU64::new(2),
    });
    authority.node.set_sink(sink_a.clone());

    assert_eq!(
        authority
            .node
            .call(
                "peerpact_board_post",
                &json!({"project_id": PROJECT, "to": peer_a.node.device_fp, "text": "row-0-to-a"}),
            )
            .await["ok"],
        true
    );
    assert_eq!(
        authority
            .node
            .call(
                "peerpact_board_post",
                &json!({"project_id": PROJECT, "to": peer_b.node.device_fp, "text": "row-1-to-b"}),
            )
            .await["ok"],
        true
    );

    sink_a.hold.store(false, Ordering::Release);
    authority.node.set_sink(sink_a.clone());
    let sent = authority.node.flush_outbox().await;
    assert_eq!(sent, 2, "both multi-peer rows must flush cleanly");

    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL")
        .fetch_one(authority.node.store.pool())
        .await
        .unwrap();
    assert_eq!(remaining, 0, "zero rows left unacked or dropped");

    for (peer, expected) in [(&peer_a, "row-0-to-a"), (&peer_b, "row-1-to-b")] {
        let frames = relay.drain_in(PROJECT, &peer.node.device_fp).unwrap();
        assert_eq!(frames.len(), 1);
        let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
        let outcome = peer.node.handle_inbound_frame(&sealed).await.unwrap();
        assert_eq!(outcome.event.unwrap().body, expected);
        relay
            .ack_in(PROJECT, &peer.node.device_fp, frames[0].delivery_seq)
            .unwrap();
    }

    // Scenario B: If __project_clock__ jumps ahead of wall clock during Row 0, Row 1 defers via
    // DeferTransient WITHOUT deleting the outbox row or breaking AEAD counters on peer_b.
    sink_a.hold.store(true, Ordering::Release);
    sink_a.future_bump_ms.store(60_000, Ordering::Release);
    sink_a.bump_once.store(true, Ordering::Release);

    assert_eq!(
        authority
            .node
            .call(
                "peerpact_board_post",
                &json!({"project_id": PROJECT, "to": peer_a.node.device_fp, "text": "row-0-before-jump"}),
            )
            .await["ok"],
        true
    );
    assert_eq!(
        authority
            .node
            .call(
                "peerpact_board_post",
                &json!({"project_id": PROJECT, "to": peer_b.node.device_fp, "text": "row-1-must-not-drop"}),
            )
            .await["ok"],
        true
    );
    sink_a.hold.store(false, Ordering::Release);
    authority.node.set_sink(sink_a.clone());
    let sent_before_catchup = authority.node.flush_outbox().await;
    assert_eq!(sent_before_catchup, 1, "row-0 sends; row-1 defers");

    let deferred_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL AND peer_fp = ?")
            .bind(&peer_b.node.device_fp)
            .fetch_one(authority.node.store.pool())
            .await
            .unwrap();
    assert_eq!(
        deferred_count, 1,
        "transient rollback must NEVER delete peer_b's outbox row"
    );

    // Row 0 delivered to peer_a cleanly, and peer_b still has an intact AEAD session for a fresh message
    // once its clock watermark isn't jumped (check outbox row for peer_b was preserved, not deleted).
    let frames_a = relay.drain_in(PROJECT, &peer_a.node.device_fp).unwrap();
    assert_eq!(frames_a.len(), 1);
    let sealed_a: SealedFrame = serde_json::from_slice(&frames_a[0].ciphertext).unwrap();
    let out_a = peer_a.node.handle_inbound_frame(&sealed_a).await.unwrap();
    assert_eq!(out_a.event.unwrap().body, "row-0-before-jump");
    relay
        .ack_in(PROJECT, &peer_a.node.device_fp, frames_a[0].delivery_seq)
        .unwrap();

    // Reset __project_clock__ back to current wall time and flush peer_b's preserved outbox row:
    // send_counter was not desynchronized, so peer_b opens it cleanly with zero hash_mismatch!
    let now_real = peerpact_store::now_ms();
    sqlx::query(
        "UPDATE membership_watermarks SET max_observed_at_ms = ? WHERE project_id = ? AND subject_pubkey = '__project_clock__'",
    )
    .bind(now_real)
    .bind(PROJECT)
    .execute(authority.node.store.pool())
    .await
    .unwrap();
    authority.node.set_sink(sink_a.clone());
    let sent_after_catchup = authority.node.flush_outbox().await;
    assert_eq!(sent_after_catchup, 1);
    let frames_b = relay.drain_in(PROJECT, &peer_b.node.device_fp).unwrap();
    assert_eq!(frames_b.len(), 1);
    let sealed_b: SealedFrame = serde_json::from_slice(&frames_b[0].ciphertext).unwrap();
    let out_b = peer_b.node.handle_inbound_frame(&sealed_b).await.unwrap();
    assert_eq!(out_b.event.unwrap().body, "row-1-must-not-drop");
    relay
        .ack_in(PROJECT, &peer_b.node.device_fp, frames_b[0].delivery_seq)
        .unwrap();
}
