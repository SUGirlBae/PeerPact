//! Actual Board delivery and recipient-bound pairing acceptance.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use peerpact_crypto::Identity;
use peerpact_node::bound_auth::{
    import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions, BoundReply,
};
use peerpact_node::manual_auth::{
    export_peer_auth, import_peer_auth, AuthExportOptions, AuthExportOutcome, AuthFormat,
    AuthImportOptions,
};
use peerpact_node::{FrameSink, InProcessRelaySink, Node, Ports, SealedFrame};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::json;
use std::sync::Arc;
const PROJECT: &str = "salt-order-lab";
struct TestNode {
    node: Arc<Node>,
    id: Identity,
    _dir: tempfile::TempDir,
}
async fn make(relay: &Relay) -> TestNode {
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
async fn export(n: &TestNode) -> AuthExportOutcome {
    export_peer_auth(
        &n.node,
        &n.id,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(PROJECT.to_owned()),
            ttl_secs: Some(1800),
            ..Default::default()
        },
    )
    .await
    .unwrap()
}
async fn import(n: &TestNode, card: &AuthExportOutcome) {
    let out = import_peer_auth(
        &n.node,
        &n.id,
        AuthImportOptions {
            content: Some(card.content.clone()),
            role: Some("collaborator".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(out.session_established);
}
async fn send(
    relay: &Relay,
    from: &TestNode,
    to: &TestNode,
    text: &str,
) -> Result<String, ErrorCode> {
    let response = from
        .node
        .call(
            "peerpact_board_post",
            &json!({"project_id":PROJECT,"to":to.node.device_fp,"text":text}),
        )
        .await;
    assert_eq!(response["ok"], true, "{response}");
    let frames = relay.drain_in(PROJECT, &to.node.device_fp).unwrap();
    assert_eq!(
        frames.len(),
        1,
        "expected one actual relay delivery of {text}; response {response}"
    );
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
    let result = to.node.handle_inbound_frame(&sealed).await;
    relay
        .ack_in(PROJECT, &to.node.device_fp, frames[0].delivery_seq)
        .unwrap();
    result.map(|o| o.event.expect("board persisted").body)
}
async fn older_bound_pair(relay: &Relay, issuer: &TestNode, peer: &TestNode) -> AuthExportOutcome {
    let older = export(issuer).await;
    let other = export(peer).await;
    import(peer, &older).await;
    import(issuer, &other).await;
    assert_eq!(
        send(relay, issuer, peer, "existing-peer-valid")
            .await
            .unwrap(),
        "existing-peer-valid"
    );
    assert_eq!(
        send(relay, peer, issuer, "existing-peer-reply")
            .await
            .unwrap(),
        "existing-peer-reply"
    );
    older
}

fn opts() -> BoundAuthOptions {
    BoundAuthOptions {
        project_id: PROJECT.to_owned(),
        display_name: "bound-lab".to_owned(),
        peer_endpoint: None,
        relay_url: None,
        ttl_secs: 600,
    }
}
async fn pair(issuer: &TestNode, fresh: &TestNode) -> BoundReply {
    let opening = open_bound_auth(&fresh.node, opts()).await.unwrap();
    let reply = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    import_bound_reply(&fresh.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
    reply
}
async fn counters(n: &TestNode, peer: &TestNode) -> (u64, u64) {
    let raw = n
        .node
        .store
        .get_local(&format!("session.{}", peer.node.device_fp))
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    (
        v["snapshot"]["send_counter"].as_u64().unwrap(),
        v["snapshot"]["recv_counter"].as_u64().unwrap(),
    )
}
#[tokio::test]
async fn existing_legacy_peer_then_new_bound_reply_issuer_first_delivers() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let existing = make(&relay).await;
    let fresh = make(&relay).await;
    older_bound_pair(&relay, &issuer, &existing).await;
    let old_counters = counters(&issuer, &existing).await;
    let reply = pair(&issuer, &fresh).await;
    assert_eq!(
        send(&relay, &issuer, &fresh, "issuer-first").await.unwrap(),
        "issuer-first"
    );
    assert_eq!(
        send(&relay, &fresh, &issuer, "fresh-reply").await.unwrap(),
        "fresh-reply"
    );
    assert_eq!(counters(&issuer, &existing).await, old_counters);
    let used = counters(&fresh, &issuer).await;
    import_bound_reply(&fresh.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
    assert_eq!(counters(&fresh, &issuer).await, used);
    let used_issuer = counters(&issuer, &fresh).await;
    let ret = reply_bound_auth(&issuer.node, reply.opening(), opts(), "collaborator")
        .await
        .unwrap();
    assert_eq!(reply, ret);
    assert_eq!(counters(&issuer, &fresh).await, used_issuer);
    let legacy = export(&issuer).await;
    assert!(import_peer_auth(
        &fresh.node,
        &fresh.id,
        AuthImportOptions {
            content: Some(legacy.content),
            role: Some("collaborator".into()),
            ..Default::default()
        }
    )
    .await
    .is_err());
    assert_eq!(counters(&fresh, &issuer).await, used);
    assert_eq!(
        send(&relay, &issuer, &fresh, "after-legacy-reject")
            .await
            .unwrap(),
        "after-legacy-reject"
    );
}
#[tokio::test]
async fn one_opening_cannot_be_reused_by_two_responders_or_wrong_recipient() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let other = make(&relay).await;
    let opener = make(&relay).await;
    let wrong = make(&relay).await;
    let opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    let first = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    let second = reply_bound_auth(&other.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    assert!(
        import_bound_reply(&wrong.node, &first, PROJECT, "collaborator")
            .await
            .is_err()
    );
    assert!(
        import_bound_reply(&opener.node, &first, "wrong-project", "collaborator")
            .await
            .is_err()
    );
    import_bound_reply(&opener.node, &first, PROJECT, "collaborator")
        .await
        .unwrap();
    assert!(
        import_bound_reply(&opener.node, &second, PROJECT, "collaborator")
            .await
            .is_err()
    );
    assert!(opener
        .node
        .store
        .get_local(&format!("session.{}", other.node.device_fp))
        .await
        .unwrap()
        .is_none());
    let fresh_opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    let second_fresh = reply_bound_auth(&other.node, &fresh_opening, opts(), "collaborator").await;
    // The other responder committed its first transcript already and cannot
    // overwrite it even if the recipient authorizes another opening.
    assert!(second_fresh.is_err());
    assert_eq!(
        send(&relay, &opener, &issuer, "accepted-pair")
            .await
            .unwrap(),
        "accepted-pair"
    );
}
#[tokio::test]
async fn forged_expired_and_existing_peer_refused_without_consuming_opening() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let opener = make(&relay).await;
    let opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    let reply = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    let mut tampered = serde_json::to_value(&reply).unwrap();
    tampered["responder"]["display_name"] = json!("forged");
    let forged: BoundReply = serde_json::from_value(tampered).unwrap();
    assert!(
        import_bound_reply(&opener.node, &forged, PROJECT, "collaborator")
            .await
            .is_err()
    );
    assert!(reply.verify(i64::MAX).is_err());
    import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
    assert!(import_bound_reply(&opener.node, &reply, PROJECT, "owner")
        .await
        .is_err());
    let r = opener
        .node
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint":issuer.node.device_fp}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(
        import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
            .await
            .is_err()
    );
}
#[tokio::test]
async fn legacy_used_session_is_never_overwritten() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let opener = make(&relay).await;
    older_bound_pair(&relay, &issuer, &opener).await;
    let old = counters(&issuer, &opener).await;
    let opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    assert!(
        reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
            .await
            .is_err()
    );
    assert_eq!(counters(&issuer, &opener).await, old);
    assert_eq!(
        send(&relay, &issuer, &opener, "legacy-preserved")
            .await
            .unwrap(),
        "legacy-preserved"
    );
}

async fn restart(test: &mut TestNode) {
    // InProcessRelaySink is a test transport with an in-memory sender watermark;
    // keep that relay-side fixture alive while restarting real node/session state.
    // Production HTTP registration negotiates the relay's current watermark.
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

#[tokio::test]
async fn opening_and_bound_session_survive_restart_without_counter_reset() {
    let relay = Relay::new();
    let mut issuer = make(&relay).await;
    let mut opener = make(&relay).await;
    let opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    restart(&mut opener).await;
    let reply = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    restart(&mut issuer).await;
    import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
    assert_eq!(
        send(&relay, &issuer, &opener, "first").await.unwrap(),
        "first"
    );
    assert_eq!(
        send(&relay, &opener, &issuer, "return").await.unwrap(),
        "return"
    );
    let old_issuer = counters(&issuer, &opener).await;
    let old_opener = counters(&opener, &issuer).await;
    restart(&mut opener).await;
    restart(&mut issuer).await;
    import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
    let original = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    assert_eq!(original, reply);
    assert_eq!(counters(&issuer, &opener).await, old_issuer);
    assert_eq!(counters(&opener, &issuer).await, old_opener);
    assert_eq!(
        send(&relay, &opener, &issuer, "post-restart")
            .await
            .unwrap(),
        "post-restart"
    );
}

#[tokio::test]
async fn established_membership_outlives_invitation_and_restart() {
    use peerpact_node::manual_auth::AuthError;

    const SETUP_TTL_SECS: &[i64] = &[2, 5, 10, 20, 40];
    let relay = Relay::new();
    // Under parallel SQLite contention, a 2s opening can expire before
    // reply_bound_auth + import_bound_reply commit. Retry strictly on
    // AuthError::Expired with fresh nodes and bounded valid TTLs (1..=600)
    // without relaxing production TTL checks.
    let (mut opener, mut issuer, opening, reply) = {
        let mut last_idx = 0;
        loop {
            let ttl_secs = SETUP_TTL_SECS[last_idx];
            let opener = make(&relay).await;
            let issuer = make(&relay).await;
            let mut short = opts();
            short.ttl_secs = ttl_secs;
            let opening = open_bound_auth(&opener.node, short).await.unwrap();
            let replied = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator").await;
            if matches!(replied, Err(AuthError::Expired(_))) && last_idx + 1 < SETUP_TTL_SECS.len()
            {
                last_idx += 1;
                continue;
            }
            let reply = replied.expect("reply_bound_auth failed");
            let imported = import_bound_reply(&opener.node, &reply, PROJECT, "collaborator").await;
            if matches!(imported, Err(AuthError::Expired(_))) && last_idx + 1 < SETUP_TTL_SECS.len()
            {
                last_idx += 1;
                continue;
            }
            imported.expect("import_bound_reply failed");
            break (opener, issuer, opening, reply);
        }
    };
    assert_eq!(
        send(&relay, &issuer, &opener, "before-expiry")
            .await
            .unwrap(),
        "before-expiry"
    );
    let expires_at_ms = opening
        .issuer()
        .expires_at_ms
        .expect("bound opening has expiry");
    loop {
        let now = peerpact_store::now_ms();
        if now > expires_at_ms {
            break;
        }
        let remaining_ms = u64::try_from(expires_at_ms.saturating_sub(now))
            .unwrap_or(0)
            .saturating_add(50);
        tokio::time::sleep(std::time::Duration::from_millis(remaining_ms)).await;
    }
    assert!(matches!(
        opening.verify(peerpact_store::now_ms()),
        Err(AuthError::Expired(_))
    ));
    restart(&mut opener).await;
    restart(&mut issuer).await;
    assert!(matches!(
        import_bound_reply(&opener.node, &reply, PROJECT, "collaborator").await,
        Err(AuthError::Expired(_))
    ));
    assert_eq!(
        send(&relay, &issuer, &opener, "after-expiry")
            .await
            .unwrap(),
        "after-expiry"
    );
    assert_eq!(
        send(&relay, &opener, &issuer, "after-restart-reply")
            .await
            .unwrap(),
        "after-restart-reply"
    );
    for node in [&opener, &issuer] {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM peers WHERE project_id = ? AND trust_state = 'pinned'",
        )
        .bind(PROJECT)
        .fetch_one(node.node.store.pool())
        .await
        .unwrap();
        assert_eq!(count, 1);
    }
    let revoke = opener
        .node
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint":issuer.node.device_fp}),
        )
        .await;
    assert_eq!(revoke["ok"], true);
    restart(&mut opener).await;
    assert!(opener
        .node
        .pinned_peer_identity(&issuer.node.device_fp)
        .is_err());
    assert!(send(&relay, &issuer, &opener, "after-manual-revoke")
        .await
        .is_err());
    let state: String = sqlx::query_scalar(
        "SELECT trust_state FROM peers WHERE project_id = ? AND fingerprint = ?",
    )
    .bind(PROJECT)
    .bind(&issuer.node.device_fp)
    .fetch_one(opener.node.store.pool())
    .await
    .unwrap();
    assert_eq!(state, "revoked");
}

#[tokio::test]
async fn failed_atomic_commit_does_not_consume_opening_or_create_partial_peer() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let opener = make(&relay).await;
    let opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    let reply = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER refuse_bound_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'auth.bound_pair' BEGIN SELECT RAISE(ABORT,'simulated failure'); END")
        .execute(opener.node.store.pool()).await.unwrap();
    assert!(
        import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
            .await
            .is_err()
    );
    let peer_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE fingerprint = ?")
        .bind(&issuer.node.device_fp)
        .fetch_one(opener.node.store.pool())
        .await
        .unwrap();
    assert_eq!(peer_count, 0);
    for key in [
        format!("session.{}", issuer.node.device_fp),
        format!("bound_pair.v2.{}", issuer.node.device_fp),
    ] {
        assert!(opener.node.store.get_local(&key).await.unwrap().is_none());
    }
    assert!(opener
        .node
        .store
        .get_local(&format!("bound_open.v2.{}", opening.digest().unwrap()))
        .await
        .unwrap()
        .is_some());
    sqlx::query("DROP TRIGGER refuse_bound_audit")
        .execute(opener.node.store.pool())
        .await
        .unwrap();
    import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
        .await
        .unwrap();
    assert_eq!(
        send(&relay, &issuer, &opener, "rollback-retry")
            .await
            .unwrap(),
        "rollback-retry"
    );
}

#[tokio::test]
async fn actual_mcp_tool_dispatch_accepts_explicit_mode_and_never_falls_back() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let opener = make(&relay).await;
    let denied = opener
        .node
        .call(
            "peerpact_auth_export",
            &json!({"format":"json","bound_mode":42,"project_id":PROJECT}),
        )
        .await;
    assert_eq!(denied["ok"], false);
    let raw = opener
        .node
        .call(
            "peerpact_auth_export",
            &json!({"format":"json","bound_mode":"open","project_id":PROJECT}),
        )
        .await;
    assert_eq!(raw["ok"], true, "{raw}");
    let opening = raw["data"]["content"].as_str().unwrap();
    let result=issuer.node.call("peerpact_auth_export",&json!({"format":"json","bound_mode":"reply","project_id":PROJECT,"bound_opening":opening,"role":"collaborator"})).await;
    assert_eq!(result["ok"], true, "{result}");
    let reply = result["data"]["content"].as_str().unwrap();
    let denied=opener.node.call("peerpact_auth_import",&json!({"bound_mode":"reply","project_id":PROJECT,"content":reply,"role":"collaborator","accept_pair":true})).await;
    assert_eq!(denied["ok"], false);
    let wrong_format=opener.node.call("peerpact_auth_import",&json!({"bound_mode":"reply","project_id":PROJECT,"content":reply,"role":"collaborator","format":"md"})).await;
    assert_eq!(wrong_format["ok"], false);
    let accepted=opener.node.call("peerpact_auth_import",&json!({"bound_mode":"reply","project_id":PROJECT,"content":reply,"role":"collaborator"})).await;
    assert_eq!(accepted["ok"], true, "{accepted}");
    assert_eq!(
        send(&relay, &issuer, &opener, "via-mcp-tools")
            .await
            .unwrap(),
        "via-mcp-tools"
    );
    assert_eq!(
        send(&relay, &opener, &issuer, "reply-via-mcp-tools")
            .await
            .unwrap(),
        "reply-via-mcp-tools"
    );
}

#[tokio::test]
async fn concurrent_responders_claim_single_opening_exactly_once() {
    let relay = Relay::new();
    let opener = make(&relay).await;
    let first = make(&relay).await;
    let second = make(&relay).await;
    let opening = open_bound_auth(&opener.node, opts()).await.unwrap();
    let a = reply_bound_auth(&first.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    let b = reply_bound_auth(&second.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    let (ra, rb) = tokio::join!(
        import_bound_reply(&opener.node, &a, PROJECT, "collaborator"),
        import_bound_reply(&opener.node, &b, PROJECT, "collaborator")
    );
    assert_ne!(ra.is_ok(), rb.is_ok());
    let (winner, loser) = if ra.is_ok() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    assert_eq!(
        send(&relay, winner, &opener, "winner").await.unwrap(),
        "winner"
    );
    assert!(opener
        .node
        .store
        .get_local(&format!("session.{}", loser.node.device_fp))
        .await
        .unwrap()
        .is_none());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE project_id = ?")
        .bind(PROJECT)
        .fetch_one(opener.node.store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
}
#[tokio::test]
async fn expired_reply_import_fails_and_same_fingerprint_different_static_key_fails() {
    let relay = Relay::new();
    let opener = make(&relay).await;
    let issuer = make(&relay).await;
    let mut short = opts();
    short.ttl_secs = 1;
    let opening = open_bound_auth(&opener.node, short).await.unwrap();
    let reply = reply_bound_auth(&issuer.node, &opening, opts(), "collaborator")
        .await
        .unwrap();
    // Same full signing key/fingerprint, different X25519 identity.
    let alternate_dir = tempfile::tempdir().unwrap();
    let alternate = Identity::from_secret_bytes(
        &opener.id.signing_secret_bytes(),
        &Identity::generate().static_secret_bytes(),
    )
    .unwrap();
    let other = Node::with_identity(
        Store::open(&alternate_dir.path().join("replica.db"))
            .await
            .unwrap(),
        Ports::default(),
        alternate,
        None,
        alternate_dir.path().join("blobs"),
    )
    .unwrap();
    assert_eq!(other.device_fp, opener.node.device_fp);
    assert_ne!(other.public_identity(), opener.node.public_identity());
    assert!(import_bound_reply(&other, &reply, PROJECT, "collaborator")
        .await
        .is_err());
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        import_bound_reply(&opener.node, &reply, PROJECT, "collaborator")
            .await
            .is_err()
    );
    assert!(opener
        .node
        .store
        .get_local(&format!("session.{}", issuer.node.device_fp))
        .await
        .unwrap()
        .is_none());
}
#[test]
fn legacy_v1_canonical_payload_and_signature_stay_byte_compatible() {
    use peerpact_node::ManualPeerAuthCard;
    let id = Identity::from_secret_bytes(&[7; 32], &[9; 32]).unwrap();
    let card = ManualPeerAuthCard::create_signed(
        &id,
        "legacy-project",
        "alias",
        None,
        "linux-x86_64",
        None,
        None,
        "000102030405060708090a0b0c0d0e0f",
        None,
        Some(123456789),
    )
    .unwrap();
    let canonical = format!(
        r#"peerpact-peer-auth-v1:{{"schema":1,"format_version":"peerpact-peer-auth-v1","project_id":"legacy-project","fingerprint":"{}","signing_key":"{}","static_key":"{}","display_name":"alias","github_username":null,"os_arch":"linux-x86_64","peer_endpoint":null,"relay_url":null,"auth_epoch_salt":"000102030405060708090a0b0c0d0e0f","pair_code":null,"expires_at_ms":123456789}}"#,
        card.fingerprint, card.signing_key, card.static_key
    );
    assert_eq!(card.canonical_sign_bytes().unwrap(), canonical.as_bytes());
    assert_eq!(card.signature, hex::encode(id.sign(canonical.as_bytes())));
    card.verify(123456788).unwrap();
}

async fn legacy_pair_round_two(host: &Node, joiner: &Node) -> serde_json::Value {
    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id":PROJECT,"role":"owner"}),
        )
        .await;
    assert_eq!(created["ok"], true, "{created}");
    let code = created["data"]["code"].as_str().unwrap();
    let round = joiner
        .call(
            "peerpact_pair_join",
            &json!({"project_id":PROJECT,"code":code}),
        )
        .await;
    assert_eq!(round["ok"], true, "{round}");
    let req: peerpact_node::PairingRequest =
        serde_json::from_value(round["data"]["request"].clone()).unwrap();
    let rsp = host.host_pair_answer(&req).await.unwrap();
    joiner.call("peerpact_pair_join",&json!({"project_id":PROJECT,"code":code,"response":serde_json::to_string(&rsp).unwrap()})).await
}

#[tokio::test]
async fn legacy_pair_code_cannot_overwrite_bound_pair_on_joiner_or_host() {
    let relay = Relay::new();
    let issuer = make(&relay).await;
    let opener = make(&relay).await;
    pair(&issuer, &opener).await;
    assert_eq!(
        send(&relay, &issuer, &opener, "established").await.unwrap(),
        "established"
    );
    assert_eq!(
        send(&relay, &opener, &issuer, "reverse").await.unwrap(),
        "reverse"
    );
    let issuer_before = counters(&issuer, &opener).await;
    let opener_before = counters(&opener, &issuer).await;
    // Joiner receives a fully authenticated but legacy response: no downgrade.
    let denied = legacy_pair_round_two(&issuer.node, &opener.node).await;
    assert_eq!(denied["ok"], false, "{denied}");
    assert_eq!(counters(&opener, &issuer).await, opener_before);
    // A valid cloned legacy participant has the same identity but does not know
    // its durable v2 marker. Host completion must still reject its proof.
    let clone_dir = tempfile::tempdir().unwrap();
    let clone_id = Identity::from_secret_bytes(
        &opener.id.signing_secret_bytes(),
        &opener.id.static_secret_bytes(),
    )
    .unwrap();
    let clone = Node::with_identity(
        Store::open(&clone_dir.path().join("replica.db"))
            .await
            .unwrap(),
        Ports::default(),
        clone_id,
        None,
        clone_dir.path().join("blobs"),
    )
    .unwrap();
    let result = legacy_pair_round_two(&issuer.node, &clone).await;
    assert_eq!(result["ok"], true, "{result}");
    let proof: peerpact_node::PairingProof =
        serde_json::from_value(result["data"]["proof"].clone()).unwrap();
    assert!(matches!(
        issuer.node.host_pair_complete(&proof).await,
        Err(ErrorCode::ConsentRequired)
    ));
    assert_eq!(counters(&issuer, &opener).await, issuer_before);
    assert_eq!(
        send(&relay, &issuer, &opener, "still-paired")
            .await
            .unwrap(),
        "still-paired"
    );
}

#[tokio::test]
async fn three_bound_peers_use_independent_transcripts_in_all_six_directions() {
    let relay = Relay::new();
    let a = make(&relay).await;
    let b = make(&relay).await;
    let c = make(&relay).await;
    pair(&a, &b).await;
    assert_eq!(send(&relay, &a, &b, "ab").await.unwrap(), "ab");
    assert_eq!(send(&relay, &b, &a, "ba").await.unwrap(), "ba");
    let before = counters(&a, &b).await;
    pair(&a, &c).await;
    pair(&b, &c).await;
    assert_eq!(counters(&a, &b).await, before);
    assert_eq!(send(&relay, &a, &c, "ac").await.unwrap(), "ac");
    assert_eq!(send(&relay, &c, &a, "ca").await.unwrap(), "ca");
    assert_eq!(send(&relay, &b, &c, "bc").await.unwrap(), "bc");
    assert_eq!(send(&relay, &c, &b, "cb").await.unwrap(), "cb");
    assert_eq!(send(&relay, &a, &b, "ab-again").await.unwrap(), "ab-again");
}
