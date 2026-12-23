//! Sponsor-signed discovery is separate from trust and agent execution.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use peerpact_crypto::Identity;
use peerpact_node::manual_auth::{AuthFormat, ManualPeerAuthCard};
use peerpact_node::{Node, Ports};
use peerpact_store::Store;
use serde_json::{json, Value};

const PROJECT: &str = "roster-test";

fn card(id: &Identity, project: &str) -> ManualPeerAuthCard {
    ManualPeerAuthCard::create_signed(
        id,
        project,
        "member",
        None,
        "linux/x86_64",
        None,
        None,
        "00112233445566778899aabbccddeeff",
        None,
        None,
    )
    .unwrap()
}
async fn node() -> (Node, Identity, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::generate();
    let own =
        Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes()).unwrap();
    let db = Store::open(&dir.path().join("replica.db")).await.unwrap();
    let node =
        Node::with_identity(db, Ports::default(), own, None, dir.path().join("blobs")).unwrap();
    (node, id, dir)
}
async fn pin(node: &Node, card: &ManualPeerAuthCard, role: &str) {
    let reply = node
        .call(
            "peerpact_auth_import",
            &json!({"content":card.render(AuthFormat::Json).unwrap(),"role":role}),
        )
        .await;
    assert_eq!(reply["ok"], true, "{reply}");
}
async fn publish(sponsor: &Node, receiver: &Identity, cards: &[ManualPeerAuthCard]) -> Value {
    sponsor.call("peerpact_auth_export",&json!({"format":"json","project_id":PROJECT,
        "roster_recipient":receiver.fingerprint().to_hex(),"roster_cards_content":serde_json::to_string(cards).unwrap()})).await
}
async fn discover(receiver: &Node, sponsor: &Identity, roster: &Value) -> Value {
    receiver.call("peerpact_auth_import",&json!({"project_id":PROJECT,"roster_sponsor":sponsor.fingerprint().to_hex(),"content":roster.to_string()})).await
}
async fn list(receiver: &Node, sponsor: &Identity) -> Value {
    receiver.call("peerpact_auth_import",&json!({"project_id":PROJECT,"roster_sponsor":sponsor.fingerprint().to_hex(),"roster_list":true})).await
}
async fn peers(node: &Node) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM peers")
        .fetch_one(node.store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn sponsor_roster_eight_and_fifty_members_are_candidates_not_pins() {
    for count in [8, 50] {
        let (sponsor, sponsor_id, _a) = node().await;
        let (receiver, receiver_id, _b) = node().await;
        pin(&sponsor, &card(&receiver_id, PROJECT), "observer").await;
        pin(&receiver, &card(&sponsor_id, PROJECT), "owner").await;
        let cards: Vec<_> = (0..count)
            .map(|_| card(&Identity::generate(), PROJECT))
            .collect();
        let result = sponsor
            .call(
                "peerpact_auth_import",
                &json!({"project_id":PROJECT,"cards":cards,"role":"collaborator"}),
            )
            .await;
        assert_eq!(result["data"]["imported"], count, "{result}");
        let signed = publish(&sponsor, &receiver_id, &cards).await;
        assert_eq!(signed["ok"], true, "{signed}");
        let view = discover(&receiver, &sponsor_id, &signed["data"]).await;
        assert_eq!(view["ok"], true, "{view}");
        assert_eq!(
            view["data"]["candidate_cards"].as_array().unwrap().len(),
            count
        );
        assert_eq!(view["data"]["trusted"], false);
        assert_eq!(peers(&receiver).await, 1);
        assert_eq!(receiver.store.pending_count().await.unwrap(), 0);
        let cached = list(&receiver, &sponsor_id).await;
        assert_eq!(
            cached["data"]["candidate_cards"],
            view["data"]["candidate_cards"]
        );
        // Separate explicit user call is the only operation that grants pins.
        let imported = receiver
            .call(
                "peerpact_auth_import",
                &json!({"project_id":PROJECT,
            "cards":view["data"]["candidate_cards"],"role":"observer"}),
            )
            .await;
        assert_eq!(imported["data"]["imported"], count);
        assert_eq!(peers(&receiver).await, count as i64 + 1);
        let after = list(&receiver, &sponsor_id).await;
        assert_eq!(
            after["data"]["candidate_cards"].as_array().unwrap().len(),
            0
        );
        assert_eq!(after["data"]["already_pinned"], count);
    }
}

#[tokio::test]
async fn sponsor_roster_requires_owner_scope_and_explicit_recipient() {
    let (sponsor, sponsor_id, _a) = node().await;
    let (receiver, receiver_id, _b) = node().await;
    let (stranger, _stranger_id, _c) = node().await;
    let member = card(&Identity::generate(), PROJECT);
    pin(&sponsor, &card(&receiver_id, PROJECT), "observer").await;
    pin(&sponsor, &member, "collaborator").await;
    pin(&receiver, &card(&sponsor_id, PROJECT), "observer").await;
    pin(&stranger, &card(&sponsor_id, PROJECT), "owner").await;
    let signed = publish(&sponsor, &receiver_id, std::slice::from_ref(&member)).await;
    assert_eq!(signed["ok"], true, "{signed}");
    assert_eq!(
        discover(&receiver, &sponsor_id, &signed["data"]).await["ok"],
        false
    );
    assert_eq!(
        discover(&stranger, &sponsor_id, &signed["data"]).await["ok"],
        false
    );
    // Explicit local role change, not an inbound grant.
    pin(&receiver, &card(&sponsor_id, PROJECT), "owner").await;
    let wrong_project = receiver
        .call(
            "peerpact_auth_import",
            &json!({"project_id":"another-project",
        "roster_sponsor":sponsor_id.fingerprint().to_hex(),"content":signed["data"].to_string()}),
        )
        .await;
    assert_eq!(wrong_project["ok"], false);
    let escalation=receiver.call("peerpact_auth_import",&json!({"project_id":PROJECT,
        "roster_sponsor":sponsor_id.fingerprint().to_hex(),"content":signed["data"].to_string(),"role":"owner","accept_pair":true})).await;
    assert_eq!(escalation["ok"], false);
    let mut forged = signed["data"].clone();
    forged["members"][0]["display_name"] = json!("altered");
    assert_eq!(discover(&receiver, &sponsor_id, &forged).await["ok"], false);
    assert_eq!(peers(&receiver).await, 1);
    assert_eq!(
        discover(&receiver, &sponsor_id, &signed["data"]).await["ok"],
        true
    );
    // The durable current role, not stale role metadata in a session or the
    // sponsor's own card, controls roster authorization.
    let downgraded = receiver.call("peerpact_pair_approve",&json!({
        "fingerprint":sponsor_id.fingerprint().to_hex(),"project_id":PROJECT,"role":"observer"
    })).await;
    assert_eq!(downgraded["ok"], true);
    assert_eq!(list(&receiver, &sponsor_id).await["ok"], false);
}

#[tokio::test]
async fn sponsor_roster_refuses_unknown_revoked_and_conflicting_member_cards() {
    let (sponsor, sponsor_id, _a) = node().await;
    let (receiver, receiver_id, _b) = node().await;
    let member_id = Identity::generate();
    let member = card(&member_id, PROJECT);
    pin(&sponsor, &card(&receiver_id, PROJECT), "observer").await;
    pin(&receiver, &card(&sponsor_id, PROJECT), "owner").await;
    assert_eq!(
        publish(&sponsor, &receiver_id, std::slice::from_ref(&member)).await["ok"],
        false
    );
    pin(&sponsor, &member, "collaborator").await;
    let rotated = Identity::from_secret_bytes(
        &member_id.signing_secret_bytes(),
        &Identity::generate().static_secret_bytes(),
    )
    .unwrap();
    let conflict = card(&rotated, PROJECT);
    assert_eq!(
        publish(&sponsor, &receiver_id, std::slice::from_ref(&conflict)).await["ok"],
        false
    );
    assert_eq!(
        publish(&sponsor, &receiver_id, &[member.clone(), conflict]).await["ok"],
        false
    );
    let cross = card(&member_id, "other");
    assert_eq!(publish(&sponsor, &receiver_id, &[cross]).await["ok"], false);
    let signed = publish(&sponsor, &receiver_id, std::slice::from_ref(&member)).await;
    assert_eq!(signed["ok"], true);
    // Locally revoked candidate cannot be rediscovered as a pin.
    pin(&receiver, &member, "observer").await;
    let revoke = receiver
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint":member.fingerprint}),
        )
        .await;
    assert_eq!(revoke["ok"], true);
    let view = discover(&receiver, &sponsor_id, &signed["data"]).await;
    assert_eq!(view["ok"], true);
    assert_eq!(view["data"]["candidate_cards"].as_array().unwrap().len(), 0);
    assert_eq!(view["data"]["excluded"], 1);
    let revoke = sponsor
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint":member.fingerprint}),
        )
        .await;
    assert_eq!(revoke["ok"], true);
    assert_eq!(
        publish(&sponsor, &receiver_id, &[member]).await["ok"],
        false
    );
    let revoke = receiver
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint":sponsor_id.fingerprint().to_hex()}),
        )
        .await;
    assert_eq!(revoke["ok"], true);
    assert_eq!(list(&receiver, &sponsor_id).await["ok"], false);
    assert_eq!(
        discover(&receiver, &sponsor_id, &signed["data"]).await["ok"],
        false
    );
}

#[tokio::test]
async fn sponsor_roster_new_snapshot_replaces_old_and_rejects_replay() {
    let (sponsor, sponsor_id, _a) = node().await;
    let (receiver, receiver_id, receiver_dir) = node().await;
    let member = card(&Identity::generate(), PROJECT);
    pin(&sponsor, &card(&receiver_id, PROJECT), "observer").await;
    pin(&sponsor, &member, "collaborator").await;
    pin(&receiver, &card(&sponsor_id, PROJECT), "owner").await;
    let first = publish(&sponsor, &receiver_id, std::slice::from_ref(&member)).await;
    assert_eq!(
        discover(&receiver, &sponsor_id, &first["data"]).await["data"]["candidate_cards"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        discover(&receiver, &sponsor_id, &first["data"]).await["ok"],
        true
    );
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let second = publish(&sponsor, &receiver_id, &[]).await;
    assert_eq!(
        discover(&receiver, &sponsor_id, &second["data"]).await["data"]["candidate_cards"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        discover(&receiver, &sponsor_id, &first["data"]).await["ok"],
        false
    );
    assert_eq!(
        list(&receiver, &sponsor_id).await["data"]["candidate_cards"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(peers(&receiver).await, 1);
    drop(receiver);
    let db = Store::open(&receiver_dir.path().join("replica.db"))
        .await
        .unwrap();
    let own = Identity::from_secret_bytes(
        &receiver_id.signing_secret_bytes(),
        &receiver_id.static_secret_bytes(),
    )
    .unwrap();
    let restarted = Node::with_identity(
        db,
        Ports::default(),
        own,
        None,
        receiver_dir.path().join("blobs"),
    )
    .unwrap();
    assert_eq!(restarted.restore_persisted_sessions().await.unwrap(), 1);
    assert_eq!(
        discover(&restarted, &sponsor_id, &first["data"]).await["ok"],
        false
    );
    assert_eq!(
        list(&restarted, &sponsor_id).await["data"]["candidate_cards"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(peers(&restarted).await, 1);
    // Two independent Node instances (no shared in-memory membership mutex)
    // sharing the same SQLite replica must not allow older cache replacement.
    let db = Store::open(&receiver_dir.path().join("replica.db"))
        .await
        .unwrap();
    let own = Identity::from_secret_bytes(
        &receiver_id.signing_secret_bytes(),
        &receiver_id.static_secret_bytes(),
    )
    .unwrap();
    let offline = Node::with_identity(
        db,
        Ports::default(),
        own,
        None,
        receiver_dir.path().join("blobs"),
    )
    .unwrap();
    let (stale, newest) = tokio::join!(
        discover(&offline, &sponsor_id, &first["data"]),
        discover(&restarted, &sponsor_id, &second["data"])
    );
    assert_eq!(stale["ok"], false);
    assert_eq!(newest["ok"], true);
    assert_eq!(
        list(&offline, &sponsor_id).await["data"]["candidate_cards"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}
