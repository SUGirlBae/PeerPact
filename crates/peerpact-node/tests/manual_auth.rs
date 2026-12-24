//! Integration tests for M4 manual peer auth export and import (`.md`, `.txt`, `.json`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use peerpact_crypto::Identity;
use peerpact_node::manual_auth::{
    export_peer_auth, import_peer_auth, load_peer_relay, AuthExportOptions, AuthFormat,
    AuthImportOptions, ManualPeerAuthCard,
};
use peerpact_node::mcp;
use peerpact_node::{FrameSink, InProcessRelaySink, Node, Ports, SealedFrame};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::json;

fn clone_identity(id: &Identity) -> Identity {
    Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes())
        .expect("clone identity")
}

fn drain_and_ack(relay: &Relay, project_id: &str, peer: &str) -> Vec<peerpact_relay::Forwarded> {
    let frames = relay.drain_in(project_id, peer).expect("drain relay");
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay.ack_in(project_id, peer, max_seq).expect("ack relay");
    }
    frames
}

async fn make_node(
    relay: Option<(&Relay, &str)>,
) -> (Arc<Node>, Identity, std::path::PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("replica.db");
    let store = Store::open(&db_path).await.expect("store");
    let id = Identity::generate();
    let node_id = clone_identity(&id);
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            node_id,
            None,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    if let Some((r, project_id)) = relay {
        r.register_in(project_id, &node.device_fp)
            .expect("register mailbox");
        let sink: Arc<dyn FrameSink> =
            Arc::new(InProcessRelaySink::new(r.clone(), node.device_fp.clone()));
        node.set_sink(sink);
    }
    (node, id, db_path, dir)
}

fn forbidden_test_secrets() -> Vec<String> {
    vec![
        ["https://", "oauth2", ".google.com/token"].concat(),
        ["https://", "accounts.google.com", "/o/oauth2/auth"].concat(),
        ["https://", "generativelanguage", ".googleapis.com/x"].concat(),
        format!("{}{}", ["AI", "za"].concat(), "B".repeat(35)),
        ["ya", "29.", "secret-token-value"].concat(),
        ["/v1", "beta/models"].concat(),
        ["/v1/", "models"].concat(),
        ["GEMINI", "_API_KEY=secret"].concat(),
        ["GOOGLE", "_APPLICATION_CREDENTIALS=/tmp/adc.json"].concat(),
        ["ANTIGRAVITY", "_CSRF_TOKEN=csrf123"].concat(),
        "GITHUB_TOKEN=abc".to_owned(),
        "ghp_1234567890abcdef".to_owned(),
        "github_pat_1234567890abcdef".to_owned(),
        "sk-test1234567890".to_owned(),
        "signing=001122334455".to_owned(),
        "static=001122334455".to_owned(),
    ]
}

#[tokio::test]
async fn lossless_round_trip_across_all_three_formats() {
    let (node_a, id_a, _db_a, dir_a) = make_node(None).await;

    for format in [AuthFormat::Json, AuthFormat::Txt, AuthFormat::Md] {
        let file_path = dir_a.path().join(format!("peer_a.{}", format.extension()));
        let exported = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format,
                project_id: Some("proj-r4".to_owned()),
                path: Some(file_path.clone()),
                display_name: Some("Alice Dev".to_owned()),
                github_username: Some("alice-gh".to_owned()),
                endpoint: Some("203.0.113.10:8788".to_owned()),
                relay_url: Some("https://relay.example.test".to_owned()),
                include_pair_code: true,
                ttl_secs: Some(3600),
            },
        )
        .await
        .expect("export");

        assert!(file_path.is_file());
        let on_disk = std::fs::read_to_string(&file_path).expect("read exported file");
        assert_eq!(on_disk, exported.content);

        // Verify zero forbidden secrets appear in exported content.
        for secret in forbidden_test_secrets() {
            assert!(
                !on_disk.contains(&secret),
                "exported {} unexpectedly contained secret fragment",
                format.as_str()
            );
        }

        // Verify auto-detection and explicit format parsing are 100% lossless.
        let parsed_explicit =
            ManualPeerAuthCard::parse(&on_disk, Some(format)).expect("parse explicit");
        let parsed_auto = ManualPeerAuthCard::parse(&on_disk, None).expect("parse auto");
        assert_eq!(parsed_explicit, exported.card);
        assert_eq!(parsed_auto, exported.card);
        parsed_auto
            .verify(peerpact_store::now_ms())
            .expect("verify");
    }
}

#[tokio::test]
async fn markdown_card_parses_regardless_of_surrounding_prose() {
    let (node_a, id_a, _db_a, _dir_a) = make_node(None).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(None).await;

    let exported = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Md,
            project_id: Some("proj-prose".to_owned()),
            display_name: Some("Alice".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export md");

    let wrapped = format!(
        "Hey team, here is my manual card for tonight!\n\n\
         ```bash\n\
         echo \"unrelated code block\"\n\
         ```\n\n\
         {}\n\n\
         > Let me know once you import it.\n",
        exported.content
    );

    let imported = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(wrapped),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("import wrapped md");

    assert_eq!(imported.fingerprint, node_a.device_fp);
    assert_eq!(imported.project_id, "proj-prose");
    assert_eq!(imported.role, "collaborator");
    assert_eq!(imported.trust_state, "pinned");
    assert!(imported.session_established);
}

#[tokio::test]
async fn peer_endpoint_is_never_auto_scraped() {
    let (node_a, id_a, _db_a, _dir_a) = make_node(None).await;
    let exported = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-no-scrape".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export");

    assert_eq!(exported.card.peer_endpoint, None);
    assert_eq!(exported.card.relay_url, None);
}

#[tokio::test]
async fn two_nodes_pair_via_cards_and_exchange_sealed_frames_across_restarts() {
    let relay = Relay::new();
    let (node_a, id_a, db_a, dir_a) = make_node(Some((&relay, "proj-two"))).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(Some((&relay, "proj-two"))).await;

    let card_a_file = dir_a.path().join("alice.md");
    let card_b_file = dir_a.path().join("bob.txt");

    export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Md,
            project_id: Some("proj-two".to_owned()),
            path: Some(card_a_file.clone()),
            display_name: Some("Alice".to_owned()),
            endpoint: Some("127.0.0.1:9101".to_owned()),
            relay_url: Some("https://relay-a.example".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export A");

    export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Txt,
            project_id: Some("proj-two".to_owned()),
            path: Some(card_b_file.clone()),
            display_name: Some("Bob".to_owned()),
            endpoint: Some("127.0.0.1:9102".to_owned()),
            relay_url: Some("https://relay-b.example".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export B");

    let imp_b = import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            path: Some(card_b_file),
            role: Some("collaborator".to_owned()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .expect("A imports B");
    assert!(imp_b.pair_hello_queued);

    let imp_a = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            path: Some(card_a_file),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("B imports A");
    assert!(!imp_a.pair_hello_queued);

    // Drain and process the v2:init Hello frame sent by A (`accept_pair = true`),
    // then process B's v2:reply on A so both peers upgrade to fresh ephemeral X25519 keys.
    let hello_frames = drain_and_ack(&relay, "proj-two", &node_b.device_fp);
    assert_eq!(hello_frames.len(), 1);
    let sealed_hello: SealedFrame =
        serde_json::from_slice(&hello_frames[0].ciphertext).expect("hello frame");
    assert_eq!(sealed_hello.counter, 0);
    node_b
        .handle_inbound_frame(&sealed_hello)
        .await
        .expect("B opens A's v2:init Hello");
    node_b.flush_outbox().await;

    let reply_frames = drain_and_ack(&relay, "proj-two", &node_a.device_fp);
    assert_eq!(reply_frames.len(), 1);
    let sealed_reply: SealedFrame =
        serde_json::from_slice(&reply_frames[0].ciphertext).expect("hello reply frame");
    assert_eq!(sealed_reply.counter, 0);
    node_a
        .handle_inbound_frame(&sealed_reply)
        .await
        .expect("A opens B's v2:reply Hello");

    // Verify stored endpoints & relay URLs.
    assert_eq!(
        node_a
            .load_peer_endpoint(&node_b.device_fp)
            .await
            .expect("ep")
            .as_deref(),
        Some("127.0.0.1:9102")
    );
    assert_eq!(
        load_peer_relay(&node_a, &node_b.device_fp)
            .await
            .expect("relay")
            .as_deref(),
        Some("https://relay-b.example")
    );

    // A posts board message (counter=0 under upgraded ephemeral session).
    let post_a = node_a
        .call(
            "peerpact_board_post",
            &json!({"project_id": "proj-two", "channel": "general", "text": "hello from A"}),
        )
        .await;
    assert!(mcp::is_ok(&post_a), "{post_a}");
    let frames_to_b = drain_and_ack(&relay, "proj-two", &node_b.device_fp);
    assert_eq!(frames_to_b.len(), 1);
    let sealed_a: SealedFrame =
        serde_json::from_slice(&frames_to_b[0].ciphertext).expect("sealed A");
    assert_eq!(sealed_a.counter, 0);
    let out_b = node_b
        .handle_inbound_frame(&sealed_a)
        .await
        .expect("B opens A frame 0");
    assert_eq!(out_b.event.unwrap().body, "hello from A");

    // B replies to A (counter=0 on B->A direction, proving no direction collision!).
    let post_b = node_b
        .call(
            "peerpact_board_post",
            &json!({"project_id": "proj-two", "channel": "general", "text": "reply from B"}),
        )
        .await;
    assert!(mcp::is_ok(&post_b), "{post_b}");
    let frames_to_a = drain_and_ack(&relay, "proj-two", &node_a.device_fp);
    assert_eq!(frames_to_a.len(), 1);
    let sealed_b: SealedFrame =
        serde_json::from_slice(&frames_to_a[0].ciphertext).expect("sealed B");
    assert_eq!(sealed_b.counter, 0);
    let out_a = node_a
        .handle_inbound_frame(&sealed_b)
        .await
        .expect("A opens B reply");
    assert_eq!(out_a.event.unwrap().body, "reply from B");

    // Drop node_a and restart from disk (`db_a`), restoring persisted session counters!
    let fp_a = node_a.device_fp.clone();
    let fp_b = node_b.device_fp.clone();
    drop(node_a);

    let store_a2 = Store::open(&db_a).await.expect("reopen db_a");
    let node_a2 = Arc::new(
        Node::with_identity(
            store_a2,
            Ports::default(),
            clone_identity(&id_a),
            None,
            dir_a.path().join("blobs"),
        )
        .expect("node_a2"),
    );
    assert_eq!(
        node_a2.restore_persisted_sessions().await.expect("restore"),
        1
    );
    let relay2 = Relay::new();
    relay2.register_in("proj-two", &fp_a).expect("reg a");
    relay2.register_in("proj-two", &fp_b).expect("reg b");
    node_a2.set_sink(Arc::new(InProcessRelaySink::new(relay2.clone(), fp_a)));

    // Post after restart MUST use counter = 1 (NOT 0!) and open cleanly on B!
    let post_a2 = node_a2
        .call(
            "peerpact_board_post",
            &json!({"project_id": "proj-two", "channel": "general", "text": "after restart"}),
        )
        .await;
    assert!(mcp::is_ok(&post_a2), "{post_a2}");
    let frames_after = drain_and_ack(&relay2, "proj-two", &fp_b);
    assert_eq!(frames_after.len(), 1);
    let sealed_after: SealedFrame =
        serde_json::from_slice(&frames_after[0].ciphertext).expect("sealed after restart");
    assert_eq!(
        sealed_after.counter, 1,
        "counter must resume monotonically at 1 after restart, never reset to 0"
    );
    let out_b2 = node_b
        .handle_inbound_frame(&sealed_after)
        .await
        .expect("B opens frame after A restart");
    assert_eq!(out_b2.event.unwrap().body, "after restart");
}

#[tokio::test]
async fn sequential_import_before_export_converges_to_matching_session() {
    let relay = Relay::new();
    let (node_a, id_a, _db_a, _dir_a) = make_node(Some((&relay, "proj-seq"))).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(Some((&relay, "proj-seq"))).await;

    // 1. A exports first.
    let exp_a = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-seq".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export A");

    // 2. B imports A BEFORE B exports its own card.
    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(exp_a.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("B imports A");

    // 3. B exports its card, then A imports B.
    let exp_b = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-seq".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export B");
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(exp_b.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("A imports B");

    // Both sides must decrypt each other immediately!
    let post_a = node_a
        .call(
            "peerpact_board_post",
            &json!({"project_id": "proj-seq", "text": "seq-hello"}),
        )
        .await;
    assert!(mcp::is_ok(&post_a));
    let frames = drain_and_ack(&relay, "proj-seq", &node_b.device_fp);
    assert_eq!(frames.len(), 1);
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).expect("decode");
    let out = node_b
        .handle_inbound_frame(&sealed)
        .await
        .expect("B opens A frame in sequential order");
    assert_eq!(out.event.unwrap().body, "seq-hello");
}

#[tokio::test]
async fn negative_cases_tampered_fingerprint_expired_self_import_and_kill_switch() {
    let (node_a, id_a, _db_a, _dir_a) = make_node(None).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(None).await;

    let exported = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-neg".to_owned()),
            display_name: Some("Alice".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export");

    // 1. Tampered signature -> HashMismatch.
    let mut tampered = exported.card.clone();
    tampered.display_name = "Mallory".to_owned();
    let tampered_json = serde_json::to_string(&tampered).unwrap();
    let err = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(tampered_json),
            ..Default::default()
        },
    )
    .await
    .expect_err("tampered card must fail");
    assert_eq!(err.code(), ErrorCode::HashMismatch);

    // 2. Fingerprint mismatch (even if re-signed with wrong fingerprint) -> HashMismatch.
    let mut wrong_fp = exported.card.clone();
    wrong_fp.fingerprint = "00000000".to_owned();
    let msg = wrong_fp.canonical_sign_bytes().unwrap();
    wrong_fp.signature = hex::encode(id_a.sign(&msg));
    let wrong_fp_json = serde_json::to_string(&wrong_fp).unwrap();
    let err = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(wrong_fp_json),
            ..Default::default()
        },
    )
    .await
    .expect_err("fingerprint mismatch must fail");
    assert_eq!(err.code(), ErrorCode::HashMismatch);

    // 3. Expired card -> ConsentRequired with clear hint.
    let expired_card = ManualPeerAuthCard::create_signed(
        &id_a,
        "proj-neg",
        "Alice",
        None,
        "linux/x86_64",
        None,
        None,
        "00112233445566778899aabbccddeeff",
        None,
        Some(peerpact_store::now_ms().saturating_sub(60_000)),
    )
    .expect("create expired card");
    let expired_json = expired_card.render(AuthFormat::Json).unwrap();
    let err = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(expired_json),
            ..Default::default()
        },
    )
    .await
    .expect_err("expired card must fail");
    assert_eq!(err.code(), ErrorCode::ConsentRequired);
    assert!(err.hint().contains("fresh"));

    // 4. Self-import rejection -> PathConflict.
    let err = import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(exported.content.clone()),
            ..Default::default()
        },
    )
    .await
    .expect_err("self-import must fail");
    assert_eq!(err.code(), ErrorCode::PathConflict);

    // 5. Kill switch with accept_pair=true fails closed BEFORE any DB write.
    node_b.kill_switch.engage();
    let err = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(exported.content.clone()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .expect_err("kill switch must block accept_pair=true");
    assert_eq!(err.code(), ErrorCode::Killed);
    let peer_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers")
        .fetch_one(node_b.store.pool())
        .await
        .unwrap();
    assert_eq!(
        peer_count, 0,
        "killed accept_pair=true must write zero rows"
    );

    // Local pin without accept_pair is still allowed when killed.
    let local_pin = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(exported.content),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .expect("local pin allowed when killed");
    assert_eq!(local_pin.trust_state, "pinned");
}

#[tokio::test]
async fn secret_scanner_rejects_every_forbidden_secret_on_export_and_import() {
    let (node_a, id_a, _db_a, _dir_a) = make_node(None).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(None).await;

    for secret in forbidden_test_secrets() {
        let exp_err = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some("proj-sec".to_owned()),
                display_name: Some(format!("user-{secret}")),
                ..Default::default()
            },
        )
        .await
        .expect_err("export must refuse embedded secret");
        assert_eq!(exp_err.code(), ErrorCode::ConsentRequired);

        let imp_payload = format!("# peerpact-peer-auth-v1\ndisplay_name={secret}\n");
        let imp_err = import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(imp_payload),
                ..Default::default()
            },
        )
        .await
        .expect_err("import must refuse embedded secret");
        assert_eq!(imp_err.code(), ErrorCode::ConsentRequired);
    }
}

#[tokio::test]
async fn accept_pair_sends_targeted_v2_hello_rekey_without_broadcasting_to_unrelated_peer() {
    let relay = Relay::new();
    let (node_a, id_a, _db_a, _dir_a) = make_node(Some((&relay, "proj-rekey"))).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(Some((&relay, "proj-rekey"))).await;
    let (node_c, id_c, _db_c, _dir_c) = make_node(Some((&relay, "proj-unrelated"))).await;
    relay
        .register_in("proj-rekey", &node_c.device_fp)
        .expect("register C in proj-rekey");

    // Pre-pair A with unrelated peer C first.
    let exp_c = export_peer_auth(
        &node_c,
        &id_c,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-unrelated".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export C");
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(exp_c.content),
            role: Some("observer".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("A imports C");
    assert!(relay
        .drain_in("proj-unrelated", &node_c.device_fp)
        .unwrap()
        .is_empty());

    // Now A and B exchange cards, and A imports B with accept_pair=true.
    let exp_a = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-rekey".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export A");
    let exp_b = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-rekey".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export B");

    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(exp_a.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("B imports A");

    let imp_b = import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(exp_b.content),
            role: Some("collaborator".to_owned()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .expect("A imports B with accept_pair");
    assert!(imp_b.pair_hello_queued);

    // Unrelated peer C MUST receive zero frames.
    assert!(
        relay
            .drain_in("proj-unrelated", &node_c.device_fp)
            .unwrap()
            .is_empty()
            && relay
                .drain_in("proj-rekey", &node_c.device_fp)
                .unwrap()
                .is_empty(),
        "accept_pair must target only the imported peer, never broadcast to C"
    );

    // B receives v2:init Hello, completes it, and sends v2:reply back to A.
    let to_b = drain_and_ack(&relay, "proj-rekey", &node_b.device_fp);
    assert_eq!(to_b.len(), 1);
    let sealed_init: SealedFrame = serde_json::from_slice(&to_b[0].ciphertext).unwrap();
    node_b.handle_inbound_frame(&sealed_init).await.unwrap();
    node_b.flush_outbox().await;

    let to_a = drain_and_ack(&relay, "proj-rekey", &node_a.device_fp);
    assert_eq!(to_a.len(), 1);
    let sealed_reply: SealedFrame = serde_json::from_slice(&to_a[0].ciphertext).unwrap();
    node_a.handle_inbound_frame(&sealed_reply).await.unwrap();

    // Verify upgraded ephemeral session exchanges frames cleanly.
    let post = node_a
        .call(
            "peerpact_board_post",
            &json!({"project_id": "proj-rekey", "text": "post-v2-rekey"}),
        )
        .await;
    assert!(mcp::is_ok(&post));
    let frames_b = drain_and_ack(&relay, "proj-rekey", &node_b.device_fp);
    assert_eq!(frames_b.len(), 1);
    let sealed_post: SealedFrame = serde_json::from_slice(&frames_b[0].ciphertext).unwrap();
    let out = node_b.handle_inbound_frame(&sealed_post).await.unwrap();
    assert_eq!(out.event.unwrap().body, "post-v2-rekey");
}

#[tokio::test]
async fn txt_round_trip_preserves_leading_and_trailing_whitespace_in_display_name() {
    let (node_a, id_a, _db_a, _dir_a) = make_node(None).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(None).await;

    // Simulate `init --name "AliceSpace "` persisted in `local_device.alias`.
    node_a
        .store
        .set_local("alias", "AliceSpace ")
        .await
        .expect("set alias");

    let exported = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Txt,
            project_id: Some("proj-ws".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export txt with trailing space alias");
    assert_eq!(exported.card.display_name, "AliceSpace ");

    let imported = import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(exported.content),
            format: Some(AuthFormat::Txt),
            ..Default::default()
        },
    )
    .await
    .expect("import txt with trailing whitespace must preserve signature");
    assert_eq!(imported.display_name, "AliceSpace ");

    // Also verify both leading and trailing whitespace in ManualPeerAuthCard::parse/verify.
    let card = ManualPeerAuthCard::create_signed(
        &id_a,
        "proj-ws",
        "  Bob  ",
        None,
        "linux/x86_64",
        None,
        None,
        "00112233445566778899aabbccddeeff",
        None,
        None,
    )
    .expect("create card");
    let rendered = card.render(AuthFormat::Txt).expect("render txt");
    let parsed = ManualPeerAuthCard::parse(&rendered, Some(AuthFormat::Txt)).expect("parse txt");
    assert_eq!(parsed.display_name, "  Bob  ");
    parsed.verify(peerpact_store::now_ms()).expect("verify");
}

#[tokio::test]
async fn multi_peer_exports_on_same_project_preserve_salted_keys_before_import() {
    let relay = Relay::new();
    let (node_a, id_a, _db_a, _dir_a) = make_node(Some((&relay, "proj-multi"))).await;
    let (node_b, id_b, _db_b, _dir_b) = make_node(Some((&relay, "proj-multi"))).await;
    let (node_c, id_c, _db_c, _dir_c) = make_node(Some((&relay, "proj-multi"))).await;

    // A exports Card 1 for B and THEN Card 2 for C on the same project_id before importing B or C.
    let card_for_b = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-multi".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export card 1 for B");

    let card_for_c = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-multi".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export card 2 for C");
    assert_ne!(
        card_for_b.card.auth_epoch_salt,
        card_for_c.card.auth_epoch_salt
    );

    // B and C export their own cards and import their respective cards from A.
    let card_b = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-multi".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export B");
    let card_c = export_peer_auth(
        &node_c,
        &id_c,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some("proj-multi".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("export C");

    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(card_for_b.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("B imports card 1");
    import_peer_auth(
        &node_c,
        &id_c,
        AuthImportOptions {
            content: Some(card_for_c.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("C imports card 2");

    // Now A imports B and C; both must derive matching salted keys!
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(card_b.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("A imports B");
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(card_c.content),
            role: Some("collaborator".to_owned()),
            ..Default::default()
        },
    )
    .await
    .expect("A imports C");

    // A sends a message; BOTH B and C must decrypt and apply it!
    let post_a = node_a
        .call(
            "peerpact_board_post",
            &json!({"project_id": "proj-multi", "text": "multi-peer-ok"}),
        )
        .await;
    assert!(mcp::is_ok(&post_a));

    let fb = drain_and_ack(&relay, "proj-multi", &node_b.device_fp);
    assert_eq!(fb.len(), 1);
    let sb: SealedFrame = serde_json::from_slice(&fb[0].ciphertext).unwrap();
    let ob = node_b.handle_inbound_frame(&sb).await.expect("B opens A");
    assert_eq!(ob.event.unwrap().body, "multi-peer-ok");

    let fc = drain_and_ack(&relay, "proj-multi", &node_c.device_fp);
    assert_eq!(fc.len(), 1);
    let sc: SealedFrame = serde_json::from_slice(&fc[0].ciphertext).unwrap();
    let oc = node_c.handle_inbound_frame(&sc).await.expect("C opens A");
    assert_eq!(oc.event.unwrap().body, "multi-peer-ok");
}

async fn make_tcp_test_node(
    alias: &str,
) -> (
    Arc<Node>,
    Identity,
    u16,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
) {
    let probe = std::net::TcpListener::bind("0.0.0.0:0").expect("bind ephemeral tcp port");
    let peer_port = probe.local_addr().unwrap().port();
    drop(probe);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let id = Identity::generate();
    let id_clone = clone_identity(&id);
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports {
                mcp: 0,
                peer: peer_port,
                metrics: 0,
            },
            id,
            None,
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    node.store.set_local("alias", alias).await.expect("alias");
    node.set_sink(node.direct_sink());
    let task = peerpact_node::peer::server::serve_peer(Arc::clone(&node))
        .await
        .expect("serve_peer");
    (node, id_clone, peer_port, task, dir)
}

#[tokio::test]
async fn asymmetric_fresh_card_reexport_and_reimport_preserves_live_session_and_converges() {
    use std::time::Duration;

    // Part A: Direct TCP (Probe 3E Case 1)
    let proj = "proj-asym-tcp";
    let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_test_node("AliceAsym").await;
    let (node_b, id_b, port_b, task_b, _dir_b) = make_tcp_test_node("BobAsym").await;

    let card_a1 = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let card_b1 = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(card_a1.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(card_b1.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Exchange frames so counters and previous_sessions are populated on both sides.
    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "initial-a-to-b"}),
            )
            .await
    ));
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "initial-b-to-a"}),
            )
            .await
    ));

    // A keeps live DB and merely exports a fresh card ea2; B imports ea2 with accept_pair: true.
    let card_a2 = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(card_a2.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Immediately (0ms) post in both directions and sync tags.
    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "asym-0ms-a"}),
            )
            .await
    ));
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "asym-0ms-b"}),
            )
            .await
    ));
    node_b
        .update_member_tags(peerpact_node::MemberTagsUpdateParams {
            project_id: Some(proj.into()),
            tags: Some(vec!["reexported".into()]),
            sync: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();

    let mut converged = false;
    for _ in 0..80 {
        let a_ok = node_a
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "asym-0ms-b");
        let b_ok = node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.kind == "board.post" && e.body == "asym-0ms-a");
        let tag_ok = node_a
            .call("peerpact_peer_list", &json!({"project_id": proj}))
            .await["data"]["peers"][0]["tags"]
            == json!(["reexported"]);
        if a_ok
            && b_ok
            && tag_ok
            && node_a.store.pending_count().await.unwrap_or(1) == 0
            && node_b.store.pending_count().await.unwrap_or(1) == 0
        {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(converged, "asymmetric re-export/re-import must converge");
    assert!(
        !node_a
            .recent_flow_events(Some(proj))
            .iter()
            .chain(node_b.recent_flow_events(Some(proj)).iter())
            .any(|e| e.summary.contains("hash_mismatch")),
        "zero HashMismatch expected on asymmetric fresh-card re-import"
    );

    task_a.abort();
    task_b.abort();

    // Part B: Relay variant of asymmetric fresh-card re-export/re-import.
    let relay = Relay::new();
    let proj_r = "proj-asym-relay";
    let (ra, rid_a, _dba, _da) = make_node(Some((&relay, proj_r))).await;
    let (rb, rid_b, _dbb, _db) = make_node(Some((&relay, proj_r))).await;

    let rc_a1 = export_peer_auth(
        &ra,
        &rid_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_r.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let rc_b1 = export_peer_auth(
        &rb,
        &rid_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_r.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &rb,
        &rid_b,
        AuthImportOptions {
            content: Some(rc_a1.content),
            role: Some("collaborator".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &ra,
        &rid_a,
        AuthImportOptions {
            content: Some(rc_b1.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    for f in drain_and_ack(&relay, proj_r, &rb.device_fp) {
        let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        rb.handle_inbound_frame(&s).await.unwrap();
    }
    rb.flush_outbox().await;
    for f in drain_and_ack(&relay, proj_r, &ra.device_fp) {
        let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        ra.handle_inbound_frame(&s).await.unwrap();
    }

    let rc_a2 = export_peer_auth(
        &ra,
        &rid_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj_r.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &rb,
        &rid_b,
        AuthImportOptions {
            content: Some(rc_a2.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(mcp::is_ok(
        &ra.call(
            "peerpact_board_post",
            &json!({"project_id": proj_r, "text": "relay-asym-a"}),
        )
        .await
    ));
    for f in drain_and_ack(&relay, proj_r, &ra.device_fp) {
        let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        ra.handle_inbound_frame(&s).await.unwrap();
    }
    ra.flush_outbox().await;
    for f in drain_and_ack(&relay, proj_r, &rb.device_fp) {
        let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        rb.handle_inbound_frame(&s).await.unwrap();
    }
    assert!(rb
        .events
        .pending(0)
        .iter()
        .any(|e| e.kind == "board.post" && e.body == "relay-asym-a"));
}

#[tokio::test]
async fn consecutive_bidirectional_fresh_card_rekeys_and_0ms_posts_converge_across_5_rounds() {
    use std::time::Duration;

    for simultaneous in [false, true] {
        let proj = format!("proj-3c-{simultaneous}");
        let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_test_node("Alice3C").await;
        let (node_b, id_b, port_b, task_b, _dir_b) = make_tcp_test_node("Bob3C").await;

        for round in 0..5 {
            let ca = export_peer_auth(
                &node_a,
                &id_a,
                AuthExportOptions {
                    format: AuthFormat::Json,
                    project_id: Some(proj.clone()),
                    endpoint: Some(format!("127.0.0.1:{port_a}")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let cb = export_peer_auth(
                &node_b,
                &id_b,
                AuthExportOptions {
                    format: AuthFormat::Json,
                    project_id: Some(proj.clone()),
                    endpoint: Some(format!("127.0.0.1:{port_b}")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

            if simultaneous {
                let arg_a =
                    json!({"content": cb.content, "role": "collaborator", "accept_pair": true});
                let arg_b =
                    json!({"content": ca.content, "role": "collaborator", "accept_pair": true});
                let (ra, rb) = tokio::join!(
                    node_a.call("peerpact_auth_import", &arg_a),
                    node_b.call("peerpact_auth_import", &arg_b),
                );
                assert!(mcp::is_ok(&ra), "round {round} A import: {ra}");
                assert!(mcp::is_ok(&rb), "round {round} B import: {rb}");
            } else {
                let rb = node_b
                    .call(
                        "peerpact_auth_import",
                        &json!({"content": ca.content, "role": "collaborator", "accept_pair": true}),
                    )
                    .await;
                let ra = node_a
                    .call(
                        "peerpact_auth_import",
                        &json!({"content": cb.content, "role": "collaborator", "accept_pair": true}),
                    )
                    .await;
                assert!(mcp::is_ok(&rb), "round {round} B import: {rb}");
                assert!(mcp::is_ok(&ra), "round {round} A import: {ra}");
            }

            // 0ms interleaved board_post + member_tags update on both peers.
            let msg_a = format!("round-{round}-a");
            let msg_b = format!("round-{round}-b");
            let tag_a = format!("ra:{round}");
            let tag_b = format!("rb:{round}");
            assert!(mcp::is_ok(
                &node_a
                    .call(
                        "peerpact_board_post",
                        &json!({"project_id": proj, "text": msg_a}),
                    )
                    .await
            ));
            assert!(mcp::is_ok(
                &node_b
                    .call(
                        "peerpact_board_post",
                        &json!({"project_id": proj, "text": msg_b}),
                    )
                    .await
            ));
            node_a
                .update_member_tags(peerpact_node::MemberTagsUpdateParams {
                    project_id: Some(proj.clone()),
                    tags: Some(vec![tag_a.clone()]),
                    sync: Some(true),
                    ..Default::default()
                })
                .await
                .unwrap();
            node_b
                .update_member_tags(peerpact_node::MemberTagsUpdateParams {
                    project_id: Some(proj.clone()),
                    tags: Some(vec![tag_b.clone()]),
                    sync: Some(true),
                    ..Default::default()
                })
                .await
                .unwrap();

            let mut ok = false;
            for _ in 0..100 {
                let b_got = node_b
                    .events
                    .pending(0)
                    .iter()
                    .any(|e| e.kind == "board.post" && e.body == msg_a);
                let a_got = node_a
                    .events
                    .pending(0)
                    .iter()
                    .any(|e| e.kind == "board.post" && e.body == msg_b);
                let a_tag = node_a
                    .call("peerpact_peer_list", &json!({"project_id": proj}))
                    .await["data"]["peers"][0]["tags"]
                    == json!([tag_b]);
                let b_tag = node_b
                    .call("peerpact_peer_list", &json!({"project_id": proj}))
                    .await["data"]["peers"][0]["tags"]
                    == json!([tag_a]);
                let clear = node_a.store.pending_count().await.unwrap_or(1) == 0
                    && node_b.store.pending_count().await.unwrap_or(1) == 0;
                if a_got && b_got && a_tag && b_tag && clear {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                ok,
                "round {round} (simultaneous={simultaneous}) must converge cleanly (a_pend={}, b_pend={}, a_flows={:?}, b_flows={:?})",
                node_a.store.pending_count().await.unwrap_or(-1),
                node_b.store.pending_count().await.unwrap_or(-1),
                node_a.recent_flow_events(Some(&proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
                node_b.recent_flow_events(Some(&proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
            );
        }

        assert!(
            !node_a
                .recent_flow_events(Some(&proj))
                .iter()
                .chain(node_b.recent_flow_events(Some(&proj)).iter())
                .any(|e| e.summary.contains("hash_mismatch")),
            "5 rounds (simultaneous={simultaneous}) must produce 0 HashMismatch"
        );
        task_a.abort();
        task_b.abort();
    }
}

#[tokio::test]
async fn db_wipe_recovery_with_preserved_identity_converges_in_all_directions_and_orders() {
    use peerpact_node::peer::server::{CompositeSink, RelayHttpSink};
    use std::time::Duration;

    async fn setup_paired_and_wipe_a(
        proj: &str,
        prefer_a_smaller_fp: Option<bool>,
    ) -> (
        Arc<Node>,
        Identity,
        u16,
        tokio::task::JoinHandle<()>,
        tempfile::TempDir,
        Arc<Node>,
        Identity,
        u16,
        tokio::task::JoinHandle<()>,
        tempfile::TempDir,
        String,
        String,
    ) {
        let (mut na, mut ida, mut pa, mut ta, mut da) = make_tcp_test_node("AliceWipe").await;
        let (mut nb, mut idb, mut pb, mut tb, mut db) = make_tcp_test_node("BobKept").await;
        if let Some(want_a_smaller) = prefer_a_smaller_fp {
            if (na.fingerprint() < nb.fingerprint()) != want_a_smaller {
                std::mem::swap(&mut na, &mut nb);
                std::mem::swap(&mut ida, &mut idb);
                std::mem::swap(&mut pa, &mut pb);
                std::mem::swap(&mut ta, &mut tb);
                std::mem::swap(&mut da, &mut db);
            }
        }
        let ca1 = export_peer_auth(
            &na,
            &ida,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{pa}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = export_peer_auth(
            &nb,
            &idb,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{pb}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &nb,
            &idb,
            AuthImportOptions {
                content: Some(ca1.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &na,
            &ida,
            AuthImportOptions {
                content: Some(cb1.content.clone()),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(mcp::is_ok(
            &na.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "pre-wipe-msg"}),
            )
            .await
        ));
        for _ in 0..40 {
            if nb
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "pre-wipe-msg")
                && na.store.pending_count().await.unwrap_or(1) == 0
                && nb.store.pending_count().await.unwrap_or(1) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Wipe A's SQLite DB while keeping A's identity.key!
        ta.abort();
        drop(na);
        drop(da);
        let dir_a2 = tempfile::tempdir().unwrap();
        let store_a2 = Store::open(&dir_a2.path().join("replica.db"))
            .await
            .unwrap();
        let id_a2 = clone_identity(&ida);
        let probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port_a2 = probe.local_addr().unwrap().port();
        drop(probe);
        let na2 = Arc::new(
            Node::with_identity(
                store_a2,
                Ports {
                    mcp: 0,
                    peer: port_a2,
                    metrics: 0,
                },
                id_a2,
                None,
                dir_a2.path().join("blobs"),
            )
            .unwrap(),
        );
        na2.set_sink(na2.direct_sink());
        let ta2 = peerpact_node::peer::server::serve_peer(Arc::clone(&na2))
            .await
            .unwrap();
        let ca2 = export_peer_auth(
            &na2,
            &ida,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_a2}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        (
            na2,
            ida,
            port_a2,
            ta2,
            dir_a2,
            nb,
            idb,
            pb,
            tb,
            db,
            ca2.content,
            cb1.content,
        )
    }

    // (i) B calls accept_pair: true first (both Direct TCP and CompositeSink)
    for use_composite in [false, true] {
        let proj = format!("proj-wipe-b-first-{use_composite}");
        let (na2, ida, _pa2, ta2, _da2, nb, idb, _pb, tb, _db, ca2, cb1) =
            setup_paired_and_wipe_a(&proj, None).await;
        let relay_srv_task = if use_composite {
            let relay = Relay::new();
            let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let raddr = rl.local_addr().unwrap();
            let rt =
                tokio::spawn(
                    async move { axum::serve(rl, peerpact_relay::relay_router(relay)).await },
                );
            let rsink = RelayHttpSink::new(format!("http://{raddr}"), &proj, nb.device_fp.clone())
                .unwrap()
                .with_signing_key(nb.signing_secret_bytes());
            nb.set_sink(Arc::new(CompositeSink::new(nb.direct_sink(), rsink)));
            Some(rt)
        } else {
            None
        };

        import_peer_auth(
            &na2,
            &ida,
            AuthImportOptions {
                content: Some(cb1),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &nb,
            &idb,
            AuthImportOptions {
                content: Some(ca2),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert!(mcp::is_ok(
            &nb.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "after-wipe-b-to-a"}),
            )
            .await
        ));
        assert!(mcp::is_ok(
            &na2.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "after-wipe-a-to-b"}),
            )
            .await
        ));
        let mut ok = false;
        for _ in 0..80 {
            if na2
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "after-wipe-b-to-a")
                && nb
                    .events
                    .pending(0)
                    .iter()
                    .any(|e| e.body == "after-wipe-a-to-b")
                && na2.store.pending_count().await.unwrap_or(1) == 0
                && nb.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "DB wipe B-first (composite={use_composite}) must converge"
        );
        if let Some(rt) = relay_srv_task {
            rt.abort();
        }
        ta2.abort();
        tb.abort();
    }

    // (ii) A calls accept_pair: true first (Direct TCP + Relay + import-before-export on B)
    {
        let proj = "proj-wipe-a-first";
        let (na2, ida, _pa2, ta2, _da2, nb, idb, pb, tb, _db, ca2, _cb1) =
            setup_paired_and_wipe_a(proj, None).await;
        // B imports ca2 BEFORE B exports cb2 (import-preceded-export DB-wipe recovery)!
        import_peer_auth(
            &nb,
            &idb,
            AuthImportOptions {
                content: Some(ca2),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb2 = export_peer_auth(
            &nb,
            &idb,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{pb}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &na2,
            &ida,
            AuthImportOptions {
                content: Some(cb2.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert!(mcp::is_ok(
            &na2.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "wipe-a-first-msg"}),
            )
            .await
        ));
        assert!(mcp::is_ok(
            &nb.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "wipe-b-reply-msg"}),
            )
            .await
        ));
        let mut ok = false;
        for _ in 0..80 {
            if nb
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "wipe-a-first-msg")
                && na2
                    .events
                    .pending(0)
                    .iter()
                    .any(|e| e.body == "wipe-b-reply-msg")
                && na2.store.pending_count().await.unwrap_or(1) == 0
                && nb.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ok, "DB wipe A-first + import-before-export must converge");
        ta2.abort();
        tb.abort();
    }

    // (iii) Simultaneous accept_pair: true after A wipes DB for BOTH A.fp < B.fp and B.fp < A.fp
    for a_smaller in [true, false] {
        let proj = format!("proj-wipe-simul-{a_smaller}");
        let (na2, ida, _pa2, ta2, _da2, nb, idb, _pb, tb, _db, ca2, cb1) =
            setup_paired_and_wipe_a(&proj, Some(a_smaller)).await;
        let (ra, rb) = tokio::join!(
            import_peer_auth(
                &na2,
                &ida,
                AuthImportOptions {
                    content: Some(cb1),
                    role: Some("collaborator".into()),
                    accept_pair: true,
                    ..Default::default()
                },
            ),
            import_peer_auth(
                &nb,
                &idb,
                AuthImportOptions {
                    content: Some(ca2),
                    role: Some("collaborator".into()),
                    accept_pair: true,
                    ..Default::default()
                },
            ),
        );
        ra.expect("A simultaneous import after DB wipe");
        rb.expect("B simultaneous import after DB wipe");

        assert!(mcp::is_ok(
            &na2.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "simul-wipe-a"}),
            )
            .await
        ));
        assert!(mcp::is_ok(
            &nb.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "simul-wipe-b"}),
            )
            .await
        ));
        let mut ok = false;
        for _ in 0..80 {
            if nb
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "simul-wipe-a")
                && na2
                    .events
                    .pending(0)
                    .iter()
                    .any(|e| e.body == "simul-wipe-b")
                && na2.store.pending_count().await.unwrap_or(1) == 0
                && nb.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "simultaneous DB wipe (a_smaller={a_smaller}) must converge: a_pend={:?}, b_pend={:?}, a_ev={:?}, b_ev={:?}, a_flows={:?}, b_flows={:?}",
            na2.store.pending_count().await,
            nb.store.pending_count().await,
            na2.events.pending(0).iter().map(|e| (&e.kind, &e.body)).collect::<Vec<_>>(),
            nb.events.pending(0).iter().map(|e| (&e.kind, &e.body)).collect::<Vec<_>>(),
            na2.recent_flow_events(Some(&proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
            nb.recent_flow_events(Some(&proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
        );
        ta2.abort();
        tb.abort();
    }
}

#[tokio::test]
async fn cold_multi_export_candidate_fallback_converges_across_tcp_composite_offline_and_relay() {
    use peerpact_node::peer::server::{CompositeSink, RelayHttpSink};
    use std::time::Duration;

    // 1. Cold triple-export over Direct TCP and CompositeSink (A shares ca2 while ca1 & ca3 unused).
    for use_composite in [false, true] {
        let proj = format!("proj-cold-triple-{use_composite}");
        let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_test_node("AliceTriple").await;
        let (node_b, id_b, port_b, task_b, _dir_b) = make_tcp_test_node("BobTriple").await;

        let relay_srv_task = if use_composite {
            let relay = Relay::new();
            let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let raddr = rl.local_addr().unwrap();
            let rt =
                tokio::spawn(
                    async move { axum::serve(rl, peerpact_relay::relay_router(relay)).await },
                );
            let rsink =
                RelayHttpSink::new(format!("http://{raddr}"), &proj, node_a.device_fp.clone())
                    .unwrap()
                    .with_signing_key(node_a.signing_secret_bytes());
            node_a.set_sink(Arc::new(CompositeSink::new(node_a.direct_sink(), rsink)));
            Some(rt)
        } else {
            None
        };

        let _ca1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ca2 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let _ca3 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let cb1 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_b}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ca2.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "triple-export-ok"}),
                )
                .await
        ));
        let mut delivered = false;
        for _ in 0..80 {
            if node_b
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "triple-export-ok")
                && node_a.store.pending_count().await.unwrap_or(1) == 0
                && node_b.store.pending_count().await.unwrap_or(1) == 0
            {
                delivered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            delivered,
            "cold triple-export (composite={use_composite}) must converge"
        );
        if let Some(rt) = relay_srv_task {
            rt.abort();
        }
        task_a.abort();
        task_b.abort();
    }

    // 2. Offline-first cold double-export: B down during A's import, starts later -> flush_outbox converges.
    {
        let proj = "proj-cold-offline-first";
        let (node_a, id_a, port_a, task_a, _dir_a) = make_tcp_test_node("AliceOffFirst").await;
        let probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port_b = probe.local_addr().unwrap().port();
        drop(probe);
        let dir_b = tempfile::tempdir().unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let id_b = Identity::generate();
        let id_b_clone = clone_identity(&id_b);
        let node_b = Arc::new(
            Node::with_identity(
                store_b,
                Ports {
                    mcp: 0,
                    peer: port_b,
                    metrics: 0,
                },
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );

        let _ca1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ca2 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = export_peer_auth(
            &node_b,
            &id_b_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_b}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        import_peer_auth(
            &node_b,
            &id_b_clone,
            AuthImportOptions {
                content: Some(ca2.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // B is down during A's accept_pair import -> queues v2:init under ca1 without stalling.
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(node_a.store.pending_count().await.unwrap(), 1);

        // Start B listener and clear backoff / trigger flush_outbox -> resolves ca2 and completes Hello v2!
        node_b.set_sink(node_b.direct_sink());
        let task_b = peerpact_node::peer::server::serve_peer(Arc::clone(&node_b))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        node_a.flush_outbox().await;

        let mut ok = false;
        for _ in 0..80 {
            if node_a.store.pending_count().await.unwrap_or(1) == 0
                && node_b.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "offline-first cold double-export must converge once B starts"
        );
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "offline-first-recovered"}),
                )
                .await
        ));
        assert!(node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "offline-first-recovered"));
        task_a.abort();
        task_b.abort();
    }

    // 3. B-initiates + out-of-order multi-peer import over Relay: A exports ca1 (for B), ca2 (for C),
    //    A imports cc1 BEFORE cb1; C initiates (or A accepts via candidates), releasing ca1 for B!
    {
        let relay = Relay::new();
        let proj = "proj-cold-relay-ooo";
        let (node_a, id_a, _dba, _da) = make_node(Some((&relay, proj))).await;
        let (node_b, id_b, _dbb, _db) = make_node(Some((&relay, proj))).await;
        let (node_c, id_c, _dbc, _dc) = make_node(Some((&relay, proj))).await;

        let ca1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ca2 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cc1 = export_peer_auth(
            &node_c,
            &id_c,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ca1.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_c,
            &id_c,
            AuthImportOptions {
                content: Some(ca2.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // A imports cc1 first (initially binds ca1 to C, keeps ca2 as candidate for C).
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cc1.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // C initiates -> A opens via candidate ca2 AND releases ca1.bound_to = None!
        assert!(mcp::is_ok(
            &node_c
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "c-first-over-relay"}),
                )
                .await
        ));
        for f in drain_and_ack(&relay, proj, &node_a.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_a.handle_inbound_frame(&s).await.unwrap();
        }
        assert!(node_a
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "c-first-over-relay"));

        // Now A imports cb1: ca1 was released so A binds ca1 to B!
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "a-to-both-b-and-c"}),
                )
                .await
        ));
        for f in drain_and_ack(&relay, proj, &node_b.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_b.handle_inbound_frame(&s).await.unwrap();
        }
        for f in drain_and_ack(&relay, proj, &node_c.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_c.handle_inbound_frame(&s).await.unwrap();
        }
        assert!(node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "a-to-both-b-and-c"));
        assert!(node_c
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "a-to-both-b-and-c"));
    }
}

#[tokio::test]
async fn manual_auth_security_and_isolation_guards() {
    use std::time::Duration;

    // 1. Post-SPAKE2 re-import preserves live SPAKE2 session & upgrades cleanly via Hello v2.
    {
        let proj = "proj-spake2-reimport";
        let (host, id_h, port_h, task_h, _dh) = make_tcp_test_node("HostSpake").await;
        let (joiner, id_j, _port_j, task_j, _dj) = make_tcp_test_node("JoinerSpake").await;

        let created = host
            .call(
                "peerpact_pair_create",
                &json!({"project_id": proj, "role": "collaborator"}),
            )
            .await;
        let code = created["data"]["code"].as_str().unwrap().to_owned();
        let j1 = joiner
            .call(
                "peerpact_pair_join",
                &json!({"code": code, "project_id": proj}),
            )
            .await;
        let req: peerpact_node::PairingRequest =
            serde_json::from_value(j1["data"]["request"].clone()).unwrap();
        let resp = host.host_pair_answer(&req).await.unwrap();
        let j2 = joiner
            .call(
                "peerpact_pair_join",
                &json!({"code": code, "project_id": proj, "response": serde_json::to_string(&resp).unwrap()}),
            )
            .await;
        let proof: peerpact_node::PairingProof =
            serde_json::from_value(j2["data"]["proof"].clone()).unwrap();
        host.host_pair_complete(&proof).await.unwrap();

        host.save_peer_endpoint(
            &joiner.device_fp,
            &format!("127.0.0.1:{}", joiner.ports.peer),
        )
        .await
        .unwrap();
        joiner
            .save_peer_endpoint(&host.device_fp, &format!("127.0.0.1:{port_h}"))
            .await
            .unwrap();

        // Host exports a manual card while SPAKE2 session is live; Joiner imports it with accept_pair: true.
        let card_h = export_peer_auth(
            &host,
            &id_h,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_h}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &joiner,
            &id_j,
            AuthImportOptions {
                content: Some(card_h.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert!(mcp::is_ok(
            &joiner
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "post-spake2-manual-ok"}),
                )
                .await
        ));
        let mut ok = false;
        for _ in 0..60 {
            if host
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "post-spake2-manual-ok")
                && joiner.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "post-SPAKE2 manual import must preserve & upgrade session"
        );
        task_h.abort();
        task_j.abort();
    }

    // 2. Old-card replay with captured counter=0 S0 frame is rejected; post-pair_revoke re-import succeeds.
    {
        let relay = Relay::new();
        let proj = "proj-replay-revoke";
        let (node_a, id_a, _dba, _da) = make_node(Some((&relay, proj))).await;
        let (node_b, id_b, _dbb, _db) = make_node(Some((&relay, proj))).await;

        let ea1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let eb1 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ea1.content.clone()),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(eb1.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Capture a counter=0 S0 frame before upgrading via Hello v2.
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "captured-s0-c0"}),
                )
                .await
        ));
        let captured = drain_and_ack(&relay, proj, &node_b.device_fp);
        let captured_s0: SealedFrame = serde_json::from_slice(&captured[0].ciphertext).unwrap();
        assert!(node_b.handle_inbound_frame(&captured_s0).await.is_ok());

        // Now upgrade A <-> B to ephemeral Hello v2 and deliver one S_AB message.
        node_a
            .initiate_hello_rekey(proj, &node_b.device_fp)
            .await
            .unwrap();
        for f in drain_and_ack(&relay, proj, &node_b.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_b.handle_inbound_frame(&s).await.unwrap();
        }
        node_b.flush_outbox().await;
        for f in drain_and_ack(&relay, proj, &node_a.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_a.handle_inbound_frame(&s).await.unwrap();
        }
        // Already-committed captured_s0 returns an idempotent zero-write ACK while S0
        // remains within previous_sessions; a 1-bit tampered frame fails with HashMismatch.
        let ack_s0 = node_b.handle_inbound_frame(&captured_s0).await.unwrap();
        assert_eq!(ack_s0.written, 0);
        assert!(ack_s0.event.is_none());
        let mut tampered_s0 = captured_s0.clone();
        tampered_s0.ciphertext[0] ^= 0x01;
        assert_eq!(
            node_b.handle_inbound_frame(&tampered_s0).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        // Re-import the exact same ea1 card: auth_seen_peer_salts MUST block regenerating counter=0 candidate!
        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ea1.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let replay_ack = node_b.handle_inbound_frame(&captured_s0).await.unwrap();
        assert_eq!(
            replay_ack.written, 0,
            "re-importing already-seen ea1 must NEVER allow counter=0 replay"
        );
        assert!(replay_ack.event.is_none());
        let s0_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE project_id = ? AND body_json LIKE '%captured-s0-c0%'",
        )
        .bind(proj)
        .fetch_one(node_b.store.pool())
        .await
        .unwrap();
        assert_eq!(s0_rows, 1);
        assert_eq!(
            node_b.handle_inbound_frame(&tampered_s0).await.unwrap_err(),
            ErrorCode::HashMismatch
        );

        // Revoke A on B -> stale candidates cleared, and fresh ea2/eb2 re-import restores working session!
        assert!(mcp::is_ok(
            &node_b
                .call(
                    "peerpact_pair_revoke",
                    &json!({"fingerprint": node_a.device_fp}),
                )
                .await
        ));
        assert_eq!(
            node_b.handle_inbound_frame(&captured_s0).await.unwrap_err(),
            ErrorCode::PeerRevoked
        );
        let ea2 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let eb2 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(eb2.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ea2.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for f in drain_and_ack(&relay, proj, &node_a.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_a.handle_inbound_frame(&s).await.unwrap();
        }
        node_a.flush_outbox().await;
        for f in drain_and_ack(&relay, proj, &node_b.device_fp) {
            let s: SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
            node_b.handle_inbound_frame(&s).await.unwrap();
        }
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "post-revoke-repair-ok"}),
                )
                .await
        ));
        let post_rev = drain_and_ack(&relay, proj, &node_b.device_fp);
        let s_rev: SealedFrame = serde_json::from_slice(&post_rev[0].ciphertext).unwrap();
        let out_rev = node_b.handle_inbound_frame(&s_rev).await.unwrap();
        assert_eq!(out_rev.event.unwrap().body, "post-revoke-repair-ok");
    }

    // 3. Cross-project upgrade_unstarted_imported_sessions isolation ("proj-1" export must NOT clobber "proj-2" session).
    {
        let relay = Relay::new();
        let (node_a, id_a, _dba, _da) = make_node(Some((&relay, "proj-1"))).await;
        let (node_b, id_b, _dbb, _db) = make_node(Some((&relay, "proj-2"))).await;
        relay.register_in("proj-2", &node_a.device_fp).unwrap();
        relay.register_in("proj-2", &node_b.device_fp).unwrap();

        let cb_p1 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some("proj-1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb_p2 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some("proj-2".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // A pairs B under proj-2 only. The legacy storage currently has one active session
        // per fingerprint, so importing B into another project must not replace it.
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cb_p2.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let before_raw = node_a
            .store
            .get_local(&format!("session.{}", node_b.device_fp))
            .await
            .unwrap()
            .unwrap();
        let before_json: serde_json::Value = serde_json::from_str(&before_raw).unwrap();
        assert_eq!(before_json["project_id"], "proj-2");

        let conflicting = import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cb_p1.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await;
        assert!(
            conflicting.is_err(),
            "legacy cross-project import must fail closed"
        );
        assert_eq!(
            node_a
                .store
                .get_local(&format!("session.{}", node_b.device_fp))
                .await
                .unwrap()
                .unwrap(),
            before_raw
        );

        // Now A exports on "proj-1": must NOT overwrite session.<B> which belongs to "proj-2"!
        let _ca_p1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some("proj-1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let after_raw = node_a
            .store
            .get_local(&format!("session.{}", node_b.device_fp))
            .await
            .unwrap()
            .unwrap();
        let after_json: serde_json::Value = serde_json::from_str(&after_raw).unwrap();
        assert_eq!(after_json["project_id"], "proj-2");
        assert_eq!(
            after_json["snapshot"], before_json["snapshot"],
            "proj-1 export must NEVER mutate unstarted proj-2 session"
        );
    }
}

#[tokio::test]
async fn multi_peer_db_wipe_speculative_probing_does_not_steal_unbound_salts_for_other_peers() {
    use std::time::Duration;

    let proj = "proj-e1-nonsteal";
    let (node_a, id_a, port_a, task_a, _da) = make_tcp_test_node("AliceE1").await;
    let (node_b, id_b, port_b, task_b, _db) = make_tcp_test_node("BobE1").await;
    let (node_c, id_c, port_c, task_c, _dc) = make_tcp_test_node("CharlieE1").await;

    let ca1 = export_peer_auth(
        &node_a,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_a}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let cb1 = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    import_peer_auth(
        &node_a,
        &id_a,
        AuthImportOptions {
            content: Some(cb1.content.clone()),
            role: Some("collaborator".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(ca1.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let mut initial_ok = false;
    for _ in 0..60 {
        if node_a.store.pending_count().await.unwrap_or(1) == 0
            && node_b.store.pending_count().await.unwrap_or(1) == 0
        {
            initial_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(initial_ok);

    // B exports eb2 (intended for C) and eb3 while paired with A; A keeps live DB (never knows eb2/eb3).
    let eb2 = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let _eb3 = export_peer_auth(
        &node_b,
        &id_b,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_b}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // A wipes its DB (keeping id_a), exports ea2, and imports eb1 (cb1) with accept_pair: false.
    // B imports ea2 with accept_pair: true: B keeps S_AB and probes/converges with A2 on (ea2, eb1)
    // without stealing B's unbound eb2 export intended for C.
    task_a.abort();
    drop(node_a);
    let dir_a2 = tempfile::tempdir().unwrap();
    let id_a2 = clone_identity(&id_a);
    let probe_a2 = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port_a2 = probe_a2.local_addr().unwrap().port();
    drop(probe_a2);
    let node_a2 = Arc::new(
        Node::with_identity(
            Store::open(&dir_a2.path().join("replica.db"))
                .await
                .unwrap(),
            Ports {
                mcp: 0,
                peer: port_a2,
                metrics: 0,
            },
            id_a2,
            None,
            dir_a2.path().join("blobs"),
        )
        .unwrap(),
    );
    node_a2.set_sink(node_a2.direct_sink());
    let task_a2 = peerpact_node::peer::server::serve_peer(Arc::clone(&node_a2))
        .await
        .unwrap();
    let ea2 = export_peer_auth(
        &node_a2,
        &id_a,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_a2}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_a2,
        &id_a,
        AuthImportOptions {
            content: Some(cb1.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(ea2.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // B must converge with A2 on (ea2, eb1), AND B's eb2 must remain unbound so C <-> B succeeds!
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "b-to-a2-ok"}),
            )
            .await
    ));
    let mut ab_ok = false;
    for _ in 0..80 {
        if node_a2
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "b-to-a2-ok")
            && node_a2.store.pending_count().await.unwrap_or(1) == 0
            && node_b.store.pending_count().await.unwrap_or(1) == 0
        {
            ab_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ab_ok, "A2 <-> B must converge on (ea2, eb1)");

    let cc1 = export_peer_auth(
        &node_c,
        &id_c,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            endpoint: Some(format!("127.0.0.1:{port_c}")),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_c,
        &id_c,
        AuthImportOptions {
            content: Some(eb2.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_b,
        &id_b,
        AuthImportOptions {
            content: Some(cc1.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(mcp::is_ok(
        &node_b
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "b-to-c-eb2-ok"}),
            )
            .await
    ));
    assert!(mcp::is_ok(
        &node_c
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "c-to-b-eb2-ok"}),
            )
            .await
    ));
    let mut bc_ok = false;
    for _ in 0..80 {
        if node_c
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "b-to-c-eb2-ok")
            && node_b
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "c-to-b-eb2-ok")
            && node_b.store.pending_count().await.unwrap_or(1) == 0
            && node_c.store.pending_count().await.unwrap_or(1) == 0
        {
            bc_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        bc_ok,
        "B's speculative probing for A2 must not steal unbound eb2 from C"
    );
    task_a2.abort();
    task_b.abort();
    task_c.abort();
}

#[tokio::test]
async fn cold_double_export_a_initiates_over_relay_with_offline_b_and_zero_ms_burst() {
    use peerpact_node::peer::server::{
        serve_peer, serve_relay_client, CompositeSink, RelayHttpSink,
    };
    use std::time::Duration;

    // Part 1 & 2: Live peerpact_relay HTTP+WS Relay (both without A restart and WITH A restart before B starts).
    for restart_a_before_b in [false, true] {
        let proj = format!("proj-cold-relay-restart-{restart_a_before_b}");
        let relay = Relay::new();
        let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raddr = rl.local_addr().unwrap();
        let relay_url = format!("http://{raddr}");
        let rt =
            tokio::spawn(async move { axum::serve(rl, peerpact_relay::relay_router(relay)).await });

        let dir_a = tempfile::tempdir().unwrap();
        let db_a = dir_a.path().join("a.db");
        let id_a = Identity::generate();
        let id_a_clone = clone_identity(&id_a);
        let node_a = Arc::new(
            Node::with_identity(
                Store::open(&db_a).await.unwrap(),
                Ports::default(),
                id_a,
                None,
                dir_a.path().join("blobs"),
            )
            .unwrap(),
        );
        let rsink_a = RelayHttpSink::new(relay_url.clone(), &proj, node_a.device_fp.clone())
            .unwrap()
            .with_signing_key(node_a.signing_secret_bytes());
        node_a.set_sink(Arc::new(CompositeSink::new(node_a.direct_sink(), rsink_a)));
        let rtask_a = tokio::spawn(serve_relay_client(Arc::clone(&node_a), relay_url.clone()));

        let dir_b = tempfile::tempdir().unwrap();
        let db_b = dir_b.path().join("b.db");
        let id_b = Identity::generate();
        let id_b_clone = clone_identity(&id_b);
        let node_b = Arc::new(
            Node::with_identity(
                Store::open(&db_b).await.unwrap(),
                Ports::default(),
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );

        let _ca1 = export_peer_auth(
            &node_a,
            &id_a_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ca2 = export_peer_auth(
            &node_a,
            &id_a_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = export_peer_auth(
            &node_b,
            &id_b_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // B imports ca2 (accept_pair: false) and STOPS!
        import_peer_auth(
            &node_b,
            &id_b_clone,
            AuthImportOptions {
                content: Some(ca2.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        drop(node_b);

        // Wait briefly so relay_client_a has registered on relay, then A imports cb1 (accept_pair: true) + 0ms burst!
        tokio::time::sleep(Duration::from_millis(100)).await;
        import_peer_auth(
            &node_a,
            &id_a_clone,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "cold-relay-0ms"}),
                )
                .await
        ));

        let (live_node_a, live_rtask_a) = if restart_a_before_b {
            rtask_a.abort();
            drop(node_a);
            let node_a2 = Arc::new(
                Node::with_identity(
                    Store::open(&db_a).await.unwrap(),
                    Ports::default(),
                    clone_identity(&id_a_clone),
                    None,
                    dir_a.path().join("blobs"),
                )
                .unwrap(),
            );
            node_a2.restore_persisted_sessions().await.unwrap();
            let rsink_a2 = RelayHttpSink::new(relay_url.clone(), &proj, node_a2.device_fp.clone())
                .unwrap()
                .with_signing_key(node_a2.signing_secret_bytes());
            node_a2.set_sink(Arc::new(CompositeSink::new(
                node_a2.direct_sink(),
                rsink_a2,
            )));
            let rtask_a2 =
                tokio::spawn(serve_relay_client(Arc::clone(&node_a2), relay_url.clone()));
            tokio::time::sleep(Duration::from_millis(150)).await;
            node_a2.flush_outbox().await;
            (node_a2, rtask_a2)
        } else {
            (node_a, rtask_a)
        };

        // Now B boots from persisted db_b and starts serve_relay_client!
        let node_b2 = Arc::new(
            Node::with_identity(
                Store::open(&db_b).await.unwrap(),
                Ports::default(),
                id_b_clone,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        node_b2.restore_persisted_sessions().await.unwrap();
        let rsink_b2 = RelayHttpSink::new(relay_url.clone(), &proj, node_b2.device_fp.clone())
            .unwrap()
            .with_signing_key(node_b2.signing_secret_bytes());
        node_b2.set_sink(Arc::new(CompositeSink::new(
            node_b2.direct_sink(),
            rsink_b2,
        )));
        let rtask_b2 = tokio::spawn(serve_relay_client(Arc::clone(&node_b2), relay_url.clone()));

        let mut ok = false;
        for _ in 0..160 {
            if node_b2
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "cold-relay-0ms")
                && live_node_a.store.pending_count().await.unwrap_or(1) == 0
                && node_b2.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "cold double-export over relay (restart_a={restart_a_before_b}) must converge with 0ms burst (a_pend={}, b_pend={})",
            live_node_a.store.pending_count().await.unwrap_or(-1),
            node_b2.store.pending_count().await.unwrap_or(-1),
        );

        live_rtask_a.abort();
        rtask_b2.abort();
        rt.abort();
    }

    // Part 3: Direct TCP cold double-export + 0ms board_post BEFORE B starts!
    {
        let proj = "proj-cold-tcp-0ms-burst";
        let (node_a, id_a, port_a, task_a, _da) = make_tcp_test_node("AliceColdBurst").await;
        let dir_b = tempfile::tempdir().unwrap();
        let db_b = dir_b.path().join("b.db");
        let id_b = Identity::generate();
        let id_b_clone = clone_identity(&id_b);
        let probe_b = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port_b = probe_b.local_addr().unwrap().port();
        drop(probe_b);
        let node_b_pre = Arc::new(
            Node::with_identity(
                Store::open(&db_b).await.unwrap(),
                Ports {
                    mcp: 0,
                    peer: port_b,
                    metrics: 0,
                },
                id_b,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        let _ca1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ca2 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let cb1 = export_peer_auth(
            &node_b_pre,
            &id_b_clone,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.into()),
                endpoint: Some(format!("127.0.0.1:{port_b}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_b_pre,
            &id_b_clone,
            AuthImportOptions {
                content: Some(ca2.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        drop(node_b_pre);

        // B is down: A imports cb1 (accept_pair: true) AND immediately posts 0ms board_post!
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(cb1.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(mcp::is_ok(
            &node_a
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "cold-tcp-0ms-burst"}),
                )
                .await
        ));
        assert_eq!(node_a.store.pending_count().await.unwrap(), 2);

        // Start B listener and flush A!
        let node_b = Arc::new(
            Node::with_identity(
                Store::open(&db_b).await.unwrap(),
                Ports {
                    mcp: 0,
                    peer: port_b,
                    metrics: 0,
                },
                id_b_clone,
                None,
                dir_b.path().join("blobs"),
            )
            .unwrap(),
        );
        node_b.restore_persisted_sessions().await.unwrap();
        let direct_b = node_b.direct_sink();
        node_b
            .register_persisted_endpoints(&direct_b)
            .await
            .unwrap();
        node_b.set_sink(direct_b);
        let task_b = serve_peer(Arc::clone(&node_b)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1_150)).await;
        node_a.flush_outbox().await;

        let mut ok = false;
        for step in 0..80 {
            if node_b
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "cold-tcp-0ms-burst")
                && node_a.store.pending_count().await.unwrap_or(1) == 0
                && node_b.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            if step % 10 == 9 {
                node_a.flush_outbox().await;
                node_b.flush_outbox().await;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "Direct TCP cold 0ms burst must converge and deliver (a_pend={}, b_pend={}, a_flows={:?}, b_flows={:?})",
            node_a.store.pending_count().await.unwrap_or(-1),
            node_b.store.pending_count().await.unwrap_or(-1),
            node_a.recent_flow_events(Some(proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
            node_b.recent_flow_events(Some(proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
        );
        task_a.abort();
        task_b.abort();
    }
}

#[tokio::test]
async fn out_of_order_cold_multi_peer_concurrent_offline_b_and_c_converge() {
    use peerpact_node::peer::server::{serve_relay_client, CompositeSink, RelayHttpSink};
    use std::time::Duration;

    let proj = "proj-ooo-concurrent-bc";
    let relay = Relay::new();
    let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raddr = rl.local_addr().unwrap();
    let relay_url = format!("http://{raddr}");
    let rt =
        tokio::spawn(async move { axum::serve(rl, peerpact_relay::relay_router(relay)).await });

    let dir_a = tempfile::tempdir().unwrap();
    let id_a = Identity::generate();
    let id_a_clone = clone_identity(&id_a);
    let node_a = Arc::new(
        Node::with_identity(
            Store::open(&dir_a.path().join("a.db")).await.unwrap(),
            Ports::default(),
            id_a,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap(),
    );
    let rsink_a = RelayHttpSink::new(relay_url.clone(), proj, node_a.device_fp.clone())
        .unwrap()
        .with_signing_key(node_a.signing_secret_bytes());
    node_a.set_sink(Arc::new(CompositeSink::new(node_a.direct_sink(), rsink_a)));
    let rtask_a = tokio::spawn(serve_relay_client(Arc::clone(&node_a), relay_url.clone()));

    let dir_b = tempfile::tempdir().unwrap();
    let db_b = dir_b.path().join("b.db");
    let id_b = Identity::generate();
    let id_b_clone = clone_identity(&id_b);
    let node_b_pre = Arc::new(
        Node::with_identity(
            Store::open(&db_b).await.unwrap(),
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );

    let dir_c = tempfile::tempdir().unwrap();
    let id_c = Identity::generate();
    let id_c_clone = clone_identity(&id_c);
    let node_c = Arc::new(
        Node::with_identity(
            Store::open(&dir_c.path().join("c.db")).await.unwrap(),
            Ports::default(),
            id_c,
            None,
            dir_c.path().join("blobs"),
        )
        .unwrap(),
    );
    let rsink_c = RelayHttpSink::new(relay_url.clone(), proj, node_c.device_fp.clone())
        .unwrap()
        .with_signing_key(node_c.signing_secret_bytes());
    node_c.set_sink(Arc::new(CompositeSink::new(node_c.direct_sink(), rsink_c)));
    let rtask_c = tokio::spawn(serve_relay_client(Arc::clone(&node_c), relay_url.clone()));

    let ca1 = export_peer_auth(
        &node_a,
        &id_a_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let ca2 = export_peer_auth(
        &node_a,
        &id_a_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let cb1 = export_peer_auth(
        &node_b_pre,
        &id_b_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let cc1 = export_peer_auth(
        &node_c,
        &id_c_clone,
        AuthExportOptions {
            format: AuthFormat::Json,
            project_id: Some(proj.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // B gets ca2 and stays offline; C gets ca1!
    import_peer_auth(
        &node_b_pre,
        &id_b_clone,
        AuthImportOptions {
            content: Some(ca2.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    drop(node_b_pre);

    import_peer_auth(
        &node_c,
        &id_c_clone,
        AuthImportOptions {
            content: Some(ca1.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;

    // A imports cb1 (accept_pair: true) while B is offline -> ca1 is tentative on B!
    // Then A imports cc1 (accept_pair: false) BEFORE B comes online -> A must still allow C to use ca1!
    import_peer_auth(
        &node_a,
        &id_a_clone,
        AuthImportOptions {
            content: Some(cb1.content),
            role: Some("collaborator".into()),
            accept_pair: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    import_peer_auth(
        &node_a,
        &id_a_clone,
        AuthImportOptions {
            content: Some(cc1.content),
            role: Some("collaborator".into()),
            accept_pair: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // C posts first; A must promote ca1 for C!
    assert!(mcp::is_ok(
        &node_c
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "c-over-relay-ooo"}),
            )
            .await
    ));
    let mut c_ok = false;
    for _ in 0..100 {
        if node_a
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "c-over-relay-ooo")
            && node_c.store.pending_count().await.unwrap_or(1) == 0
        {
            c_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(c_ok, "A must accept C via tentative ca1 before B starts");

    // Now B comes online -> A and B converge on ca2, and A can message both B and C!
    let node_b = Arc::new(
        Node::with_identity(
            Store::open(&db_b).await.unwrap(),
            Ports::default(),
            id_b_clone,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap(),
    );
    node_b.restore_persisted_sessions().await.unwrap();
    let rsink_b = RelayHttpSink::new(relay_url.clone(), proj, node_b.device_fp.clone())
        .unwrap()
        .with_signing_key(node_b.signing_secret_bytes());
    node_b.set_sink(Arc::new(CompositeSink::new(node_b.direct_sink(), rsink_b)));
    let rtask_b = tokio::spawn(serve_relay_client(Arc::clone(&node_b), relay_url.clone()));

    let mut ab_ok = false;
    for _ in 0..160 {
        if node_a.store.pending_count().await.unwrap_or(1) == 0
            && node_b.store.pending_count().await.unwrap_or(1) == 0
        {
            ab_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ab_ok, "A and B must converge on ca2 once B starts");

    assert!(mcp::is_ok(
        &node_a
            .call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "a-to-bc-final"}),
            )
            .await
    ));
    let mut final_ok = false;
    for _ in 0..100 {
        if node_b
            .events
            .pending(0)
            .iter()
            .any(|e| e.body == "a-to-bc-final")
            && node_c
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "a-to-bc-final")
            && node_a.store.pending_count().await.unwrap_or(1) == 0
        {
            final_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(final_ok, "A must deliver to both B and C cleanly");

    rtask_a.abort();
    rtask_b.abort();
    rtask_c.abort();
    rt.abort();
}

#[tokio::test]
async fn pre_existing_offline_and_revoked_outbox_rows_recover_with_db_wipe_and_revoke_repair() {
    use std::time::Duration;

    // 1. DB-wipe Variant 2A (accept_pair: true) & Variant 2B (accept_pair: false, peer initiates)
    //    with pre-existing offline m_offline queued under S_live!
    for b_accept_pair in [true, false] {
        let proj = format!("proj-e3-wipe-{b_accept_pair}");
        let (mut node_a, mut id_a, mut port_a, mut task_a, mut da) =
            make_tcp_test_node("AliceE3W").await;
        let (mut node_b, mut id_b, mut port_b, mut task_b, mut db) =
            make_tcp_test_node("BobE3W").await;
        if b_accept_pair {
            // Ensure deterministic coverage regardless of fp order
            let _ = (&mut node_a, &mut node_b);
        } else if node_a.fingerprint() < node_b.fingerprint() {
            std::mem::swap(&mut node_a, &mut node_b);
            std::mem::swap(&mut id_a, &mut id_b);
            std::mem::swap(&mut port_a, &mut port_b);
            std::mem::swap(&mut task_a, &mut task_b);
            std::mem::swap(&mut da, &mut db);
        }

        let ea1 = export_peer_auth(
            &node_a,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_a}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let eb1 = export_peer_auth(
            &node_b,
            &id_b,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_b}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_a,
            &id_a,
            AuthImportOptions {
                content: Some(eb1.content.clone()),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ea1.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for _ in 0..60 {
            if node_a.store.pending_count().await.unwrap_or(1) == 0
                && node_b.store.pending_count().await.unwrap_or(1) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Stop A (simulate A process termination by closing accept loop and dropping persistent TCP conn on B).
        task_a.abort();
        let _done = task_a.await;
        drop(node_a);
        drop(da);
        let closed_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_probe.local_addr().unwrap().port();
        drop(closed_probe);
        node_b
            .save_peer_endpoint(
                &id_a.fingerprint().to_hex(),
                &format!("127.0.0.1:{closed_port}"),
            )
            .await
            .unwrap();
        let fresh_direct_b = node_b.direct_sink();
        node_b
            .register_persisted_endpoints(&fresh_direct_b)
            .await
            .unwrap();
        node_b.set_sink(fresh_direct_b);
        assert!(mcp::is_ok(
            &node_b
                .call(
                    "peerpact_board_post",
                    &json!({"project_id": proj, "text": "m-offline-before-wipe"}),
                )
                .await
        ));
        assert_eq!(node_b.store.pending_count().await.unwrap(), 1);

        // A wipes DB (keeping id_a) and starts A2 with eb1(false) and fresh ea2!
        let dir_a2 = tempfile::tempdir().unwrap();
        let probe_a2 = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port_a2 = probe_a2.local_addr().unwrap().port();
        drop(probe_a2);
        let node_a2 = Arc::new(
            Node::with_identity(
                Store::open(&dir_a2.path().join("replica.db"))
                    .await
                    .unwrap(),
                Ports {
                    mcp: 0,
                    peer: port_a2,
                    metrics: 0,
                },
                clone_identity(&id_a),
                None,
                dir_a2.path().join("blobs"),
            )
            .unwrap(),
        );
        node_a2.set_sink(node_a2.direct_sink());
        let task_a2 = peerpact_node::peer::server::serve_peer(Arc::clone(&node_a2))
            .await
            .unwrap();
        let ea2 = export_peer_auth(
            &node_a2,
            &id_a,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_a2}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &node_a2,
            &id_a,
            AuthImportOptions {
                content: Some(eb1.content),
                role: Some("collaborator".into()),
                accept_pair: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // B imports ea2 with b_accept_pair (true = Variant 2A; false = Variant 2B where A2 initiates).
        import_peer_auth(
            &node_b,
            &id_b,
            AuthImportOptions {
                content: Some(ea2.content),
                role: Some("collaborator".into()),
                accept_pair: b_accept_pair,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        if !b_accept_pair {
            node_a2
                .initiate_hello_rekey(&proj, &node_b.device_fp)
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        node_b.flush_outbox().await;

        let mut ok = false;
        for _ in 0..80 {
            if node_a2
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "m-offline-before-wipe")
                && node_a2.store.pending_count().await.unwrap_or(1) == 0
                && node_b.store.pending_count().await.unwrap_or(1) == 0
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ok,
            "DB-wipe offline recovery (b_accept_pair={b_accept_pair}) must re-seal and deliver m_offline (a_pend={}, b_pend={})",
            node_a2.store.pending_count().await.unwrap_or(-1),
            node_b.store.pending_count().await.unwrap_or(-1),
        );
        task_a2.abort();
        task_b.abort();
    }

    // 2. Revoke + Re-pair with stuck PeerRevoked m_dead (both initiator directions!).
    for r2_initiates in [false, true] {
        let proj = format!("proj-e3-revoke-{r2_initiates}");
        let (r1, id_r1, port_r1, task_r1, _d1) = make_tcp_test_node("R1").await;
        let (r2, id_r2, port_r2, task_r2, _d2) = make_tcp_test_node("R2").await;

        let e1 = export_peer_auth(
            &r1,
            &id_r1,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_r1}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let e2 = export_peer_auth(
            &r2,
            &id_r2,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_r2}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &r1,
            &id_r1,
            AuthImportOptions {
                content: Some(e2.content),
                role: Some("collaborator".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        import_peer_auth(
            &r2,
            &id_r2,
            AuthImportOptions {
                content: Some(e1.content),
                role: Some("collaborator".into()),
                accept_pair: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for _ in 0..60 {
            if r1.store.pending_count().await.unwrap_or(1) == 0
                && r2.store.pending_count().await.unwrap_or(1) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // r1 revokes r2 -> r2 posts m_dead -> receives PeerRevoked and stalls m_dead!
        assert!(mcp::is_ok(
            &r1.call(
                "peerpact_pair_revoke",
                &json!({"fingerprint": r2.device_fp})
            )
            .await
        ));
        assert!(mcp::is_ok(
            &r2.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "m-dead-never-deliver"}),
            )
            .await
        ));
        assert_eq!(r2.store.pending_count().await.unwrap(), 1);

        // Fresh mutual export + import re-pairs r1 and r2!
        let e1_new = export_peer_auth(
            &r1,
            &id_r1,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_r1}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let e2_new = export_peer_auth(
            &r2,
            &id_r2,
            AuthExportOptions {
                format: AuthFormat::Json,
                project_id: Some(proj.clone()),
                endpoint: Some(format!("127.0.0.1:{port_r2}")),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        if r2_initiates {
            import_peer_auth(
                &r1,
                &id_r1,
                AuthImportOptions {
                    content: Some(e2_new.content),
                    role: Some("collaborator".into()),
                    accept_pair: false,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            import_peer_auth(
                &r2,
                &id_r2,
                AuthImportOptions {
                    content: Some(e1_new.content),
                    role: Some("collaborator".into()),
                    accept_pair: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        } else {
            import_peer_auth(
                &r2,
                &id_r2,
                AuthImportOptions {
                    content: Some(e1_new.content),
                    role: Some("collaborator".into()),
                    accept_pair: false,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            import_peer_auth(
                &r1,
                &id_r1,
                AuthImportOptions {
                    content: Some(e2_new.content),
                    role: Some("collaborator".into()),
                    accept_pair: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }

        // Wait for Hello re-pair to finish and m_dead to be purged, then post post-repair-ok!
        let mut repaired = false;
        for _ in 0..80 {
            if r1.store.pending_count().await.unwrap_or(1) == 0
                && r2.store.pending_count().await.unwrap_or(1) == 0
            {
                repaired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            repaired,
            "re-pair (r2_initiates={r2_initiates}) must purge m_dead (r1_pend={}, r2_pend={}, r1_flows={:?}, r2_flows={:?})",
            r1.store.pending_count().await.unwrap_or(-1),
            r2.store.pending_count().await.unwrap_or(-1),
            r1.recent_flow_events(Some(&proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
            r2.recent_flow_events(Some(&proj)).iter().map(|f| (&f.kind, &f.summary)).collect::<Vec<_>>(),
        );
        assert!(mcp::is_ok(
            &r2.call(
                "peerpact_board_post",
                &json!({"project_id": proj, "text": "post-repair-ok"}),
            )
            .await
        ));
        let mut delivered = false;
        for _ in 0..60 {
            if r1
                .events
                .pending(0)
                .iter()
                .any(|e| e.body == "post-repair-ok")
                && r2.store.pending_count().await.unwrap_or(1) == 0
            {
                delivered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(delivered, "post-repair-ok must deliver to r1");
        assert!(
            !r1.events
                .pending(0)
                .iter()
                .any(|e| e.body == "m-dead-never-deliver"),
            "revoked-rejected m_dead must NEVER be delivered after re-pair"
        );
        task_r1.abort();
        task_r2.abort();
    }
}

fn bulk_card(project: &str, label: &str, expires: Option<i64>) -> ManualPeerAuthCard {
    ManualPeerAuthCard::create_signed(
        &Identity::generate(),
        project,
        label,
        None,
        "linux/x86_64",
        None,
        None,
        "00112233445566778899aabbccddeeff",
        None,
        expires,
    )
    .unwrap()
}

async fn bulk_call(node: &Node, cards: &[ManualPeerAuthCard], role: &str) -> serde_json::Value {
    node.call(
        "peerpact_auth_import",
        &json!({
            "cards": cards,
            "project_id": "bulk-lab",
            "role": role,
        }),
    )
    .await
}

#[tokio::test]
async fn bulk_auth_eight_and_fifty_cards_use_existing_mcp_entrypoint() {
    for count in [8, 50] {
        let (node, _, _, _dir) = make_node(None).await;
        let cards: Vec<_> = (0..count)
            .map(|i| bulk_card("bulk-lab", &format!("peer-{i}"), None))
            .collect();
        let result = bulk_call(&node, &cards, "collaborator").await;
        assert_eq!(result["data"]["imported"], count, "{result}");
        assert_eq!(result["data"]["rejected"], 0, "{result}");
        let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE project_id = 'bulk-lab' AND role = 'collaborator' AND trust_state = 'pinned'")
            .fetch_one(node.store.pool()).await.unwrap();
        assert_eq!(stored, count);
        let repeated = bulk_call(&node, &cards, "collaborator").await;
        assert_eq!(repeated["data"]["skipped"], count, "{repeated}");
        assert_eq!(repeated["data"]["imported"], 0, "{repeated}");
    }
}

#[tokio::test]
async fn bulk_auth_prevalidates_duplicates_invalid_signatures_expired_and_cross_project() {
    let (node, _, _, _dir) = make_node(None).await;
    let valid = bulk_card("bulk-lab", "valid", None);
    let mut bad = bulk_card("bulk-lab", "tampered", None);
    bad.display_name = "modified-after-signing".to_owned();
    let expired = bulk_card("bulk-lab", "expired", Some(peerpact_store::now_ms() - 1000));
    let foreign = bulk_card("foreign-project", "foreign", None);
    let result = bulk_call(
        &node,
        &[valid.clone(), valid, bad, expired, foreign],
        "observer",
    )
    .await;
    assert_eq!(result["data"]["imported"], 1, "{result}");
    assert_eq!(result["data"]["skipped"], 1);
    assert_eq!(result["data"]["rejected"], 3);
    assert_eq!(result["data"]["results"][1]["status"], "duplicate");
    assert_eq!(result["data"]["results"][2]["reason"], "invalid_card");
    assert_eq!(result["data"]["results"][3]["reason"], "expired");
    assert_eq!(
        result["data"]["results"][4]["reason"],
        "wrong_project_or_self"
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
    let foreign_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id = 'foreign-project'")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
    assert_eq!(foreign_count, 0);
}

#[tokio::test]
async fn bulk_auth_rejects_conflicts_revoked_pins_and_concurrent_role_changes() {
    let (node, _, _, _dir) = make_node(None).await;
    let card = bulk_card("bulk-lab", "member", None);
    let single = node
        .call(
            "peerpact_auth_import",
            &json!({
                "content": card.render(AuthFormat::Json).unwrap(), "role":"observer"
            }),
        )
        .await;
    assert_eq!(single["data"]["fingerprint"], card.fingerprint);
    let role_conflict = bulk_call(&node, std::slice::from_ref(&card), "owner").await;
    assert_eq!(
        role_conflict["data"]["results"][0]["reason"],
        "membership_conflict"
    );
    let revoke = node
        .call(
            "peerpact_pair_revoke",
            &json!({"fingerprint":card.fingerprint}),
        )
        .await;
    assert_eq!(revoke["ok"], true, "{revoke}");
    let revoked = bulk_call(&node, std::slice::from_ref(&card), "observer").await;
    assert_eq!(revoked["data"]["results"][0]["reason"], "revoked");
    let state: String = sqlx::query_scalar("SELECT trust_state FROM peers WHERE fingerprint=?")
        .bind(&card.fingerprint)
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(state, "revoked");

    // Two simultaneous bulk calls cannot both create or update the same role.
    let second = bulk_card("bulk-lab", "new", None);
    let cards = [second.clone()];
    let (a, b) = tokio::join!(
        bulk_call(&node, &cards, "observer"),
        bulk_call(&node, &cards, "collaborator")
    );
    assert_eq!(
        a["data"]["imported"].as_i64().unwrap() + b["data"]["imported"].as_i64().unwrap(),
        1
    );
    assert_eq!(
        a["data"]["rejected"].as_i64().unwrap() + b["data"]["rejected"].as_i64().unwrap(),
        1
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE fingerprint=?")
        .bind(&second.fingerprint)
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn bulk_auth_limits_missing_project_and_single_card_compatibility() {
    let (node, _, _, _dir) = make_node(None).await;
    let card = bulk_card("bulk-lab", "member", None);
    for content in [
        serde_json::to_string(&vec![card.clone(); 65]).unwrap(),
        "[]".to_owned(),
        format!("[{}]", " ".repeat(128 * 1024)),
    ] {
        let result = node
            .call(
                "peerpact_auth_import",
                &json!({"content":content,"project_id":"bulk-lab"}),
            )
            .await;
        assert_eq!(result["ok"], false, "{result}");
    }
    let result = node
        .call(
            "peerpact_auth_import",
            &json!({"content":serde_json::to_string(std::slice::from_ref(&card)).unwrap()}),
        )
        .await;
    assert_eq!(result["ok"], false);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peers")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    assert_eq!(count, 0);
    let result = node
        .call(
            "peerpact_auth_import",
            &json!({"content":card.render(AuthFormat::Md).unwrap()}),
        )
        .await;
    assert_eq!(result["data"]["fingerprint"], card.fingerprint);
}

#[tokio::test]
async fn bulk_auth_conflicting_static_keys_and_existing_project_metadata() {
    let (node, _, _, _dir) = make_node(None).await;
    let original = Identity::generate();
    let rotated = Identity::from_secret_bytes(
        &original.signing_secret_bytes(),
        &Identity::generate().static_secret_bytes(),
    )
    .unwrap();
    let make = |id: &Identity| {
        ManualPeerAuthCard::create_signed(
            id,
            "bulk-lab",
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
    };
    let first = make(&original);
    let second = make(&rotated);
    let both = bulk_call(&node, &[first.clone(), second.clone()], "observer").await;
    assert_eq!(both["data"]["rejected"], 2, "{both}");
    assert_eq!(both["data"]["results"][0]["reason"], "identity_conflict");
    node.store
        .upsert_project("bulk-lab", "Custom name", Some("https://example.org/repo"))
        .await
        .unwrap();
    let result = bulk_call(&node, &[first], "observer").await;
    assert_eq!(result["data"]["imported"], 1, "{result}");
    let conflict = bulk_call(&node, &[second], "observer").await;
    assert_eq!(conflict["data"]["results"][0]["reason"], "session_conflict");
    let name: String = sqlx::query_scalar("SELECT name FROM projects WHERE project_id='bulk-lab'")
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let repo: String =
        sqlx::query_scalar("SELECT repo_url FROM projects WHERE project_id='bulk-lab'")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
    assert_eq!(name, "Custom name");
    assert_eq!(repo, "https://example.org/repo");
}
