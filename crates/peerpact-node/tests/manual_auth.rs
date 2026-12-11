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
