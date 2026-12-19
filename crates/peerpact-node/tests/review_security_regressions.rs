//! Behavioral regressions for the security review: exercise the public local tools.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::sync::{mpsc, Arc};
use std::task::Poll;
use std::time::Duration;

use peerpact_crypto::Identity;
use peerpact_node::{mcp, Node, Ports};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde_json::{json, Value};
use sqlx::Connection;

const PROJECT: &str = "security-review";
const CONTRACT: &str = r#"{"title":"fixture","sentinel":"unchanged"}"#;
const DEADLINE: Duration = Duration::from_secs(10);

async fn fixture() -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
    let node = Node::with_identity(
        store,
        Ports::default(),
        Identity::generate(),
        Some(workspace),
        dir.path().join("blobs"),
    )
    .unwrap();
    (Arc::new(node), dir)
}

// Seed replica states directly; all behavior under test goes through Node::call.
async fn seed_task(node: &Node, id: &str, state: &str, author: &str, assignee: Option<&str>) {
    sqlx::query(
        "INSERT INTO tasks (task_id, project_id, title, contract_json, state, author_fp,
         assignee_fp, created_at, updated_at) VALUES (?, ?, 'fixture', ?, ?, ?, ?, 1, 1)",
    )
    .bind(id)
    .bind(PROJECT)
    .bind(CONTRACT)
    .bind(state)
    .bind(author)
    .bind(assignee)
    .execute(node.store.pool())
    .await
    .unwrap();
}

async fn task_snapshot(
    node: &Node,
    id: &str,
) -> (String, String, Option<String>, Option<String>, i64) {
    sqlx::query_as(
        "SELECT state, contract_json, assignee_fp, verifier_fp, updated_at FROM tasks WHERE task_id = ?",
    )
    .bind(id)
    .fetch_one(node.store.pool())
    .await
    .unwrap()
}

// Rejections may legitimately add a denied audit row, but must not persist payloads.
async fn payload_counts(node: &Node) -> (i64, i64, i64, usize) {
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM messages), (SELECT COUNT(*) FROM artifact_blobs),
         (SELECT COUNT(*) FROM outbox)",
    )
    .fetch_one(node.store.pool())
    .await
    .unwrap();
    (
        counts.0,
        counts.1,
        counts.2,
        node.blobs.list().unwrap().len(),
    )
}

#[tokio::test]
async fn blocked_requires_author_or_assignee_even_when_unassigned() {
    let (node, _dir) = fixture().await;
    for (id, author, assignee, allowed) in [
        ("unrelated-unassigned", "author", None, false),
        ("unrelated-empty", "author", Some(""), false),
        ("unrelated-whitespace", "author", Some("  "), false),
        ("unrelated-assigned", "author", Some("worker"), false),
        ("author-unassigned", node.device_fp.as_str(), None, true),
        (
            "author-assigned",
            node.device_fp.as_str(),
            Some("worker"),
            true,
        ),
        ("assignee", "author", Some(node.device_fp.as_str()), true),
    ] {
        seed_task(&node, id, "accepted", author, assignee).await;
        let before = task_snapshot(&node, id).await;
        let result = node
            .call(
                "peerpact_task_update",
                &json!({"project_id": PROJECT, "task_id": id, "state": "blocked"}),
            )
            .await;
        if allowed {
            assert!(mcp::is_ok(&result), "{id}: {result}");
            assert_eq!(task_snapshot(&node, id).await.0, "blocked", "{id}");
        } else {
            assert_eq!(
                mcp::error_code(&result),
                Some(ErrorCode::ConsentRequired),
                "{id}: {result}"
            );
            assert_eq!(
                task_snapshot(&node, id).await,
                before,
                "{id} must not mutate"
            );
        }
    }
}

#[tokio::test]
async fn decline_keeps_unassigned_semantics_and_blocked_ignores_decline_metadata() {
    let (node, _dir) = fixture().await;
    for (id, author, assignee, allowed) in [
        ("decline-unassigned", "author", None, true),
        ("decline-empty", "author", Some(""), true),
        (
            "decline-assignee",
            "author",
            Some(node.device_fp.as_str()),
            true,
        ),
        (
            "decline-author",
            node.device_fp.as_str(),
            Some("worker"),
            true,
        ),
        ("decline-unrelated", "author", Some("worker"), false),
    ] {
        seed_task(&node, id, "proposed", author, assignee).await;
        let before = task_snapshot(&node, id).await;
        let result = node
            .call(
                "peerpact_task_decline",
                &json!({"project_id": PROJECT, "task_id": id, "reason": "not available",
                        "findings": ["decline finding"]}),
            )
            .await;
        if allowed {
            assert!(mcp::is_ok(&result), "{id}: {result}");
            let row = task_snapshot(&node, id).await;
            assert_eq!(row.0, "declined");
            let contract: Value = serde_json::from_str(&row.1).unwrap();
            assert_eq!(contract["decline_reason"], "not available");
            assert_eq!(contract["findings"], json!(["decline finding"]));
        } else {
            assert_eq!(
                mcp::error_code(&result),
                Some(ErrorCode::ConsentRequired),
                "{id}: {result}"
            );
            assert_eq!(task_snapshot(&node, id).await, before);
        }
    }

    seed_task(
        &node,
        "block-not-decline",
        "accepted",
        &node.device_fp,
        None,
    )
    .await;
    let blocked = node
        .call(
            "peerpact_task_update",
            &json!({"project_id": PROJECT, "task_id": "block-not-decline", "state": "blocked",
                    "reason": "a pause, not a decline", "findings": ["must not be recorded"]}),
        )
        .await;
    assert!(mcp::is_ok(&blocked), "{blocked}");
    let row = task_snapshot(&node, "block-not-decline").await;
    assert_eq!(row.0, "blocked");
    assert_eq!(
        row.1, CONTRACT,
        "blocked must not record decline_reason or findings"
    );
}

#[tokio::test]
async fn board_attachment_count_includes_empty_items_and_rejects_before_persistence() {
    let (node, _dir) = fixture().await;
    for attachment in [json!({"content_utf8": ""}), json!({"bytes_hex": ""})] {
        let before = payload_counts(&node).await;
        let denied = node
            .call(
                "peerpact_board_post",
                &json!({"project_id": PROJECT, "text": "seventeen empty attachments",
                        "attachments": vec![attachment; 17]}),
            )
            .await;
        assert_eq!(
            mcp::error_code(&denied),
            Some(ErrorCode::VersionUnsupported),
            "{denied}"
        );
        assert_eq!(
            payload_counts(&node).await,
            before,
            "count rejection must be atomic"
        );
    }
    let accepted = node
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT, "text": "sixteen empty attachments",
                    "attachments": vec![json!({"content_utf8": ""}); 16]}),
        )
        .await;
    assert!(mcp::is_ok(&accepted), "{accepted}");
    let body: String = sqlx::query_scalar("SELECT body_json FROM messages WHERE msg_id = ?")
        .bind(accepted["data"]["msg_id"].as_str().unwrap())
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["attachments"].as_array().unwrap().len(), 16);
    assert!(body["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["size_bytes"] == 0));
}

#[tokio::test]
async fn board_enforces_64kib_after_redaction_expands_text() {
    let (node, _dir) = fixture().await;
    // 1.2.3.4 grows from 7 bytes to the 15-byte [REDACTED:IPV4] marker.
    let exact = format!("{} 1.2.3.4", "x".repeat(65_536 - 16));
    assert!(exact.len() < 65_536);
    let accepted = node
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT, "text": exact, "auto_redact": true}),
        )
        .await;
    assert!(mcp::is_ok(&accepted), "{accepted}");
    let body: String = sqlx::query_scalar("SELECT body_json FROM messages WHERE msg_id = ?")
        .bind(accepted["data"]["msg_id"].as_str().unwrap())
        .fetch_one(node.store.pool())
        .await
        .unwrap();
    let body: Value = serde_json::from_str(&body).unwrap();
    let persisted = body["text"].as_str().unwrap();
    assert_eq!(persisted.len(), 65_536);
    assert!(persisted.ends_with("[REDACTED:IPV4]"));

    let before = payload_counts(&node).await;
    let oversized = node
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT, "text": format!("{}!", exact), "auto_redact": true,
                    "attachments": [{"content_utf8": "must not become a blob"}]}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&oversized),
        Some(ErrorCode::VersionUnsupported),
        "{oversized}"
    );
    assert_eq!(payload_counts(&node).await, before);
}

#[tokio::test]
async fn file_send_fails_closed_on_utf8_secret_without_persisting_a_blob() {
    let (node, dir) = fixture().await;
    let path = dir.path().join("workspace/source.txt");
    let secret = format!("export const key = \"{}{}\";\n", "ghp_", "a".repeat(36));
    std::fs::write(&path, secret).unwrap();
    let before = payload_counts(&node).await;
    // Even an extra auto_redact flag cannot make file_send rewrite the source.
    let denied = node
        .call(
            "peerpact_file_send",
            &json!({"rel_path": "source.txt", "auto_redact": true}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&denied),
        Some(ErrorCode::ConsentRequired),
        "{denied}"
    );
    assert_eq!(payload_counts(&node).await, before);

    std::fs::write(&path, b"export const answer = 42;\n").unwrap();
    let clean = node
        .call("peerpact_file_send", &json!({"rel_path": "source.txt"}))
        .await;
    assert!(
        mcp::is_ok(&clean),
        "clean UTF-8 must still be sendable: {clean}"
    );
    assert_eq!(node.blobs.list().unwrap().len(), before.3 + 1);
}

// Freeze the first SELECT with SQLx's safe progress handler, then take its pool
// connection before the tool can issue its next statement. Pool acquisition is
// FIFO, so the queued checkpoint wins the connection when SELECT finishes. All
// other connections stay checked out. This makes the read/change/write schedule
// deterministic without sleeps, polling loops, unsafe SQLite APIs or code hooks.
async fn change_assignee_after_read(
    node: &Arc<Node>,
    tool: &'static str,
    args: Value,
    replacement: &str,
) -> Value {
    let pool = node.store.pool();
    let mut held = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        held.push(pool.acquire().await.unwrap());
    }
    let mut writer = held.pop().unwrap();
    let mut tx = writer.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let mut reader = held.pop().unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = mpsc::sync_channel(1);
    let mut started_tx = Some(started_tx);
    reader
        .lock_handle()
        .await
        .unwrap()
        .set_progress_handler(1, move || {
            if let Some(started) = started_tx.take() {
                if started.send(()).is_err() {
                    return false;
                }
                return resume_rx.recv_timeout(DEADLINE).is_ok();
            }
            true
        });
    drop(reader);
    let interleave = async {
        started_rx.await.unwrap();
        let mut checkpoint = Box::pin(pool.acquire());
        std::future::poll_fn(|cx| {
            assert!(
                checkpoint.as_mut().poll(cx).is_pending(),
                "SELECT still owns the only free connection"
            );
            Poll::Ready(())
        })
        .await;
        resume_tx.send(()).unwrap();
        let mut checkpoint = checkpoint.await.unwrap();
        checkpoint
            .lock_handle()
            .await
            .unwrap()
            .remove_progress_handler();
        sqlx::query("UPDATE tasks SET assignee_fp = ? WHERE task_id = ?")
            .bind(replacement)
            .bind(args["task_id"].as_str().unwrap())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        drop(checkpoint);
        drop(held);
    };
    // Keep both futures scoped: timeout/panic cancels the tool rather than
    // detaching a background task, and Transaction rolls back on early exit.
    let (result, ()) = tokio::time::timeout(DEADLINE, async {
        tokio::join!(node.call(tool, &args), interleave)
    })
    .await
    .unwrap();
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_cas_rejects_same_state_assignee_changes_in_every_update_branch() {
    let (node, _dir) = fixture().await;
    for (id, state, assignee, tool, extra, replacement) in [
        (
            "accept-cas",
            "proposed",
            None,
            "peerpact_task_accept",
            json!({}),
            "new-worker",
        ),
        (
            "active-cas",
            "accepted",
            Some(node.device_fp.as_str()),
            "peerpact_task_update",
            json!({"state": "active"}),
            "new-worker",
        ),
        (
            "verify-cas",
            "submitted",
            Some("worker"),
            "peerpact_task_verify",
            json!({"verdict": "approve", "findings": [], "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}}),
            node.device_fp.as_str(),
        ),
        (
            "reject-cas",
            "submitted",
            Some("worker"),
            "peerpact_task_verify",
            json!({"verdict": "request_changes", "findings": ["stale"]}),
            node.device_fp.as_str(),
        ),
        (
            "submit-cas",
            "active",
            Some(node.device_fp.as_str()),
            "peerpact_task_submit",
            json!({"evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}}),
            "new-worker",
        ),
        (
            "decline-cas",
            "proposed",
            None,
            "peerpact_task_decline",
            json!({"reason": "stale decline", "findings": ["stale"]}),
            "new-worker",
        ),
        (
            "block-cas",
            "accepted",
            Some(node.device_fp.as_str()),
            "peerpact_task_update",
            json!({"state": "blocked"}),
            "new-worker",
        ),
    ] {
        seed_task(&node, id, state, &node.device_fp, assignee).await;
        let mut args = extra;
        args["project_id"] = json!(PROJECT);
        args["task_id"] = json!(id);
        let result = change_assignee_after_read(&node, tool, args, replacement).await;
        assert_eq!(
            mcp::error_code(&result),
            Some(ErrorCode::VersionUnsupported),
            "{id}: {result}"
        );
        assert_eq!(
            result["error"]["hint"],
            "the task changed since this call read it; re-read and retry once",
            "{id}: {result}"
        );
        let row = task_snapshot(&node, id).await;
        assert_eq!(
            row,
            (
                state.to_owned(),
                CONTRACT.to_owned(),
                Some(replacement.to_owned()),
                None,
                1
            ),
            "{id} must preserve the competing assignment and all other task fields"
        );
    }
}
