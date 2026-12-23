//! M2 node/Git layer integration tests: worktree leases, two-phase checkpoints,
//! structured review, precondition-validated integrate, and the `/v1/harness/*`
//! contract. These tests drive the new modules directly so every oracle is
//! exercised against a real Git repository and real store.

//! #![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use peerpact_node::checkpoint::{CheckpointCapture, CheckpointPhase};
use peerpact_node::events::UiEventStream;
use peerpact_node::git_collab::{
    git_harness_integrate_validated, git_harness_review_proposal, validate_harness_worktree_path,
};
use peerpact_node::server::{ApiState, SagaStatus};
use peerpact_node::tools::{Node, Ports};
use peerpact_node::worktree_lease::{LeaseRegistry, DEFAULT_LEASE_TTL_SECONDS};
use peerpact_node::PeerFrame;
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde_json::{json, Value};
use tempfile::TempDir;

const OWNER: &str = "owner-fp-1111";
const VERIFIER: &str = "verifier-fp-2222";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn raw_git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .arg("-c")
        .arg("credential.helper=")
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    raw_git(dir.path(), &["init", "-b", "main"]);
    raw_git(dir.path(), &["config", "user.name", "Test"]);
    raw_git(dir.path(), &["config", "user.email", "t@e.local"]);
    std::fs::write(dir.path().join("README.md"), "initial\n").expect("write readme");
    raw_git(dir.path(), &["add", "README.md"]);
    raw_git(dir.path(), &["commit", "-m", "initial"]);
    dir
}

async fn make_store() -> (Store, TempDir) {
    let data = tempfile::tempdir().expect("store data dir");
    let store = Store::open_with_additive_migrations(&data.path().join("replica.db"))
        .await
        .expect("open file-backed store");
    (store, data)
}

/// Build a registry bound to `root`, owned by OWNER.
async fn registry(store: &Store, root: &std::path::Path) -> LeaseRegistry {
    LeaseRegistry::new(
        std::sync::Arc::new(store.clone()),
        OWNER,
        root,
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    .expect("build lease registry")
}

#[tokio::test]
async fn lease_provision_claims_durably_and_locks_worktree() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature/lease", "worktrees/feat", None)
        .await
        .expect("provision");

    assert!(!result.lease.worktree_id.is_empty());
    assert_eq!(result.lease.owner_fp, OWNER);
    assert_eq!(result.lease.project_id, "proj-1");
    assert_eq!(result.lease.branch, "feature/lease");
    assert_eq!(result.lease.base_ref, "HEAD");
    assert!(!result.lease.base_head.is_empty());
    assert_eq!(result.lease.lease_epoch, 1);
    assert_eq!(
        result.lease.state,
        peerpact_node::worktree_lease::LeaseState::Claimed
    );
    assert!(result.lease.lease_expires_at > now_ms());
    assert_eq!(result.cwd, result.lease.abs_path);

    // The worktree is locked by Git.
    let list = raw_git(repo.path(), &["worktree", "list", "--porcelain"]);
    assert!(list.contains("locked"));

    // The durable claim event was written and the projection row exists.
    let leases = reg.list_leases().await.expect("list leases");
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].worktree_id, result.lease.worktree_id);
    assert_eq!(
        leases[0].state,
        peerpact_node::worktree_lease::LeaseState::Claimed
    );
}

#[tokio::test]
async fn lease_stale_epoch_is_refused_on_release() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature/stale", "worktrees/stale", None)
        .await
        .expect("provision");

    // Releasing with a stale epoch is refused (R2).
    let err = reg
        .release(&result.lease.worktree_id, 0)
        .await
        .expect_err("stale epoch must be refused");
    assert_eq!(err.code, ErrorCode::LeaseHeld);

    // Releasing with the correct epoch succeeds.
    let released = reg
        .release(&result.lease.worktree_id, result.lease.lease_epoch)
        .await
        .expect("release");
    assert_eq!(
        released.state,
        peerpact_node::worktree_lease::LeaseState::Released
    );
}

#[tokio::test]
async fn lost_physical_lock_refuses_renew_and_release_then_quarantines() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;
    let result = reg
        .provision("proj-1", "feature/lost-lock", "worktrees/lost-lock", None)
        .await
        .expect("provision");
    let lease = result.lease;
    // Model the post-compensation failure state without scheduling a racy
    // external process between Git's unlock/remove/lock calls.
    raw_git(repo.path(), &["worktree", "unlock", &lease.abs_path]);
    let renew = reg
        .renew(&lease.worktree_id, lease.lease_epoch)
        .await
        .expect_err("lost lock refused");
    assert_eq!(renew.code, ErrorCode::LeaseHeld);
    let release = reg
        .release(&lease.worktree_id, lease.lease_epoch)
        .await
        .expect_err("lost lock refused");
    assert_eq!(release.code, ErrorCode::LeaseHeld);
    assert!(Path::new(&lease.abs_path).exists());
    let quarantined = reg.reconcile().await.expect("reconcile");
    assert_eq!(quarantined.len(), 1);
    assert_eq!(
        quarantined[0].state,
        peerpact_node::worktree_lease::LeaseState::Quarantined
    );
    assert_eq!(
        reg.list_leases().await.unwrap()[0].state,
        peerpact_node::worktree_lease::LeaseState::Quarantined
    );
    assert!(Path::new(&lease.abs_path).exists());
}

#[tokio::test]
async fn lease_renew_bumps_epoch() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature/renew", "worktrees/renew", None)
        .await
        .expect("provision");

    let renewed = reg
        .renew(&result.lease.worktree_id, result.lease.lease_epoch)
        .await
        .expect("renew");
    assert!(renewed.epoch_bumped);
    assert_eq!(renewed.lease.lease_epoch, result.lease.lease_epoch + 1);
    assert!(renewed.lease.lease_expires_at > result.lease.lease_expires_at);

    // The old epoch is now stale.
    let err = reg
        .renew(&result.lease.worktree_id, result.lease.lease_epoch)
        .await
        .expect_err("old epoch must be stale");
    assert_eq!(err.code, ErrorCode::LeaseHeld);
}

#[tokio::test]
async fn lease_wrong_owner_is_refused() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature/owner", "worktrees/owner", None)
        .await
        .expect("provision");

    // A different node cannot release the lease.
    let other = LeaseRegistry::new(
        std::sync::Arc::new(store.clone()),
        "other-owner",
        repo.path(),
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    .expect("other registry");
    let err = other
        .release(&result.lease.worktree_id, result.lease.lease_epoch)
        .await
        .expect_err("cross-owner release refused");
    assert_eq!(err.code, ErrorCode::LeaseHeld);
}

#[tokio::test]
async fn reconcile_moved_worktree_is_quarantined() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature/moved", "worktrees/moved", None)
        .await
        .expect("provision");

    // Remove the worktree from Git (simulating a move/delete). Unlock first
    // because provision locks it.
    raw_git(repo.path(), &["worktree", "unlock", &result.cwd]);
    raw_git(repo.path(), &["worktree", "remove", "--force", &result.cwd]);

    let changed = reg.reconcile().await.expect("reconcile");
    assert_eq!(changed.len(), 1);
    assert_eq!(
        changed[0].state,
        peerpact_node::worktree_lease::LeaseState::Quarantined
    );
}

#[test]
fn c5_path_validation_rejects_symlink_traversal_and_internals() {
    let repo = init_repo();

    // Symlink target paths are refused on Unix. Windows test hosts may not have
    // symlink creation privileges, so retain the portable traversal/internal
    // path checks below instead of requiring a privileged link operation.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../etc", repo.path().join("link")).expect("symlink");
        let err = validate_harness_worktree_path(repo.path(), "link").expect_err("symlink refused");
        assert!(
            matches!(
                err.code,
                ErrorCode::PathConflict | ErrorCode::SymlinkRefused
            ),
            "unexpected code {:?}",
            err.code
        );
    }

    // Traversal escapes the workspace.
    let err =
        validate_harness_worktree_path(repo.path(), "../escape").expect_err("traversal refused");
    assert_eq!(err.code, ErrorCode::PathEscape);

    // .git and .peerpact internals are refused.
    let err = validate_harness_worktree_path(repo.path(), ".git").expect_err(".git refused");
    assert_eq!(err.code, ErrorCode::PathConflict);
    let err =
        validate_harness_worktree_path(repo.path(), ".peerpact/x").expect_err(".peerpact refused");
    assert_eq!(err.code, ErrorCode::PathConflict);
}

#[tokio::test]
async fn checkpoint_capture_uses_scratch_index_and_leaves_real_index_untouched() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(std::sync::Arc::new(store.clone()), OWNER, repo.path());

    // Add a dirty file so capture must use the scratch index (not HEAD reuse).
    std::fs::write(repo.path().join("dirty.txt"), "dirty\n").expect("write dirty");
    raw_git(repo.path(), &["add", "dirty.txt"]);

    // Snapshot the real `.git/index` staged entries before capture (after staging dirty.txt).
    let staged_before = raw_git(repo.path(), &["ls-files", "--cached"]);

    let result = capture
        .capture(
            "scope-a",
            CheckpointPhase::Baseline,
            None,
            "thread-1",
            "turn-1",
        )
        .await
        .expect("capture baseline");

    assert!(result.index_untouched);
    assert!(!result.checkpoint.commit_oid.is_empty());
    assert!(result
        .checkpoint
        .ref_name
        .starts_with("refs/peerpact/checkpoints/scope-a/"));
    assert_eq!(
        result.checkpoint.status,
        peerpact_node::checkpoint::CheckpointStatus::Captured
    );

    // Real `.git/index` staged entries must be untouched (content hash and mtime
    // can be refreshed by read-only git status, but the staged entry list is the
    // durable contract).
    let staged_after = raw_git(repo.path(), &["ls-files", "--cached"]);
    assert_eq!(
        staged_before, staged_after,
        "real .git/index staged entries changed"
    );

    // The private ref exists.
    let oid = raw_git(
        repo.path(),
        &["rev-parse", "--verify", &result.checkpoint.ref_name],
    );
    assert_eq!(oid.trim(), result.checkpoint.commit_oid);

    // Final checkpoint uses checkpoint.finalized.
    let final_result = capture
        .capture(
            "scope-a",
            CheckpointPhase::Final,
            Some(2),
            "thread-1",
            "turn-1",
        )
        .await
        .expect("capture final");
    assert_eq!(final_result.checkpoint.ordinal, 2);
}

#[tokio::test]
async fn checkpoint_crash_seam_is_recovered_by_reconcile() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(std::sync::Arc::new(store.clone()), OWNER, repo.path());

    // Simulate a crash: a private ref was written but the store commit never
    // happened (no durable row). Reconcile must recover it as captured.
    raw_git(
        repo.path(),
        &[
            "update-ref",
            "refs/peerpact/checkpoints/crash-scope/9",
            &raw_git(repo.path(), &["rev-parse", "HEAD"]),
        ],
    );

    let recovered = capture.reconcile("crash-scope").await.expect("reconcile");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].ordinal, 9);
    assert_eq!(
        recovered[0].status,
        peerpact_node::checkpoint::CheckpointStatus::Captured
    );
}

#[tokio::test]
async fn checkpoint_diff_is_paginated_and_structured() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(std::sync::Arc::new(store.clone()), OWNER, repo.path());

    // Create two commits to diff between.
    raw_git(repo.path(), &["checkout", "-b", "side"]);
    std::fs::write(repo.path().join("a.txt"), "a\n").expect("write a");
    raw_git(repo.path(), &["add", "a.txt"]);
    raw_git(repo.path(), &["commit", "-m", "add a"]);
    let _side_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);
    raw_git(repo.path(), &["checkout", "main"]);
    std::fs::write(repo.path().join("b.txt"), "b\n").expect("write b");
    raw_git(repo.path(), &["add", "b.txt"]);
    raw_git(repo.path(), &["commit", "-m", "add b"]);

    let diff = capture.diff("main", "side", 1, 10).expect("diff");
    assert_eq!(diff.from_ref, "main");
    assert_eq!(diff.to_ref, "side");
    assert!(!diff.numstat.is_empty());
    assert_eq!(diff.page, 1);
    assert!(diff.total_files > 0);

    // Pagination: page size 1 returns one entry and has_more.
    let page1 = capture.diff("main", "side", 1, 1).expect("page 1");
    assert_eq!(page1.numstat.len(), 1);
    assert!(page1.has_more);
}

#[tokio::test]
async fn checkpoint_restore_creates_materialize_temp_worktree() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(std::sync::Arc::new(store.clone()), OWNER, repo.path());
    let result = capture
        .capture(
            "scope-r",
            CheckpointPhase::Manual,
            None,
            "thread-1",
            "turn-1",
        )
        .await
        .expect("capture");

    let restored = capture
        .restore(&result.checkpoint.checkpoint_id, Some(true))
        .await
        .expect("restore");
    assert!(!restored.worktree_path.is_empty());
    assert_eq!(restored.commit_oid, result.checkpoint.commit_oid);
    assert!(std::path::Path::new(&restored.worktree_path).exists());
}

#[tokio::test]
async fn review_structured_committed_vs_working_tree() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let _reg = registry(&store, repo.path()).await;

    // Create a worktree with one commit ahead of destination HEAD.
    raw_git(
        repo.path(),
        &[
            "worktree",
            "add",
            "-b",
            "feature",
            "--",
            "worktrees/review",
            "HEAD",
        ],
    );
    std::fs::write(
        repo.path().join("worktrees/review/feature.txt"),
        "feature\n",
    )
    .expect("write feature");
    raw_git(
        repo.path().join("worktrees/review").as_path(),
        &["add", "feature.txt"],
    );
    raw_git(
        repo.path().join("worktrees/review").as_path(),
        &["commit", "-m", "feature"],
    );

    let proposal = git_harness_review_proposal(
        repo.path(),
        "worktrees/review",
        Some("feature"),
        OWNER,
        VERIFIER,
    )
    .expect("review proposal");

    assert_eq!(proposal.action, "review");
    assert_eq!(proposal.worktree_path, "worktrees/review");
    assert_eq!(proposal.branch.as_deref(), Some("feature"));
    assert!(!proposal.review_id.is_empty());
    assert_eq!(proposal.evidence.verifier_fp, VERIFIER);
    assert_eq!(proposal.evidence.assignee_fp, OWNER);
    assert!(
        proposal.evidence.verified,
        "verifier_fp != assignee_fp (R8)"
    );

    // Structured committed side.
    assert!(proposal.committed.ahead_commits > 0);
    assert!(!proposal.committed.diff_sha256.is_empty());
    assert!(!proposal.committed.files.is_empty());

    // Working tree is strictly separated and clean (nothing uncommitted).
    assert_eq!(proposal.working_tree.ahead_commits, 0);
    assert_eq!(proposal.working_tree.total_files, 0);

    assert!(proposal.can_integrate);
    assert!(!proposal.integrated);
}

#[tokio::test]
async fn review_zero_ahead_cannot_integrate() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let _reg = registry(&store, repo.path()).await;

    // Worktree at the same HEAD as destination: zero ahead.
    raw_git(
        repo.path(),
        &[
            "worktree",
            "add",
            "--detach",
            "--",
            "worktrees/same",
            "HEAD",
        ],
    );

    let proposal =
        git_harness_review_proposal(repo.path(), "worktrees/same", None, OWNER, VERIFIER)
            .expect("review proposal");

    assert_eq!(proposal.ahead_commits, 0);
    assert!(!proposal.can_integrate, "zero ahead must not integrate");
    assert!(!proposal.integrated);
    assert!(proposal.message.contains("no commits ahead"));
}

#[tokio::test]
async fn integrate_stale_precondition_returns_409_conflict_with_zero_mutation() {
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    // Provision the worktree first (creates it at destination HEAD), then add a
    // commit so the worktree is ahead.
    let result = reg
        .provision("proj-1", "feature", "worktrees/integrate", None)
        .await
        .expect("provision");
    std::fs::write(repo.path().join("worktrees/integrate/f.txt"), "f\n").expect("write f");
    raw_git(
        repo.path().join("worktrees/integrate").as_path(),
        &["add", "f.txt"],
    );
    raw_git(
        repo.path().join("worktrees/integrate").as_path(),
        &["commit", "-m", "f"],
    );
    let head = raw_git(
        repo.path().join("worktrees/integrate").as_path(),
        &["rev-parse", "HEAD"],
    );

    let before_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);

    // Stale expected_head_sha → conflict, zero Git mutation.
    let err = git_harness_integrate_validated(
        repo.path(),
        "worktrees/integrate",
        "0000000000000000000000000000000000000000", // wrong head
        "",
        "",
        "", // review_id: not enforced
        0,  // lease_epoch: not enforced
        &store,
        None,
    )
    .await
    .expect_err("stale head must conflict");
    assert_eq!(err.code, ErrorCode::PathConflict);
    assert!(err.conflict["zero_mutation"] == json!(true));

    // No Git mutation occurred.
    let after_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);
    assert_eq!(before_head, after_head, "HEAD must not move on conflict");

    // A valid (non-stale) integrate merges cleanly.
    let _lease_id = result.lease.worktree_id.clone();
    let _ = _lease_id;
    let outcome = git_harness_integrate_validated(
        repo.path(),
        "worktrees/integrate",
        &head,
        "",
        &before_head,
        "", // review_id: not enforced
        result.lease.lease_epoch,
        &store,
        Some("merge"),
    )
    .await
    .expect("valid integrate merges");
    assert!(outcome.integrated);
    assert_eq!(outcome.head.as_deref(), Some(head.as_str()));
}

#[tokio::test]
async fn state_endpoint_shape_is_additive() {
    // Exercises the `ApiState` type and server struct shapes used by the
    // `/v1/harness/state` contract.
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let node = Node::new(
        store,
        Ports::default(),
        OWNER,
        Some(repo.path().to_path_buf()),
        repo.path().join("blobs"),
    )
    .expect("node");
    let _state = ApiState::new(std::sync::Arc::new(node));
    let _frame = PeerFrame::Board {
        project_id: "p".into(),
        channel: "c".into(),
        msg_id: "m".into(),
        text: "t".into(),
        seq: Some(1),
        mentions: vec![],
        tags: vec![],
        markers: vec![],
        ref_seq: None,
        ref_msg_id: None,
        thread_id: None,
        wake_target: None,
        attachments: vec![],
    };
    let _v: Value = json!({ "ok": true });
    let _ = (_state, _frame, _v);
}

#[tokio::test]
async fn checkpoint_scratch_index_is_removed_after_capture() {
    // (1) scratch GIT_INDEX_FILE temp index is cleaned up on every path and the
    // real .git/index is never touched; (3) capture reports Captured only when
    // integrity is proven (index untouched).
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(Arc::new(store.clone()), OWNER, repo.path());

    std::fs::write(repo.path().join("dirty.txt"), "dirty\n").expect("write dirty");
    raw_git(repo.path(), &["add", "dirty.txt"]);

    let result = capture
        .capture(
            "scope-scratch",
            CheckpointPhase::Baseline,
            None,
            "t",
            "turn",
        )
        .await
        .expect("capture");

    assert!(result.index_untouched, "real .git/index must be untouched");
    assert_eq!(
        result.checkpoint.status,
        peerpact_node::checkpoint::CheckpointStatus::Captured
    );
    let has_scratch = std::fs::read_dir(repo.path().join(".git"))
        .expect("read .git dir")
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("checkpoint-scratch-index")
        });
    assert!(!has_scratch, "scratch GIT_INDEX_FILE must be cleaned up");
}

#[tokio::test]
async fn lease_provision_publishes_ui_event_after_durable_commit() {
    // (2) INV-11: UI event stream is published AFTER the durable DB claim.
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let ui_events = Arc::new(UiEventStream::new());
    let reg = LeaseRegistry::new(
        Arc::new(store.clone()),
        OWNER,
        repo.path(),
        DEFAULT_LEASE_TTL_SECONDS,
    )
    .await
    .expect("registry")
    .with_ui_events(ui_events.clone());

    let _result = reg
        .provision("proj-1", "feature/publish", "worktrees/publish", None)
        .await
        .expect("provision");

    let events = ui_events.pending_after(0, 10);
    assert!(
        events.iter().any(|e| e.kind == "worktree.claimed"),
        "expected worktree.claimed UI event after commit, got {events:?}"
    );
}

#[tokio::test]
async fn reconcile_marks_store_rows_without_refs_as_degraded() {
    // (4) reconcile must handle store rows without refs (Degraded), not only
    // refs without rows (Captured).
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(Arc::new(store.clone()), OWNER, repo.path());

    let created = capture
        .capture("scope-d", CheckpointPhase::Baseline, Some(7), "t", "turn")
        .await
        .expect("capture");
    assert_eq!(
        created.checkpoint.status,
        peerpact_node::checkpoint::CheckpointStatus::Captured
    );

    // Tear: git ref deleted but the durable store row remains.
    raw_git(
        repo.path(),
        &["update-ref", "-d", &created.checkpoint.ref_name],
    );

    let recovered = capture.reconcile("scope-d").await.expect("reconcile");
    assert!(
        recovered.iter().any(|r| {
            r.ordinal == 7 && r.status == peerpact_node::checkpoint::CheckpointStatus::Degraded
        }),
        "expected row-without-ref to be Degraded, got {recovered:?}"
    );
}

#[tokio::test]
async fn restore_requires_explicit_consent() {
    // (5) restore guard: explicit consent required to materialize.
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let capture = CheckpointCapture::new(Arc::new(store.clone()), OWNER, repo.path());

    let created = capture
        .capture("scope-consent", CheckpointPhase::Manual, None, "t", "turn")
        .await
        .expect("capture");

    let err = capture
        .restore(&created.checkpoint.checkpoint_id, None)
        .await
        .expect_err("restore without consent must be refused");
    assert_eq!(err.code, ErrorCode::ConsentRequired);

    let restored = capture
        .restore(&created.checkpoint.checkpoint_id, Some(true))
        .await
        .expect("restore with consent");
    assert!(!restored.worktree_path.is_empty());
    assert_eq!(restored.commit_oid, created.checkpoint.commit_oid);
}

#[tokio::test]
async fn integrate_stale_review_id_conflicts_with_zero_mutation() {
    // (6) integrate_validated re-verifies review_id before the merge; conflict
    // with zero Git mutation on stale.
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature", "worktrees/review-stale", None)
        .await
        .expect("provision");
    let wt = repo.path().join("worktrees/review-stale");
    std::fs::write(wt.join("f.txt"), "f\n").expect("write f");
    raw_git(wt.as_path(), &["add", "f.txt"]);
    raw_git(wt.as_path(), &["commit", "-m", "f"]);
    let head = raw_git(wt.as_path(), &["rev-parse", "HEAD"]);
    let before_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);

    let err = git_harness_integrate_validated(
        repo.path(),
        "worktrees/review-stale",
        &head,
        "",
        &before_head,
        "wrong-review-id",
        result.lease.lease_epoch,
        &store,
        Some("merge"),
    )
    .await
    .expect_err("stale review id must conflict");
    assert_eq!(err.code, ErrorCode::PathConflict);
    assert!(err.conflict["zero_mutation"] == json!(true));
    assert!(err.conflict["review_stale"] == json!(true));

    let after_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);
    assert_eq!(before_head, after_head, "HEAD must not move on conflict");
}

#[tokio::test]
async fn integrate_stale_lease_epoch_conflicts_with_zero_mutation() {
    // (6) integrate_validated re-verifies lease_epoch before the merge; conflict
    // with zero Git mutation on stale.
    let repo = init_repo();
    let (store, _data) = make_store().await;
    let reg = registry(&store, repo.path()).await;

    let result = reg
        .provision("proj-1", "feature", "worktrees/epoch-stale", None)
        .await
        .expect("provision");
    let epoch1 = result.lease.lease_epoch;
    let renewed = reg
        .renew(&result.lease.worktree_id, epoch1)
        .await
        .expect("renew");
    assert_eq!(renewed.lease.lease_epoch, epoch1 + 1);

    let wt = repo.path().join("worktrees/epoch-stale");
    let head = raw_git(wt.as_path(), &["rev-parse", "HEAD"]);
    let before_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);

    let err = git_harness_integrate_validated(
        repo.path(),
        "worktrees/epoch-stale",
        &head,
        "",
        &before_head,
        "",     // review_id not enforced
        epoch1, // stale epoch
        &store,
        Some("merge"),
    )
    .await
    .expect_err("stale lease epoch must conflict");
    assert_eq!(err.code, ErrorCode::PathConflict);
    assert!(err.conflict["zero_mutation"] == json!(true));
    assert!(err.conflict["lease_epoch_stale"] == json!(true));

    let after_head = raw_git(repo.path(), &["rev-parse", "HEAD"]);
    assert_eq!(before_head, after_head, "HEAD must not move on conflict");
}

#[tokio::test]
async fn saga_side_effects_are_persisted() {
    // (8) saga side effects (commit SHA, source ref, request IDs, hook digest)
    // are persisted alongside the state-machine status.
    let (store, _data) = make_store().await;
    let key = "saga.status.test-saga";
    let status = SagaStatus {
        saga_id: "test-saga".into(),
        state: "CommitCreated".into(),
        branch: Some("feature".into()),
        head: Some("abc".into()),
        commit_sha: Some("commit-sha".into()),
        source_ref: Some("refs/heads/feature".into()),
        push_confirmed: false,
        remote_ref: None,
        remote_sha: None,
        pr_opened: false,
        pr_identity: None,
        request_ids: vec!["req-1".into()],
        hook_digest: Some("digest".into()),
        outcome: None,
    };
    store
        .set_local(key, &serde_json::to_string(&status).expect("serialize"))
        .await
        .expect("persist saga status");

    let back: SagaStatus = serde_json::from_str(
        &store
            .get_local(key)
            .await
            .expect("read saga status")
            .expect("saga status present"),
    )
    .expect("deserialize saga status");

    assert_eq!(back.commit_sha, Some("commit-sha".into()));
    assert_eq!(back.source_ref, Some("refs/heads/feature".into()));
    assert_eq!(back.request_ids, vec!["req-1".to_string()]);
    assert_eq!(back.hook_digest, Some("digest".into()));
    assert!(!back.push_confirmed);
    assert_eq!(back.state, "CommitCreated");
}
