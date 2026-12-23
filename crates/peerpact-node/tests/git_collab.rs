//! Integration tests for local Git collaboration (`crates/peerpact-node/src/git_collab.rs`).
//!
//! Every test operates strictly inside `tempfile::TempDir` repositories so the
//! main workspace `.git` is never touched.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use peerpact_crypto::Identity;
use peerpact_node::git_collab::{
    apply_inbound_git_sync, git_branch, git_commit, git_diff, git_status, git_sync,
    validate_branch_name, GitBranchAction, GitBranchOpts, GitCommitOpts, GitDiffOpts, GitSyncMode,
    GitSyncOpts, InboundGitSync, INLINE_PATCH_LIMIT,
};
use peerpact_node::mcp;
use peerpact_node::{FrameSink, InProcessRelaySink, Node, PairingRequest, Ports, SealedFrame};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::json;

const PROJECT_ID: &str = "proj-git-e2e";

fn run_raw_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_temp_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    run_raw_git(dir.path(), &["init", "-b", "main"]);
    run_raw_git(
        dir.path(),
        &["config", "--local", "user.name", "Test Author"],
    );
    run_raw_git(
        dir.path(),
        &["config", "--local", "user.email", "test@example.local"],
    );
    std::fs::write(dir.path().join("README.md"), "# initial\n").expect("write readme");
    run_raw_git(dir.path(), &["add", "README.md"]);
    run_raw_git(dir.path(), &["commit", "-m", "initial commit"]);
    dir
}

fn drain_and_ack(relay: &Relay, project_id: &str, peer: &str) -> Vec<peerpact_relay::Forwarded> {
    let frames = relay.drain_in(project_id, peer).expect("drain relay");
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay.ack_in(project_id, peer, max_seq).expect("ack relay");
    }
    frames
}

async fn make_node(relay: &Relay, workspace: Option<&Path>) -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("node tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            identity,
            workspace.map(Path::to_path_buf),
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
    if let Some(root) = workspace {
        let bound = node
            .call(
                "peerpact_workspace_bind",
                &json!({"project_id": PROJECT_ID, "abs_root": root}),
            )
            .await;
        assert!(mcp::is_ok(&bound), "fixture workspace binding: {bound}");
    }
    let fp = node.device_fp.clone();
    relay
        .register_in(PROJECT_ID, &fp)
        .expect("register relay mailbox");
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
    assert!(mcp::is_ok(&created), "pair_create failed: {created}");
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
    assert!(mcp::is_ok(&join_r1), "pair_join r1 failed: {join_r1}");
    let request: PairingRequest =
        serde_json::from_value(join_r1["data"]["request"].clone()).expect("pairing request");

    let response = host
        .host_pair_answer(&request)
        .await
        .expect("host_pair_answer");
    let response_json = serde_json::to_string(&response).expect("serialize response");

    let join_r2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id, "response": response_json}),
        )
        .await;
    assert!(mcp::is_ok(&join_r2), "pair_join r2 failed: {join_r2}");

    let proof_frames = drain_and_ack(relay, project_id, &host.device_fp);
    assert_eq!(proof_frames.len(), 1);
    host.observe_relay_bytes(&proof_frames[0].ciphertext)
        .await
        .expect("host complete pairing");
}

#[test]
fn git_status_handles_non_repo_and_dirty_states() {
    let non_repo = tempfile::tempdir().expect("tempdir");
    let non_repo_status = git_status(non_repo.path()).expect("status on non-repo");
    assert!(!non_repo_status.is_repo);
    assert!(non_repo_status.branch.is_none());

    let repo = init_temp_repo();
    std::fs::write(repo.path().join("README.md"), "# changed\n").expect("modify tracked");
    std::fs::write(repo.path().join("staged.txt"), "staged\n").expect("write staged");
    run_raw_git(repo.path(), &["add", "staged.txt"]);
    std::fs::write(repo.path().join("untracked.txt"), "untracked\n").expect("write untracked");

    let st = git_status(repo.path()).expect("repo status");
    assert!(st.is_repo);
    assert_eq!(st.branch.as_deref(), Some("main"));
    assert!(st.head_oid.is_some());
    assert_eq!(st.staged, vec!["staged.txt"]);
    assert_eq!(st.unstaged, vec!["README.md"]);
    assert_eq!(st.untracked, vec!["untracked.txt"]);
}

#[test]
fn git_diff_supports_working_staged_refs_and_bounds() {
    let repo = init_temp_repo();
    let base_oid = run_raw_git(repo.path(), &["rev-parse", "HEAD"]);

    std::fs::write(repo.path().join("lib.rs"), "pub fn a() -> i32 { 1 }\n").expect("write lib.rs");
    run_raw_git(repo.path(), &["add", "lib.rs"]);
    run_raw_git(repo.path(), &["commit", "-m", "add lib.rs"]);
    let head_oid = run_raw_git(repo.path(), &["rev-parse", "HEAD"]);

    // Working tree modification + staged modification.
    std::fs::write(repo.path().join("lib.rs"), "pub fn a() -> i32 { 2 }\n").expect("stage edit");
    run_raw_git(repo.path(), &["add", "lib.rs"]);
    std::fs::write(repo.path().join("README.md"), "# unstaged edit\n").expect("unstaged edit");

    let unstaged = git_diff(repo.path(), GitDiffOpts::default()).expect("unstaged diff");
    assert!(unstaged.diff.contains("unstaged edit"));
    assert!(!unstaged.diff.contains("pub fn a()"));
    assert!(!unstaged.truncated);

    let staged = git_diff(
        repo.path(),
        GitDiffOpts {
            staged: true,
            ..Default::default()
        },
    )
    .expect("staged diff");
    assert!(staged.diff.contains("pub fn a() -> i32 { 2 }"));
    assert!(!staged.diff.contains("unstaged edit"));

    let between = git_diff(
        repo.path(),
        GitDiffOpts {
            base_ref: Some(base_oid),
            head_ref: Some(head_oid),
            ..Default::default()
        },
    )
    .expect("ref diff");
    assert!(between.diff.contains("pub fn a() -> i32 { 1 }"));

    let bounded = git_diff(
        repo.path(),
        GitDiffOpts {
            staged: true,
            max_bytes: Some(24),
            ..Default::default()
        },
    )
    .expect("bounded diff");
    assert!(bounded.truncated);
    assert!(bounded.diff.len() <= 24);

    let traversal = git_diff(
        repo.path(),
        GitDiffOpts {
            paths: vec!["../etc/passwd".into()],
            ..Default::default()
        },
    )
    .expect_err("traversal must be rejected");
    assert_eq!(traversal.code, ErrorCode::PathEscape);
}

#[test]
fn git_branch_lifecycle_and_validation() {
    let repo = init_temp_repo();

    for bad in [
        "",
        "-rf",
        "--orphan",
        "feat..escape",
        "main@{1}",
        "has space",
        "ctrl\nchar",
        "bad;cmd",
        "bad|pipe",
        "HEAD",
        "foo.lock",
    ] {
        let err = validate_branch_name(bad).expect_err("invalid branch name must fail");
        assert!(
            matches!(err.code, ErrorCode::PathConflict | ErrorCode::PathEscape),
            "unexpected error code for '{bad}': {err:?}"
        );

        let create_err = git_branch(
            repo.path(),
            GitBranchOpts {
                action: GitBranchAction::Create,
                name: Some(bad.to_owned()),
                start_point: None,
                force: false,
            },
        )
        .expect_err("git_branch must reject invalid name");
        assert!(matches!(
            create_err.code,
            ErrorCode::PathConflict | ErrorCode::PathEscape
        ));
    }

    let created = git_branch(
        repo.path(),
        GitBranchOpts {
            action: GitBranchAction::Create,
            name: Some("feat/collab".into()),
            start_point: None,
            force: false,
        },
    )
    .expect("create branch");
    assert_eq!(created.current_branch.as_deref(), Some("main"));
    assert!(created.branches.iter().any(|b| b.name == "feat/collab"));

    let switched = git_branch(
        repo.path(),
        GitBranchOpts {
            action: GitBranchAction::Switch,
            name: Some("feat/collab".into()),
            start_point: None,
            force: false,
        },
    )
    .expect("switch branch");
    assert_eq!(switched.current_branch.as_deref(), Some("feat/collab"));

    // Make an unmerged commit on feat/collab and switch back to main.
    std::fs::write(repo.path().join("feature.txt"), "unmerged\n").expect("write feature");
    run_raw_git(repo.path(), &["add", "feature.txt"]);
    run_raw_git(repo.path(), &["commit", "-m", "unmerged feature"]);
    git_branch(
        repo.path(),
        GitBranchOpts {
            action: GitBranchAction::Switch,
            name: Some("main".into()),
            start_point: None,
            force: false,
        },
    )
    .expect("switch back to main");

    // Non-forced delete of unmerged branch must be refused.
    let refuse_delete = git_branch(
        repo.path(),
        GitBranchOpts {
            action: GitBranchAction::Delete,
            name: Some("feat/collab".into()),
            start_point: None,
            force: false,
        },
    )
    .expect_err("unmerged delete without force must fail");
    assert_eq!(refuse_delete.code, ErrorCode::ConsentRequired);

    // Forced delete succeeds.
    let deleted = git_branch(
        repo.path(),
        GitBranchOpts {
            action: GitBranchAction::Delete,
            name: Some("feat/collab".into()),
            start_point: None,
            force: true,
        },
    )
    .expect("force delete");
    assert!(!deleted.branches.iter().any(|b| b.name == "feat/collab"));
}

#[test]
fn git_commit_enforces_author_and_secret_exclusions() {
    let repo = init_temp_repo();

    // Missing/empty git author fails cleanly with ConsentRequired.
    run_raw_git(repo.path(), &["config", "--local", "user.name", ""]);
    run_raw_git(repo.path(), &["config", "--local", "user.email", ""]);
    std::fs::write(repo.path().join("app.rs"), "pub fn ok() {}\n").expect("write app.rs");

    let missing_author = git_commit(
        repo.path(),
        GitCommitOpts {
            message: "add app".into(),
            paths: vec!["app.rs".into()],
            ..Default::default()
        },
    )
    .expect_err("missing author must fail with ConsentRequired");
    assert_eq!(missing_author.code, ErrorCode::ConsentRequired);

    // Passing explicit author succeeds.
    let committed = git_commit(
        repo.path(),
        GitCommitOpts {
            message: "add app".into(),
            paths: vec!["app.rs".into()],
            author_name: Some("Explicit Author".into()),
            author_email: Some("explicit@example.local".into()),
            allow_secret_consent: false,
        },
    )
    .expect("commit with explicit author");
    assert_eq!(committed.branch.as_deref(), Some("main"));
    assert_eq!(committed.committed_paths, vec!["app.rs"]);
    assert!(!committed.commit_oid.is_empty());

    // Secret patterns & .git/config are refused without allow_secret_consent.
    std::fs::write(repo.path().join(".env"), "SECRET_TOKEN=123\n").expect("write .env");
    std::fs::write(repo.path().join("server.key"), "private\n").expect("write key");
    std::fs::create_dir_all(repo.path().join(".peerpact")).expect("mkdir .peerpact");
    std::fs::write(repo.path().join(".peerpact/identity.key"), "priv\n").expect("write id key");

    for secret in [
        ".env",
        "server.key",
        ".peerpact/identity.key",
        ".git/config",
    ] {
        let err = git_commit(
            repo.path(),
            GitCommitOpts {
                message: "try secret".into(),
                paths: vec![secret.into()],
                author_name: Some("Explicit Author".into()),
                author_email: Some("explicit@example.local".into()),
                allow_secret_consent: false,
            },
        )
        .expect_err("secret commit must be refused");
        assert_eq!(
            err.code,
            ErrorCode::ConsentRequired,
            "{secret} should fail with ConsentRequired"
        );
    }

    // Even with allow_secret_consent=true, .git/config stays refused.
    let git_cfg_err = git_commit(
        repo.path(),
        GitCommitOpts {
            message: "try git config".into(),
            paths: vec![".git/config".into()],
            author_name: Some("Explicit Author".into()),
            author_email: Some("explicit@example.local".into()),
            allow_secret_consent: true,
        },
    )
    .expect_err(".git/config must never be staged");
    assert_eq!(git_cfg_err.code, ErrorCode::ConsentRequired);

    // Explicit allow_secret_consent=true allows committing *.key when explicitly named.
    let consented = git_commit(
        repo.path(),
        GitCommitOpts {
            message: "consented key".into(),
            paths: vec!["server.key".into()],
            author_name: Some("Explicit Author".into()),
            author_email: Some("explicit@example.local".into()),
            allow_secret_consent: true,
        },
    )
    .expect("consented commit");
    assert_eq!(consented.committed_paths, vec!["server.key"]);
}

#[tokio::test]
async fn two_node_git_sync_roundtrip_worktree_apply_and_dirty_fallback() {
    let repo_a = init_temp_repo();
    let base_oid = run_raw_git(repo_a.path(), &["rev-parse", "HEAD"]);

    // Clone repo_a into repo_b so both peers share the initial commit.
    let repo_b = tempfile::tempdir().expect("repo_b tempdir");
    let repo_a_str = repo_a.path().to_str().expect("repo_a utf8");
    let repo_b_str = repo_b.path().to_str().expect("repo_b utf8");
    let clone_out = Command::new("git")
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .arg("-c")
        .arg("credential.helper=")
        .args(["clone", repo_a_str, repo_b_str])
        .output()
        .expect("clone");
    assert!(clone_out.status.success(), "git clone failed");
    run_raw_git(repo_b.path(), &["config", "--local", "user.name", "Peer B"]);
    run_raw_git(
        repo_b.path(),
        &["config", "--local", "user.email", "peerb@example.local"],
    );

    let relay = Relay::new();
    let (node_a, _dir_a) = make_node(&relay, Some(repo_a.path())).await;
    let (node_b, _dir_b) = make_node(&relay, Some(repo_b.path())).await;
    pair_nodes(&node_a, &node_b, &relay, PROJECT_ID).await;

    // Node A makes a commit containing both a code file and a secret file (.env)
    // using explicit consent locally; outbound git_sync MUST strip .env.
    std::fs::write(
        repo_a.path().join("collab.rs"),
        "pub fn synced() -> bool { true }\n",
    )
    .expect("write collab.rs");
    std::fs::write(repo_a.path().join(".env"), "LOCAL_SECRET=must_not_leak\n").expect("write .env");
    let commit_res = git_commit(
        repo_a.path(),
        GitCommitOpts {
            message: "add collab module".into(),
            paths: vec!["collab.rs".into(), ".env".into()],
            allow_secret_consent: true,
            ..Default::default()
        },
    )
    .expect("commit on node A");

    // 1. Kill switch blocks outbound git_sync with zero writes.
    node_a.kill_switch.engage();
    let killed_err = git_sync(
        &node_a,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Push,
            base_ref: Some(base_oid.clone()),
            ..Default::default()
        },
    )
    .await
    .expect_err("kill switch must block outbound push");
    assert_eq!(killed_err.code, ErrorCode::Killed);
    assert!(relay
        .drain_in(PROJECT_ID, &node_b.device_fp)
        .expect("drain")
        .is_empty());
    node_a.kill_switch.release();

    // 2. Outbound push sends PeerFrame::GitSync without leaking .env.
    let push_res = git_sync(
        &node_a,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Push,
            base_ref: Some(base_oid.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("git_sync push");
    assert_eq!(push_res.frames_queued, 1);
    assert!(push_res.inline_patch);
    let bundle_hash = push_res.bundle_hash.clone().expect("bundle hash");
    let stored_patch = String::from_utf8(node_a.blobs.get(&bundle_hash).expect("blob")).unwrap();
    assert!(stored_patch.contains("collab.rs"));
    assert!(
        !stored_patch.contains("LOCAL_SECRET") && !stored_patch.contains(".env"),
        "outbound patch must exclude .env"
    );

    // 3. Deliver sealed frame over opaque relay -> node_b opens & emits git.sync event.
    let frames = drain_and_ack(&relay, PROJECT_ID, &node_b.device_fp);
    assert_eq!(frames.len(), 1);
    assert!(
        !String::from_utf8_lossy(&frames[0].ciphertext).contains("synced()"),
        "relay ciphertext must be opaque"
    );
    let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).expect("sealed frame");
    let inbound_outcome = node_b
        .handle_inbound_frame(&sealed)
        .await
        .expect("node_b handle inbound git sync");
    assert_eq!(
        inbound_outcome.event.as_ref().map(|e| e.kind.as_str()),
        Some("git.sync")
    );

    // 4. Clean apply via isolated temporary worktree creates peerpact/peer-<fp>-main
    // without touching node_b's current HEAD or working tree.
    let apply_res = git_sync(
        &node_b,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Apply,
            bundle_hash: Some(bundle_hash.clone()),
            apply_patch: true,
            ..Default::default()
        },
    )
    .await
    .expect("git_sync apply");
    let applied = apply_res.applied.expect("applied details");
    assert!(
        applied.applied,
        "expected clean apply: {:?}",
        applied.conflict
    );
    let expected_peer_branch = format!("peerpact/peer-{}-main", node_a.device_fp);
    assert_eq!(
        applied.peer_branch.as_deref(),
        Some(expected_peer_branch.as_str())
    );
    let staged_rel = applied.staged_patch_path.expect("staged patch path");
    assert!(repo_b.path().join(&staged_rel).is_file());

    // Node B's current branch is still main at base_oid, while peer branch has collab.rs.
    let b_status = git_status(repo_b.path()).expect("node_b status");
    assert_eq!(b_status.branch.as_deref(), Some("main"));
    assert_eq!(b_status.head_oid.as_deref(), Some(base_oid.as_str()));
    assert!(!repo_b.path().join("collab.rs").exists());

    let peer_file = run_raw_git(
        repo_b.path(),
        &["show", &format!("{expected_peer_branch}:collab.rs")],
    );
    assert!(peer_file.contains("pub fn synced() -> bool { true }"));

    // Inbox mode lists the staged patch.
    let inbox = git_sync(
        &node_b,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Inbox,
            ..Default::default()
        },
    )
    .await
    .expect("git_sync inbox");
    assert!(inbox.staged_patches.contains(&staged_rel));

    // 5. Tampered bundle_hash must fail with HashMismatch.
    let tampered = InboundGitSync {
        project_id: PROJECT_ID.into(),
        repo_name: "repo_a".into(),
        branch: "main".into(),
        head_commit: commit_res.commit_oid.clone(),
        base_commit: Some(base_oid.clone()),
        bundle_hash: "00".repeat(32),
        patch_summary: "tampered".into(),
        inline_patch: Some(stored_patch.clone()),
    };
    let hash_err = apply_inbound_git_sync(&node_b, &node_a.device_fp, &tampered, true)
        .await
        .expect_err("tampered hash must fail");
    assert_eq!(hash_err.code, ErrorCode::HashMismatch);

    // 6. Dirty-tree non-clobber fallback: dirty tracked file on node_b prevents
    // branch mutation and falls back cleanly to .peerpact/git-inbox/.
    std::fs::write(repo_a.path().join("second.rs"), "pub fn second() {}\n").expect("write second");
    let second_commit = git_commit(
        repo_a.path(),
        GitCommitOpts {
            message: "add second".into(),
            paths: vec!["second.rs".into()],
            ..Default::default()
        },
    )
    .expect("second commit");
    let second_push = git_sync(
        &node_a,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Push,
            base_ref: Some(commit_res.commit_oid.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("second push");
    let second_hash = second_push.bundle_hash.expect("second hash");
    let second_frames = drain_and_ack(&relay, PROJECT_ID, &node_b.device_fp);
    assert_eq!(second_frames.len(), 1);
    let sealed_second: SealedFrame =
        serde_json::from_slice(&second_frames[0].ciphertext).expect("decode second sealed");
    node_b
        .handle_inbound_frame(&sealed_second)
        .await
        .expect("handle second inbound");
    let second_patch = String::from_utf8(node_a.blobs.get(&second_hash).unwrap()).unwrap();

    // Dirty node_b's tracked README.md.
    std::fs::write(repo_b.path().join("README.md"), "# DIRTY LOCAL WORK\n").expect("dirty readme");
    let dirty_inbound = InboundGitSync {
        project_id: PROJECT_ID.into(),
        repo_name: "repo_a".into(),
        branch: "feature/dirty".into(),
        head_commit: second_commit.commit_oid.clone(),
        base_commit: Some(commit_res.commit_oid.clone()),
        bundle_hash: second_hash,
        patch_summary: "add second".into(),
        inline_patch: Some(second_patch),
    };
    let dirty_res = apply_inbound_git_sync(&node_b, &node_a.device_fp, &dirty_inbound, true)
        .await
        .expect("dirty fallback succeeds without clobbering");
    assert!(!dirty_res.applied);
    assert!(dirty_res
        .conflict
        .as_deref()
        .unwrap_or("")
        .contains("dirty working tree"));
    let dirty_staged = dirty_res.staged_patch_path.expect("staged patch");
    assert!(repo_b.path().join(&dirty_staged).is_file());
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("README.md")).unwrap(),
        "# DIRTY LOCAL WORK\n"
    );

    // 7. Large (> 64 KiB) patch uses blob-backed PeerFrame (inline_patch = None).
    let big_body = "x".repeat(INLINE_PATCH_LIMIT + 4096);
    std::fs::write(repo_a.path().join("large.txt"), big_body).expect("write large");
    let large_commit = git_commit(
        repo_a.path(),
        GitCommitOpts {
            message: "large commit".into(),
            paths: vec!["large.txt".into()],
            ..Default::default()
        },
    )
    .expect("large commit");
    let large_push = git_sync(
        &node_a,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Push,
            base_ref: Some(second_commit.commit_oid.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("large push");
    assert!(!large_push.inline_patch);
    assert!(large_push.patch_bytes > INLINE_PATCH_LIMIT);
    let large_frames = drain_and_ack(&relay, PROJECT_ID, &node_b.device_fp);
    assert_eq!(large_frames.len(), 1);
    let sealed_large: SealedFrame =
        serde_json::from_slice(&large_frames[0].ciphertext).expect("decode large sealed");
    let large_outcome = node_b
        .handle_inbound_frame(&sealed_large)
        .await
        .expect("handle large inbound");
    assert_eq!(
        large_outcome.event.as_ref().map(|e| e.kind.as_str()),
        Some("git.sync")
    );
    let _ = large_commit;
}

#[tokio::test]
async fn inbound_patch_rejects_traversal_and_git_config() {
    let repo = init_temp_repo();
    let relay = Relay::new();
    let (node, _dir) = make_node(&relay, Some(repo.path())).await;

    let traversal_patch = "\
diff --git a/../escape.txt b/../escape.txt
new file mode 100644
--- /dev/null
+++ b/../escape.txt
@@ -0,0 +1 @@
+evil
";
    let traversal_hash = blake3::hash(traversal_patch.as_bytes())
        .to_hex()
        .to_string();
    let err = apply_inbound_git_sync(
        &node,
        "aabbccdd",
        &InboundGitSync {
            project_id: PROJECT_ID.into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "11111111".into(),
            base_commit: None,
            bundle_hash: traversal_hash,
            patch_summary: "evil".into(),
            inline_patch: Some(traversal_patch.into()),
        },
        true,
    )
    .await
    .expect_err("traversal patch must be rejected");
    assert_eq!(err.code, ErrorCode::PathEscape);

    let git_cfg_patch = "\
diff --git a/.git/config b/.git/config
--- a/.git/config
+++ b/.git/config
@@ -1 +1 @@
+[core]
";
    let git_cfg_hash = blake3::hash(git_cfg_patch.as_bytes()).to_hex().to_string();
    let err2 = apply_inbound_git_sync(
        &node,
        "aabbccdd",
        &InboundGitSync {
            project_id: PROJECT_ID.into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "22222222".into(),
            base_commit: None,
            bundle_hash: git_cfg_hash,
            patch_summary: "git config".into(),
            inline_patch: Some(git_cfg_patch.into()),
        },
        true,
    )
    .await
    .expect_err(".git/config patch must be rejected");
    assert_eq!(err2.code, ErrorCode::ConsentRequired);
}

#[tokio::test]
async fn inbound_patch_rejects_quoted_secrets_renames_and_symlinks() {
    let repo = init_temp_repo();
    let relay = Relay::new();
    let (node, _dir) = make_node(&relay, Some(repo.path())).await;

    // 1. Quoted .env path (including C-quoted header).
    let quoted_env_patch = "\
diff --git \"a/.env\" \"b/.env\"
new file mode 100644
--- /dev/null
+++ \"b/.env\"
@@ -0,0 +1 @@
+SECRET=1
";
    let quoted_env_hash = blake3::hash(quoted_env_patch.as_bytes())
        .to_hex()
        .to_string();
    let err_quoted = apply_inbound_git_sync(
        &node,
        "aabbccdd",
        &InboundGitSync {
            project_id: PROJECT_ID.into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "33333333".into(),
            base_commit: None,
            bundle_hash: quoted_env_hash,
            patch_summary: "quoted env".into(),
            inline_patch: Some(quoted_env_patch.into()),
        },
        true,
    )
    .await
    .expect_err("quoted .env patch must be rejected");
    assert_eq!(err_quoted.code, ErrorCode::ConsentRequired);

    // 1b. Octal-escaped quoted .env path (`\056` == `.`).
    let octal_env_patch = "\
diff --git \"a/\\056env\" \"b/\\056env\"
new file mode 100644
--- /dev/null
+++ \"b/\\056env\"
@@ -0,0 +1 @@
+SECRET=2
";
    let octal_env_hash = blake3::hash(octal_env_patch.as_bytes())
        .to_hex()
        .to_string();
    let err_octal = apply_inbound_git_sync(
        &node,
        "aabbccdd",
        &InboundGitSync {
            project_id: PROJECT_ID.into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "33333334".into(),
            base_commit: None,
            bundle_hash: octal_env_hash,
            patch_summary: "octal env".into(),
            inline_patch: Some(octal_env_patch.into()),
        },
        true,
    )
    .await
    .expect_err("octal-escaped .env patch must be rejected");
    assert_eq!(err_octal.code, ErrorCode::ConsentRequired);

    // 2. Rename into .env without diff hunks.
    let rename_env_patch = "\
diff --git a/README.md b/README.md
similarity index 100%
rename from README.md
rename to .env
";
    let rename_env_hash = blake3::hash(rename_env_patch.as_bytes())
        .to_hex()
        .to_string();
    let err_rename = apply_inbound_git_sync(
        &node,
        "aabbccdd",
        &InboundGitSync {
            project_id: PROJECT_ID.into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "44444444".into(),
            base_commit: None,
            bundle_hash: rename_env_hash,
            patch_summary: "rename to .env".into(),
            inline_patch: Some(rename_env_patch.into()),
        },
        true,
    )
    .await
    .expect_err("rename to .env must be rejected");
    assert_eq!(err_rename.code, ErrorCode::ConsentRequired);

    // 3. Symlink mode 120000 patch.
    let symlink_patch = "\
diff --git a/link.txt b/link.txt
new file mode 120000
index 0000000..1111111
--- /dev/null
+++ b/link.txt
@@ -0,0 +1 @@
+/etc/passwd
";
    let symlink_hash = blake3::hash(symlink_patch.as_bytes()).to_hex().to_string();
    let err_symlink = apply_inbound_git_sync(
        &node,
        "aabbccdd",
        &InboundGitSync {
            project_id: PROJECT_ID.into(),
            repo_name: "repo".into(),
            branch: "main".into(),
            head_commit: "55555555".into(),
            base_commit: None,
            bundle_hash: symlink_hash,
            patch_summary: "symlink".into(),
            inline_patch: Some(symlink_patch.into()),
        },
        true,
    )
    .await
    .expect_err("symlink mode 120000 patch must be rejected");
    assert_eq!(err_symlink.code, ErrorCode::SymlinkRefused);
}

#[tokio::test]
async fn git_sync_push_with_to_delivers_only_to_target_peer() {
    let repo_a = init_temp_repo();
    let base_oid = run_raw_git(repo_a.path(), &["rev-parse", "HEAD"]);

    let relay = Relay::new();
    let (node_a, _dir_a) = make_node(&relay, Some(repo_a.path())).await;
    let (node_b, _dir_b) = make_node(&relay, None).await;
    let (node_c, _dir_c) = make_node(&relay, None).await;

    pair_nodes(&node_a, &node_b, &relay, PROJECT_ID).await;
    pair_nodes(&node_a, &node_c, &relay, PROJECT_ID).await;

    std::fs::write(repo_a.path().join("targeted.rs"), "pub fn targeted() {}\n")
        .expect("write targeted.rs");
    git_commit(
        repo_a.path(),
        GitCommitOpts {
            message: "targeted commit".into(),
            paths: vec!["targeted.rs".into()],
            ..Default::default()
        },
    )
    .expect("commit");

    let push_res = git_sync(
        &node_a,
        GitSyncOpts {
            project_id: Some(PROJECT_ID.into()),
            mode: GitSyncMode::Push,
            base_ref: Some(base_oid),
            to: Some(node_b.device_fp.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("targeted push");
    assert_eq!(push_res.frames_queued, 1);

    let b_frames = drain_and_ack(&relay, PROJECT_ID, &node_b.device_fp);
    let c_frames = drain_and_ack(&relay, PROJECT_ID, &node_c.device_fp);
    assert_eq!(b_frames.len(), 1, "target peer_b must receive the frame");
    assert!(
        c_frames.is_empty(),
        "unrelated peer_c must not receive a targeted push"
    );
}
