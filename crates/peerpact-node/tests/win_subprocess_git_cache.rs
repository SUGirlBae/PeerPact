#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use peerpact_node::git_collab::{
    apply_inbound_git_sync, git_branch, git_commit, git_harness_create_worktree,
    git_harness_list_worktrees, git_harness_review_or_integrate, git_read_cache_stats, git_status,
    invalidate_git_read_cache, GitBranchAction, GitBranchOpts, GitCommitOpts, InboundGitSync,
};
use peerpact_node::tools::{Node, Ports};
use peerpact_store::Store;
use serde_json::json;
use walkdir::WalkDir;

static TEST_CACHE_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

fn without_cfg_test_blocks(source: &str) -> String {
    const MARKER: &str = "#[cfg(test)]";
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if source[i..].starts_with(MARKER) {
            let mut j = i + MARKER.len();
            while j < bytes.len() && bytes[j] != b'{' && bytes[j] != b';' {
                if bytes[j] == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                    while j < bytes.len() && bytes[j] != b'\n' {
                        j += 1;
                    }
                    continue;
                }
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b';' {
                i = j + 1;
                continue;
            }
            if j < bytes.len() && bytes[j] == b'{' {
                let mut depth = 0usize;
                let mut in_string = false;
                let mut in_char = false;
                let mut escaped = false;
                while j < bytes.len() {
                    let b = bytes[j];
                    if in_string || in_char {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if (in_string && b == b'"') || (in_char && b == b'\'') {
                            in_string = false;
                            in_char = false;
                        }
                        j += 1;
                        continue;
                    }
                    if b == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                        while j < bytes.len() && bytes[j] != b'\n' {
                            j += 1;
                        }
                        continue;
                    }
                    if b == b'"' {
                        in_string = true;
                        j += 1;
                        continue;
                    }
                    if b == b'\''
                        && j + 2 < bytes.len()
                        && (bytes[j + 2] == b'\''
                            || (bytes[j + 1] == b'\\'
                                && j + 3 < bytes.len()
                                && bytes[j + 3] == b'\''))
                    {
                        in_char = true;
                        j += 1;
                        continue;
                    }
                    if b == b'{' {
                        depth += 1;
                    } else if b == b'}' {
                        depth -= 1;
                        j += 1;
                        if depth == 0 {
                            break;
                        }
                        continue;
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        let Some(ch) = source[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn helper_bodies(source: &str) -> Vec<(usize, usize)> {
    let mut bodies = Vec::new();
    for (function_start, _) in source.match_indices("fn no_window_command") {
        let body_start = function_start
            + source[function_start..]
                .find('{')
                .expect("no-window helper must have a body");
        let mut depth = 0usize;
        let mut body_end = None;
        for (relative, character) in source[body_start..].char_indices() {
            match character {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        body_end = Some(body_start + relative);
                        break;
                    }
                }
                _ => {}
            }
        }
        bodies.push((
            body_start,
            body_end.expect("no-window helper body must terminate"),
        ));
    }
    bodies
}

#[test]
fn production_command_constructors_are_no_window_helpers() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let mut helper_count = 0usize;
    let mut raw_constructor_count = 0usize;

    let crates = workspace.join("crates");
    for entry in WalkDir::new(&crates)
        .into_iter()
        .map(|entry| entry.expect("read crate source entry"))
        .filter(|entry| entry.file_type().is_file())
    {
        let path = entry.path();
        // A checkout can itself be named src. Only crate source trees count.
        let relative = path.strip_prefix(&crates).expect("file under crates");
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs")
            || !relative.components().any(|part| part.as_os_str() == "src")
        {
            continue;
        }
        let source = fs::read_to_string(path).expect("read Rust source");
        let production = without_cfg_test_blocks(&source);
        let bodies = helper_bodies(&production);
        helper_count += bodies.len();
        for body in &bodies {
            assert!(
                production[body.0..=body.1].contains("creation_flags(0x0800_0000)"),
                "{}: no-window helper must set CREATE_NO_WINDOW",
                path.display()
            );
        }
        for (offset, _) in production.match_indices("Command::new") {
            let line_start = production[..offset]
                .rfind('\n')
                .map_or(0, |newline| newline + 1);
            if production[line_start..offset]
                .trim_start()
                .starts_with("//")
            {
                continue;
            }
            raw_constructor_count += 1;
            assert!(
                bodies
                    .iter()
                    .any(|(start, end)| offset > *start && offset < *end),
                "{}: raw Command::new outside no_window_command",
                path.display()
            );
        }
    }

    assert_eq!(helper_count, 2, "node and sync no-window helpers");
    assert_eq!(raw_constructor_count, helper_count);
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
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_repo() -> tempfile::TempDir {
    let repo = tempfile::tempdir().expect("temporary repository");
    raw_git(repo.path(), &["init", "-b", "main"]);
    raw_git(repo.path(), &["config", "user.name", "Cache Test"]);
    raw_git(
        repo.path(),
        &["config", "user.email", "cache@example.invalid"],
    );
    fs::write(repo.path().join("tracked.txt"), "base\n").expect("write base file");
    raw_git(repo.path(), &["add", "tracked.txt"]);
    raw_git(repo.path(), &["commit", "-m", "base"]);
    repo
}

#[test]
fn real_git_reads_are_cached_and_mutations_invalidate() {
    let _guard = TEST_CACHE_LOCK.blocking_lock();
    let repo = init_repo();
    let root = repo.path();
    invalidate_git_read_cache(None);

    let before = git_read_cache_stats();
    assert!(git_status(root).expect("first status").is_repo);
    assert!(git_status(root).expect("cached status").is_repo);
    let after = git_read_cache_stats();
    assert_eq!(after.root_misses - before.root_misses, 1);
    assert_eq!(after.root_hits - before.root_hits, 1);

    let before = git_read_cache_stats();
    assert_eq!(
        git_harness_list_worktrees(root)
            .expect("first worktree list")
            .len(),
        1
    );
    assert_eq!(
        git_harness_list_worktrees(root)
            .expect("cached worktree list")
            .len(),
        1
    );
    let after = git_read_cache_stats();
    assert_eq!(after.worktree_misses - before.worktree_misses, 1);
    assert_eq!(after.worktree_hits - before.worktree_hits, 1);

    let before = git_read_cache_stats();
    git_harness_create_worktree(root, "cache-wt", Some("cache-feature"), None)
        .expect("create worktree");
    let after = git_read_cache_stats();
    assert_eq!(after.worktree_misses - before.worktree_misses, 1);
    assert_eq!(
        git_harness_list_worktrees(root)
            .expect("fresh post-create list")
            .len(),
        2
    );

    let worktree = root.join("cache-wt");
    fs::write(worktree.join("feature.txt"), "feature\n").expect("write feature file");
    raw_git(&worktree, &["add", "feature.txt"]);
    raw_git(&worktree, &["commit", "-m", "feature"]);
    git_harness_review_or_integrate(
        root,
        "integrate",
        "cache-wt",
        Some("cache-feature"),
        Some("ff-only"),
    )
    .expect("integrate worktree");
    let before = git_read_cache_stats();
    git_harness_list_worktrees(root).expect("fresh post-integrate list");
    let after = git_read_cache_stats();
    assert_eq!(after.worktree_misses - before.worktree_misses, 1);

    invalidate_git_read_cache(Some(root));
    let before = git_read_cache_stats();
    git_harness_list_worktrees(root).expect("fresh explicit-invalidation list");
    let after = git_read_cache_stats();
    assert_eq!(after.worktree_misses - before.worktree_misses, 1);

    invalidate_git_read_cache(None);
    let cleared = git_read_cache_stats();
    assert_eq!(cleared.root_entries, 0);
    assert_eq!(cleared.worktree_entries, 0);

    let roots = tempfile::tempdir().expect("bounded-cache roots");
    for index in 0..65 {
        let path = roots.path().join(format!("root-{index}"));
        fs::create_dir(&path).expect("create non-Git root");
        assert!(!git_status(&path).expect("non-Git status").is_repo);
    }
    let bounded = git_read_cache_stats();
    assert_eq!(bounded.root_entries, 64);
    assert_eq!(bounded.root_evictions, 1);
    invalidate_git_read_cache(None);
}

#[test]
fn branch_and_commit_invalidate_worktree_reads() {
    let _guard = TEST_CACHE_LOCK.blocking_lock();
    let repo = init_repo();
    let root = repo.path();
    invalidate_git_read_cache(None);
    let before_warm = git_read_cache_stats();
    assert!(
        git_harness_list_worktrees(root)
            .expect("warm worktree cache")
            .len()
            == 1
    );
    assert_eq!(
        git_harness_list_worktrees(root)
            .expect("hit worktree cache")
            .len(),
        1
    );
    let after_warm = git_read_cache_stats();
    assert_eq!(after_warm.worktree_misses - before_warm.worktree_misses, 1);
    assert_eq!(after_warm.worktree_hits - before_warm.worktree_hits, 1);

    git_branch(
        root,
        GitBranchOpts {
            action: GitBranchAction::Create,
            name: Some("topic".to_owned()),
            start_point: None,
            force: false,
        },
    )
    .expect("create branch invalidates");
    let after_create = git_read_cache_stats();
    assert_eq!(after_create.worktree_entries, 0);
    assert_eq!(after_create.root_entries, 0);

    git_branch(
        root,
        GitBranchOpts {
            action: GitBranchAction::Switch,
            name: Some("topic".to_owned()),
            start_point: None,
            force: false,
        },
    )
    .expect("switch branch invalidates");
    assert_eq!(
        git_harness_list_worktrees(root)
            .expect("fresh worktree after switch")
            .len(),
        1
    );
    assert_eq!(git_read_cache_stats().worktree_entries, 1);

    git_branch(
        root,
        GitBranchOpts {
            action: GitBranchAction::Switch,
            name: Some("main".to_owned()),
            start_point: None,
            force: false,
        },
    )
    .expect("switch back to main");
    assert_eq!(git_read_cache_stats().worktree_entries, 0);

    git_branch(
        root,
        GitBranchOpts {
            action: GitBranchAction::Delete,
            name: Some("topic".to_owned()),
            start_point: None,
            force: true,
        },
    )
    .expect("delete branch invalidates");
    assert_eq!(git_read_cache_stats().worktree_entries, 0);

    fs::write(root.join("tracked.txt"), "changed\n").expect("modify tracked file");
    assert!(
        git_harness_list_worktrees(root)
            .expect("warm before commit")
            .len()
            == 1
    );
    git_commit(
        root,
        GitCommitOpts {
            message: "cache invalidation commit".to_owned(),
            ..GitCommitOpts::default()
        },
    )
    .expect("commit invalidates");
    assert_eq!(git_read_cache_stats().worktree_entries, 0);
    assert_eq!(git_read_cache_stats().root_entries, 0);
}

#[tokio::test]
async fn workspace_bind_invalidates_cached_git_reads() {
    let _guard = TEST_CACHE_LOCK.lock().await;
    let repo = init_repo();
    let root = repo.path().to_path_buf();
    let state = tempfile::tempdir().expect("node state");
    let store = Store::open(&state.path().join("replica.db"))
        .await
        .expect("open store");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        Some(root.clone()),
        state.path().join("blobs"),
    )
    .expect("node");
    invalidate_git_read_cache(None);
    assert!(git_harness_list_worktrees(&root).expect("warm").len() == 1);
    let bound = node
        .call(
            "peerpact_workspace_bind",
            &json!({"abs_root": root.to_string_lossy(), "project_id": "cache-project"}),
        )
        .await;
    assert_eq!(bound["ok"], true, "workspace bind: {bound}");
    let after = git_read_cache_stats();
    assert_eq!(after.root_entries, 0);
    assert_eq!(after.worktree_entries, 0);
    invalidate_git_read_cache(None);
}

#[test]
fn metadata_fingerprint_change_invalidates_root_cache() {
    let _guard = TEST_CACHE_LOCK.blocking_lock();
    let repo = init_repo();
    let root = repo.path();
    invalidate_git_read_cache(None);
    assert!(git_status(root).expect("prime root cache").is_repo);
    assert_eq!(git_read_cache_stats().root_entries, 1);
    assert!(git_status(root).expect("hit root cache").is_repo);

    let git_dir = root.join(".git");
    let original_metadata = fs::metadata(&git_dir).expect("git metadata");
    let marker = git_dir.join("cache-fingerprint-marker");
    fs::write(&marker, b"changed").expect("write metadata marker");
    let after_write = fs::metadata(&git_dir).expect("changed git metadata");
    assert_ne!(
        original_metadata.modified().expect("mtime"),
        after_write.modified().expect("mtime"),
        "test must alter .git metadata mtime"
    );
    let before_recheck = git_read_cache_stats();
    assert!(
        git_status(root)
            .expect("recheck after metadata change")
            .is_repo
    );
    let after_recheck = git_read_cache_stats();
    assert_eq!(
        after_recheck.root_misses - before_recheck.root_misses,
        1,
        "fingerprint mismatch must miss root cache"
    );
    assert_eq!(
        after_recheck.root_hits - before_recheck.root_hits,
        0,
        "changed fingerprint must not hit root cache"
    );
    fs::remove_file(&marker).expect("remove metadata marker");
}

#[tokio::test]
async fn inbound_sync_apply_invalidates_git_cache() {
    let _guard = TEST_CACHE_LOCK.lock().await;
    let repo = init_repo();
    let root = repo.path().to_path_buf();
    let state = tempfile::tempdir().expect("node state");
    let store = Store::open(&state.path().join("replica.db"))
        .await
        .expect("open store");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        Some(root.clone()),
        state.path().join("blobs"),
    )
    .expect("node");
    let bound = node
        .call(
            "peerpact_workspace_bind",
            &serde_json::json!({"project_id":"cache-project","abs_root":root}),
        )
        .await;
    assert!(peerpact_node::mcp::is_ok(&bound), "{bound}");

    fs::write(root.join("tracked.txt"), "patched\n").expect("modify tracked file");
    let patch = raw_git(&root, &["diff", "--no-ext-diff", "--", "tracked.txt"]) + "\n";
    let bundle_hash = blake3::hash(patch.as_bytes()).to_hex().to_string();
    fs::write(root.join("tracked.txt"), "base\n").expect("restore tracked file");
    raw_git(&root, &["checkout", "--", "tracked.txt"]);

    invalidate_git_read_cache(None);
    assert!(git_harness_list_worktrees(&root).expect("warm").len() == 1);
    let frame = InboundGitSync {
        project_id: "cache-project".to_owned(),
        repo_name: "repo".to_owned(),
        branch: "peer-topic".to_owned(),
        head_commit: raw_git(&root, &["rev-parse", "HEAD"]),
        base_commit: Some(raw_git(&root, &["rev-parse", "HEAD"])),
        bundle_hash,
        patch_summary: "cache invalidation patch".to_owned(),
        inline_patch: Some(patch),
    };
    let applied = apply_inbound_git_sync(&node, "peer", &frame, false)
        .await
        .expect("apply inbound patch");
    assert!(!applied.applied, "staging mode should not integrate");
    let after = git_read_cache_stats();
    assert_eq!(after.root_entries, 0);
    assert_eq!(after.worktree_entries, 0);
    invalidate_git_read_cache(None);
}

#[test]
fn static_scanner_preserves_production_after_cfg_test() {
    // Test that the static scanner (without_cfg_test_blocks) correctly
    // preserves production code and removes #[cfg(test)] blocks
    let source = r#"
fn production_function() {
    println!("production");
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_something() {
        assert!(true);
    }
}

fn another_production() {
    let _ = std::process::Command::new("git");
    println!("more production");
}
"#;

    let production = without_cfg_test_blocks(source);

    assert!(
        production.contains("fn production_function"),
        "production_function should be preserved"
    );
    assert!(
        production.contains("fn another_production"),
        "another_production should be preserved"
    );
    assert!(
        production.contains("Command::new"),
        "Command::new after cfg(test) should be preserved"
    );
    assert!(production.contains("println!(\"production\")"));
    assert!(production.contains("println!(\"more production\")"));
    assert!(
        !production.contains("#[cfg(test)]"),
        "cfg(test) should be removed"
    );
    assert!(
        !production.contains("mod tests"),
        "mod tests should be removed"
    );
    assert!(
        !production.contains("fn test_something"),
        "test_something should be removed"
    );
    assert!(
        !production.contains("assert!(true)"),
        "assert should be removed"
    );
}

#[test]
fn static_scanner_regression_nested_braces() {
    // Regression test for nested braces in cfg(test) blocks
    let source = r#"
fn outer() {
    #[cfg(test)]
    mod tests {
        fn inner() {
            let x = { 1 + 2 };
        }
    }
    fn inner_prod() {}
}
"#;

    let production = without_cfg_test_blocks(source);

    assert!(production.contains("fn outer"), "outer should be preserved");
    assert!(
        production.contains("fn inner_prod"),
        "inner_prod should be preserved"
    );
    assert!(
        !production.contains("#[cfg(test)]"),
        "cfg(test) should be removed"
    );
    assert!(
        !production.contains("mod tests"),
        "mod tests should be removed"
    );
    assert!(
        !production.contains("fn inner()"),
        "inner should be removed"
    );
    assert!(
        !production.contains("{ 1 + 2 }"),
        "nested braces should be removed"
    );
}

#[test]
fn static_scanner_handles_no_test_blocks() {
    // Test that source without cfg(test) blocks is returned unchanged
    let source = r#"
fn foo() {}
fn bar() {}
"#;

    let production = without_cfg_test_blocks(source);
    assert_eq!(production, source);
}

#[test]
fn linked_worktree_amend_integration_test() {
    let _guard = TEST_CACHE_LOCK.blocking_lock();
    let repo = init_repo();
    let root = repo.path().to_path_buf();
    invalidate_git_read_cache(None);

    let wt_info = git_harness_create_worktree(&root, "linked-wt", Some("peer/feature"), None)
        .expect("create linked worktree");
    let wt_path = PathBuf::from(&wt_info.abs_path);

    fs::write(wt_path.join("feature.txt"), "feature\n").expect("write feature");
    raw_git(&wt_path, &["add", "feature.txt"]);
    raw_git(&wt_path, &["commit", "-m", "feature commit"]);
    let old_head = raw_git(&wt_path, &["rev-parse", "HEAD"]);

    // Prime the worktree cache before amending in the linked worktree.
    let initial = git_harness_list_worktrees(&root).expect("prime worktree cache");
    let initial_entry = initial
        .iter()
        .find(|w| w.path == "linked-wt")
        .expect("linked worktree listed");
    assert_eq!(initial_entry.head.as_deref(), Some(old_head.as_str()));
    assert_eq!(git_read_cache_stats().worktree_entries, 1);

    // Amend in the linked worktree within cache TTL without explicit invalidation.
    raw_git(
        &wt_path,
        &["commit", "--amend", "--allow-empty", "-m", "amended-1"],
    );
    let amended_1 = raw_git(&wt_path, &["rev-parse", "HEAD"]);
    assert_ne!(amended_1, old_head, "amend must produce a new commit SHA");

    let after_amend_1 = git_harness_list_worktrees(&root).expect("list worktrees after amend 1");
    let wt_entry = after_amend_1
        .iter()
        .find(|w| w.path == "linked-wt")
        .expect("worktree entry found");
    assert_eq!(wt_entry.head.as_deref(), Some(amended_1.as_str()));
    assert_eq!(wt_entry.branch.as_deref(), Some("peer/feature"));

    // Amend a second time while cache is warm and verify review sees the new HEAD.
    raw_git(
        &wt_path,
        &["commit", "--amend", "--allow-empty", "-m", "amended-2"],
    );
    let amended_2 = raw_git(&wt_path, &["rev-parse", "HEAD"]);
    assert_ne!(amended_2, amended_1);

    let review =
        git_harness_review_or_integrate(&root, "review", "linked-wt", Some("peer/feature"), None)
            .expect("review worktree after amend 2");
    assert_eq!(review.head.as_deref(), Some(amended_2.as_str()));
    assert!(review.can_integrate);
    assert_eq!(review.branch.as_deref(), Some("peer/feature"));
    assert!(!review.integrated);

    invalidate_git_read_cache(None);
}

#[tokio::test]
async fn inbound_apply_error_invalidates_cache() {
    let _guard = TEST_CACHE_LOCK.lock().await;
    let repo = init_repo();
    let root = repo.path().to_path_buf();
    let state = tempfile::tempdir().expect("node state");
    let store = Store::open(&state.path().join("replica.db"))
        .await
        .expect("open store");
    let node = Node::new(
        store,
        Ports::default(),
        "aabbccdd",
        Some(root.clone()),
        state.path().join("blobs"),
    )
    .expect("node");
    let bound = node
        .call(
            "peerpact_workspace_bind",
            &serde_json::json!({"project_id":"cache-project","abs_root":root}),
        )
        .await;
    assert!(peerpact_node::mcp::is_ok(&bound), "{bound}");
    invalidate_git_read_cache(None);

    // Prime cache
    assert!(git_harness_list_worktrees(&root).expect("warm").len() == 1);
    let before = git_read_cache_stats();
    assert_eq!(before.worktree_entries, 1);

    let head = raw_git(&root, &["rev-parse", "HEAD"]);
    let base_commit = raw_git(&root, &["rev-parse", "HEAD"]);

    // Test via apply_inbound_git_sync with apply_to_branch=true to trigger the temp worktree path
    // with an invalid patch
    let bundle_hash = blake3::hash(b"not a valid git patch\n")
        .to_hex()
        .to_string();
    let frame = InboundGitSync {
        project_id: "cache-project".to_owned(),
        repo_name: "repo".to_owned(),
        branch: "peer-topic".to_owned(),
        head_commit: head.clone(),
        base_commit: Some(base_commit),
        bundle_hash: bundle_hash.clone(),
        patch_summary: "invalid patch test".to_owned(),
        inline_patch: Some("not a valid git patch\n".to_owned()),
    };

    let applied = apply_inbound_git_sync(&node, "peer", &frame, true)
        .await
        .expect("apply inbound patch");
    assert!(!applied.applied, "invalid patch should not apply");
    assert!(applied.conflict.is_some());

    // Cache should be invalidated after failed apply
    let after = git_read_cache_stats();
    assert_eq!(
        after.worktree_entries, 0,
        "cache should be invalidated on apply error"
    );
    invalidate_git_read_cache(None);
}
