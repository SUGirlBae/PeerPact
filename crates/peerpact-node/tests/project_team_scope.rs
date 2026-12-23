//! Isolated Git repos and actual loopback router/MCP operations. No remote or
//! production Git configuration. Test capabilities are synthetic only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::{
    mcp,
    server::{control_router, ApiState},
    Node, Ports,
};
use peerpact_store::Store;
use serde_json::{json, Value};
use std::{path::Path, process::Command, sync::Arc};
use tower::ServiceExt;

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}
fn repo() -> tempfile::TempDir {
    let r = tempfile::tempdir().unwrap();
    let root = r.path();
    git(root, &["init", "-b", "main"]);
    git(root, &["config", "--local", "user.name", "Synthetic test"]);
    git(
        root,
        &["config", "--local", "user.email", "test@example.invalid"],
    );
    std::fs::write(root.join("README.md"), "# test\n").unwrap();
    git(root, &["add", "README.md"]);
    git(root, &["commit", "-m", "base"]);
    r
}
async fn node() -> (Arc<Node>, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let store = Store::open_with_additive_migrations(&d.path().join("replica.db"))
        .await
        .unwrap();
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            Identity::generate(),
            None,
            d.path().join("blobs"),
        )
        .unwrap(),
    );
    (node, d)
}
async fn bind(node: &Node, project: &str, root: &Path) {
    let r = node
        .call(
            "peerpact_workspace_bind",
            &json!({"project_id":project,"abs_root":root}),
        )
        .await;
    assert!(mcp::is_ok(&r), "{r}");
}
async fn call(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = r.status();
    let raw = r.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&raw).unwrap())
}
async fn wt(app: &Router, project: &str, branch: &str, path: &str) -> Value {
    let (status, r) = call(
        app,
        "/v1/harness/worktree/action",
        json!({"project_id":project,"action":"create","branch":branch,"path":path}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"].clone()
}
async fn task(node: &Node, project: &str, id: &str) {
    let now = peerpact_store::now_ms();
    sqlx::query("INSERT INTO tasks(task_id,project_id,title,contract_json,state,author_fp,assignee_fp,created_at,updated_at) VALUES(?,?,?, '{}','active',?,?,?,?)")
        .bind(id).bind(project).bind("same-task-title").bind(&node.device_fp).bind(&node.device_fp).bind(now).bind(now).execute(node.store.pool()).await.unwrap();
}
fn session(conversation: &str, task: &str, wt: &Value, path: &str) -> Value {
    json!({"conversation_id":conversation,"team_run_id":"parallel-run","task_id":task,"worktree_id":wt["worktree_id"],"owned_paths":[path]})
}
fn same_claim(a: &Value, b: &Value) {
    assert_eq!(a["data"]["claim"], b["data"]["claim"]);
}

#[tokio::test]
async fn exact_project_git_and_worktree_scope_even_after_switch() {
    let (n, _d) = node().await;
    let a = repo();
    let b = repo();
    bind(&n, "A", a.path()).await;
    bind(&n, "B", b.path()).await;
    let denied = n
        .call(
            "peerpact_git_branch",
            &json!({"action":"create","name":"unsafe-ambiguous"}),
        )
        .await;
    assert!(!mcp::is_ok(&denied));
    for project in ["A", "B"] {
        let result = n
            .call(
                "peerpact_git_branch",
                &json!({"project_id":project,"action":"create","name":"same-branch"}),
            )
            .await;
        assert!(mcp::is_ok(&result), "{result}");
    }
    let result = n
        .call(
            "peerpact_git_branch",
            &json!({"project_id":"A","action":"create","name":"only-a"}),
        )
        .await;
    assert!(mcp::is_ok(&result));
    assert!(git(a.path(), &["branch", "--list", "only-a"]).contains("only-a"));
    assert!(git(b.path(), &["branch", "--list", "only-a"]).is_empty());
    let app = control_router(ApiState::new(n.clone()));
    let wa = wt(&app, "A", "feat/common", "worktrees/task").await;
    let wb = wt(&app, "B", "feat/common", "worktrees/task").await;
    assert_ne!(wa["worktree_id"], wb["worktree_id"]);
    let (status,_)=call(&app,"/v1/harness/worktree/action",json!({"project_id":"B","action":"release","worktree_id":wa["worktree_id"],"lease_epoch":wa["lease_epoch"]})).await;
    assert_ne!(status, StatusCode::OK);
    assert!(a.path().join("worktrees/task").exists());
    assert_eq!(call(&app,"/v1/harness/worktree/action",json!({"project_id":"A","workspace":b.path(),"action":"create","branch":"feat/mismatch","path":"worktrees/no"})).await.0,StatusCode::FORBIDDEN);
    std::fs::write(a.path().join("worktrees/task/dirty.txt"), "preserve me\n").unwrap();
    let (status,_)=call(&app,"/v1/harness/worktree/action",json!({"project_id":"A","action":"reap","force":true,"worktree_id":wa["worktree_id"],"lease_epoch":wa["lease_epoch"]})).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(
        std::fs::read_to_string(a.path().join("worktrees/task/dirty.txt")).unwrap(),
        "preserve me\n"
    );
    assert!(git(a.path(), &["worktree", "list", "--porcelain"]).contains("locked"));
}

#[tokio::test]
async fn same_node_parallel_sessions_claim_handoff_and_owner_commit() {
    let (n, _d) = node().await;
    let repo = repo();
    bind(&n, "A", repo.path()).await;
    let app = control_router(ApiState::new(n.clone()));
    let a = wt(&app, "A", "feat/a", "worktrees/a").await;
    let b = wt(&app, "A", "feat/b", "worktrees/b").await;
    for id in ["task-a", "task-b", "task-c"] {
        task(&n, "A", id).await;
    }
    let a_token = "11".repeat(32);
    let b_token = "22".repeat(32);
    let c_token = "33".repeat(32);
    let req_a = json!({"project_id":"A","action":"claim","token":a_token,"session":session("chat-A","task-a",&a,"src/ui")});
    let req_b_overlap = json!({"project_id":"A","action":"claim","token":b_token,"session":session("chat-B","task-b",&b,"src/ui/button.rs")});
    let (st, claim_a) = call(&app, "/v1/harness/task-ownership", req_a.clone()).await;
    assert_eq!(st, StatusCode::OK, "{claim_a}");
    let (st, retry) = call(&app, "/v1/harness/task-ownership", req_a).await;
    assert_eq!(st, StatusCode::OK);
    same_claim(&claim_a, &retry);
    assert_eq!(
        call(&app, "/v1/harness/task-ownership", req_b_overlap)
            .await
            .0,
        StatusCode::CONFLICT
    );
    let req_b = json!({"project_id":"A","action":"claim","token":b_token,"session":session("chat-B","task-b",&b,"src/net/[a].rs")});
    let (st, claim_b) = call(&app, "/v1/harness/task-ownership", req_b).await;
    assert_eq!(st, StatusCode::OK, "{claim_b}");
    let (_, listing) = call(
        &app,
        "/v1/harness/task-ownership",
        json!({"project_id":"A","action":"list"}),
    )
    .await;
    assert_eq!(listing["data"]["claims"].as_array().unwrap().len(), 2);
    assert!(!listing.to_string().contains(&a_token));
    assert!(!listing.to_string().contains(&b_token));
    let generic = n
        .call(
            "peerpact_git_branch",
            &json!({"project_id":"A","action":"create","name":"bad-generic"}),
        )
        .await;
    assert!(!mcp::is_ok(&generic));
    let ca = &claim_a["data"]["claim"];
    let cb = &claim_b["data"]["claim"];
    // Git's bracket pathspec syntax must not widen one file's claim.
    let b_path = repo.path().join("worktrees/b");
    std::fs::create_dir_all(b_path.join("src/net")).unwrap();
    std::fs::write(b_path.join("src/net/[a].rs"), "literal owned file\n").unwrap();
    std::fs::write(b_path.join("src/net/a.rs"), "outside owned file\n").unwrap();
    let b_head = git(&b_path, &["rev-parse", "HEAD"]);
    let b_commit = n.call("peerpact_git_commit",&json!({"project_id":"A","task_claim_id":cb["claim_id"],"task_generation":cb["generation"],"task_capability":b_token,"expected_head_sha":b_head,"message":"literal-path commit","paths":["src/net/[a].rs"]})).await;
    assert!(mcp::is_ok(&b_commit), "{b_commit}");
    assert_eq!(
        git(
            &b_path,
            &["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"]
        ),
        "src/net/[a].rs"
    );
    assert!(git(&b_path, &["status", "--short"]).contains("src/net/a.rs"));
    let path = repo.path().join("worktrees/a");
    std::fs::create_dir_all(path.join("src/ui")).unwrap();
    std::fs::create_dir_all(path.join("src/net")).unwrap();
    std::fs::write(path.join("src/ui/ok.rs"), "owner edit\n").unwrap();
    std::fs::write(path.join("src/net/no.rs"), "not owned\n").unwrap();
    let initial_head = git(&path, &["rev-parse", "HEAD"]);
    let request = |token: &str, paths: Value, head: &str| json!({"project_id":"A","task_claim_id":ca["claim_id"],"task_generation":ca["generation"],"task_capability":token,"expected_head_sha":head,"message":"test owned scope","paths":paths});
    assert!(!mcp::is_ok(
        &n.call(
            "peerpact_git_commit",
            &request(&b_token, json!(["src/ui/ok.rs"]), &initial_head)
        )
        .await
    ));
    assert!(!mcp::is_ok(
        &n.call(
            "peerpact_git_commit",
            &request(&a_token, json!(["src/net/no.rs"]), &initial_head)
        )
        .await
    ));
    assert!(git(&path, &["diff", "--cached", "--name-only"]).is_empty());
    let committed = n
        .call(
            "peerpact_git_commit",
            &request(&a_token, json!(["src/ui/ok.rs"]), &initial_head),
        )
        .await;
    assert!(mcp::is_ok(&committed), "{committed}");
    assert_ne!(git(&path, &["rev-parse", "HEAD"]), initial_head);
    assert!(git(&path, &["status", "--short"]).contains("src/net/"));
    assert!(!mcp::is_ok(
        &n.call(
            "peerpact_git_commit",
            &request(&a_token, json!(["src/ui/ok.rs"]), &initial_head)
        )
        .await
    ));
    // A handoff is an atomic generation change, and replaying the exact request is safe.
    let handoff = json!({"project_id":"A","action":"handoff","claim_id":ca["claim_id"],"generation":ca["generation"],"previous_token":a_token,"token":c_token,"session":session("chat-C","task-c",&a,"src/ui")});
    let (st, target) = call(&app, "/v1/harness/task-ownership", handoff.clone()).await;
    assert_eq!(st, StatusCode::OK, "{target}");
    let (st, target_retry) = call(&app, "/v1/harness/task-ownership", handoff).await;
    assert_eq!(st, StatusCode::OK);
    same_claim(&target, &target_retry);
    assert!(!mcp::is_ok(&n.call("peerpact_git_status",&json!({"project_id":"A","task_claim_id":ca["claim_id"],"task_generation":ca["generation"],"task_capability":a_token})).await));
    let target = &target["data"]["claim"];
    let release = json!({"project_id":"A","action":"release","claim_id":target["claim_id"],"generation":target["generation"],"token":c_token});
    let (st, r1) = call(&app, "/v1/harness/task-ownership", release.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let (st, r2) = call(&app, "/v1/harness/task-ownership", release).await;
    assert_eq!(st, StatusCode::OK);
    same_claim(&r1, &r2);
    let (st,_)=call(&app,"/v1/harness/task-ownership",json!({"project_id":"A","action":"release","claim_id":cb["claim_id"],"generation":cb["generation"],"token":a_token})).await;
    assert_ne!(st, StatusCode::OK);
    let (st,_)=call(&app,"/v1/harness/task-ownership",json!({"project_id":"A","action":"release","claim_id":cb["claim_id"],"generation":cb["generation"],"token":b_token})).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn review_rejects_incomplete_and_stale_integration_without_moving_head() {
    let (n, _d) = node().await;
    let r = repo();
    bind(&n, "A", r.path()).await;
    let app = control_router(ApiState::new(n));
    let wt = wt(&app, "A", "fix/a", "worktrees/a").await;
    let path = r.path().join("worktrees/a");
    std::fs::write(path.join("fix.txt"), "fix\n").unwrap();
    git(&path, &["add", "fix.txt"]);
    git(&path, &["commit", "-m", "fix"]);
    let before = git(r.path(), &["rev-parse", "HEAD"]);
    let (st,review)=call(&app,"/v1/harness/integrate/action",json!({"project_id":"A","action":"review","worktree_path":"worktrees/a","verifier_fp":"synthetic-verifier"})).await;
    assert_eq!(st, StatusCode::OK, "{review}");
    let review = &review["data"];
    assert_eq!(git(r.path(), &["rev-parse", "HEAD"]), before);
    assert_ne!(
        call(
            &app,
            "/v1/harness/integrate",
            json!({"project_id":"A","action":"integrate","worktree_path":"worktrees/a"})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_ne!(call(&app,"/v1/harness/integrate/action",json!({"project_id":"A","action":"integrate","worktree_path":"worktrees/a","worktree_id":wt["worktree_id"]})).await.0,StatusCode::OK);
    let stale = json!({"project_id":"A","action":"integrate","worktree_path":"worktrees/a","worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"],"expected_head_sha":review["worktree_head"],"expected_diff_sha256":review["committed"]["diff_sha256"],"expected_destination_head":"wrong-head","review_id":review["review_id"]});
    assert_eq!(
        call(&app, "/v1/harness/integrate/action", stale).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(git(r.path(), &["rev-parse", "HEAD"]), before);
}

#[tokio::test]
async fn concurrent_same_repo_claims_have_one_winner_and_no_cross_project_leak() {
    let (n, _d) = node().await;
    let r = repo();
    bind(&n, "A", r.path()).await;
    bind(&n, "B", r.path()).await;
    let app = control_router(ApiState::new(n.clone()));
    let a = wt(&app, "A", "feat/a", "worktrees/a").await;
    let b = wt(&app, "B", "feat/b", "worktrees/b").await;
    task(&n, "A", "task-a").await;
    task(&n, "B", "task-b").await;
    let first = json!({"project_id":"A","action":"claim","token":"44".repeat(32),"session":session("chat-A","task-a",&a,"src/Foo")});
    let second = json!({"project_id":"B","action":"claim","token":"55".repeat(32),"session":session("chat-B","task-b",&b,"src/foo/nested.rs")});
    let (a, b) = tokio::join!(
        call(&app, "/v1/harness/task-ownership", first),
        call(&app, "/v1/harness/task-ownership", second)
    );
    assert_eq!(
        [a.0, b.0].iter().filter(|s| **s == StatusCode::OK).count(),
        1
    );
    let loser = if a.0 == StatusCode::OK { "B" } else { "A" };
    let (st, own) = call(
        &app,
        "/v1/harness/task-ownership",
        json!({"project_id":loser,"action":"list"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(own["data"]["claims"], json!([]));
}
