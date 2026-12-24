//! Actual temporary Git repositories, same-name scopes and local HTTP route tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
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
    git(r.path(), &["init", "-b", "main"]);
    git(
        r.path(),
        &[
            "config",
            "--local",
            "user.name",
            "Synthetic checkpoint test",
        ],
    );
    git(
        r.path(),
        &[
            "config",
            "--local",
            "user.email",
            "checkpoint@example.invalid",
        ],
    );
    git(r.path(), &["config", "--local", "core.autocrlf", "false"]);
    std::fs::write(r.path().join("README.md"), "base\n").unwrap();
    git(r.path(), &["add", "README.md"]);
    git(r.path(), &["commit", "-m", "base"]);
    r
}
async fn node() -> (Arc<Node>, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let store = Store::open_with_additive_migrations(&d.path().join("replica.db"))
        .await
        .unwrap();
    let n = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            Identity::generate(),
            None,
            d.path().join("blobs"),
        )
        .unwrap(),
    );
    (n, d)
}
async fn bind(n: &Node, project: &str, root: &Path) {
    let r = n
        .call(
            "peerpact_workspace_bind",
            &json!({"project_id":project,"abs_root":root}),
        )
        .await;
    assert!(mcp::is_ok(&r), "{r}");
}
async fn req(app: &Router, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("host", "127.0.0.1:8787")
                .header("content-type", "application/json")
                .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
async fn post(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    req(app, Method::POST, path, Some(body)).await
}
async fn get(app: &Router, path: &str) -> (StatusCode, Value) {
    req(app, Method::GET, path, None).await
}
async fn capture(app: &Router, project: &str) -> Value {
    let (st,r)=post(app,"/v1/harness/checkpoints/capture",json!({"project_id":project,"scope_id":"same-scope","ordinal":1,"thread_id":"same-thread","turn_id":"same-turn"})).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["index_untouched"], true);
    r["data"]["checkpoint"].clone()
}
async fn prove_capture_roundtrip(app: &Router, project: &str, cp: &Value) {
    let id = cp["checkpoint_id"].as_str().unwrap();
    let (st, list) = get(
        app,
        &format!("/v1/harness/checkpoints?project_id={project}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(list["data"]["checkpoints"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"]["checkpoints"][0]["checkpoint_id"], id);
    let (st, diff) = get(
        app,
        &format!("/v1/harness/checkpoints/diff?project_id={project}&from=HEAD&to={id}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{diff}");
    assert_eq!(diff["data"]["to_oid"], cp["commit_oid"]);
    assert!(diff["data"]["total_files"].as_u64().unwrap() > 0);
}
fn tree_state(root: &Path) -> (String, String, String, Vec<u8>) {
    (
        git(root, &["rev-parse", "HEAD"]),
        git(root, &["ls-files", "--stage"]),
        git(root, &["status", "--short"]),
        std::fs::read(root.join("README.md")).unwrap(),
    )
}

#[tokio::test]
async fn checkpoints_same_names_distinct_projects_and_no_legacy_or_ref_tamper_restore() {
    let (n, _d) = node().await;
    let a = repo();
    let b = repo();
    bind(&n, "A", a.path()).await;
    bind(&n, "B", b.path()).await;
    let app = control_router(ApiState::new(n.clone()));
    // Explicit projects, different repos, identical scope/thread/ordinal names.
    for (r, txt) in [(a.path(), "A dirty\n"), (b.path(), "B dirty\n")] {
        std::fs::write(r.join("README.md"), txt).unwrap();
        git(r, &["add", "README.md"]);
        std::fs::write(r.join("README.md"), format!("{txt} unstaged\n")).unwrap();
    }
    let a_before = tree_state(a.path());
    let b_before = tree_state(b.path());
    let ca = capture(&app, "A").await;
    let cb = capture(&app, "B").await;
    assert_ne!(ca["checkpoint_id"], cb["checkpoint_id"]);
    assert_ne!(ca["commit_oid"], cb["commit_oid"]);
    assert_eq!(tree_state(a.path()), a_before);
    assert_eq!(tree_state(b.path()), b_before);
    prove_capture_roundtrip(&app, "A", &ca).await;
    prove_capture_roundtrip(&app, "B", &cb).await;
    let aid = ca["checkpoint_id"].as_str().unwrap();
    assert_ne!(
        get(
            &app,
            &format!("/v1/harness/checkpoints/diff?project_id=B&from=HEAD&to={aid}")
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/reconcile",
            json!({"project_id":"B","scope_id":ca["scope_id"]})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"B","checkpoint_id":aid,"materialize_temp":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"A","checkpoint_id":aid})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(!a.path().join(".peerpact").exists());
    assert!(!b.path().join(".peerpact").exists());
    let (st, restored) = post(
        &app,
        "/v1/harness/checkpoints/restore",
        json!({"project_id":"A","checkpoint_id":aid,"materialize_temp":true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{restored}");
    let restored_path = Path::new(restored["data"]["worktree_path"].as_str().unwrap());
    assert!(restored_path.starts_with(a.path().canonicalize().unwrap().join(".peerpact")));
    assert_eq!(git(restored_path, &["rev-parse", "HEAD"]), ca["commit_oid"]);
    assert_eq!(
        std::fs::read_to_string(restored_path.join("README.md")).unwrap(),
        "A dirty\n unstaged\n"
    );
    assert_eq!(git(a.path(), &["rev-parse", "HEAD"]), a_before.0);
    assert_eq!(git(a.path(), &["ls-files", "--stage"]), a_before.1);
    assert_eq!(
        std::fs::read(a.path().join("README.md")).unwrap(),
        a_before.3
    );
    // Duplicate ordinal must not replace the valid prior ref.
    let old_oid = git(a.path(), &["rev-parse", ca["ref_name"].as_str().unwrap()]);
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/capture",
            json!({"project_id":"A","scope_id":"same-scope","ordinal":1})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        git(a.path(), &["rev-parse", ca["ref_name"].as_str().unwrap()]),
        old_oid
    );
    // Retarget a real private ref to an unrelated commit; durable proof wins.
    git(
        a.path(),
        &["update-ref", ca["ref_name"].as_str().unwrap(), &a_before.0],
    );
    let stale_before = tree_state(a.path());
    assert_ne!(
        get(
            &app,
            &format!("/v1/harness/checkpoints/diff?project_id=A&from=HEAD&to={aid}")
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"A","checkpoint_id":aid,"materialize_temp":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (st, rec) = post(
        &app,
        "/v1/harness/checkpoints/reconcile",
        json!({"project_id":"A","scope_id":"same-scope"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rec}");
    assert_eq!(rec["data"]["recovered"][0]["status"], "degraded");
    assert_eq!(tree_state(a.path()), stale_before);
    // A real legacy ref cannot be adopted by merely supplying its old scope/id.
    git(
        a.path(),
        &["update-ref", "refs/peerpact/checkpoints/old/1", &a_before.0],
    );
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"A","checkpoint_id":"old-1","materialize_temp":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_ne!(get(&app,"/v1/harness/checkpoints/diff?project_id=A&from=HEAD&to=refs/peerpact/checkpoints/old/1").await.0,StatusCode::OK);
}

#[tokio::test]
async fn shared_repo_provenance_and_expired_worktree_generation_refused() {
    let (n, _d) = node().await;
    let r = repo();
    bind(&n, "A", r.path()).await;
    bind(&n, "B", r.path()).await;
    let app = control_router(ApiState::new(n.clone()));
    let ca = capture(&app, "A").await;
    let cb = capture(&app, "B").await;
    assert_ne!(ca["checkpoint_id"], cb["checkpoint_id"]);
    let b_id = cb["checkpoint_id"].as_str().unwrap();
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"A","checkpoint_id":b_id,"materialize_temp":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (st, wt) = post(
        &app,
        "/v1/harness/worktree/action",
        json!({"project_id":"A","action":"create","branch":"fix/shared","path":"worktrees/fix"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wt}");
    let wt = &wt["data"];
    let target = r.path().join("worktrees/fix");
    std::fs::write(target.join("README.md"), "worktree dirty\n").unwrap();
    let before = tree_state(&target);
    // A parent checkpoint never adds a dirty nested checkout as a gitlink.
    let (st, parent_cp) = post(
        &app,
        "/v1/harness/checkpoints/capture",
        json!({"project_id":"A","scope_id":"nested-check", "phase":"manual"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{parent_cp}");
    let root_tree = git(
        r.path(),
        &[
            "ls-tree",
            "-r",
            parent_cp["data"]["checkpoint"]["commit_oid"]
                .as_str()
                .unwrap(),
        ],
    );
    assert!(!root_tree.contains("worktrees/fix"));
    // An actual local session claim fences checkpoint creation until the exact capability is supplied.
    let now = peerpact_store::now_ms();
    sqlx::query("INSERT INTO tasks(task_id,project_id,title,contract_json,state,author_fp,assignee_fp,created_at,updated_at) VALUES(?,?,?, '{}','active',?,?,?,?)")
      .bind("checkpoint-task").bind("A").bind("synthetic checkpoint").bind(&n.device_fp).bind(&n.device_fp).bind(now).bind(now).execute(n.store.pool()).await.unwrap();
    let capability = "ab".repeat(32);
    let (st,claim)=post(&app,"/v1/harness/task-ownership",json!({"project_id":"A","action":"claim","token":capability,"session":{"conversation_id":"chat","team_run_id":"run","task_id":"checkpoint-task","worktree_id":wt["worktree_id"],"owned_paths":["README.md"]}})).await;
    assert_eq!(st, StatusCode::OK, "{claim}");
    let claim = &claim["data"]["claim"];
    assert_ne!(post(&app,"/v1/harness/checkpoints/capture",json!({"project_id":"A","scope_id":"same-scope","ordinal":1,"worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"]})).await.0,StatusCode::OK);
    assert_ne!(post(&app,"/v1/harness/checkpoints/capture",json!({"project_id":"A","scope_id":"same-scope","ordinal":1,"worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"],"task_claim_id":claim["claim_id"],"task_generation":claim["generation"],"task_capability":"cd".repeat(32)})).await.0,StatusCode::OK);
    let (st,c)=post(&app,"/v1/harness/checkpoints/capture",json!({"project_id":"A","scope_id":"same-scope","ordinal":1,"worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"],"task_claim_id":claim["claim_id"],"task_generation":claim["generation"],"task_capability":capability})).await;
    assert_eq!(st, StatusCode::OK, "{c}");
    let id = c["data"]["checkpoint"]["checkpoint_id"].as_str().unwrap();
    assert_ne!(post(&app,"/v1/harness/checkpoints/restore",json!({"project_id":"B","checkpoint_id":id,"worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"],"materialize_temp":true})).await.0,StatusCode::OK);
    assert_ne!(post(&app,"/v1/harness/checkpoints/restore",json!({"project_id":"A","checkpoint_id":id,"worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"],"materialize_temp":true})).await.0,StatusCode::OK);
    let (st,released)=post(&app,"/v1/harness/task-ownership",json!({"project_id":"A","action":"release","claim_id":claim["claim_id"],"generation":claim["generation"],"token":capability})).await;
    assert_eq!(st, StatusCode::OK, "{released}");
    assert_ne!(post(&app,"/v1/harness/checkpoints/restore",json!({"project_id":"A","checkpoint_id":id,"worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"],"materialize_temp":true,"task_claim_id":claim["claim_id"],"task_generation":claim["generation"],"task_capability":capability})).await.0,StatusCode::OK);
    let (st,renew)=post(&app,"/v1/harness/worktree/action",json!({"project_id":"A","action":"renew","worktree_id":wt["worktree_id"],"lease_epoch":wt["lease_epoch"]})).await;
    assert_eq!(st, StatusCode::OK, "{renew}");
    for generation in [
        wt["lease_epoch"].as_u64().unwrap(),
        wt["lease_epoch"].as_u64().unwrap() + 1,
    ] {
        assert_ne!(post(&app,"/v1/harness/checkpoints/restore",json!({"project_id":"A","checkpoint_id":id,"worktree_id":wt["worktree_id"],"lease_epoch":generation,"materialize_temp":true})).await.0,StatusCode::OK);
    }
    assert_eq!(tree_state(&target), before);
    assert!(!target.join(".peerpact").exists());
}

#[tokio::test]
async fn saga_namespaced_and_local_head_evidence_only() {
    let (n, _d) = node().await;
    let r = repo();
    bind(&n, "A", r.path()).await;
    bind(&n, "B", r.path()).await;
    let app = control_router(ApiState::new(n.clone()));
    let base = git(r.path(), &["rev-parse", "HEAD"]);
    let prepare = |project: &str| json!({"project_id":project,"branch":"main","head":base,"idempotency_key":"same-run"});
    let (st, a) = post(&app, "/v1/harness/saga/commit", prepare("A")).await;
    assert_eq!(st, StatusCode::OK, "{a}");
    let (st, b) = post(&app, "/v1/harness/saga/commit", prepare("B")).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let aid = a["data"]["saga_id"].as_str().unwrap();
    let bid = b["data"]["saga_id"].as_str().unwrap();
    assert_ne!(aid, bid);
    let (st, a2) = post(&app, "/v1/harness/saga/commit", prepare("A")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(a, a2);
    assert_ne!(
        get(
            &app,
            &format!("/v1/harness/saga/status?project_id=B&saga_id={aid}")
        )
        .await
        .0,
        StatusCode::OK
    );
    for id in [aid, "legacy-unknown"] {
        assert_ne!(
            post(
                &app,
                "/v1/harness/saga/advance",
                json!({"project_id":"B","saga_id":id,"to":"branch"})
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let (st, x) = post(
        &app,
        "/v1/harness/saga/advance",
        json!({"project_id":"A","saga_id":aid,"to":"branch"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{x}");
    assert_ne!(
        post(
            &app,
            "/v1/harness/saga/advance",
            json!({"project_id":"A","saga_id":aid,"to":"commit","commit_sha":base})
        )
        .await
        .0,
        StatusCode::OK
    );
    std::fs::write(r.path().join("README.md"), "local commit\n").unwrap();
    git(r.path(), &["add", "README.md"]);
    git(r.path(), &["commit", "-m", "local"]);
    let now = git(r.path(), &["rev-parse", "HEAD"]);
    let (st, x) = post(
        &app,
        "/v1/harness/saga/advance",
        json!({"project_id":"A","saga_id":aid,"to":"commit","commit_sha":now}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{x}");
    assert_eq!(x["data"]["commit_sha"], now);
    assert_ne!(
        post(
            &app,
            "/v1/harness/saga/advance",
            json!({"project_id":"A","saga_id":aid,"to":"push","remote_sha":now})
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, state) = get(
        &app,
        &format!("/v1/harness/saga/status?project_id=A&saga_id={aid}"),
    )
    .await;
    assert_eq!(state["data"]["push_confirmed"], false);
    assert_eq!(state["data"]["pr_opened"], false);
    let (_, other) = get(
        &app,
        &format!("/v1/harness/saga/status?project_id=B&saga_id={bid}"),
    )
    .await;
    assert_eq!(other["data"]["state"], "Prepared");
    let before = tree_state(r.path());
    let (st, x) = post(
        &app,
        "/v1/harness/saga/advance",
        json!({"project_id":"A","saga_id":aid,"to":"rollback"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{x}");
    assert_eq!(tree_state(r.path()), before);
    git(r.path(), &["checkout", "-b", "other"]);
    assert_ne!(
        get(
            &app,
            &format!("/v1/harness/saga/status?project_id=A&saga_id={aid}")
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[cfg(unix)]
#[tokio::test]
async fn checkpoint_restore_symlink_and_rebound_workspace_fail_closed() {
    let (n, _d) = node().await;
    let a = repo();
    let b = repo();
    bind(&n, "A", a.path()).await;
    let app = control_router(ApiState::new(n.clone()));
    let cp = capture(&app, "A").await;
    let id = cp["checkpoint_id"].as_str().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), a.path().join(".peerpact")).unwrap();
    let before = tree_state(a.path());
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"A","checkpoint_id":id,"materialize_temp":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    assert_eq!(tree_state(a.path()), before);
    bind(&n, "A", b.path()).await;
    assert_ne!(
        post(
            &app,
            "/v1/harness/checkpoints/restore",
            json!({"project_id":"A","checkpoint_id":id,"materialize_temp":true})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(!b.path().join(".peerpact").exists());
}
