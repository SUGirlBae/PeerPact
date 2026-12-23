//! Black-box acceptance & contract tests for PeerPact v2 Teamwork, Swarm, Boost,
//! Stall Diagnostics, Circuit Breaker, Role/Group Addressing, and `/v1/deck` Overview.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::workflow::{
    boost_advance_round, goal_list, maintenance_tick, reclaim_stale_task, workflow_status,
    WorkflowStatus,
};
use peerpact_node::{mcp, FrameSink, InProcessRelaySink, Node, PairingRequest, Ports, SealedFrame};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::{json, Value};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const PROJECT_ID: &str = "proj-v2";
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn req_err(msg: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    std::io::Error::other(msg.into()).into()
}

fn drain_and_ack(
    relay: &Relay,
    project_id: &str,
    peer: &str,
) -> TestResult<Vec<peerpact_relay::Forwarded>> {
    let frames = relay.drain_in(project_id, peer)?;
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay.ack_in(project_id, peer, max_seq)?;
    }
    Ok(frames)
}

async fn make_node(relay: &Relay, project_id: &str) -> TestResult<(Arc<Node>, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(&dir.path().join("replica.db")).await?;
    let identity = Identity::generate();
    let ws = dir.path().join("workspace");
    std::fs::create_dir_all(&ws)?;
    let node = Arc::new(Node::with_identity(
        store,
        Ports::default(),
        identity,
        Some(ws),
        dir.path().join("blobs"),
    )?);
    let fp = node.device_fp.clone();
    relay.register_in(project_id, &fp)?;
    let sink: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(relay.clone(), fp));
    node.set_sink(sink);
    Ok((node, dir))
}

async fn pair_nodes(host: &Node, joiner: &Node, relay: &Relay, project_id: &str) -> TestResult {
    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": project_id, "role": "collaborator"}),
        )
        .await;
    assert!(mcp::is_ok(&created), "pair_create failed: {created}");
    let code = created["data"]["code"]
        .as_str()
        .ok_or_else(|| req_err("missing pairing code"))?
        .to_owned();

    let join_r1 = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": project_id}),
        )
        .await;
    assert!(mcp::is_ok(&join_r1), "pair_join r1 failed: {join_r1}");
    let request: PairingRequest = serde_json::from_value(join_r1["data"]["request"].clone())?;

    let response = host
        .host_pair_answer(&request)
        .await
        .map_err(|e| req_err(e.as_str()))?;
    let response_json = serde_json::to_string(&response)?;

    let join_r2 = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code,
                "project_id": project_id,
                "response": response_json,
            }),
        )
        .await;
    assert!(mcp::is_ok(&join_r2), "pair_join r2 failed: {join_r2}");

    let proof_frames = drain_and_ack(relay, project_id, &host.device_fp)?;
    assert_eq!(proof_frames.len(), 1);
    host.observe_relay_bytes(&proof_frames[0].ciphertext)
        .await
        .map_err(|e| req_err(e.as_str()))?;
    assert_eq!(host.peers_online(), 1);
    assert_eq!(joiner.peers_online(), 1);
    Ok(())
}

async fn deliver_all_from_relay(node: &Node, relay: &Relay, project_id: &str) -> TestResult<usize> {
    let frames = drain_and_ack(relay, project_id, &node.device_fp)?;
    let count = frames.len();
    for forwarded in frames {
        let sealed: SealedFrame = serde_json::from_slice(&forwarded.ciphertext)?;
        let _outcome = node
            .handle_inbound_frame(&sealed)
            .await
            .map_err(|e| req_err(e.as_str()))?;
    }
    Ok(count)
}

async fn get_deck_json(
    app: &axum::Router,
    project_id: &str,
    token: Option<&str>,
) -> TestResult<(StatusCode, Value)> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("/v1/deck?project_id={project_id}"))
        .header("host", "127.0.0.1:8787");
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let resp = app.clone().oneshot(builder.body(Body::empty())?).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let body: Value = serde_json::from_slice(&bytes)?;
    Ok((status, body))
}

#[tokio::test]
async fn task_verify_verdicts_findings_clearance_and_goal_recompute() -> TestResult {
    let relay = Relay::new();
    let (lead, _lead_dir) = make_node(&relay, PROJECT_ID).await?;
    let (worker, _worker_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&lead, &worker, &relay, PROJECT_ID).await?;

    // 1. Standalone peerpact_task_propose persists role & group into contract_json.
    let proposed = lead
        .call(
            "peerpact_task_propose",
            &json!({
                "project_id": PROJECT_ID,
                "title": "Standalone role task",
                "owned_paths": ["src/standalone.rs"],
                "assigned_to": worker.device_fp,
                "role": "author",
                "group": "worker-1",
            }),
        )
        .await;
    assert!(mcp::is_ok(&proposed), "task_propose failed: {proposed}");
    let standalone_id = proposed["data"]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing standalone task_id"))?
        .to_owned();
    let standalone_contract_str: String =
        sqlx::query_scalar("SELECT contract_json FROM tasks WHERE task_id = ?")
            .bind(&standalone_id)
            .fetch_one(lead.store.pool())
            .await?;
    let standalone_contract: Value = serde_json::from_str(&standalone_contract_str)?;
    assert_eq!(standalone_contract["role"], "author");
    assert_eq!(standalone_contract["group"], "worker-1");
    let _ = deliver_all_from_relay(&worker, &relay, PROJECT_ID).await?;

    // 2. Teamwork workflow with two subtasks -> test request_changes -> blocked, resubmit -> approve -> completed.
    let wf_res = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "goal": "Gate verdict & evidence sync",
                "project_id": PROJECT_ID,
                "peers": [worker.device_fp],
                "subtasks": [
                    {
                        "title": "Slice A",
                        "owned_paths": ["src/slice_a.rs"],
                        "assigned_to": worker.device_fp,
                        "role": "author",
                        "group": "worker-1"
                    },
                    {
                        "title": "Slice B",
                        "owned_paths": ["src/slice_b.rs"],
                        "assigned_to": worker.device_fp,
                        "role": "author",
                        "group": "worker-2"
                    }
                ]
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf_res), "workflow_run failed: {wf_res}");
    let wf_id = wf_res["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing workflow_id"))?
        .to_owned();
    let goal_id = wf_res["data"]["goal_id"]
        .as_str()
        .ok_or_else(|| req_err("missing goal_id"))?
        .to_owned();
    let task_a = wf_res["data"]["subtasks"][0]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_a"))?
        .to_owned();
    let task_b = wf_res["data"]["subtasks"][1]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_b"))?
        .to_owned();

    let _ = deliver_all_from_relay(&worker, &relay, PROJECT_ID).await?;

    // Worker accepts and submits both tasks with initial evidence.
    let initial_evidence =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed";
    for (tid, ev) in [(&task_a, initial_evidence), (&task_b, initial_evidence)] {
        let acc = worker
            .call("peerpact_task_accept", &json!({"task_id": tid}))
            .await;
        assert!(mcp::is_ok(&acc), "accept failed: {acc}");
        let sub = worker
            .call(
                "peerpact_task_submit",
                &json!({"task_id": tid, "evidence": ev}),
            )
            .await;
        assert!(mcp::is_ok(&sub), "submit failed: {sub}");
    }
    let _ = deliver_all_from_relay(&lead, &relay, PROJECT_ID).await?;

    // Invalid verdict & non-array findings fail with exact ErrorCodes.
    let bad_verdict = lead
        .call(
            "peerpact_task_verify",
            &json!({"task_id": task_a, "verdict": "ship_it"}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&bad_verdict),
        Some(ErrorCode::VersionUnsupported)
    );

    let bad_findings = lead
        .call(
            "peerpact_task_verify",
            &json!({"task_id": task_a, "verdict": "request_changes", "findings": "not-an-array"}),
        )
        .await;
    assert_eq!(
        mcp::error_code(&bad_findings),
        Some(ErrorCode::ConsentRequired)
    );

    // Lead verifies task_a with request_changes + findings -> state="rejected", goal="blocked".
    let req_changes = lead
        .call(
            "peerpact_task_verify",
            &json!({
                "task_id": task_a,
                "verdict": "request_changes",
                "evidence": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed",
                "findings": [{"severity": "high", "message": "cover empty input"}]
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&req_changes),
        "request_changes failed: {req_changes}"
    );
    assert_eq!(req_changes["data"]["state"], "rejected");

    let (db_state_a, db_contract_a): (String, String) =
        sqlx::query_as("SELECT state, contract_json FROM tasks WHERE task_id = ?")
            .bind(&task_a)
            .fetch_one(lead.store.pool())
            .await?;
    assert_eq!(db_state_a, "rejected");
    let parsed_a: Value = serde_json::from_str(&db_contract_a)?;
    assert_eq!(parsed_a["gate_verdict"], "request_changes");
    assert_eq!(
        parsed_a["verifier_evidence"],
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed"
    );
    assert_eq!(
        parsed_a["evidence"],
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed"
    );
    assert_eq!(parsed_a["findings"].as_array().map(Vec::len), Some(1));

    let blocked_wf = workflow_status(&lead, &wf_id, Some(PROJECT_ID)).await?;
    assert_eq!(blocked_wf.state, "blocked");
    let goals_blocked = goal_list(&lead, Some(PROJECT_ID), None).await?;
    let goal_rec = goals_blocked
        .iter()
        .find(|g| g.goal_id == goal_id)
        .ok_or_else(|| req_err("goal missing"))?;
    assert_eq!(goal_rec.state, "blocked");

    // Deliver rejection to worker; worker updates -> active, resubmits with v2 evidence.
    let _ = deliver_all_from_relay(&worker, &relay, PROJECT_ID).await?;
    let resume_a = worker
        .call(
            "peerpact_task_update",
            &json!({"task_id": task_a, "state": "active"}),
        )
        .await;
    assert!(
        mcp::is_ok(&resume_a),
        "resume rejected task failed: {resume_a}"
    );
    let resubmit_a = worker
        .call(
            "peerpact_task_submit",
            &json!({"task_id": task_a, "evidence": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed"}),
        )
        .await;
    assert!(mcp::is_ok(&resubmit_a), "resubmit failed: {resubmit_a}");
    let _ = deliver_all_from_relay(&lead, &relay, PROJECT_ID).await?;

    // Lead verifies task_a with approve (omitting findings) -> clears stale findings to [], syncs evidence!
    let approve_a = lead
        .call(
            "peerpact_task_verify",
            &json!({
                "task_id": task_a,
                "verdict": "approve",
                "evidence": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed"
            }),
        )
        .await;
    assert!(mcp::is_ok(&approve_a), "approve a failed: {approve_a}");
    assert_eq!(approve_a["data"]["state"], "verified");

    let cleared_contract_str: String =
        sqlx::query_scalar("SELECT contract_json FROM tasks WHERE task_id = ?")
            .bind(&task_a)
            .fetch_one(lead.store.pool())
            .await?;
    let cleared_contract: Value = serde_json::from_str(&cleared_contract_str)?;
    assert_eq!(cleared_contract["gate_verdict"], "approve");
    assert_eq!(cleared_contract["findings"], json!([]));
    assert_eq!(
        cleared_contract["evidence"],
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed"
    );

    // Intermediate workflow status must move back from blocked -> active, and refresh subtask evidence.
    let mid_wf = workflow_status(&lead, &wf_id, Some(PROJECT_ID)).await?;
    assert_eq!(mid_wf.state, "active");
    assert_eq!(
        mid_wf.subtasks[0].evidence.as_deref(),
        Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed")
    );

    // Verify task_b -> goal & workflow transition to completed.
    let approve_b = lead
        .call(
            "peerpact_task_verify",
            &json!({"task_id": task_b, "verdict": "approve", "evidence": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test passed"}),
        )
        .await;
    assert!(mcp::is_ok(&approve_b), "approve b failed: {approve_b}");
    let done_wf = workflow_status(&lead, &wf_id, Some(PROJECT_ID)).await?;
    assert_eq!(done_wf.state, "completed");
    let overview = done_wf
        .overview
        .as_ref()
        .ok_or_else(|| req_err("missing overview"))?;
    assert_eq!(overview.phase.label, "Completed");
    assert_eq!(overview.progress_done, 2);
    assert_eq!(overview.progress_total, 2);

    // 3. Also test recompute_goal_state terminal cancelled vs failed on mixed verified/cancelled tasks.
    let wf_cancel = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "goal": "All cancelled test",
                "project_id": PROJECT_ID,
                "peers": [worker.device_fp],
                "owned_paths": ["src/c1.rs"]
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf_cancel));
    let wf_cancel_id = wf_cancel["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing wf_cancel_id"))?;
    let task_c1 = wf_cancel["data"]["subtasks"][0]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_c1"))?;
    sqlx::query("UPDATE tasks SET state = 'cancelled' WHERE task_id = ?")
        .bind(task_c1)
        .execute(lead.store.pool())
        .await?;
    let cancelled_status = workflow_status(&lead, wf_cancel_id, Some(PROJECT_ID)).await?;
    assert_eq!(cancelled_status.state, "cancelled");

    let wf_fail = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "goal": "Mixed verified and cancelled test",
                "project_id": PROJECT_ID,
                "peers": [worker.device_fp],
                "subtasks": [
                    {"title": "Fail slice 1", "owned_paths": ["src/f1.rs"]},
                    {"title": "Fail slice 2", "owned_paths": ["src/f2.rs"]}
                ]
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf_fail));
    let wf_fail_id = wf_fail["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing wf_fail_id"))?;
    let task_f1 = wf_fail["data"]["subtasks"][0]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_f1"))?;
    let task_f2 = wf_fail["data"]["subtasks"][1]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_f2"))?;
    sqlx::query("UPDATE tasks SET state = 'verified' WHERE task_id = ?")
        .bind(task_f1)
        .execute(lead.store.pool())
        .await?;
    sqlx::query("UPDATE tasks SET state = 'cancelled' WHERE task_id = ?")
        .bind(task_f2)
        .execute(lead.store.pool())
        .await?;
    let failed_status = workflow_status(&lead, wf_fail_id, Some(PROJECT_ID)).await?;
    assert_eq!(failed_status.state, "failed");

    Ok(())
}

#[tokio::test]
async fn workflow_run_sharded_prefix_coordinator_role_verify_gate_and_checkpoints() -> TestResult {
    let relay = Relay::new();
    let (lead, _lead_dir) = make_node(&relay, PROJECT_ID).await?;
    let (peer, _peer_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&lead, &peer, &relay, PROJECT_ID).await?;

    // 1. Swarm workflow with sharded_prefix, coordinator_role, and verify_gate: false.
    let swarm_res = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "swarm",
                "goal": "Sharded pool execution",
                "project_id": PROJECT_ID,
                "peers": [peer.device_fp],
                "owned_paths": ["src/shard_a.rs", "src/shard_b.rs"],
                "channel": "shards",
                "sharded_prefix": "worker",
                "coordinator_role": "coordinator",
                "verify_gate": false
            }),
        )
        .await;
    assert!(
        mcp::is_ok(&swarm_res),
        "swarm workflow_run failed: {swarm_res}"
    );
    let swarm_wf_id = swarm_res["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing swarm_wf_id"))?
        .to_owned();
    let swarm_goal_id = swarm_res["data"]["goal_id"]
        .as_str()
        .ok_or_else(|| req_err("missing swarm_goal_id"))?
        .to_owned();
    let shard_t0 = swarm_res["data"]["subtasks"][0]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing shard_t0"))?
        .to_owned();
    let shard_t1 = swarm_res["data"]["subtasks"][1]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing shard_t1"))?
        .to_owned();

    // Verify generated groups <prefix>-1, <prefix>-2 and verify_gate persisted in tasks.contract_json.
    for (tid, expected_group) in [(&shard_t0, "worker-1"), (&shard_t1, "worker-2")] {
        let c_str: String = sqlx::query_scalar("SELECT contract_json FROM tasks WHERE task_id = ?")
            .bind(tid)
            .fetch_one(lead.store.pool())
            .await?;
        let c_val: Value = serde_json::from_str(&c_str)?;
        assert_eq!(c_val["group"], expected_group);
        assert_eq!(c_val["verify_gate"], false);
    }

    // Verify workflow_meta.<wf_id> in local_device.
    let meta_raw = lead
        .store
        .get_local(&format!("workflow_meta.{swarm_wf_id}"))
        .await?
        .ok_or_else(|| req_err("missing workflow_meta"))?;
    let meta_val: Value = serde_json::from_str(&meta_raw)?;
    assert_eq!(meta_val["verify_gate"], false);
    assert_eq!(meta_val["coordinator_role"], "coordinator");
    assert_eq!(meta_val["sharded_prefix"], "worker");

    // Swarm brief must advertise @worker and worker-1/worker-2.
    let brief_read = lead
        .call(
            "peerpact_board_read",
            &json!({"project_id": PROJECT_ID, "channel": "shards", "limit": 10}),
        )
        .await;
    assert!(mcp::is_ok(&brief_read));
    let brief_text = brief_read["data"]["messages"][0]["body"]
        .as_str()
        .ok_or_else(|| req_err("missing brief body"))?;
    assert!(
        brief_text.contains("@worker"),
        "brief missing @worker: {brief_text}"
    );
    assert!(
        brief_text.contains("worker-1"),
        "brief missing worker-1: {brief_text}"
    );
    assert!(
        brief_text.contains("worker-2"),
        "brief missing worker-2: {brief_text}"
    );

    // 2. Concurrent teamwork workflow sharing the same channel to verify [checkpoint] goal isolation
    //    and negated prose filtering across both swarm & teamwork modes.
    let tw_res = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "goal": "Concurrent teamwork checkpoints",
                "project_id": PROJECT_ID,
                "peers": [peer.device_fp],
                "owned_paths": ["src/tw_1.rs"],
                "channel": "shards"
            }),
        )
        .await;
    assert!(mcp::is_ok(&tw_res));
    let tw_wf_id = tw_res["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing tw_wf_id"))?
        .to_owned();
    let tw_goal_id = tw_res["data"]["goal_id"]
        .as_str()
        .ok_or_else(|| req_err("missing tw_goal_id"))?
        .to_owned();

    // Post: (a) negated prose mentioning [checkpoint], (b) swarm-scoped [checkpoint], (c) teamwork-scoped [checkpoint].
    let negated = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "shards",
                "text": format!("[swarm:{swarm_goal_id}] Do not treat [checkpoint] in prose as a marker")
            }),
        )
        .await;
    assert!(mcp::is_ok(&negated));

    let swarm_cp = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "shards",
                "text": format!("[swarm:{swarm_goal_id}] [checkpoint] Shard API ready")
            }),
        )
        .await;
    assert!(mcp::is_ok(&swarm_cp));

    let tw_cp = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "shards",
                "text": "Teamwork contract frozen",
                "markers": [{"kind": "checkpoint", "goal_id": tw_goal_id}]
            }),
        )
        .await;
    assert!(mcp::is_ok(&tw_cp));

    let swarm_status = workflow_status(&lead, &swarm_wf_id, Some(PROJECT_ID)).await?;
    assert_eq!(swarm_status.checkpoint_markers.len(), 1);
    assert!(swarm_status.checkpoint_markers[0].contains("Shard API ready"));

    let tw_status = workflow_status(&lead, &tw_wf_id, Some(PROJECT_ID)).await?;
    assert_eq!(tw_status.checkpoint_markers.len(), 1);
    assert!(tw_status.checkpoint_markers[0].contains("Teamwork contract frozen"));

    Ok(())
}

#[tokio::test]
async fn maintenance_tick_stall_alerts_three_cap_diagnostics_and_circuit_breaker() -> TestResult {
    let relay = Relay::new();
    let (lead, _lead_dir) = make_node(&relay, PROJECT_ID).await?;
    let (worker, _worker_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&lead, &worker, &relay, PROJECT_ID).await?;

    let wf = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "goal": "Stall diagnostics & circuit breaker",
                "project_id": PROJECT_ID,
                "peers": [worker.device_fp],
                "subtasks": [
                    {
                        "title": "Submitted stale task",
                        "owned_paths": ["src/sub.rs"],
                        "assigned_to": worker.device_fp
                    },
                    {
                        "title": "Active stale task",
                        "owned_paths": ["src/act.rs"],
                        "assigned_to": worker.device_fp
                    },
                    {
                        "title": "Blocked dependent task",
                        "owned_paths": ["src/dep.rs"],
                        "assigned_to": worker.device_fp,
                        "depends_on": ["0"]
                    }
                ]
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf));
    let wf_id = wf["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing wf_id"))?
        .to_owned();
    let t_submitted = wf["data"]["subtasks"][0]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing t_submitted"))?
        .to_owned();
    let t_active = wf["data"]["subtasks"][1]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing t_active"))?
        .to_owned();
    let t_blocked = wf["data"]["subtasks"][2]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing t_blocked"))?
        .to_owned();

    // Seed worker's board post so `last_seq` is populated on StallDiagnostic.
    let _ = deliver_all_from_relay(&worker, &relay, PROJECT_ID).await?;
    let worker_post = worker
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT_ID, "channel": "general", "text": "Working on tasks"}),
        )
        .await;
    assert!(mcp::is_ok(&worker_post));
    let _ = deliver_all_from_relay(&lead, &relay, PROJECT_ID).await?;

    // Backdate updated_at past STALL_IDLE_MS (16 minutes ago).
    let stale_ts = peerpact_store::now_ms() - (16 * 60 * 1000);
    sqlx::query("UPDATE tasks SET state = 'submitted', updated_at = ? WHERE task_id = ?")
        .bind(stale_ts)
        .bind(&t_submitted)
        .execute(lead.store.pool())
        .await?;
    sqlx::query("UPDATE tasks SET state = 'active', updated_at = ? WHERE task_id = ?")
        .bind(stale_ts)
        .bind(&t_active)
        .execute(lead.store.pool())
        .await?;
    sqlx::query("UPDATE tasks SET state = 'proposed', updated_at = ? WHERE task_id = ?")
        .bind(stale_ts)
        .bind(&t_blocked)
        .execute(lead.store.pool())
        .await?;

    // Run maintenance_tick 4 times without changing updated_at.
    for tick in 1..=4 {
        let report = maintenance_tick(&lead).await?;
        assert_eq!(report.stall_diagnostics.len(), 3, "tick {tick} diagnostics");

        let diag_sub = report
            .stall_diagnostics
            .iter()
            .find(|d| d.task_id == t_submitted)
            .ok_or_else(|| req_err("missing diag_sub"))?;
        assert_eq!(diag_sub.reason, "unverified_submission");

        let diag_act = report
            .stall_diagnostics
            .iter()
            .find(|d| d.task_id == t_active)
            .ok_or_else(|| req_err("missing diag_act"))?;
        assert_eq!(diag_act.reason, "idle_active");

        let diag_blk = report
            .stall_diagnostics
            .iter()
            .find(|d| d.task_id == t_blocked)
            .ok_or_else(|| req_err("missing diag_blk"))?;
        assert_eq!(diag_blk.reason, "blocked_dependency");

        let expected_cap = tick.min(3);
        assert_eq!(diag_act.alert_count, expected_cap);

        if tick == 1 {
            // stalled_tasks (stalled_reported.<id>) emits only for non-submitted stale tasks once.
            assert!(report.stalled_tasks.contains(&t_active));
            assert!(report.stalled_tasks.contains(&t_blocked));
            assert!(!report.stalled_tasks.contains(&t_submitted));
        } else {
            assert!(
                report.stalled_tasks.is_empty(),
                "stalled_reported must fire only once"
            );
        }
    }

    // Verify EventQueue received exactly 3 `task.stalled` events per task (capped at 3 on tick 4).
    let stall_events: Vec<_> = lead
        .events
        .pending(0)
        .into_iter()
        .filter(|e| e.kind == "task.stalled")
        .collect();
    assert_eq!(
        stall_events.len(),
        9,
        "3 tasks x 3 capped alerts = 9 events"
    );

    // Advance `t_active` through 3 reclaims -> pass >= 3 circuit breaker cancels task and surfaces ResidualRisk.
    for pass in 1..=3 {
        sqlx::query("UPDATE tasks SET state = 'active', assignee_fp = ? WHERE task_id = ?")
            .bind(&worker.device_fp)
            .bind(&t_active)
            .execute(lead.store.pool())
            .await?;
        let reclaimed =
            reclaim_stale_task(&lead, PROJECT_ID, &t_active, "stall_timeout", None).await?;
        assert!(reclaimed, "reclaim pass {pass} must succeed");
    }

    let final_report = maintenance_tick(&lead).await?;
    assert!(
        final_report.circuit_breakers_tripped.contains(&t_active),
        "circuit_breakers_tripped must include {t_active}"
    );

    let wf_after = workflow_status(&lead, &wf_id, Some(PROJECT_ID)).await?;
    assert!(
        wf_after
            .residual_risks
            .iter()
            .any(|r| r.task_id.as_deref() == Some(t_active.as_str()) && r.pass == Some(3)),
        "ResidualRisk must record pass=3 circuit breaker"
    );
    let ov = wf_after
        .overview
        .as_ref()
        .ok_or_else(|| req_err("missing overview"))?;
    assert!(ov.circuit_breaker_tripped);
    assert_eq!(ov.phase.label, "Tripped");

    Ok(())
}

#[tokio::test]
async fn boost_conclude_with_residual_risks_preserves_budget_exhausted_and_completes_goal(
) -> TestResult {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay, PROJECT_ID).await?;

    let wf = host
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "boost",
                "goal": "Resolve lock contention",
                "project_id": PROJECT_ID,
                "max_rounds": 3,
                "turn_budget": 1
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf), "boost workflow_run failed: {wf}");
    let wf_id = wf["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing wf_id"))?
        .to_owned();
    let goal_id = wf["data"]["goal_id"]
        .as_str()
        .ok_or_else(|| req_err("missing goal_id"))?
        .to_owned();
    let boost_id = wf["data"]["boost"]["boost_id"]
        .as_str()
        .ok_or_else(|| req_err("missing boost_id"))?
        .to_owned();

    // Round 1 succeeds; Round 2 hits BudgetExhausted and marks boost_sessions.state = 'budget_exhausted'.
    let _r1 = boost_advance_round(&host, &wf_id, "Round 1 analysis", None).await?;
    let r2_err = match boost_advance_round(&host, &wf_id, "Round 2 overflow", None).await {
        Ok(_) => return Err(req_err("expected BudgetExhausted on round 2")),
        Err(e) => e,
    };
    assert_eq!(r2_err.code, ErrorCode::BudgetExhausted);

    let state_before_conclude: String =
        sqlx::query_scalar("SELECT state FROM boost_sessions WHERE boost_id = ?")
            .bind(&boost_id)
            .fetch_one(host.store.pool())
            .await?;
    assert_eq!(state_before_conclude, "budget_exhausted");

    // Conclude with residual_risks -> must preserve 'budget_exhausted' in boost_sessions,
    // persist residual_risks, and reconcile linked GoalRecord + WorkflowStatus to 'completed'.
    let concluded = host
        .call(
            "peerpact_boost_conclude",
            &json!({
                "boost_id": boost_id,
                "conclusion": "Adopt optimistic CAS with fallback retry",
                "residual_risks": [
                    {"title": "Tail latency under contention", "reason": "Requires load benchmark", "ref_seq": 7}
                ]
            }),
        )
        .await;
    assert!(mcp::is_ok(&concluded), "boost_conclude failed: {concluded}");
    assert_eq!(concluded["data"]["state"], "budget_exhausted");
    assert_eq!(
        concluded["data"]["residual_risks"].as_array().map(Vec::len),
        Some(1)
    );

    let (db_state, db_conclusion): (String, Option<String>) =
        sqlx::query_as("SELECT state, conclusion FROM boost_sessions WHERE boost_id = ?")
            .bind(&boost_id)
            .fetch_one(host.store.pool())
            .await?;
    assert_eq!(db_state, "budget_exhausted");
    assert_eq!(
        db_conclusion.as_deref(),
        Some("Adopt optimistic CAS with fallback retry")
    );

    let wf_after = workflow_status(&host, &wf_id, Some(PROJECT_ID)).await?;
    assert_eq!(wf_after.state, "completed");
    assert_eq!(wf_after.residual_risks.len(), 1);
    assert_eq!(
        wf_after.residual_risks[0].title,
        "Tail latency under contention"
    );

    let goals = goal_list(&host, Some(PROJECT_ID), None).await?;
    let goal_rec = goals
        .iter()
        .find(|g| g.goal_id == goal_id)
        .ok_or_else(|| req_err("missing goal"))?;
    assert_eq!(goal_rec.state, "completed");

    Ok(())
}

#[tokio::test]
async fn group_mention_resolution_and_event_filtering() -> TestResult {
    let relay = Relay::new();
    let (sender, _sender_dir) = make_node(&relay, PROJECT_ID).await?;
    let (receiver, _receiver_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&sender, &receiver, &relay, PROJECT_ID).await?;

    // Configure receiver local group as `worker-2`.
    receiver
        .store
        .set_local(&format!("local_group.{PROJECT_ID}"), "worker-2")
        .await?;
    // Configure sender local group as `worker-1` so sender resolves `@worker` and `@worker-1`/`@worker-2`?
    // Wait: sender only knows its own local_group unless receiver posts or sender sends `@worker` / `@worker-2`
    // after knowing its own group (`worker-1`) or explicit group mention.
    sender
        .store
        .set_local(&format!("local_group.{PROJECT_ID}"), "worker-1")
        .await?;

    // 1. Sender posts @worker (prefix matches sender's `worker-1` so token resolves -> `@worker`,
    //    and receiver `worker-2` also matches numbered-prefix `@worker`).
    let post_prefix = sender
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "ops",
                "text": "Hey @worker check queue"
            }),
        )
        .await;
    assert!(mcp::is_ok(&post_prefix));

    // 2. Sender posts @worker-1 (matches sender `worker-1`, must NOT match receiver `worker-2`).
    let post_other = sender
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "ops",
                "text": "Only @worker-1 handle shard 1"
            }),
        )
        .await;
    assert!(mcp::is_ok(&post_other));

    // 3. Sender posts @unknown-group (unresolvable token -> fails closed with empty mentions).
    let post_unknown = sender
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "ops",
                "text": "Ping @nobody-group"
            }),
        )
        .await;
    assert!(mcp::is_ok(&post_unknown));

    let _ = deliver_all_from_relay(&receiver, &relay, PROJECT_ID).await?;

    // Inbox & Wait with mentions_only: true on receiver -> should return ONLY the `@worker` post, not `@worker-1` or `@nobody-group`.
    let inbox = receiver
        .call(
            "peerpact_inbox",
            &json!({
                "project_id": PROJECT_ID,
                "mentions_only": true
            }),
        )
        .await;
    assert!(mcp::is_ok(&inbox));
    let events = inbox["data"]["events"]
        .as_array()
        .ok_or_else(|| req_err("missing events"))?;
    assert_eq!(
        events.len(),
        1,
        "expected only @worker match, got {events:?}"
    );
    let body_text = events[0]["body"].as_str().unwrap_or("");
    assert!(body_text.contains("Hey @worker check queue"));

    let waited = receiver
        .call(
            "peerpact_wait",
            &json!({
                "project_id": PROJECT_ID,
                "mentions_only": true,
                "timeout_s": 0
            }),
        )
        .await;
    assert!(mcp::is_ok(&waited));
    assert_eq!(waited["data"]["event"]["seq"], events[0]["seq"]);

    // Verify exact match `@worker-2` resolves via `PEERPACT_LOCAL_GROUP` fallback when `local_group` is absent.
    let (env_node, _env_dir) = make_node(&relay, PROJECT_ID).await?;
    let _env_guard = ENV_LOCK.lock().await;
    let prev_env = std::env::var("PEERPACT_LOCAL_GROUP").ok();
    std::env::set_var("PEERPACT_LOCAL_GROUP", "worker-2");
    let env_post = env_node
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "ops",
                "text": "Ping @worker-2 and @unknown"
            }),
        )
        .await;
    match prev_env {
        Some(v) => std::env::set_var("PEERPACT_LOCAL_GROUP", v),
        None => std::env::remove_var("PEERPACT_LOCAL_GROUP"),
    }
    drop(_env_guard);
    assert!(mcp::is_ok(&env_post), "env_post failed: {env_post}");
    let body_json_str: String = sqlx::query_scalar(
        "SELECT body_json FROM messages WHERE project_id = ? ORDER BY rowid DESC LIMIT 1",
    )
    .bind(PROJECT_ID)
    .fetch_one(env_node.store.pool())
    .await?;
    let body_json: Value = serde_json::from_str(&body_json_str)?;
    assert_eq!(body_json["mentions"], json!(["@worker-2"]));

    Ok(())
}

#[tokio::test]
async fn get_v1_deck_overview_and_read_only_safety() -> TestResult {
    let relay = Relay::new();
    let (lead, _lead_dir) = make_node(&relay, PROJECT_ID).await?;
    let (worker, _worker_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&lead, &worker, &relay, PROJECT_ID).await?;

    // 1. Seed a teamwork workflow with a submitted task (review attention) + board messages with #seq & @mention.
    let wf = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "teamwork",
                "goal": "Deck overview audit",
                "project_id": PROJECT_ID,
                "peers": [worker.device_fp],
                "owned_paths": ["src/deck_item.rs"]
            }),
        )
        .await;
    assert!(mcp::is_ok(&wf));
    let wf_id = wf["data"]["workflow_id"]
        .as_str()
        .ok_or_else(|| req_err("missing wf_id"))?
        .to_owned();
    let goal_id = wf["data"]["goal_id"]
        .as_str()
        .ok_or_else(|| req_err("missing goal_id"))?
        .to_owned();
    let task_id = wf["data"]["subtasks"][0]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_id"))?
        .to_owned();

    // Simulate task advancing to `submitted` in `tasks` without updating `local_device` `workflow.<wf_id>`,
    // so we can verify `GET /v1/deck` computes the live reconciled snapshot without mutating SQLite.
    sqlx::query("UPDATE tasks SET state = 'submitted' WHERE task_id = ?")
        .bind(&task_id)
        .execute(lead.store.pool())
        .await?;

    // Post board messages creating both an @mention edge and a #1 citation edge.
    let post1 = lead
        .call(
            "peerpact_board_post",
            &json!({"project_id": PROJECT_ID, "channel": "general", "text": "Base update"}),
        )
        .await;
    assert!(mcp::is_ok(&post1));
    let post2 = lead
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "general",
                "text": format!("@{} see #1 for context", worker.device_fp)
            }),
        )
        .await;
    assert!(mcp::is_ok(&post2));

    // Also add a concluded boost with residual risk to confirm boost_risks surface in deck.overview.
    let boost_wf = lead
        .call(
            "peerpact_workflow_run",
            &json!({
                "mode": "boost",
                "goal": "Deck boost risk",
                "project_id": PROJECT_ID,
                "max_rounds": 3,
                "turn_budget": 1
            }),
        )
        .await;
    assert!(mcp::is_ok(&boost_wf));
    let boost_id = boost_wf["data"]["boost"]["boost_id"]
        .as_str()
        .ok_or_else(|| req_err("missing boost_id"))?
        .to_owned();
    assert!(mcp::is_ok(
        &lead
            .call(
                "peerpact_boost_conclude",
                &json!({
                    "boost_id": boost_id,
                    "conclusion": "Done with caveat",
                    "residual_risks": ["Unverified perf under 10k msg load"]
                })
            )
            .await
    ));

    // Snapshot raw workflow.<wf_id> and goal.<project_id>.<goal_id> before GET /v1/deck to prove read-only safety!
    let raw_wf_before: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(format!("workflow.{wf_id}"))
        .fetch_one(lead.store.pool())
        .await?;
    let parsed_before: WorkflowStatus = serde_json::from_str(&raw_wf_before)?;
    let goal_key = format!("goal.{PROJECT_ID}.{goal_id}");
    let raw_goal_before: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(&goal_key)
        .fetch_one(lead.store.pool())
        .await?;

    let token = "v2-deck-secret";
    let app = control_router(ApiState::with_control_token(
        Arc::clone(&lead),
        Some(token.to_owned()),
    ));
    let (status, deck_resp) = get_deck_json(&app, PROJECT_ID, Some(token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deck_resp["ok"], true);

    let ov = &deck_resp["data"]["overview"];
    assert_eq!(ov["counts"]["submitted"], 1);
    assert!(
        ov["attention"].as_array().is_some_and(|arr| arr
            .iter()
            .any(|item| item["kind"] == "review" && item["task_id"] == task_id)),
        "overview.attention must surface submitted task for review: {ov}"
    );
    assert!(
        ov["residual_risks"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|r| r["boost_id"] == boost_id)),
        "overview.residual_risks must surface boost residual risk: {ov}"
    );
    let edges = ov["mention_edges"]
        .as_array()
        .ok_or_else(|| req_err("missing mention_edges"))?;
    assert!(
        edges.iter().any(|e| e["to"] == "#1"),
        "mention_edges must include #1 citation: {edges:?}"
    );
    assert!(
        edges
            .iter()
            .any(|e| e["to"] == format!("@{}", worker.device_fp)),
        "mention_edges must include @worker mention: {edges:?}"
    );

    // Read-only safety: local_device workflow.<wf_id> and goal.<project_id>.<goal_id> must NOT be mutated by GET /v1/deck.
    let raw_wf_after: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(format!("workflow.{wf_id}"))
        .fetch_one(lead.store.pool())
        .await?;
    assert_eq!(raw_wf_after, raw_wf_before);
    let raw_goal_after: String = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(&goal_key)
        .fetch_one(lead.store.pool())
        .await?;
    assert_eq!(raw_goal_after, raw_goal_before);
    assert_eq!(parsed_before.subtasks[0].state, "proposed");
    assert_eq!(
        deck_resp["data"]["workflows"][0]["subtasks"][0]["state"], "submitted",
        "deck response must return live reconciled snapshot without mutating SQLite"
    );

    Ok(())
}

#[tokio::test]
async fn regression_task_verify_rejects_non_string_verdict() -> TestResult {
    let relay = Relay::new();
    let (lead, _lead_dir) = make_node(&relay, PROJECT_ID).await?;
    let (worker, _worker_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&lead, &worker, &relay, PROJECT_ID).await?;

    let proposed = lead
        .call(
            "peerpact_task_propose",
            &json!({
                "project_id": PROJECT_ID,
                "title": "Non-string verdict guard",
                "assigned_to": worker.device_fp,
            }),
        )
        .await;
    assert!(mcp::is_ok(&proposed));
    let task_id = proposed["data"]["task_id"]
        .as_str()
        .ok_or_else(|| req_err("missing task_id"))?
        .to_owned();
    let _ = deliver_all_from_relay(&worker, &relay, PROJECT_ID).await?;

    assert!(mcp::is_ok(
        &worker
            .call("peerpact_task_accept", &json!({"task_id": task_id}))
            .await
    ));
    assert!(mcp::is_ok(
        &worker
            .call(
                "peerpact_task_submit",
                &json!({"task_id": task_id, "evidence": {"command": "cargo test --workspace", "output": "test result: ok. 1 passed; 0 failed"}})
            )
            .await
    ));
    let _ = deliver_all_from_relay(&lead, &relay, PROJECT_ID).await?;

    for bad_verdict in [json!(false), json!(123), json!(["request_changes"])] {
        let res = lead
            .call(
                "peerpact_task_verify",
                &json!({"task_id": task_id, "verdict": bad_verdict}),
            )
            .await;
        assert!(
            !mcp::is_ok(&res),
            "non-string verdict {bad_verdict} must be rejected rather than silently approving: {res}"
        );
        let db_state: String = sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = ?")
            .bind(&task_id)
            .fetch_one(lead.store.pool())
            .await?;
        assert_eq!(
            db_state, "submitted",
            "task must remain submitted after rejected non-string verdict {bad_verdict}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn regression_mention_resolution_strips_trailing_colon_punctuation() -> TestResult {
    let relay = Relay::new();
    let (sender, _sender_dir) = make_node(&relay, PROJECT_ID).await?;
    let (receiver, _receiver_dir) = make_node(&relay, PROJECT_ID).await?;
    pair_nodes(&sender, &receiver, &relay, PROJECT_ID).await?;

    sender
        .store
        .set_local(&format!("local_group.{PROJECT_ID}"), "worker-1")
        .await?;
    receiver
        .store
        .set_local(&format!("local_group.{PROJECT_ID}"), "worker-2")
        .await?;

    let group_colon_post = sender
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "ops",
                "text": "@worker: please handle shard 2"
            }),
        )
        .await;
    assert!(mcp::is_ok(&group_colon_post));

    let all_colon_post = sender
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "ops",
                "text": "@all: heads up"
            }),
        )
        .await;
    assert!(mcp::is_ok(&all_colon_post));

    let _ = deliver_all_from_relay(&receiver, &relay, PROJECT_ID).await?;

    let inbox = receiver
        .call(
            "peerpact_inbox",
            &json!({"project_id": PROJECT_ID, "mentions_only": true}),
        )
        .await;
    assert!(mcp::is_ok(&inbox));
    let events = inbox["data"]["events"]
        .as_array()
        .ok_or_else(|| req_err("missing events"))?;
    assert_eq!(
        events.len(),
        2,
        "both @worker: and @all: must resolve and pass mentions_only filter, got {events:?}"
    );

    Ok(())
}
