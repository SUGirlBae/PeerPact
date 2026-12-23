//! Two-node integration tests for autonomous coordination (`teamwork`, `swarm`, `boost`)
//! and `maintenance_tick` lease/stall/outbox maintenance.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use peerpact_crypto::Identity;
use peerpact_node::workflow::{
    boost_advance_round, goal_create, goal_list, handle_goal_frame, handle_task_event,
    maintenance_tick, swarm_claim_subgoal, workflow_run, workflow_status, GoalCreateParams,
    SubtaskPlan, WorkflowRunParams,
};
use peerpact_node::{
    mcp, FrameSink, InProcessRelaySink, Node, PairingRequest, PeerFrame, Ports, SealedFrame,
};
use peerpact_proto::ErrorCode;
use peerpact_relay::Relay;
use peerpact_store::Store;
use serde_json::json;
use sqlx::Row;

const PROJECT_ID: &str = "proj-auto";

fn drain_and_ack(relay: &Relay, project_id: &str, peer: &str) -> Vec<peerpact_relay::Forwarded> {
    let frames = relay.drain_in(project_id, peer).expect("drain relay");
    if let Some(max_seq) = frames.iter().map(|f| f.delivery_seq).max() {
        relay.ack_in(project_id, peer, max_seq).expect("ack relay");
    }
    frames
}

async fn make_node(relay: &Relay) -> (Arc<Node>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&dir.path().join("replica.db"))
        .await
        .expect("store");
    let identity = Identity::generate();
    let ws = dir.path().join("workspace");
    std::fs::create_dir_all(&ws).expect("workspace dir");
    let node = Arc::new(
        Node::with_identity(
            store,
            Ports::default(),
            identity,
            Some(ws),
            dir.path().join("blobs"),
        )
        .expect("node"),
    );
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
        .expect("host answers pairing");
    let response_json = serde_json::to_string(&response).expect("serialize response");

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

    let proof_frames = drain_and_ack(relay, project_id, &host.device_fp);
    assert_eq!(proof_frames.len(), 1);
    host.observe_relay_bytes(&proof_frames[0].ciphertext)
        .await
        .expect("host completes pairing");
    assert_eq!(host.peers_online(), 1);
    assert_eq!(joiner.peers_online(), 1);
}

async fn deliver_all_from_relay(
    node: &Node,
    relay: &Relay,
) -> Vec<(PeerFrame, Option<peerpact_node::Event>)> {
    let frames = drain_and_ack(relay, PROJECT_ID, &node.device_fp);
    let mut outcomes = Vec::with_capacity(frames.len());
    for forwarded in frames {
        let sealed: SealedFrame =
            serde_json::from_slice(&forwarded.ciphertext).expect("decode sealed frame");
        let outcome = node
            .handle_inbound_frame(&sealed)
            .await
            .expect("apply inbound frame");
        outcomes.push((
            PeerFrame::Telemetry {
                project_id: PROJECT_ID.into(),
                kind: "peer_reconnected".into(),
                severity: "info".into(),
                detail_json: outcome.summary.clone(),
            },
            outcome.event,
        ));
    }
    outcomes
}

#[tokio::test]
async fn teamwork_autonomous_division_handoff_and_completion_across_two_nodes() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay).await;
    let (worker, _worker_dir) = make_node(&relay).await;
    pair_nodes(&host, &worker, &relay, PROJECT_ID).await;

    // Host decomposes a teamwork goal across two disjoint workspace paths.
    let status = workflow_run(
        &host,
        WorkflowRunParams {
            mode: "teamwork".into(),
            goal: "Implement M2 module split".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![worker.device_fp.clone()],
            owned_paths: vec!["src/alpha.rs".into(), "src/beta.rs".into()],
            subtasks: vec![
                SubtaskPlan {
                    task_id: None,
                    title: "Implement alpha".into(),
                    description: "Write alpha module".into(),
                    owned_paths: vec!["src/alpha.rs".into()],
                    acceptance: vec!["cargo test alpha".into()],
                    assigned_to: Some(worker.device_fp.clone()),
                    state: "proposed".into(),
                    evidence: None,
                    depends_on: Vec::new(),
                },
                SubtaskPlan {
                    task_id: None,
                    title: "Implement beta".into(),
                    description: "Write beta module".into(),
                    owned_paths: vec!["src/beta.rs".into()],
                    acceptance: vec!["cargo test beta".into()],
                    assigned_to: Some(worker.device_fp.clone()),
                    state: "proposed".into(),
                    evidence: None,
                    depends_on: Vec::new(),
                },
            ],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect("workflow_run teamwork");

    assert_eq!(status.mode, "teamwork");
    assert_eq!(status.subtasks.len(), 2);
    let task_ids: Vec<String> = status
        .subtasks
        .iter()
        .map(|s| s.task_id.clone().expect("task_id"))
        .collect();

    // Worker receives the task proposals and goal announcement over the relay.
    let worker_delivered = deliver_all_from_relay(&worker, &relay).await;
    assert_eq!(worker_delivered.len(), 3); // 2 tasks + 1 goal
    let worker_events = worker.events.pending(0);
    assert!(worker_events.iter().any(|e| e.kind == "task.propose"));
    assert!(worker_events.iter().any(|e| e.kind == "goal.created"));

    let worker_goals = goal_list(&worker, Some(PROJECT_ID), None)
        .await
        .expect("worker goal_list");
    assert_eq!(worker_goals.len(), 1);
    assert_eq!(worker_goals[0].goal_id, status.goal_id);

    // Worker accepts, acquires leases, activates, and submits both tasks with evidence.
    for (idx, task_id) in task_ids.iter().enumerate() {
        let rel_path = if idx == 0 {
            "src/alpha.rs"
        } else {
            "src/beta.rs"
        };
        let leased = worker
            .call(
                "peerpact_lease_acquire",
                &json!({"project_id": PROJECT_ID, "rel_path": rel_path, "ttl_s": 300}),
            )
            .await;
        assert!(mcp::is_ok(&leased), "lease_acquire failed: {leased}");

        let accepted = worker
            .call("peerpact_task_accept", &json!({"task_id": task_id}))
            .await;
        assert!(mcp::is_ok(&accepted), "task_accept failed: {accepted}");

        let submitted = worker
            .call(
                "peerpact_task_submit",
                &json!({
                    "task_id": task_id,
                    "evidence": format!("sha256:{} cargo test ok passed", "d".repeat(64)),
                }),
            )
            .await;
        assert!(mcp::is_ok(&submitted), "task_submit failed: {submitted}");

        let released = worker
            .call(
                "peerpact_lease_release",
                &json!({"project_id": PROJECT_ID, "rel_path": rel_path}),
            )
            .await;
        assert!(mcp::is_ok(&released), "lease_release failed: {released}");
    }

    // Host receives worker's task transitions (`accepted`, `submitted`) via relay.
    let _host_delivered = deliver_all_from_relay(&host, &relay).await;
    let host_events = host.events.pending(0);
    assert!(host_events.iter().any(|e| e.kind == "task.submitted"));

    // Host verifies first subtask -> goal stays active, not yet completed.
    let verified_0 = host
        .call("peerpact_task_verify", &json!({"task_id": task_ids[0]}))
        .await;
    assert!(mcp::is_ok(&verified_0));
    let updated_mid = handle_task_event(
        &host,
        PROJECT_ID,
        &task_ids[0],
        "verified",
        Some(&worker.device_fp),
    )
    .await
    .expect("handle_task_event 0");
    assert_eq!(updated_mid[0].state, "active");

    // Host verifies second subtask -> parent goal and workflow auto-complete!
    let verified_1 = host
        .call("peerpact_task_verify", &json!({"task_id": task_ids[1]}))
        .await;
    assert!(mcp::is_ok(&verified_1));
    let updated_done = handle_task_event(
        &host,
        PROJECT_ID,
        &task_ids[1],
        "verified",
        Some(&worker.device_fp),
    )
    .await
    .expect("handle_task_event 1");
    assert_eq!(updated_done[0].state, "completed");

    let final_status = workflow_status(&host, &status.workflow_id, Some(PROJECT_ID))
        .await
        .expect("workflow_status");
    assert_eq!(final_status.state, "completed");
    assert!(final_status.subtasks.iter().all(|s| s.state == "verified"));

    // Worker receives the completion Goal frame from host.
    let _worker_completion = deliver_all_from_relay(&worker, &relay).await;
    let worker_goals_done = goal_list(&worker, Some(PROJECT_ID), Some("completed"))
        .await
        .expect("worker completed goals");
    assert_eq!(worker_goals_done.len(), 1);
}

#[tokio::test]
async fn teamwork_rejects_overlapping_owned_paths_and_respects_kill_switch() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay).await;

    let conflict = workflow_run(
        &host,
        WorkflowRunParams {
            mode: "teamwork".into(),
            goal: "Conflicting split".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![],
            owned_paths: vec![],
            subtasks: vec![
                SubtaskPlan {
                    task_id: None,
                    title: "A".into(),
                    description: String::new(),
                    owned_paths: vec!["src/shared.rs".into()],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".into(),
                    evidence: None,
                    depends_on: Vec::new(),
                },
                SubtaskPlan {
                    task_id: None,
                    title: "B".into(),
                    description: String::new(),
                    owned_paths: vec!["src/shared.rs".into()],
                    acceptance: vec![],
                    assigned_to: None,
                    state: "proposed".into(),
                    evidence: None,
                    depends_on: Vec::new(),
                },
            ],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect_err("overlapping owned_paths must fail");
    assert_eq!(conflict.code, ErrorCode::PathConflict);

    // Engage kill switch: goal_create and workflow_run must refuse with Killed and zero writes.
    host.kill_switch.engage();
    let err_wf = workflow_run(
        &host,
        WorkflowRunParams {
            mode: "swarm".into(),
            goal: "Blocked by kill switch".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![],
            owned_paths: vec!["src/one.rs".into()],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect_err("killed workflow_run");
    assert_eq!(err_wf.code, ErrorCode::Killed);

    let err_goal = goal_create(
        &host,
        GoalCreateParams {
            project_id: PROJECT_ID.into(),
            title: "Blocked goal".into(),
            description: String::new(),
            workflow_mode: "teamwork".into(),
            parent_goal_id: None,
            subtasks: vec![],
            assigned_to: None,
            dispatch: true,
        },
    )
    .await
    .expect_err("killed goal_create");
    assert_eq!(err_goal.code, ErrorCode::Killed);
    assert!(goal_list(&host, Some(PROJECT_ID), None)
        .await
        .expect("goal_list allowed when killed")
        .is_empty());
}

#[tokio::test]
async fn swarm_broadcasts_brief_allows_peer_claim_and_aggregates_markers() {
    let relay = Relay::new();
    let (lead, _lead_dir) = make_node(&relay).await;
    let (peer, _peer_dir) = make_node(&relay).await;
    pair_nodes(&lead, &peer, &relay, PROJECT_ID).await;

    let wf = workflow_run(
        &lead,
        WorkflowRunParams {
            mode: "swarm".into(),
            goal: "Audit docs and scripts".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![peer.device_fp.clone()],
            owned_paths: vec!["docs/a.md".into(), "docs/b.md".into()],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: Some("swarm-ops".into()),
        },
    )
    .await
    .expect("swarm workflow_run");
    assert_eq!(wf.mode, "swarm");
    assert_eq!(wf.subtasks.len(), 2);

    // Peer receives board brief + goal frame.
    let _delivered = deliver_all_from_relay(&peer, &relay).await;
    let peer_events = peer.events.pending(0);
    assert!(peer_events.iter().any(|e| e.kind == "board.post"));
    assert!(peer_events.iter().any(|e| e.kind == "goal.created"));

    // Peer claims the first unowned sub-goal (acquiring its lease).
    let claimed = swarm_claim_subgoal(&peer, PROJECT_ID, &wf.goal_id, 0)
        .await
        .expect("swarm_claim_subgoal");
    assert_eq!(
        claimed.subtasks[0].assigned_to.as_deref(),
        Some(peer.device_fp.as_str())
    );
    assert_eq!(claimed.subtasks[0].state, "active");

    // Peer posts [done] and [stall] markers on the swarm channel.
    let done_post = peer
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "swarm-ops",
                "text": "[done] docs/a.md audited cleanly",
            }),
        )
        .await;
    assert!(mcp::is_ok(&done_post));

    let stall_post = peer
        .call(
            "peerpact_board_post",
            &json!({
                "project_id": PROJECT_ID,
                "channel": "swarm-ops",
                "text": "[stall] docs/b.md waiting on peer",
            }),
        )
        .await;
    assert!(mcp::is_ok(&stall_post));

    // Lead receives claim + board posts over relay and reconciles workflow status.
    let _lead_delivered = deliver_all_from_relay(&lead, &relay).await;
    let lead_status = workflow_status(&lead, &wf.workflow_id, Some(PROJECT_ID))
        .await
        .expect("lead workflow_status");
    assert_eq!(lead_status.done_markers.len(), 1);
    assert_eq!(lead_status.stall_markers.len(), 1);
    assert!(lead_status.done_markers[0].contains("[done] docs/a.md"));
    assert!(lead_status.stall_markers[0].contains("[stall] docs/b.md"));
}

#[tokio::test]
async fn boost_enforces_hard_ceiling_and_concludes_cleanly() {
    let relay = Relay::new();
    let (requester, _req_dir) = make_node(&relay).await;
    let (responder, _resp_dir) = make_node(&relay).await;
    pair_nodes(&requester, &responder, &relay, PROJECT_ID).await;

    // Exceeding max_rounds > 8 or turn_budget > 30 must return BudgetExhausted.
    let too_many_rounds = workflow_run(
        &requester,
        WorkflowRunParams {
            mode: "boost".into(),
            goal: "Too many rounds".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![responder.device_fp.clone()],
            owned_paths: vec![],
            subtasks: vec![],
            max_rounds: Some(9),
            turn_budget: Some(10),
            channel: None,
        },
    )
    .await
    .expect_err("max_rounds > 8 must fail");
    assert_eq!(too_many_rounds.code, ErrorCode::BudgetExhausted);

    let too_many_turns = workflow_run(
        &requester,
        WorkflowRunParams {
            mode: "boost".into(),
            goal: "Too many turns".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![responder.device_fp.clone()],
            owned_paths: vec![],
            subtasks: vec![],
            max_rounds: Some(4),
            turn_budget: Some(31),
            channel: None,
        },
    )
    .await
    .expect_err("turn_budget > 30 must fail");
    assert_eq!(too_many_turns.code, ErrorCode::BudgetExhausted);

    // Open a valid 2-round boost workflow.
    let wf = workflow_run(
        &requester,
        WorkflowRunParams {
            mode: "boost".into(),
            goal: "Diagnose transport timeout".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![responder.device_fp.clone()],
            owned_paths: vec![],
            subtasks: vec![],
            max_rounds: Some(2),
            turn_budget: Some(6),
            channel: None,
        },
    )
    .await
    .expect("boost workflow_run");
    assert_eq!(wf.mode, "boost");
    assert_eq!(wf.boost.as_ref().expect("boost").max_rounds, 2);

    // Responder sees boost.request + goal.created.
    let _d1 = deliver_all_from_relay(&responder, &relay).await;
    assert!(responder
        .events
        .pending(0)
        .iter()
        .any(|e| e.kind == "boost.request"));

    // Round 1 -> active.
    let r1 = boost_advance_round(
        &requester,
        &wf.workflow_id,
        "Hypothesis: EOF on socket",
        None,
    )
    .await
    .expect("boost round 1");
    assert_eq!(r1.boost.as_ref().expect("boost").rounds_used, 1);
    assert_eq!(r1.boost.as_ref().expect("boost").state, "active");

    // Round 2 -> concluded with evidence.
    let r2 = boost_advance_round(
        &requester,
        &wf.workflow_id,
        "Patch applied",
        Some("blake3:cafebabe cargo test ok"),
    )
    .await
    .expect("boost round 2");
    assert_eq!(r2.boost.as_ref().expect("boost").rounds_used, 2);
    assert_eq!(r2.boost.as_ref().expect("boost").state, "concluded");
    assert_eq!(r2.state, "completed");

    // Responder sees boost.round and boost.concluded.
    let _d2 = deliver_all_from_relay(&responder, &relay).await;
    let resp_events = responder.events.pending(0);
    assert!(resp_events.iter().any(|e| e.kind == "boost.round"));
    assert!(resp_events.iter().any(|e| e.kind == "boost.concluded"));

    // Round 3 is refused with BudgetExhausted.
    let r3 = boost_advance_round(&requester, &wf.workflow_id, "Extra round", None)
        .await
        .expect_err("round past ceiling must fail");
    assert_eq!(r3.code, ErrorCode::BudgetExhausted);
}

#[tokio::test]
async fn handle_goal_frame_validates_mode_and_persists_goal() {
    let relay = Relay::new();
    let (node, _dir) = make_node(&relay).await;

    let frame = PeerFrame::Goal {
        project_id: PROJECT_ID.into(),
        goal_id: "g-remote-1".into(),
        parent_goal_id: None,
        workflow_mode: "teamwork".into(),
        title: "Remote goal".into(),
        description: "Test handle_goal_frame".into(),
        subtasks_json: "[]".into(),
        state: "open".into(),
        assigned_to: Some(node.device_fp.clone()),
    };
    let saved = handle_goal_frame(&node, "deadbeef", &frame)
        .await
        .expect("handle_goal_frame");
    assert_eq!(saved.goal_id, "g-remote-1");
    assert_eq!(saved.author_fp, "deadbeef");

    let listed = goal_list(&node, Some(PROJECT_ID), None)
        .await
        .expect("goal_list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].title, "Remote goal");
}

#[tokio::test]
async fn maintenance_tick_renews_leases_flags_stalled_tasks_and_flushes_outbox() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay).await;
    let (peer, _peer_dir) = make_node(&relay).await;
    pair_nodes(&host, &peer, &relay, PROJECT_ID).await;

    let now = peerpact_store::now_ms();
    // Insert an active task assigned to host with an active short lease.
    host.store
        .upsert_project(PROJECT_ID, PROJECT_ID, None)
        .await
        .expect("upsert project");
    let contract_active = json!({
        "task_id": "t-active",
        "owned_paths": ["src/maintained.rs"],
    })
    .to_string();
    sqlx::query(
        "INSERT INTO tasks
           (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
            verifier_fp, created_at, updated_at)
         VALUES ('t-active', ?, 'Active work', ?, 'active', ?, ?, NULL, ?, ?)",
    )
    .bind(PROJECT_ID)
    .bind(&contract_active)
    .bind(&host.device_fp)
    .bind(&host.device_fp)
    .bind(now)
    .bind(now)
    .execute(host.store.pool())
    .await
    .expect("insert active task");

    let initial_lease = host
        .store
        .lease_acquire(PROJECT_ID, "src/maintained.rs", &host.device_fp, 10)
        .await
        .expect("lease_acquire");

    // Insert a stale task (>15m idle).
    let stale_ts = now - (20 * 60 * 1000);
    sqlx::query(
        "INSERT INTO tasks
           (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
            verifier_fp, created_at, updated_at)
         VALUES ('t-stale', ?, 'Stale work', '{}', 'active', ?, ?, NULL, ?, ?)",
    )
    .bind(PROJECT_ID)
    .bind(&host.device_fp)
    .bind(&peer.device_fp)
    .bind(stale_ts)
    .bind(stale_ts)
    .execute(host.store.pool())
    .await
    .expect("insert stale task");

    // Queue an unacked outbox message directly so maintenance_tick flushes it.
    host.store
        .enqueue_to(
            "out-maint-1",
            PROJECT_ID,
            Some(&peer.device_fp),
            b"hello-outbox",
        )
        .await
        .expect("enqueue_to");

    let report1 = maintenance_tick(&host).await.expect("maintenance_tick 1");
    assert_eq!(report1.renewed_leases, 1);
    assert_eq!(report1.stalled_tasks, vec!["t-stale".to_owned()]);
    assert!(report1.outbox_flushed >= 1);
    assert_eq!(report1.active_tasks, 2);
    assert_eq!(report1.online_peers, 1);
    assert!(!report1.killed);

    let renewed_lease = host
        .store
        .lease_get(PROJECT_ID, "src/maintained.rs")
        .await
        .expect("lease_get")
        .expect("lease exists");
    assert!(renewed_lease.expires_at > initial_lease.expires_at);

    let telemetry_count: i64 = sqlx::query(
        "SELECT COUNT(*) AS cnt FROM telemetry_events WHERE project_id = ? AND kind = 'task_stalled'",
    )
    .bind(PROJECT_ID)
    .fetch_one(host.store.pool())
    .await
    .expect("telemetry query")
    .try_get("cnt")
    .expect("cnt");
    assert_eq!(telemetry_count, 1);

    // Second tick must not duplicate `task_stalled` for the same stale `updated_at`.
    let report2 = maintenance_tick(&host).await.expect("maintenance_tick 2");
    assert!(report2.stalled_tasks.is_empty());
}

#[tokio::test]
async fn worker_task_accept_renews_lease_and_submit_propagates_evidence_without_sql_seeding() {
    let relay = Relay::new();
    let (host, _host_dir) = make_node(&relay).await;
    let (worker, _worker_dir) = make_node(&relay).await;
    pair_nodes(&host, &worker, &relay, PROJECT_ID).await;

    let wf = workflow_run(
        &host,
        WorkflowRunParams {
            mode: "teamwork".into(),
            goal: "Worker lease and evidence propagation".into(),
            project_id: PROJECT_ID.into(),
            peers: vec![worker.device_fp.clone()],
            owned_paths: vec!["src/worker_unit.rs".into()],
            subtasks: vec![],
            max_rounds: None,
            turn_budget: None,
            channel: None,
        },
    )
    .await
    .expect("workflow_run teamwork");
    let task_id = wf.subtasks[0].task_id.clone().expect("task_id");

    // Deliver task proposal + goal to worker without any manual SQL seeding.
    let _worker_rx = deliver_all_from_relay(&worker, &relay).await;

    let assignee_after_proposal: Option<String> =
        sqlx::query_scalar("SELECT assignee_fp FROM tasks WHERE task_id = ?")
            .bind(&task_id)
            .fetch_one(worker.store.pool())
            .await
            .expect("query worker task");
    assert_eq!(
        assignee_after_proposal.as_deref(),
        Some(worker.device_fp.as_str())
    );

    // Worker acquires short lease, accepts task, and marks it active.
    let lease_res = worker
        .call(
            "peerpact_lease_acquire",
            &json!({"project_id": PROJECT_ID, "rel_path": "src/worker_unit.rs", "ttl_s": 5}),
        )
        .await;
    assert!(mcp::is_ok(&lease_res), "lease_acquire failed: {lease_res}");
    let initial_lease = worker
        .store
        .lease_get(PROJECT_ID, "src/worker_unit.rs")
        .await
        .expect("lease_get")
        .expect("lease exists");

    let accept_res = worker
        .call("peerpact_task_accept", &json!({"task_id": task_id}))
        .await;
    assert!(mcp::is_ok(&accept_res), "task_accept failed: {accept_res}");

    let update_res = worker
        .call("peerpact_task_update", &json!({"task_id": task_id}))
        .await;
    assert!(mcp::is_ok(&update_res), "task_update failed: {update_res}");

    // Worker's own maintenance_tick must renew its active task's lease!
    let maint = maintenance_tick(&worker)
        .await
        .expect("worker maintenance_tick");
    assert_eq!(
        maint.renewed_leases, 1,
        "worker maintenance_tick must renew its active lease"
    );
    let renewed_lease = worker
        .store
        .lease_get(PROJECT_ID, "src/worker_unit.rs")
        .await
        .expect("lease_get after tick")
        .expect("lease still exists");
    assert!(renewed_lease.expires_at > initial_lease.expires_at);

    // Worker submits with evidence -> host receives it via relay and populates SubtaskPlan.evidence!
    let evidence_text = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa cargo test worker_unit passed";
    let submit_res = worker
        .call(
            "peerpact_task_submit",
            &json!({"task_id": task_id, "evidence": evidence_text}),
        )
        .await;
    assert!(mcp::is_ok(&submit_res), "task_submit failed: {submit_res}");

    let _host_rx = deliver_all_from_relay(&host, &relay).await;
    let host_status = workflow_status(&host, &wf.workflow_id, Some(PROJECT_ID))
        .await
        .expect("host workflow_status");
    assert_eq!(host_status.subtasks[0].state, "submitted");
    assert_eq!(
        host_status.subtasks[0].evidence.as_deref(),
        Some(evidence_text)
    );

    let verify_res = host
        .call("peerpact_task_verify", &json!({"task_id": task_id}))
        .await;
    assert!(mcp::is_ok(&verify_res), "task_verify failed: {verify_res}");
    let done_status = workflow_status(&host, &wf.workflow_id, Some(PROJECT_ID))
        .await
        .expect("done workflow_status");
    assert_eq!(done_status.state, "completed");
    assert_eq!(done_status.subtasks[0].state, "verified");
    assert_eq!(
        done_status.subtasks[0].evidence.as_deref(),
        Some(evidence_text)
    );
}
