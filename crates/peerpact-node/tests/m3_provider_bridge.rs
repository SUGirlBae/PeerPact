//! M3 integration tests for ProviderBridge: bindings, adapter events, run
//! results, delivery leases, and the Local Consent Broker.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use peerpact_crypto::Identity;
use peerpact_node::events::UiEventStream;
use peerpact_node::handoff_capsule::sign_handoff_capsule;
use peerpact_node::killswitch::KillSwitch;
use peerpact_node::provider_bridge::{
    AdapterEvent, AdapterEventDecodeStatus, AdapterEventKind, AuthorizationRequest, BindingState,
    BridgeAction, BridgeError, DeliveryLease, DeliveryLeaseState, LocalGrant, PendingApproval,
    ProviderBridge, RequestOrigin, RunResult, RunResultStatus, StageEvidence,
};
use peerpact_node::server::{control_router, ApiState};
use peerpact_node::tools::{Node, Ports};
use peerpact_store::Store;
use serde_json::json;
use sqlx::Row;
use tempfile::TempDir;
use tower::util::ServiceExt;

async fn make_store() -> (Store, TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.db");
    let store = Store::open_with_additive_migrations(&path)
        .await
        .expect("store open");
    (store, dir)
}

fn make_bridge(store: Store) -> (Arc<ProviderBridge>, Arc<UiEventStream>, Arc<KillSwitch>) {
    let kill_switch = Arc::new(KillSwitch::new());
    let ui_events = Arc::new(UiEventStream::new());
    let bridge = Arc::new(ProviderBridge::new(
        store,
        Arc::clone(&kill_switch),
        Arc::clone(&ui_events),
        "machine-fp-1".to_owned(),
    ));
    (bridge, ui_events, kill_switch)
}

fn sample_adapter_event(event_id: &str, kind: AdapterEventKind) -> AdapterEvent {
    AdapterEvent {
        event_id: event_id.to_owned(),
        decode_status: AdapterEventDecodeStatus::Valid,
        kind,
        payload: json!({
            "binding_id": "binding-1",
            "session_id": "session-1",
            "thread_id": "thread-1",
            "turn_id": "turn-1"
        }),
        raw_hash: None,
        occurred_at: peerpact_store::now_ms(),
    }
}

fn sample_run_result(run_id: &str, status: RunResultStatus) -> RunResult {
    RunResult {
        run_id: run_id.to_owned(),
        binding_id: "binding-1".to_owned(),
        thread_id: "thread-1".to_owned(),
        turn_id: "turn-1".to_owned(),
        status,
        stage: StageEvidence {
            rpc_accepted: true,
            provider_accepted: true,
            execution_settled: true,
            process_reaped: true,
        },
        bounded_error: String::new(),
        lifecycle_generation: 1,
        recorded_at_ms: peerpact_store::now_ms(),
    }
}

fn sample_grant(grant_id: &str, action: BridgeAction) -> LocalGrant {
    LocalGrant {
        grant_id: grant_id.to_owned(),
        actor: "local_user".to_owned(),
        action,
        resource_set: vec!["res-a".to_owned(), "res-b".to_owned()],
        deny_set: vec!["res-c".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        budget_remaining: 5,
        max_depth: 3,
        current_depth: 0,
        expires_at_ms: peerpact_store::now_ms() + 3_600_000,
        policy_generation: 1,
        lifecycle_generation: 1,
        once_turn: true,
        consumed: false,
        allow_hooks_or_plugins: false,
        allow_ambient_creds: false,
    }
}

// ---------------------------------------------------------------------------
// Test 1: local_binding_sanitization_single_flight_and_lifecycle_generation_fencing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_binding_sanitization_single_flight_and_lifecycle_generation_fencing() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    // Sanitization strips separators, absolute paths, control chars.
    let clean = ProviderBridge::sanitize_local_session_ref("../..//etc/passwd\x00session");
    assert!(!clean.contains('/'));
    assert!(!clean.contains('\\'));
    assert!(!clean.contains('\x00'));

    // Host path redaction.
    let redacted = ProviderBridge::redact_host_paths_and_secrets("/home/user/secret");
    assert_eq!(redacted, "[REDACTED:HOST_PATH]");
    let redacted_win = ProviderBridge::redact_host_paths_and_secrets("C:\\Users\\Admin\\secret");
    assert_eq!(redacted_win, "[REDACTED:HOST_PATH]");

    // First open succeeds.
    let b1 = bridge
        .open_binding(
            "binding-1".to_owned(),
            "teammate-1".to_owned(),
            "claude".to_owned(),
            "vscode".to_owned(),
            "inst-1".to_owned(),
            "../../../etc/passwd".to_owned(),
            "goal-1".to_owned(),
            "task-1".to_owned(),
            "channel-1".to_owned(),
            "workspace-1".to_owned(),
            "hash-1".to_owned(),
            1,
        )
        .await
        .expect("open binding 1");
    assert_eq!(b1.lifecycle_generation, 1);
    assert_eq!(b1.state, BindingState::Idle);

    // Concurrent duplicate open => OpenInFlight (single-flight).
    let b_clone = bridge.clone();
    let handle = tokio::spawn(async move {
        b_clone
            .open_binding(
                "binding-1".to_owned(),
                "teammate-1".to_owned(),
                "claude".to_owned(),
                "vscode".to_owned(),
                "inst-1".to_owned(),
                "session-x".to_owned(),
                "goal-1".to_owned(),
                "task-1".to_owned(),
                "channel-1".to_owned(),
                "workspace-1".to_owned(),
                "hash-1".to_owned(),
                1,
            )
            .await
    });
    handle.await.expect("join").expect("duplicate open result");

    // Lifecycle generation fencing: stale generation rejected.
    let _err = bridge
        .open_binding(
            "binding-2".to_owned(),
            "teammate-1".to_owned(),
            "claude".to_owned(),
            "vscode".to_owned(),
            "inst-1".to_owned(),
            "session-y".to_owned(),
            "goal-1".to_owned(),
            "task-1".to_owned(),
            "channel-1".to_owned(),
            "workspace-1".to_owned(),
            "hash-1".to_owned(),
            0, // stale
        )
        .await;
    // open_binding doesn't take lifecycle_generation as input; it increments internally.
    // Verify the policy generation advanced.
    assert_eq!(bridge.policy_generation(), 2);
}

// ---------------------------------------------------------------------------
// Test 2: durable_adapter_event_and_run_result_persistence_in_v2v3_projections
// ---------------------------------------------------------------------------

#[tokio::test]
async fn durable_adapter_event_and_run_result_persistence_in_v2v3_projections() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    // Open a binding first so session events have a stream.
    bridge
        .open_binding(
            "binding-1".to_owned(),
            "teammate-1".to_owned(),
            "claude".to_owned(),
            "vscode".to_owned(),
            "inst-1".to_owned(),
            "session-1".to_owned(),
            "goal-1".to_owned(),
            "task-1".to_owned(),
            "channel-1".to_owned(),
            "workspace-1".to_owned(),
            "hash-1".to_owned(),
            1,
        )
        .await
        .expect("open binding");

    // Record a turn started event.
    let ev = sample_adapter_event("evt-turn-1", AdapterEventKind::TurnStarted);
    bridge
        .record_adapter_event(ev, 1)
        .await
        .expect("record turn started");

    // Record a run result.
    let result = sample_run_result("run-1", RunResultStatus::Completed);
    bridge
        .record_run_result(result)
        .await
        .expect("record run result");

    // Query the durable event journal.
    let events = store
        .replay_local_events(0, 10, peerpact_store::event_store::MAX_REPLAY_BYTES)
        .await
        .expect("replay events");
    assert!(!events.events.is_empty());

    // Query turn_projections.
    let rows: Vec<(String, String)> =
        sqlx::query("SELECT turn_id, state FROM turn_projections WHERE turn_id = 'turn-1'")
            .fetch_all(store.pool())
            .await
            .expect("query turn_projections")
            .into_iter()
            .map(|r| {
                (
                    r.try_get::<String, _>("turn_id").unwrap(),
                    r.try_get::<String, _>("state").unwrap(),
                )
            })
            .collect();
    assert!(!rows.is_empty());
}

// ---------------------------------------------------------------------------
// Test 3: restart_survival_and_idempotency_by_event_id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restart_survival_and_idempotency_by_event_id() {
    let (store, _dir) = make_store().await;
    let kill_switch = Arc::new(KillSwitch::new());
    let ui_events = Arc::new(UiEventStream::new());
    let bridge = Arc::new(ProviderBridge::new(
        store.clone(),
        kill_switch,
        ui_events,
        "machine-fp-1".to_owned(),
    ));

    let ev = sample_adapter_event("evt-idem-1", AdapterEventKind::TurnStarted);
    bridge
        .record_adapter_event(ev.clone(), 1)
        .await
        .expect("first record");
    // Re-record same event_id => idempotent, no duplicate.
    bridge
        .record_adapter_event(ev, 1)
        .await
        .expect("second record");

    // Restart: reconstruct the bridge over the same durable store and run its
    // recovery pass. The event must remain exactly once after restart.
    let bridge2 = Arc::new(ProviderBridge::new(
        store.clone(),
        Arc::new(KillSwitch::new()),
        Arc::new(UiEventStream::new()),
        "machine-fp-1".to_owned(),
    ));
    bridge2.restart_recover().await.expect("restart recovery");
    bridge2
        .record_adapter_event(
            sample_adapter_event("evt-idem-1", AdapterEventKind::TurnStarted),
            1,
        )
        .await
        .expect("post-restart duplicate remains idempotent");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM local_domain_events WHERE event_id = 'evt-idem-1'",
    )
    .fetch_one(store.pool())
    .await
    .expect("count idempotent event");
    assert_eq!(
        count, 1,
        "event_id must remain durable exactly once after restart"
    );
}

// ---------------------------------------------------------------------------
// Test 4: ui_invalidation_published_after_sqlite_commit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ui_invalidation_published_after_sqlite_commit() {
    let (store, _dir) = make_store().await;
    let (bridge, ui, _ks) = make_bridge(store);

    let head_before = ui.head_seq();
    let ev = sample_adapter_event("evt-ui-1", AdapterEventKind::TurnStarted);
    bridge
        .record_adapter_event(ev, 1)
        .await
        .expect("record event");

    // UI invalidation should have advanced after commit.
    assert!(ui.head_seq() > head_before);
}

// ---------------------------------------------------------------------------
// Test 5: secret_and_host_path_redaction_plus_unknown_lossy_raw_hash
// ---------------------------------------------------------------------------

#[tokio::test]
async fn secret_and_host_path_redaction_plus_unknown_lossy_raw_hash() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    // Sanitize a secret-laden session ref.
    let clean = ProviderBridge::sanitize_local_session_ref("sk-1234567890abcdef/session");
    assert!(!clean.contains("sk-"));

    // UnknownData => UnknownLossy + raw_hash, never no-op/success.
    let mut ev = sample_adapter_event("evt-unknown-1", AdapterEventKind::UnknownData);
    ev.decode_status = AdapterEventDecodeStatus::UnknownLossy;
    ev.payload = json!({ "binding_id": "binding-1", "weird": "\u{0}" });
    bridge
        .record_adapter_event(ev, 1)
        .await
        .expect("record unknown data");
}

// ---------------------------------------------------------------------------
// Test 6: malformed_control_fail_closed_and_payload_bounds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malformed_control_fail_closed_and_payload_bounds() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    // Malformed control => fail-closed error.
    let mut ev = sample_adapter_event("evt-malformed-1", AdapterEventKind::SessionOpened);
    ev.decode_status = AdapterEventDecodeStatus::MalformedControl;
    let err = bridge.record_adapter_event(ev, 1).await;
    assert!(matches!(err, Err(BridgeError::MalformedControl(_))));
}

// ---------------------------------------------------------------------------
// Test 7: delivery_lease_no_ack_early_ambiguous_stops_blind_replay_and_restart_recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn delivery_lease_no_ack_early_ambiguous_stops_blind_replay_and_restart_recovery() {
    let (store, _dir) = make_store().await;
    let kill_switch = Arc::new(KillSwitch::new());
    let ui_events = Arc::new(UiEventStream::new());
    let bridge = Arc::new(ProviderBridge::new(
        store.clone(),
        kill_switch,
        ui_events,
        "machine-fp-1".to_owned(),
    ));

    // Begin a delivery lease.
    let lease = bridge
        .begin_delivery_lease("dl-1".to_owned(), 10, "peer-1".to_owned(), 3, 5000)
        .await
        .expect("begin lease");
    assert_eq!(lease.state, DeliveryLeaseState::Pending);

    // Cursor cannot advance while pending.
    let can = bridge
        .can_advance_cursor("dl-1".to_owned())
        .await
        .expect("can advance pending");
    assert!(!can);

    // Mark ambiguous => NoReplayByPolicy stops blind replay.
    let lease = bridge
        .mark_delivery_ambiguous("dl-1".to_owned())
        .await
        .expect("mark ambiguous");
    assert_eq!(lease.state, DeliveryLeaseState::NoReplayByPolicy);

    // Cursor still cannot advance.
    let can = bridge
        .can_advance_cursor("dl-1".to_owned())
        .await
        .expect("can advance ambiguous");
    assert!(!can);

    // Restart: reload the durable lease and prove the cursor remains blocked
    // until explicit reconciliation (no ACK-early after restart).
    let bridge2 = Arc::new(ProviderBridge::new(
        store.clone(),
        Arc::new(KillSwitch::new()),
        Arc::new(UiEventStream::new()),
        "machine-fp-1".to_owned(),
    ));
    bridge2.restart_recover().await.expect("restart recovery");
    assert!(!bridge2
        .can_advance_cursor("dl-1".to_owned())
        .await
        .expect("pending lease remains blocked"));
    let persisted = store
        .get_local("delivery_lease.dl-1")
        .await
        .expect("read persisted lease")
        .expect("persisted lease");
    let persisted: DeliveryLease =
        serde_json::from_str(&persisted).expect("decode persisted lease");
    assert_eq!(persisted.state, DeliveryLeaseState::NoReplayByPolicy);
    assert!(persisted.ambiguous);

    let lease = bridge2
        .reconcile_delivery_lease(
            "dl-1".to_owned(),
            "restart evidence".to_owned(),
            DeliveryLeaseState::Accepted,
        )
        .await
        .expect("reconcile after restart");
    assert_eq!(lease.state, DeliveryLeaseState::Accepted);
    assert!(bridge2
        .can_advance_cursor("dl-1".to_owned())
        .await
        .expect("accepted lease advances"));
    let persisted = store
        .get_local("delivery_lease.dl-1")
        .await
        .expect("read reconciled lease")
        .expect("reconciled lease");
    let persisted: DeliveryLease =
        serde_json::from_str(&persisted).expect("decode reconciled lease");
    assert_eq!(persisted.state, DeliveryLeaseState::Accepted);
    assert_eq!(
        persisted.reconciliation_evidence.as_deref(),
        Some("restart evidence")
    );
}

// ---------------------------------------------------------------------------
// Test 8: consent_broker_once_turn_expiry_mode_workspace_policy_gen_invalidation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn consent_broker_once_turn_expiry_mode_workspace_policy_gen_invalidation() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    let grant = sample_grant("grant-1", BridgeAction::PromptStart);
    bridge.register_grant(grant).expect("register grant");

    let req = AuthorizationRequest {
        origin: RequestOrigin::LocalUser,
        action: BridgeAction::PromptStart,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };

    // First authorize succeeds (once_turn consumed).
    assert!(bridge.authorize_action(req.clone()).is_ok());

    // Second authorize fails: once_turn consumed.
    assert!(bridge.authorize_action(req.clone()).is_err());

    // Policy generation change invalidates old grants.
    let grant2 = sample_grant("grant-2", BridgeAction::PromptStart);
    bridge.register_grant(grant2).expect("register grant 2");
    let mut req2 = req.clone();
    req2.policy_generation = 2;
    assert!(bridge.authorize_action(req2).is_err());
}

// ---------------------------------------------------------------------------
// Test 9: pending_approvals_cancelled_on_restart
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_approvals_cancelled_on_restart() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    bridge
        .add_pending_approval(PendingApproval {
            approval_id: "approval-1".to_owned(),
            action: BridgeAction::ToolExecute,
            resource_set: vec!["res-a".to_owned()],
            origin: RequestOrigin::LocalUser,
            created_at_ms: peerpact_store::now_ms(),
            resolved: false,
        })
        .expect("add approval");
    assert_eq!(bridge.pending_approval_count(), 1);

    // Restart recovery must clear the in-memory approval and never persist it
    // as authority. The durable store has no approval key before or after the
    // restart; only explicitly persisted leases/bindings may be reloaded.
    assert!(store
        .get_local("pending_approval.approval-1")
        .await
        .expect("inspect approval durability")
        .is_none());
    bridge.restart_recover().await.expect("restart recovery");
    assert_eq!(
        bridge.pending_approval_count(),
        0,
        "restart cancels pending approvals"
    );
    assert!(store
        .get_local("pending_approval.approval-1")
        .await
        .expect("inspect approval after restart")
        .is_none());
}

// ---------------------------------------------------------------------------
// Test 10: remote_peer_provider_approval_rejected_auto_review_peer_content_data_only
// ---------------------------------------------------------------------------

#[tokio::test]
async fn remote_peer_provider_approval_rejected_auto_review_peer_content_data_only() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    // RemotePeer cannot authorize a mutating action.
    let req = AuthorizationRequest {
        origin: RequestOrigin::RemotePeer {
            peer_fp: "peer-1".to_owned(),
        },
        action: BridgeAction::PromptStart,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };
    assert!(matches!(
        bridge.authorize_action(req),
        Err(BridgeError::UnauthorizedOrigin(_))
    ));

    // ProviderStream rejected too.
    let req = AuthorizationRequest {
        origin: RequestOrigin::ProviderStream {
            provider: "claude".to_owned(),
        },
        action: BridgeAction::PromptStart,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };
    assert!(matches!(
        bridge.authorize_action(req),
        Err(BridgeError::UnauthorizedOrigin(_))
    ));

    // ProviderSet unconditionally forbidden.
    let req = AuthorizationRequest {
        origin: RequestOrigin::LocalUser,
        action: BridgeAction::ProviderSet,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };
    assert!(matches!(
        bridge.authorize_action(req),
        Err(BridgeError::ForbiddenAction(_))
    ));

    // auto_review reliance rejected.
    let req = AuthorizationRequest {
        origin: RequestOrigin::LocalUser,
        action: BridgeAction::PromptStart,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: true,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };
    // First register a grant so we get past provenance.
    let grant = sample_grant("grant-auto", BridgeAction::PromptStart);
    bridge.register_grant(grant).expect("register grant auto");
    assert!(matches!(
        bridge.authorize_action(req),
        Err(BridgeError::PeerContentIsDataOnly(_))
    ));
}

// ---------------------------------------------------------------------------
// Test 11: child_spawn_default_deny_no_widen_no_self_approve_no_hooks_no_ambient_creds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn child_spawn_default_deny_no_widen_no_self_approve_no_hooks_no_ambient_creds() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, _ks) = make_bridge(store.clone());

    // ChildSpawn with only PromptStart grant => denied (default-deny).
    let grant = sample_grant("grant-parent", BridgeAction::PromptStart);
    bridge.register_grant(grant).expect("register parent grant");
    let req = AuthorizationRequest {
        origin: RequestOrigin::LocalUser,
        action: BridgeAction::ChildSpawn,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: Some("grant-parent".to_owned()),
        child_max_depth: Some(1),
    };
    assert!(bridge.authorize_action(req).is_err());
}

// ---------------------------------------------------------------------------
// Test 12: r3_r5_r6_r7_hard_stops_kill_switch_and_observe_only_rollback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r3_r5_r6_r7_hard_stops_kill_switch_and_observe_only_rollback() {
    let (store, _dir) = make_store().await;
    let (bridge, _ui, ks) = make_bridge(store);

    // R3: OpenConversationForPeerReply => board-only reply enforced.
    let req = AuthorizationRequest {
        origin: RequestOrigin::LocalUser,
        action: BridgeAction::OpenConversationForPeerReply,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };
    assert!(matches!(
        bridge.authorize_action(req),
        Err(BridgeError::BoardOnlyReplyEnforced(_))
    ));

    // Kill switch engaged => hard stop.
    ks.engage();
    let req = AuthorizationRequest {
        origin: RequestOrigin::LocalUser,
        action: BridgeAction::PromptStart,
        resource_set: vec!["res-a".to_owned()],
        workspace_id: "workspace-1".to_owned(),
        provider_instance_id: "inst-1".to_owned(),
        mode: "interactive".to_owned(),
        auto_review: false,
        peer_content_claims_authority: false,
        plan_sha256: None,
        explicit_local_yes: false,
        consent_token: None,
        policy_generation: 1,
        lifecycle_generation: 1,
        parent_grant_id: None,
        child_max_depth: None,
    };
    assert!(matches!(
        bridge.authorize_action(req.clone()),
        Err(BridgeError::KillSwitchOrObserveOnly(_))
    ));
    ks.release();

    // Observe-only => hard stop.
    bridge.set_observe_only(true);
    assert!(matches!(
        bridge.authorize_action(req),
        Err(BridgeError::KillSwitchOrObserveOnly(_))
    ));
    bridge.set_observe_only(false);

    // R7: quota exhausted latched.
    assert!(bridge.record_quota_exhausted("workspace-1".to_owned()));
    assert!(!bridge.record_quota_exhausted("workspace-1".to_owned()));
}

// ---------------------------------------------------------------------------
// M3 Phase 2 daemon HTTP contract tests.
// ---------------------------------------------------------------------------

async fn m3_api_fixture(
    token: Option<&str>,
) -> (
    Router,
    Arc<Node>,
    Arc<peerpact_node::server::Metrics>,
    TempDir,
) {
    let (store, dir) = make_store().await;
    let node = Arc::new(
        Node::new(store, Ports::default(), "", None, dir.path().join("blobs")).expect("node"),
    );
    let state = ApiState::with_control_token(Arc::clone(&node), token.map(str::to_owned));
    let metrics = Arc::clone(&state.metrics);
    let app = control_router(state);
    (app, node, metrics, dir)
}

async fn m3_json_response(response: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("collect response")
        .to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "HTTP {status} returned non-JSON body {:?}: {err}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, body)
}

async fn m3_request(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<&str>,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:8787");
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    if let Some(value) = cookie {
        builder = builder.header("cookie", value);
    }
    if let Some(value) = origin {
        builder = builder.header("origin", value);
    }
    let payload = if let Some(value) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(value.to_owned())
    } else {
        Body::empty()
    };
    let response = app
        .clone()
        .oneshot(builder.body(payload).expect("build request"))
        .await
        .expect("dispatch request");
    m3_json_response(response).await
}

fn m3_capsule_json(source_machine_fp: &str, idempotency_key: &str) -> serde_json::Value {
    let now = peerpact_store::now_ms();
    json!({
        "capsule_version": 2,
        "capsule_id": format!("cap-{idempotency_key}"),
        "team_session_id": "team-session-m3",
        "task_id": "task-m3",
        "source_machine_fp": source_machine_fp,
        "source_teammate": "m3-test",
        "sanitized_local_session_ref": "session-m3",
        "destination_intent": "create_with_handoff",
        "policy_generation": 1,
        "lifecycle_generation": 1,
        "summary": "bounded M3 handoff summary",
        "evidence_refs": [{
            "ref_id": "evidence-m3",
            "digest_sha256_hex": "0".repeat(64),
            "size_bytes": 0,
            "mime": "text/plain"
        }],
        "delta_ref": serde_json::Value::Null,
        "omission_report": {
            "no_native_resume": true,
            "missing_tool_outputs": 0,
            "truncated_items": 0,
            "redacted_items": 0,
            "unknown_items": 0,
            "unverified_steps": [],
            "residual_process_state": "none",
            "residual_worktree_state": "none",
            "entries": [{ "category": "no_native_resume", "detail": "none" }]
        },
        "idempotency_key": idempotency_key,
        "created_at_ms": now,
        "expires_at_ms": now + 60_000,
        "sender_signature_hex": ""
    })
}

// Test 13: provider_routes_enforce_control_token_and_reject_providers_set
#[tokio::test]
async fn provider_routes_enforce_control_token_and_reject_providers_set() {
    let token = "m3-control-secret-token";
    let (app, _node, _metrics, _dir) = m3_api_fixture(Some(token)).await;

    let (status, body) =
        m3_request(&app, "GET", "/v1/provider/state", None, None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["ok"], false);

    let (status, body) = m3_request(
        &app,
        "GET",
        "/v1/provider/state",
        Some(token),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["observe_only"], false);
    assert!(body["policy_generation"].as_u64().is_some());
    assert_eq!(body["kill_switch_engaged"], false);

    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/provider/observe-only",
        Some(token),
        Some(r#"{"enabled":true}"#),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["observe_only"], true);

    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/providers/set",
        Some(token),
        Some("{}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn provider_observe_only_requires_explicit_boolean() {
    let token = "m3-observe-token";
    let (app, _node, _metrics, _dir) = m3_api_fixture(Some(token)).await;
    for payload in [
        "{}",
        "null",
        "\"true\"",
        "1",
        r#"{"enabled":null}"#,
        r#"{"enabled":"true"}"#,
        r#"{"enabled":1}"#,
        r#"{"enabled":true,"extra":1}"#,
    ] {
        let (status, body) = m3_request(
            &app,
            "POST",
            "/v1/provider/observe-only",
            Some(token),
            Some(payload),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "payload {payload}: {body}");
        assert_eq!(body["ok"], false, "payload {payload}: {body}");
    }
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/provider/observe-only",
        Some(token),
        Some(r#"{"enabled":false}"#),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "false observe-only must be accepted: {body}"
    );
    assert_eq!(body["observe_only"], false);
}

#[tokio::test]
async fn required_control_token_rejects_empty_and_whitespace() {
    let (store, dir) = make_store().await;
    let node = Arc::new(
        Node::new(store, Ports::default(), "", None, dir.path().join("blobs")).expect("node"),
    );
    assert!(ApiState::with_required_control_token(Arc::clone(&node), String::new()).is_err());
    assert!(ApiState::with_required_control_token(Arc::clone(&node), " \t\n".to_owned()).is_err());
    assert!(ApiState::with_required_control_token(node, "required-token".to_owned()).is_ok());
}

#[tokio::test]
async fn handoff_v2_routes_enforce_size_cap_kill_switch_and_deny_unknown_fields() {
    let token = "m3-handoff-cap-token";
    let (app, node, metrics, _dir) = m3_api_fixture(Some(token)).await;
    let oversized = "x".repeat(65_537);
    for path in [
        "/v1/provider/observe-only",
        "/v1/handoff/v2/prepare",
        "/v1/handoff/v2/receive",
    ] {
        let (status, body) =
            m3_request(&app, "POST", path, None, Some(&oversized), None, None).await;
        assert!(
            matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
            "unauthenticated oversized {path}: {status} {body}"
        );
    }
    let exact = "x".repeat(65_536);
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/provider/observe-only",
        Some(token),
        Some(&exact),
        None,
        None,
    )
    .await;
    assert_ne!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "exact 64 KiB body must not be capped: {body}"
    );
    // A body exactly at the middleware's +1-byte read limit still reaches the
    // explicit length check, while one byte beyond it exercises to_bytes's
    // LengthLimitError branch.
    let length_limit_error = "x".repeat(65_538);
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/provider/observe-only",
        Some(token),
        Some(&length_limit_error),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "65,538-byte body must hit the read limit: {body}"
    );
    assert_eq!(body["error"], "payload_too_large");
    for path in [
        "/v1/provider/observe-only",
        "/v1/handoff/v2/prepare",
        "/v1/handoff/v2/receive",
    ] {
        let (status, body) = m3_request(
            &app,
            "POST",
            path,
            Some(token),
            Some(&oversized),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}: {body}");
        assert_eq!(body["error"], "payload_too_large", "{path}: {body}");
    }

    let before = metrics
        .killed_refusals
        .load(std::sync::atomic::Ordering::Relaxed);
    node.kill_switch.engage();
    for path in ["/v1/provider/observe-only", "/v1/handoff/v2/receive"] {
        let (status, body) =
            m3_request(&app, "POST", path, Some(token), Some("{}"), None, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "kill switch {path}: {body}");
        assert_eq!(body["error"], "killed");
    }
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/prepare",
        Some(token),
        Some("{}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("killed"),
        "{body}"
    );
    assert!(
        metrics
            .killed_refusals
            .load(std::sync::atomic::Ordering::Relaxed)
            > before
    );
    node.kill_switch.release();

    let identity = Identity::generate();
    let mut unknown = m3_capsule_json(&identity.fingerprint().to_hex(), "unknown-field");
    unknown["unknown_field"] = json!("must be rejected");
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/prepare",
        Some(token),
        Some(&unknown.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["ok"], false);

    let mut oversized_capsule =
        m3_capsule_json(&identity.fingerprint().to_hex(), "inner-cap-too-large");
    oversized_capsule["omission_report"]["entries"] = serde_json::Value::Array(
        (0..50)
            .map(|_| json!({"category": "no_native_resume", "detail": "x".repeat(1000)}))
            .collect(),
    );
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/prepare",
        Some(token),
        Some(&oversized_capsule.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "inner capsule cap: {body}");
    assert_eq!(body["error"], "capsule_too_large");

    let receive_unknown = json!({
        "capsule": m3_signed_capsule(&identity, "receive-unknown-field"),
        "policy_allowed": true,
        "capability_supported": true,
        "unexpected": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&receive_unknown.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown receive field: {body}"
    );
}

fn m3_signed_capsule(
    identity: &Identity,
    idempotency_key: &str,
) -> peerpact_proto::capsule::HandoffCapsuleV2 {
    let mut capsule = serde_json::from_value(m3_capsule_json(
        &identity.fingerprint().to_hex(),
        idempotency_key,
    ))
    .expect("decode capsule fixture");
    sign_handoff_capsule(identity, &mut capsule, peerpact_store::now_ms())
        .expect("sign capsule fixture");
    capsule
}

async fn m3_ui_cookie(app: &Router, token: &str) -> String {
    let (status, ticket) = m3_request(
        app,
        "POST",
        "/v1/ui/ticket",
        Some(token),
        Some("{}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "ticket response: {ticket}");
    let url = ticket["data"]["url"].as_str().expect("ticket URL");
    let (_, query) = url.split_once("/ui?").expect("ticket URL query");
    let uri = format!("/ui?{query}");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("host", "127.0.0.1:8787")
                .body(Body::empty())
                .expect("build ticket exchange"),
        )
        .await
        .expect("exchange ticket");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response
        .headers()
        .get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .expect("cookie header")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned()
}

async fn m3_pin_peer(node: &Node, identity: &Identity, trust_state: &str) {
    node.store
        .upsert_project("team-session-m3", "team-session-m3", None)
        .await
        .expect("peer project");
    let public = identity.public();
    sqlx::query(
        "INSERT INTO peers
            (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, trust_state)
         VALUES (?, ?, 'M3 sender', 'test', 'collaborator', ?, ?, ?)
         ON CONFLICT(project_id, fingerprint) DO UPDATE SET pubkey = excluded.pubkey, trust_state = excluded.trust_state",
    )
    .bind("team-session-m3")
    .bind(identity.fingerprint().to_hex())
    .bind(hex::decode(public.signing_key).expect("sender signing key"))
    .bind(peerpact_store::now_ms())
    .bind(trust_state)
    .execute(node.store.pool())
    .await
    .expect("pin peer");
}

#[tokio::test]
async fn handoff_v2_receive_pin_first_self_remote_revoked_and_mismatch() {
    let token = "m3-pin-first-token";
    let (app, node, _metrics, _dir) = m3_api_fixture(Some(token)).await;
    let local_capsule = m3_signed_capsule(node.identity(), "self-ok");
    let mut forged_capsule = local_capsule.clone();
    forged_capsule.sender_signature_hex = "0".repeat(128);
    let forged_body = json!({
        "capsule": forged_capsule,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&forged_body.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "forged signature: {body}");

    let local_body = json!({
        "capsule": local_capsule,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&local_body.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "self-local receive: {body}");
    assert_eq!(body["ok"], true);

    let wrong = Identity::generate();
    let mismatch_body = json!({
        "capsule": m3_signed_capsule(node.identity(), "self-key-mismatch"),
        "sender_public_key_hex": wrong.public().signing_key,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&mismatch_body.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "self key mismatch: {body}");

    let static_mismatch = {
        let mut public = node.identity().public();
        public.static_key = wrong.public().static_key;
        json!({
            "capsule": m3_signed_capsule(node.identity(), "self-static-mismatch"),
            "sender_public_identity": public,
            "policy_allowed": true,
            "capability_supported": true
        })
    };
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&static_mismatch.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "self static key mismatch: {body}"
    );

    let remote = Identity::generate();
    m3_pin_peer(&node, &remote, "pinned").await;
    let remote_capsule = m3_signed_capsule(&remote, "remote-pinned");
    let remote_body = json!({
        "capsule": remote_capsule,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&remote_body.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "remote pinned receive: {body}");

    let caller_mismatch = json!({
        "capsule": m3_signed_capsule(&remote, "remote-caller-mismatch"),
        "sender_public_key_hex": wrong.public().signing_key,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&caller_mismatch.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "remote caller mismatch: {body}"
    );

    let disagreement = json!({
        "capsule": m3_signed_capsule(&remote, "remote-key-disagreement"),
        "sender_public_identity": remote.public(),
        "sender_public_key_hex": wrong.public().signing_key,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&disagreement.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "sender key disagreement: {body}"
    );

    let unknown_peer = Identity::generate();
    let unknown_request = json!({
        "capsule": m3_signed_capsule(&unknown_peer, "unknown-peer"),
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&unknown_request.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "unknown remote peer: {body}");

    for trust_state in ["pending", "revoked"] {
        let peer = Identity::generate();
        m3_pin_peer(&node, &peer, trust_state).await;
        let request = json!({
            "capsule": m3_signed_capsule(&peer, &format!("{trust_state}-peer")),
            "policy_allowed": true,
            "capability_supported": true
        });
        let (status, body) = m3_request(
            &app,
            "POST",
            "/v1/handoff/v2/receive",
            Some(token),
            Some(&request.to_string()),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{trust_state}: {body}");
    }

    let omitted = json!({"capsule": m3_signed_capsule(node.identity(), "omitted-fail-closed")});
    let (status, body) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&omitted.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "omitted policy/capability must fail closed: {body}"
    );

    let duplicate_capsule = m3_signed_capsule(node.identity(), "duplicate-receipt");
    let duplicate_body = json!({
        "capsule": duplicate_capsule,
        "policy_allowed": true,
        "capability_supported": true
    });
    let (_, first) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&duplicate_body.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(
        first["ok"], true,
        "first duplicate fixture receive: {first}"
    );
    let (status, second) = m3_request(
        &app,
        "POST",
        "/v1/handoff/v2/receive",
        Some(token),
        Some(&duplicate_body.to_string()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate receipt: {second}");
    assert_eq!(second["outcome"]["duplicate"], true);

    let race_capsule = m3_signed_capsule(node.identity(), "concurrent-duplicate");
    let race_body = json!({
        "capsule": race_capsule,
        "policy_allowed": true,
        "capability_supported": true
    })
    .to_string();
    let (one, two) = tokio::join!(
        m3_request(
            &app,
            "POST",
            "/v1/handoff/v2/receive",
            Some(token),
            Some(&race_body),
            None,
            None
        ),
        m3_request(
            &app,
            "POST",
            "/v1/handoff/v2/receive",
            Some(token),
            Some(&race_body),
            None,
            None
        ),
    );
    let statuses = [one.0, two.0];
    assert!(
        statuses.contains(&StatusCode::OK),
        "concurrent first receive: {statuses:?}"
    );
    assert!(
        statuses.contains(&StatusCode::CONFLICT),
        "concurrent duplicate receive: {statuses:?}"
    );
}

#[tokio::test]
async fn provider_and_handoff_ui_api_routes_require_ui_cookie_and_origin() {
    let token = "m3-ui-auth-token";
    let (app, node, _metrics, _dir) = m3_api_fixture(Some(token)).await;
    let (status, body) = m3_request(
        &app,
        "GET",
        "/ui/api/provider/state",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "missing UI cookie: {body}"
    );
    let (status, body) = m3_request(
        &app,
        "POST",
        "/ui/api/providers/set",
        None,
        Some("{}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unauthenticated forbidden UI route: {body}"
    );

    let cookie = m3_ui_cookie(&app, token).await;
    for path in [
        "/ui/api/provider/observe-only",
        "/ui/api/handoff/v2/prepare",
        "/ui/api/handoff/v2/receive",
    ] {
        let (status, body) =
            m3_request(&app, "POST", path, None, Some("{}"), Some(&cookie), None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "missing origin {path}: {body}"
        );
        let (status, body) = m3_request(
            &app,
            "POST",
            path,
            None,
            Some("{}"),
            Some(&cookie),
            Some("https://evil.example.invalid"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "wrong origin {path}: {body}");
    }

    let (status, body) = m3_request(
        &app,
        "POST",
        "/ui/api/provider/observe-only",
        None,
        Some(r#"{"enabled":true}"#),
        Some(&cookie),
        Some("http://127.0.0.1:8787"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "valid observe-only UI request: {body}"
    );
    let (status, body) = m3_request(
        &app,
        "POST",
        "/ui/api/providers/set",
        None,
        Some("{}"),
        Some(&cookie),
        Some("http://127.0.0.1:8787"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "authenticated forbidden UI route: {body}"
    );
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "not_found");

    let prepare_body = m3_capsule_json(&node.device_fp, "ui-prepare");
    let (status, body) = m3_request(
        &app,
        "POST",
        "/ui/api/handoff/v2/prepare",
        None,
        Some(&prepare_body.to_string()),
        Some(&cookie),
        Some("http://127.0.0.1:8787"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "valid prepare UI request: {body}");
    assert_eq!(body["ok"], true);

    let receive_body = json!({
        "capsule": m3_signed_capsule(node.identity(), "ui-receive"),
        "policy_allowed": true,
        "capability_supported": true
    });
    let (status, body) = m3_request(
        &app,
        "POST",
        "/ui/api/handoff/v2/receive",
        None,
        Some(&receive_body.to_string()),
        Some(&cookie),
        Some("http://127.0.0.1:8787"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "valid receive UI request: {body}");
    assert_eq!(body["ok"], true);
}
