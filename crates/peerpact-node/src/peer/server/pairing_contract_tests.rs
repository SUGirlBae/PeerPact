//! Issue #11 regression contract: synthetic real pairing, scoped SQLite write
//! failure, and receiver-side trace. No sockets, account lookup, or live relay.
use super::*;
use crate::tools::{Node, Ports};
use crate::{PairingProof, PairingRequest};
use peerpact_store::Store;
use serde_json::{json, Value};

const PROJECT: &str = "w1-issue11-synthetic";
const PROOF_COUNTER: &str = "pairing_proof_received";

struct Fixture {
    host: SharedNode,
    joiner_fp: String,
    proof: PairingProof,
    _dir: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(
        Node::new(
            Store::open(&dir.path().join("host.db")).await.unwrap(),
            Ports::default(),
            "",
            None,
            dir.path().join("host-blobs"),
        )
        .unwrap(),
    );
    let joiner = Node::new(
        Store::open(&dir.path().join("joiner.db")).await.unwrap(),
        Ports::default(),
        "",
        None,
        dir.path().join("joiner-blobs"),
    )
    .unwrap();
    let created = host
        .call(
            "peerpact_pair_create",
            &json!({"project_id": PROJECT, "role": "collaborator"}),
        )
        .await;
    assert!(crate::mcp::is_ok(&created), "fixture pair_create failed");
    let code = created["data"]["code"].as_str().unwrap();
    let opened = joiner
        .call(
            "peerpact_pair_join",
            &json!({"code": code, "project_id": PROJECT}),
        )
        .await;
    assert!(crate::mcp::is_ok(&opened), "fixture pair_join failed");
    let request: PairingRequest =
        serde_json::from_value(opened["data"]["request"].clone()).unwrap();
    // With no GitHub handle, host_complete uses signature-only admission;
    // no external GitHub request or account lookup is needed.
    assert!(request.github_username.is_none());
    let answer = host.host_pair_answer(&request).await.unwrap();
    let joined = joiner
        .call(
            "peerpact_pair_join",
            &json!({
                "code": code,
                "project_id": PROJECT,
                "response": serde_json::to_string(&answer).unwrap(),
            }),
        )
        .await;
    assert!(crate::mcp::is_ok(&joined), "fixture proof generation failed");
    let proof: PairingProof =
        serde_json::from_value(joined["data"]["proof"].clone()).unwrap();
    let f = Fixture {
        host,
        joiner_fp: joiner.device_fp.clone(),
        proof,
        _dir: dir,
    };
    assert_eq!(f.counts().await, (0, 0, 0), "fixture not fresh");
    f
}

impl Fixture {
    // Results are aggregate only; never print identities, proof or row contents.
    async fn counts(&self) -> (i64, i64, i64) {
        let pool = self.host.store.pool();
        let peers = sqlx::query_scalar(
            "SELECT COUNT(*) FROM peers WHERE project_id = ? AND fingerprint = ?",
        )
        .bind(PROJECT)
        .bind(&self.joiner_fp)
        .fetch_one(pool)
        .await
        .unwrap();
        let ok_audit = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE actor = 'peer' AND action = 'pair.host' AND target = ? AND result = 'ok'",
        )
        .bind(&self.joiner_fp)
        .fetch_one(pool)
        .await
        .unwrap();
        let info = sqlx::query_scalar(
            "SELECT COUNT(*) FROM telemetry_events WHERE project_id = ? AND kind = 'pairing' AND severity = 'info'",
        )
        .bind(PROJECT)
        .fetch_one(pool)
        .await
        .unwrap();
        (peers, ok_audit, info)
    }

    fn transport(&self) -> RelayHttpWsTransport {
        // apply_relay_inbound uses the transport's local policy and activity
        // bookkeeping, not an actual HTTP send. No relay is started.
        RelayHttpWsTransport::new(
            "http://127.0.0.1:9",
            PROJECT,
            self.host.device_fp.clone(),
            self.host.device_fp.clone(),
        )
        .unwrap()
    }

    fn inbound(&self, ciphertext: Vec<u8>, seq: u64) -> InboundFrame {
        InboundFrame {
            project_id: PROJECT.to_owned(),
            peer: self.joiner_fp.clone(),
            watermark: seq,
            delivery_seq: seq,
            ciphertext_len: ciphertext.len(),
            ciphertext_hash: blake3::hash(&ciphertext).to_hex().to_string(),
            ciphertext,
        }
    }

    async fn counters(&self) -> Value {
        let report = self.host.connection_report(Some(PROJECT)).await;
        let rows = report["relay_inbound_evidence"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["project_id"], PROJECT);
        rows[0].clone()
    }
}

#[tokio::test]
async fn w1_pairing_positive_control_durable_row_audit_telemetry() {
    let f = fixture().await;
    assert!(f.host.host_pair_complete(&f.proof).await.is_ok());
    assert_eq!(f.counts().await, (1, 1, 1));
}

#[tokio::test]
async fn w1_record_peer_failure_must_not_report_pairing_complete() {
    let f = fixture().await;
    // A deterministic SQLite failure limited to the synthetic test project.
    // It leaves the audit and telemetry tables available and preserves the
    // actual host_pair_complete path. No product seam, retry or timing change.
    sqlx::query(
        "CREATE TRIGGER w1_reject_peer_insert BEFORE INSERT ON peers          WHEN NEW.project_id = 'w1-issue11-synthetic'          BEGIN SELECT RAISE(ABORT, 'w1_fixture_record_peer_failure'); END",
    )
    .execute(f.host.store.pool())
    .await
    .unwrap();
    let trigger_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'w1_reject_peer_insert'",
    )
    .fetch_one(f.host.store.pool())
    .await
    .unwrap();
    assert_eq!(trigger_count, 1);
    // Prove the trigger rejects the intended INSERT in this DB, rather than
    // mistaking an unrelated preparation/IO error for case success.
    let probe = sqlx::query(
        "INSERT INTO peers (project_id, fingerprint, display_name, os_arch, role, pubkey, paired_at, last_seen_at, trust_state)          VALUES (?, 'w1-trigger-probe', 'w1-trigger-probe', 'test', 'collaborator', X'00', 1, 1, 'pending')",
    )
    .bind(PROJECT)
    .execute(f.host.store.pool())
    .await;
    assert!(
        probe.is_err_and(|err| err.to_string().contains("w1_fixture_record_peer_failure")),
        "injected SQLite failure was not observed"
    );
    let returned_ok = f.host.host_pair_complete(&f.proof).await.is_ok();
    let (rows, audit_ok, pairing_info) = f.counts().await;
    // On the pinned baseline expected RED: (true,0,1,1).
    // No exact choice of new StoreError/ErrorCode is prescribed here.
    assert_eq!(
        (returned_ok, rows, audit_ok, pairing_info),
        (false, 0, 0, 0),
        "false pairing completion: (returned_ok, durable_row_count, pair_host_ok_count, pairing_info_count)"
    );
}

#[tokio::test]
async fn w1_valid_relay_proof_must_not_be_resolution_unknown() {
    let f = fixture().await;
    let transport = f.transport();
    let unknown = f.inbound(b"{}".to_vec(), 1);
    assert_eq!(
        apply_relay_inbound(&f.host, &transport, &unknown).await,
        RelayInboundOutcome::Accepted,
    );
    let before = f.counters().await;
    assert_eq!(before["resolution_unknown"], 1);
    assert_eq!(before[PROOF_COUNTER].as_u64().unwrap_or(0), 0);
    assert_eq!(f.counts().await, (0, 0, 0));

    let valid = f.inbound(serde_json::to_vec(&f.proof).unwrap(), 2);
    assert_eq!(
        apply_relay_inbound(&f.host, &transport, &valid).await,
        RelayInboundOutcome::Accepted,
    );
    assert_eq!(f.counts().await, (1, 1, 1));
    let after = f.counters().await;
    // Proposed aggregate field name; integration lead may choose an equivalent
    // name at handoff. Receipt/verification is not itself a durable-row proof.
    // Baseline RED: (Some(2), None). Candidate: (Some(1), Some(1)).
    assert_eq!(
        (after["resolution_unknown"].as_u64(), after[PROOF_COUNTER].as_u64()),
        (Some(1), Some(1)),
        "valid proof must be distinguished from ignored bytes"
    );
    assert_eq!(after["recipient_board_persisted"], 0);
    assert_eq!(after["pairing_error_codes"], json!({}));
}

#[tokio::test]
async fn w1_bad_relay_proof_signature_never_counts_as_valid() {
    let f = fixture().await;
    let transport = f.transport();
    let mut bad = f.proof.clone();
    // Keep a syntactically valid hex signature but invalidate its signature.
    let replacement = if bad.signature.starts_with('0') { "1" } else { "0" };
    bad.signature.replace_range(..1, replacement);
    let inbound = f.inbound(serde_json::to_vec(&bad).unwrap(), 1);
    assert_eq!(
        apply_relay_inbound(&f.host, &transport, &inbound).await,
        RelayInboundOutcome::PermanentReject,
    );
    assert_eq!(f.counts().await, (0, 0, 0));
    let counters = f.counters().await;
    assert_eq!(counters["permanent_rejected"], 1);
    assert_eq!(counters["pairing_error_codes"]["hash_mismatch"], 1);
    assert_eq!(counters["resolution_unknown"], 0);
    assert_eq!(counters[PROOF_COUNTER].as_u64().unwrap_or(0), 0);
    assert_eq!(counters["recipient_board_persisted"], 0);
    // Never attribute this attempt to another project.
    assert!(
        f.host.connection_report(Some("w1-unrelated")).await["relay_inbound_evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
