//! Disposable signed-pair tests for the otherwise unreachable metadata API.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::bound_auth::{signed_bytes, BoundOpening, BoundRecord, OPEN_VERSION, REPLY_VERSION};
use crate::manual_auth::ManualPeerAuthCard;
use peerpact_crypto::{Identity, Session};

struct Fixture {
    scope: Scope,
    marker: String,
    session: String,
}

impl Fixture {
    async fn create(store: &Store) -> Self {
        let own = Identity::generate();
        let peer = Identity::generate();
        Self::create_with(store, &own, &peer).await
    }

    async fn create_with(store: &Store, own: &Identity, peer: &Identity) -> Self {
        // The old invitations are intentionally expired. Their signatures prove
        // the historical pair; current membership is authoritative.
        let expiry = peerpact_store::now_ms() - 1_000;
        let project = "synthetic-journal";
        let card = ManualPeerAuthCard::create_signed(
            own,
            project,
            "Synthetic A",
            None,
            "linux-x86_64",
            None,
            None,
            hex::encode([1; 16]),
            None,
            Some(expiry),
        )
        .unwrap();
        let opening = BoundOpening {
            format: OPEN_VERSION.into(),
            signature: hex::encode(own.sign(&signed_bytes(OPEN_VERSION, &card).unwrap())),
            card,
        };
        let responder = ManualPeerAuthCard::create_signed(
            peer,
            project,
            "Synthetic B",
            None,
            "linux-x86_64",
            None,
            None,
            hex::encode([2; 16]),
            None,
            Some(expiry),
        )
        .unwrap();
        let reply = BoundReply {
            format: REPLY_VERSION.into(),
            signature: hex::encode(
                peer.sign(&signed_bytes(REPLY_VERSION, &(&opening, &responder)).unwrap()),
            ),
            opening,
            responder,
        };
        Self::install(store, own, peer, reply, "collaborator").await
    }

    async fn install(
        store: &Store,
        own: &Identity,
        peer: &Identity,
        reply: BoundReply,
        role: &str,
    ) -> Self {
        let project = reply.opening().issuer().project_id.clone();
        let bound_digest: Digest = reply.session_salt().unwrap().try_into().unwrap();
        let scope = Scope {
            own_identity: own.public(),
            peer_identity: peer.public(),
            project,
            bound_digest,
            role: role.into(),
        };
        let session = Session::establish_salted_static(own, &peer.public(), &bound_digest).unwrap();
        let marker = encoded(&BoundRecord {
            reply,
            local_role: scope.role.clone(),
        })
        .unwrap();
        let session = serde_json::json!({
            "identity": scope.peer_identity, "role": scope.role, "project_id": scope.project,
            "revoked": false, "session_epoch": 0, "snapshot": session.snapshot()
        })
        .to_string();
        sqlx::query("INSERT INTO projects(project_id,name,created_at,updated_at) VALUES(?,?,0,0)")
            .bind(&scope.project)
            .bind(&scope.project)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,'synthetic','test',?,?,0,'pinned')")
            .bind(&scope.project).bind(scope.fp()).bind(&scope.role)
            .bind(hex::decode(&scope.peer_identity.signing_key).unwrap())
            .execute(store.pool()).await.unwrap();
        store.set_local(&scope.marker_key(), &marker).await.unwrap();
        store
            .set_local(&scope.session_key(), &session)
            .await
            .unwrap();
        Self {
            scope,
            marker,
            session,
        }
    }

    // Test-only permit mint. Production MUST NOT reuse this method: the real
    // consent/ledger/fence authorities are not implemented by this fixture.
    fn permit(&self, action: AuthorizedAction, revision: u64, fence: u64) -> VerifiedPermit<'_> {
        VerifiedPermit {
            scope: self.scope.clone(),
            action,
            expected_revision: revision,
            fence_revision: fence,
            session_digest: hash(&self.session),
            session_epoch: 0,
            marker_digest: hash(&self.marker),
            receiver_ledger_digest: [7; 32],
            consent_until_ms: now() + 120_000,
            _exclusive_replica_lifetime: std::marker::PhantomData,
        }
    }
}

fn now() -> u64 {
    u64::try_from(peerpact_store::now_ms()).unwrap()
}

fn reserve(id: u8, incoming: Option<u64>) -> AuthorizedAction {
    AuthorizedAction::Reserve {
        id: [id; 32],
        incoming: incoming.map(|generation| Incoming {
            generation,
            proposal_digest: [9; 32],
        }),
        expires_at_ms: now() + 60_000,
    }
}

async fn journal_raw(store: &Store, fixture: &Fixture) -> String {
    store
        .get_local(&fixture.scope.journal_key())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn actual_signed_pair_preexport_reservation_reopen_replay_and_abort() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.db");
    let store = Store::open(&path).await.unwrap();
    let fixture = Fixture::create(&store).await;
    let init = fixture.permit(AuthorizedAction::Initialize, 0, 1);
    let initialized = persist_metadata(&store, &init).await.unwrap();
    assert_eq!(initialized.phase, Phase::Idle);
    assert_eq!(persist_metadata(&store, &init).await, Ok(initialized));
    let start = fixture.permit(reserve(5, Some(11)), 0, 1);
    let reserved = persist_metadata(&store, &start).await.unwrap();
    assert_eq!(reserved.phase, Phase::ReservedPreExport);
    assert_eq!(
        (
            reserved.revision,
            reserved.local_floor,
            reserved.remote_floor
        ),
        (1, 1, 11)
    );
    let raw = journal_raw(&store, &fixture).await;
    store.pool().close().await;
    drop(store);

    let store = Store::open(&path).await.unwrap();
    assert_eq!(persist_metadata(&store, &start).await, Ok(reserved));
    assert_eq!(journal_raw(&store, &fixture).await, raw);
    let conflicting = fixture.permit(reserve(6, Some(11)), 0, 1);
    assert_eq!(
        persist_metadata(&store, &conflicting).await,
        Err(JournalError::Stale)
    );
    let abort = fixture.permit(AuthorizedAction::AbortBeforeExport { id: [5; 32] }, 1, 1);
    let aborted = persist_metadata(&store, &abort).await.unwrap();
    assert_eq!(aborted.phase, Phase::AbortedPreExport);
    assert_eq!(persist_metadata(&store, &abort).await, Ok(aborted));
    assert_eq!(
        persist_metadata(&store, &start).await,
        Err(JournalError::Stale)
    );
    let replay = fixture.permit(reserve(8, Some(11)), 2, 2);
    assert_eq!(
        persist_metadata(&store, &replay).await,
        Err(JournalError::Stale)
    );
    let new = fixture.permit(reserve(8, Some(12)), 2, 2);
    assert_eq!(
        persist_metadata(&store, &new).await.unwrap().remote_floor,
        12
    );
    assert!(
        store
            .get_local(&fixture.scope.session_key())
            .await
            .unwrap()
            .unwrap()
            == fixture.session
    );
    assert!(
        store
            .get_local(&fixture.scope.marker_key())
            .await
            .unwrap()
            .unwrap()
            == fixture.marker
    );
}

#[tokio::test]
async fn actual_pins_role_marker_revoke_and_unknown_receipts_fail_closed() {
    let store = Store::open_in_memory().await.unwrap();
    let fixture = Fixture::create(&store).await;
    let init = fixture.permit(AuthorizedAction::Initialize, 0, 1);
    persist_metadata(&store, &init).await.unwrap();
    let original = journal_raw(&store, &fixture).await;
    let mut wrong = fixture.permit(reserve(5, None), 0, 1);
    wrong.scope.peer_identity.static_key = Identity::generate().public().static_key;
    assert_eq!(
        persist_metadata(&store, &wrong).await,
        Err(JournalError::Policy)
    );
    let mut wrong = fixture.permit(reserve(5, None), 0, 1);
    wrong.scope.role = "observer".into();
    assert_eq!(
        persist_metadata(&store, &wrong).await,
        Err(JournalError::Policy)
    );
    let mut no_ledger = fixture.permit(reserve(5, None), 0, 1);
    no_ledger.receiver_ledger_digest = [0; 32];
    assert_eq!(
        persist_metadata(&store, &no_ledger).await,
        Err(JournalError::Policy)
    );
    let mut expired = fixture.permit(reserve(5, None), 0, 1);
    expired.consent_until_ms = now();
    assert_eq!(
        persist_metadata(&store, &expired).await,
        Err(JournalError::Policy)
    );
    let permit = fixture.permit(reserve(5, None), 0, 1);
    sqlx::query("INSERT INTO outbox(msg_id,project_id,peer_fp,frame_blob,next_attempt_at,created_at) VALUES('pending',?,NULL,X'01',0,0)")
        .bind(&fixture.scope.project).execute(store.pool()).await.unwrap();
    assert_eq!(
        persist_metadata(&store, &permit).await,
        Err(JournalError::Pending)
    );
    sqlx::query("UPDATE outbox SET acked_at=1 WHERE msg_id='pending'")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE peers SET trust_state='revoked' WHERE fingerprint=?")
        .bind(fixture.scope.fp())
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        persist_metadata(&store, &permit).await,
        Err(JournalError::Policy)
    );
    assert_eq!(journal_raw(&store, &fixture).await, original);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert!(
        store
            .get_local(&fixture.scope.session_key())
            .await
            .unwrap()
            .unwrap()
            == fixture.session
    );
}

#[tokio::test]
async fn refuses_missing_initialized_journal_duplicate_case_and_session_changes() {
    let store = Store::open_in_memory().await.unwrap();
    let fixture = Fixture::create(&store).await;
    let init = fixture.permit(AuthorizedAction::Initialize, 0, 1);
    persist_metadata(&store, &init).await.unwrap();
    let original = journal_raw(&store, &fixture).await;
    let permit = fixture.permit(reserve(5, None), 0, 1);
    // Test-fixture fault insertion, never a repair operation.
    store
        .set_local(
            &fixture.scope.session_key().to_ascii_uppercase(),
            &fixture.session,
        )
        .await
        .unwrap();
    assert_eq!(
        persist_metadata(&store, &permit).await,
        Err(JournalError::Corrupt)
    );
    sqlx::query("DELETE FROM local_device WHERE k=?")
        .bind(fixture.scope.session_key().to_ascii_uppercase())
        .execute(store.pool())
        .await
        .unwrap();
    let changed = format!("{} ", fixture.session);
    store
        .set_local(&fixture.scope.session_key(), &changed)
        .await
        .unwrap();
    assert_eq!(
        persist_metadata(&store, &permit).await,
        Err(JournalError::Stale)
    );
    assert_eq!(journal_raw(&store, &fixture).await, original);
    store
        .set_local(&fixture.scope.session_key(), &fixture.session)
        .await
        .unwrap();
    sqlx::query("DELETE FROM local_device WHERE k=?")
        .bind(fixture.scope.journal_key())
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        persist_metadata(&store, &init).await,
        Err(JournalError::Corrupt)
    );
    assert!(store
        .get_local(&fixture.scope.sentinel_key())
        .await
        .unwrap()
        .is_some());
    assert!(store
        .get_local(&fixture.scope.journal_key())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn competing_exact_cas_reservations_only_one_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.db");
    let a = Store::open(&path).await.unwrap();
    let fixture = Fixture::create(&a).await;
    let b = Store::open(&path).await.unwrap();
    persist_metadata(&a, &fixture.permit(AuthorizedAction::Initialize, 0, 1))
        .await
        .unwrap();
    let x = fixture.permit(reserve(5, Some(11)), 0, 1);
    let y = fixture.permit(reserve(6, Some(12)), 0, 1);
    let (left, right) = tokio::join!(persist_metadata(&a, &x), persist_metadata(&b, &y));
    assert!(matches!(
        (left, right),
        (Ok(_), Err(JournalError::Stale)) | (Err(JournalError::Stale), Ok(_))
    ));
    let journal: Journal = serde_json::from_str(&journal_raw(&a, &fixture).await).unwrap();
    assert_eq!(journal.phase, Phase::ReservedPreExport);
    assert_eq!(journal.local_floor, 1);
    assert_eq!(journal.revision, 1);
    assert!(
        a.get_local(&fixture.scope.session_key())
            .await
            .unwrap()
            .unwrap()
            == fixture.session
    );
}

#[tokio::test]
async fn normal_start_gate_survives_reopen_and_aborted_session_advances() {
    use crate::bound_auth::check_normal_replica_start;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    assert!(check_normal_replica_start(&path).await.is_ok());
    assert!(!path.exists());
    let store = Store::open(&path).await.unwrap();
    let f = Fixture::create(&store).await;
    assert!(check_normal_replica_start(&path).await.is_ok());
    persist_metadata(&store, &f.permit(AuthorizedAction::Initialize, 0, 1))
        .await
        .unwrap();
    assert!(check_normal_replica_start(&path).await.is_ok());
    persist_metadata(&store, &f.permit(reserve(5, None), 0, 1))
        .await
        .unwrap();
    assert!(check_normal_replica_start(&path).await.is_err());
    store.pool().close().await;
    drop(store);
    assert!(check_normal_replica_start(&path).await.is_err());
    let store = Store::open(&path).await.unwrap();
    persist_metadata(
        &store,
        &f.permit(AuthorizedAction::AbortBeforeExport { id: [5; 32] }, 1, 1),
    )
    .await
    .unwrap();
    store
        .set_local(&f.scope.session_key(), &format!("{} ", f.session))
        .await
        .unwrap();
    assert!(check_normal_replica_start(&path).await.is_ok());
}

#[tokio::test]
async fn normal_start_gate_rejects_corrupt_or_ambiguous_journal_namespace() {
    use crate::bound_auth::check_normal_replica_start;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let store = Store::open(&path).await.unwrap();
    let f = Fixture::create(&store).await;
    persist_metadata(&store, &f.permit(AuthorizedAction::Initialize, 0, 1))
        .await
        .unwrap();
    let j = f.scope.journal_key();
    let k = f.scope.sentinel_key();
    let raw = store.get_local(&j).await.unwrap().unwrap();
    let sentinel = store.get_local(&k).await.unwrap().unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    json["phase"] = serde_json::json!("unrecognized");
    store.set_local(&j, &json.to_string()).await.unwrap();
    assert!(check_normal_replica_start(&path).await.is_err());
    store.set_local(&j, &raw).await.unwrap();
    store.set_local(&k, &"0".repeat(64)).await.unwrap();
    assert!(check_normal_replica_start(&path).await.is_err());
    store.set_local(&k, &sentinel).await.unwrap();
    for (key, value) in [(&j, &raw), (&k, &sentinel)] {
        sqlx::query("DELETE FROM local_device WHERE k=?")
            .bind(key)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(check_normal_replica_start(&path).await.is_err());
        store.set_local(key, value).await.unwrap();
    }
    for key in [
        j.to_uppercase(),
        format!("pinned_repair.v2.{}", f.scope.fp()),
    ] {
        store.set_local(&key, &raw).await.unwrap();
        assert!(check_normal_replica_start(&path).await.is_err());
        sqlx::query("DELETE FROM local_device WHERE k=?")
            .bind(key)
            .execute(store.pool())
            .await
            .unwrap();
    }
    assert!(check_normal_replica_start(&path).await.is_ok());
}

/// Test-only exact permit for later phases, based on disposable current state.
/// Never a production authority; the real fence, consent and ledger remain absent.
async fn installed_permit<'a>(
    fixture: &'a Fixture,
    store: &Store,
    action: AuthorizedAction,
    revision: u64,
) -> VerifiedPermit<'a> {
    let raw = store
        .get_local(&fixture.scope.session_key())
        .await
        .unwrap()
        .unwrap();
    let record: SessionRecord = serde_json::from_str(&raw).unwrap();
    let mut permit = fixture.permit(action, revision, 1);
    permit.session_digest = hash(&raw);
    permit.session_epoch = record.session_epoch;
    permit
}

async fn prepared_candidate_pair(
    a: &Store,
    b: &Store,
    fa: &Fixture,
    fb: &Fixture,
    ai: &Identity,
    bi: &Identity,
) -> (
    peerpact_crypto::repair::RepairCandidate,
    peerpact_crypto::repair::ProtectedResponderStage,
) {
    use peerpact_crypto::repair::{ProtectedInitiatorStage, ProtectedResponderStage, RepairScope};
    let scope = RepairScope::new(
        fa.scope.project.clone(),
        ai.public(),
        bi.public(),
        fa.scope.bound_digest,
    )
    .unwrap();
    let expires = now() + 60_000;
    for (db, f) in [(a, fa), (b, fb)] {
        persist_metadata(db, &f.permit(AuthorizedAction::Initialize, 0, 1))
            .await
            .unwrap();
    }
    persist_metadata(
        a,
        &fa.permit(
            AuthorizedAction::Reserve {
                id: [5; 32],
                incoming: None,
                expires_at_ms: expires,
            },
            0,
            1,
        ),
    )
    .await
    .unwrap();
    let (i, proposal) =
        ProtectedInitiatorStage::propose(ai, scope.clone(), 1, now(), expires).unwrap();
    let p = proposal.protected_binding().unwrap();
    persist_metadata(
        a,
        &fa.permit(
            AuthorizedAction::PrepareExport {
                id: [5; 32],
                proposal_digest: p.digest,
                local_initiator: true,
            },
            1,
            1,
        ),
    )
    .await
    .unwrap();
    let abort = fa.permit(AuthorizedAction::AbortBeforeExport { id: [5; 32] }, 2, 1);
    assert_eq!(persist_metadata(a, &abort).await, Err(JournalError::Stale));
    persist_metadata(
        b,
        &fb.permit(
            AuthorizedAction::Reserve {
                id: [6; 32],
                incoming: Some(Incoming {
                    generation: p.generation,
                    proposal_digest: p.digest,
                }),
                expires_at_ms: expires,
            },
            0,
            1,
        ),
    )
    .await
    .unwrap();
    let (r, reply) = ProtectedResponderStage::respond(bi, &scope, &proposal, 0, 1, now()).unwrap();
    let rb = reply.protected_binding();
    persist_metadata(
        b,
        &fb.permit(
            AuthorizedAction::PrepareExport {
                id: [6; 32],
                proposal_digest: p.digest,
                local_initiator: false,
            },
            1,
            1,
        ),
    )
    .await
    .unwrap();
    for (db, f, id) in [(a, fa, [5; 32]), (b, fb, [6; 32])] {
        let bind = f.permit(
            AuthorizedAction::BindReply {
                id,
                reply_digest: rb.digest,
                generation: rb.generation,
            },
            2,
            1,
        );
        assert_eq!(
            persist_metadata(db, &bind).await.unwrap().phase,
            Phase::ReplyBound
        );
        assert_eq!(
            persist_metadata(db, &bind).await.unwrap().phase,
            Phase::ReplyBound
        );
    }
    let (ca, _confirmation_not_exported) = i.confirm(ai, &reply, rb, 0, now()).unwrap();
    (ca, r)
}

#[tokio::test]
async fn bilateral_commit_and_cached_receipt_restart_then_exact_peer_receipt_only_unfences() {
    use crate::bound_auth::check_normal_replica_start;
    let dir = tempfile::tempdir().unwrap();
    let pa = dir.path().join("a.db");
    let pb = dir.path().join("b.db");
    let a = Store::open(&pa).await.unwrap();
    let b = Store::open(&pb).await.unwrap();
    let ai = Identity::generate();
    let bi = Identity::generate();
    let fa = Fixture::create_with(&a, &ai, &bi).await;
    let bound: StrictMarker = serde_json::from_str(&fa.marker).unwrap();
    let fb = Fixture::install(&b, &bi, &ai, bound.reply, "owner").await;
    let (ca, responder_stage) = prepared_candidate_pair(&a, &b, &fa, &fb, &ai, &bi).await;
    a.set_local("untouched.synthetic", "a-value").await.unwrap();
    b.set_local("untouched.synthetic", "b-value").await.unwrap();
    let other = Identity::generate();
    let other_fp = other.fingerprint().to_hex();
    let other_key = format!("session.{other_fp}");
    let other_session = Session::establish_salted_static(&ai, &other.public(), &[9; 32]).unwrap();
    let other_raw = serde_json::json!({
        "identity": other.public(), "role":"collaborator", "project_id":fa.scope.project,
        "revoked":false, "snapshot":other_session.snapshot(), "session_epoch":8
    })
    .to_string();
    sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,'other','test','collaborator',?,0,'pinned')")
        .bind(&fa.scope.project).bind(&other_fp).bind(hex::decode(other.public().signing_key).unwrap())
        .execute(a.pool()).await.unwrap();
    a.set_local(&other_key, &other_raw).await.unwrap();
    let ra = commit::install_candidate(
        &a,
        &fa.permit(AuthorizedAction::CommitCandidate { id: [5; 32] }, 3, 1),
        &ai,
        ca,
    )
    .await
    .unwrap();
    assert!(check_normal_replica_start(&pa).await.is_err());
    assert!(check_normal_replica_start(&pb).await.is_err());
    a.pool().close().await;
    drop(a);
    let a = Store::open(&pa).await.unwrap();
    let ar = installed_permit(&fa, &a, AuthorizedAction::ReadReceipt { id: [5; 32] }, 4).await;
    let recovered_a = commit::cached_receipt(&a, &ar).await.unwrap();
    assert_eq!(recovered_a, ra);
    // The initiator crashed before confirmation delivery. Resend the exact
    // authenticated confirmation from its durable commit, never re-derive.
    let cb = responder_stage
        .finish(&recovered_a.confirmation, now())
        .unwrap();
    let rb = commit::install_candidate(
        &b,
        &fb.permit(AuthorizedAction::CommitCandidate { id: [6; 32] }, 3, 1),
        &bi,
        cb,
    )
    .await
    .unwrap();
    assert!(check_normal_replica_start(&pb).await.is_err());
    b.pool().close().await;
    drop(b);
    let b = Store::open(&pb).await.unwrap();
    let br = installed_permit(&fb, &b, AuthorizedAction::ReadReceipt { id: [6; 32] }, 4).await;
    assert_eq!(commit::cached_receipt(&b, &br).await.unwrap(), rb);
    let aa = installed_permit(&fa, &a, AuthorizedAction::AcceptReceipt { id: [5; 32] }, 4).await;
    let mut ba =
        installed_permit(&fb, &b, AuthorizedAction::AcceptReceipt { id: [6; 32] }, 4).await;
    let stored_b: Journal = serde_json::from_str(&journal_raw(&b, &fb).await).unwrap();
    let after_original_expiry = stored_b.reservation.as_ref().unwrap().expires_at_ms + 1;
    ba.consent_until_ms = after_original_expiry + 60_000; // explicitly fresh synthetic consent
    assert_eq!(
        commit::accept_peer_receipt(&a, &aa, &ra.receipt).await,
        Err(JournalError::Policy)
    );
    assert!(check_normal_replica_start(&pa).await.is_err());
    assert_eq!(
        commit::accept_peer_receipt(&a, &aa, &rb.receipt)
            .await
            .unwrap()
            .phase,
        Phase::Completed
    );
    assert_eq!(
        commit::accept_peer_receipt(&a, &aa, &rb.receipt)
            .await
            .unwrap()
            .phase,
        Phase::Completed
    );
    assert!(check_normal_replica_start(&pa).await.is_ok());
    assert!(check_normal_replica_start(&pb).await.is_err());
    sqlx::query("UPDATE peers SET trust_state='revoked' WHERE fingerprint=?")
        .bind(fb.scope.fp())
        .execute(b.pool())
        .await
        .unwrap();
    assert_eq!(
        commit::accept_peer_receipt(&b, &ba, &ra.receipt).await,
        Err(JournalError::Policy)
    );
    assert!(check_normal_replica_start(&pb).await.is_err());
    sqlx::query("UPDATE peers SET trust_state='pinned' WHERE fingerprint=?")
        .bind(fb.scope.fp())
        .execute(b.pool())
        .await
        .unwrap();
    assert_eq!(
        commit::accept_peer_receipt_test_at(&b, &ba, &ra.receipt, after_original_expiry)
            .await
            .unwrap()
            .phase,
        Phase::Completed
    );
    assert!(check_normal_replica_start(&pb).await.is_ok());
    let terminal_read =
        installed_permit(&fa, &a, AuthorizedAction::ReadReceipt { id: [5; 32] }, 5).await;
    assert_eq!(
        commit::cached_receipt(&a, &terminal_read).await.unwrap(),
        ra
    );
    assert_eq!(ra.confirmation, rb.confirmation);
    let mut corrupted: serde_json::Value =
        serde_json::from_str(&journal_raw(&b, &fb).await).unwrap();
    let valid_terminal = corrupted.to_string();
    corrupted["commit"]["peer_receipt"]["signature"] = serde_json::json!("00".repeat(64));
    b.set_local(&fb.scope.journal_key(), &corrupted.to_string())
        .await
        .unwrap();
    assert!(check_normal_replica_start(&pb).await.is_err());
    b.set_local(&fb.scope.journal_key(), &valid_terminal)
        .await
        .unwrap();
    assert!(check_normal_replica_start(&pb).await.is_ok());
    let reserve_again = installed_permit(&fa, &a, reserve(8, None), 5).await;
    assert_eq!(
        persist_metadata(&a, &reserve_again).await,
        Err(JournalError::Stale)
    ); // cached receipt not yet retireable
    let sa: SessionRecord =
        serde_json::from_str(&a.get_local(&fa.scope.session_key()).await.unwrap().unwrap())
            .unwrap();
    let sb: SessionRecord =
        serde_json::from_str(&b.get_local(&fb.scope.session_key()).await.unwrap().unwrap())
            .unwrap();
    for (s, f, db, value) in [(&sa, &fa, &a, "a-value"), (&sb, &fb, &b, "b-value")] {
        assert_eq!(s.identity, f.scope.peer_identity);
        assert_eq!(s.role, f.scope.role);
        assert_eq!(s.project_id, f.scope.project);
        assert_eq!(s.session_epoch, 1);
        assert!(!s.revoked);
        let old: SessionRecord = serde_json::from_str(&f.session).unwrap();
        assert_ne!(s.snapshot.as_ref().unwrap(), old.snapshot.as_ref().unwrap());
        assert_eq!(
            db.get_local(&f.scope.marker_key())
                .await
                .unwrap()
                .as_deref(),
            Some(f.marker.as_str())
        );
        assert_eq!(
            db.get_local("untouched.synthetic")
                .await
                .unwrap()
                .as_deref(),
            Some(value)
        );
    }
    let mut a_session = Session::from_snapshot(sa.snapshot.as_ref().unwrap());
    let mut b_session = Session::from_snapshot(sb.snapshot.as_ref().unwrap());
    let ab = a_session.seal_frame(b"synthetic", b"hello B").unwrap();
    let ba = b_session.seal_frame(b"synthetic", b"hello A").unwrap();
    assert_eq!(b_session.open_frame(b"synthetic", &ab).unwrap(), b"hello B");
    assert_eq!(a_session.open_frame(b"synthetic", &ba).unwrap(), b"hello A");
    assert_eq!(
        a.get_local(&other_key).await.unwrap().as_deref(),
        Some(other_raw.as_str())
    );
    let other_role: String =
        sqlx::query_scalar("SELECT role FROM peers WHERE project_id=? AND fingerprint=?")
            .bind(&fa.scope.project)
            .bind(&other_fp)
            .fetch_one(a.pool())
            .await
            .unwrap();
    assert_eq!(other_role, "collaborator");
    // A terminal cached receipt remains identical after ordinary counters move.
    let mut advanced: serde_json::Value =
        serde_json::from_str(&a.get_local(&fa.scope.session_key()).await.unwrap().unwrap())
            .unwrap();
    advanced["snapshot"] = serde_json::to_value(a_session.snapshot()).unwrap();
    a.set_local(&fa.scope.session_key(), &advanced.to_string())
        .await
        .unwrap();
    let read_after_traffic =
        installed_permit(&fa, &a, AuthorizedAction::ReadReceipt { id: [5; 32] }, 5).await;
    assert_eq!(
        commit::cached_receipt(&a, &read_after_traffic)
            .await
            .unwrap(),
        ra
    );
    assert!(check_normal_replica_start(&pa).await.is_ok());
}

#[tokio::test]
async fn atomic_candidate_replacement_rolls_back_on_journal_write_failure() {
    let a = Store::open_in_memory().await.unwrap();
    let b = Store::open_in_memory().await.unwrap();
    let ai = Identity::generate();
    let bi = Identity::generate();
    let fa = Fixture::create_with(&a, &ai, &bi).await;
    let bound: StrictMarker = serde_json::from_str(&fa.marker).unwrap();
    let fb = Fixture::install(&b, &bi, &ai, bound.reply, "owner").await;
    let (ca, _cb) = prepared_candidate_pair(&a, &b, &fa, &fb, &ai, &bi).await;
    let old_journal = journal_raw(&a, &fa).await;
    // Synthetic fault injected only on the journal UPDATE after the exact
    // session CAS. SQLite must roll the earlier session replacement back.
    sqlx::query("CREATE TRIGGER fail_repair_journal BEFORE UPDATE ON local_device WHEN substr(NEW.k,1,14)='pinned_repair.' BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        .execute(a.pool()).await.unwrap();
    let permit = fa.permit(AuthorizedAction::CommitCandidate { id: [5; 32] }, 3, 1);
    assert_eq!(
        commit::install_candidate(&a, &permit, &ai, ca).await,
        Err(JournalError::Database)
    );
    assert_eq!(
        a.get_local(&fa.scope.session_key())
            .await
            .unwrap()
            .as_deref(),
        Some(fa.session.as_str())
    );
    assert_eq!(journal_raw(&a, &fa).await, old_journal);
}

#[cfg(unix)]
#[tokio::test]
async fn protected_vault_restart_exact_two_party_stage_and_atomic_terminal_retirement(
) -> Result<(), JournalError> {
    use peerpact_crypto::repair::{ProtectedInitiatorStage, ProtectedResponderStage, RepairScope};
    use stage::{LoadedStage, Vault};

    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a_path = a_dir.path().join("replica.db");
    let b_path = b_dir.path().join("replica.db");
    let ai = Identity::generate();
    let bi = Identity::generate();
    crate::identity::save(&crate::identity::identity_path(a_dir.path()), &ai).unwrap();
    crate::identity::save(&crate::identity::identity_path(b_dir.path()), &bi).unwrap();
    let a = Store::open(&a_path).await.unwrap();
    let b = Store::open(&b_path).await.unwrap();
    let fa = Fixture::create_with(&a, &ai, &bi).await;
    let bound: StrictMarker = serde_json::from_str(&fa.marker).unwrap();
    let fb = Fixture::install(&b, &bi, &ai, bound.reply, "owner").await;

    let av = Vault::initialize(
        &a,
        a_dir.path(),
        &ai,
        &fa.permit(AuthorizedAction::Initialize, 0, 1),
    )
    .await
    .unwrap();
    let bv = Vault::initialize(
        &b,
        b_dir.path(),
        &bi,
        &fb.permit(AuthorizedAction::Initialize, 0, 1),
    )
    .await
    .unwrap();
    assert!(Vault::initialize(
        &a,
        a_dir.path(),
        &ai,
        &fa.permit(AuthorizedAction::Initialize, 0, 1),
    )
    .await
    .is_err());

    for (db, f) in [(&a, &fa), (&b, &fb)] {
        persist_metadata(db, &f.permit(AuthorizedAction::Initialize, 0, 1))
            .await
            .unwrap();
    }
    let scope = RepairScope::new(
        fa.scope.project.clone(),
        ai.public(),
        bi.public(),
        fa.scope.bound_digest,
    )
    .unwrap();
    let expires = now() + 60_000;
    let aid = [17; 32];
    let bid = [18; 32];
    let reserve_a = fa.permit(
        AuthorizedAction::Reserve {
            id: aid,
            incoming: None,
            expires_at_ms: expires,
        },
        0,
        1,
    );
    persist_metadata(&a, &reserve_a).await.unwrap();
    let (i, proposal) =
        ProtectedInitiatorStage::propose(&ai, scope.clone(), 1, now(), expires).unwrap();
    let p = proposal.protected_binding().unwrap();
    let prepare_a = fa.permit(
        AuthorizedAction::PrepareExport {
            id: aid,
            proposal_digest: p.digest,
            local_initiator: true,
        },
        1,
        1,
    );
    let blob = i.into_protected_bytes().unwrap();
    let plain_hex = zeroize::Zeroizing::new(hex::encode(blob.as_bytes_for_protected_storage()));
    assert_eq!(
        stage::persist_new(&a, &av, &ai, &prepare_a, None, proposal.clone(), None, blob)
            .await
            .unwrap()
            .phase,
        Phase::ExportIntent
    );
    let a_first = a.get_local(&fa.scope.journal_key()).await.unwrap().unwrap();
    assert!(!a_first.contains(plain_hex.as_str()));
    drop(plain_hex);
    drop(av);
    a.pool().close().await;
    drop(a);
    let a = Store::open(&a_path).await.unwrap();
    let av = Vault::load(a_dir.path(), &ai).unwrap();
    let read_a2 = fa.permit(AuthorizedAction::ReadStage { id: aid }, 2, 1);
    let LoadedStage::Initiator {
        proposal: restored,
        reply: None,
        ..
    } = stage::read_stage(&a, &av, &ai, &read_a2).await.unwrap()
    else {
        return Err(JournalError::Corrupt);
    };
    assert_eq!(restored, proposal);

    // Even a fixture permit deliberately matching tampered attempt metadata
    // cannot decrypt a blob whose authenticated local attempt id differs.
    let mut wrong_attempt: serde_json::Value = serde_json::from_str(&a_first).unwrap();
    wrong_attempt["reservation"]["id"] = serde_json::to_value([19u8; 32]).unwrap();
    a.set_local(&fa.scope.journal_key(), &wrong_attempt.to_string())
        .await
        .unwrap();
    let wrong_permit = fa.permit(AuthorizedAction::ReadStage { id: [19; 32] }, 2, 1);
    assert!(stage::read_stage(&a, &av, &ai, &wrong_permit)
        .await
        .is_err());
    a.set_local(&fa.scope.journal_key(), &a_first)
        .await
        .unwrap();

    // Authentic stale current-attempt transition cannot replace the stored
    // scalar; read_stage is the sole idempotent load path after commit.
    let (another, other_public) =
        ProtectedInitiatorStage::propose(&ai, scope.clone(), 1, now(), expires).unwrap();
    assert_eq!(
        stage::persist_new(
            &a,
            &av,
            &ai,
            &prepare_a,
            None,
            other_public,
            None,
            another.into_protected_bytes().unwrap()
        )
        .await,
        Err(JournalError::Stale),
    );
    assert_eq!(
        a.get_local(&fa.scope.journal_key()).await.unwrap().unwrap(),
        a_first
    );

    let reserve_b = fb.permit(
        AuthorizedAction::Reserve {
            id: bid,
            incoming: Some(Incoming {
                generation: p.generation,
                proposal_digest: p.digest,
            }),
            expires_at_ms: expires,
        },
        0,
        1,
    );
    persist_metadata(&b, &reserve_b).await.unwrap();
    let (r, reply) = ProtectedResponderStage::respond(&bi, &scope, &proposal, 0, 1, now()).unwrap();
    let rb = reply.protected_binding();
    let prepare_b = fb.permit(
        AuthorizedAction::PrepareExport {
            id: bid,
            proposal_digest: p.digest,
            local_initiator: false,
        },
        1,
        1,
    );
    let bind_b = fb.permit(
        AuthorizedAction::BindReply {
            id: bid,
            reply_digest: rb.digest,
            generation: rb.generation,
        },
        2,
        1,
    );

    // A failure in the atomic responder journal UPDATE cannot export a
    // half-phase. No ciphertext, proposal or reply becomes committed.
    let before = b.get_local(&fb.scope.journal_key()).await.unwrap().unwrap();
    sqlx::query("CREATE TRIGGER stage_rollback BEFORE UPDATE ON local_device WHEN OLD.k LIKE 'pinned_repair.v1.%' BEGIN SELECT RAISE(ABORT,'synthetic stage failure'); END")
        .execute(b.pool()).await.unwrap();
    let blob = r.into_protected_bytes().unwrap();
    // The generated secret is consumed by this failed attempt. Retrying with
    // a DIFFERENT responder stage is permitted only here, where the original
    // transaction failed and no export has happened.
    assert!(stage::persist_new(
        &b,
        &bv,
        &bi,
        &prepare_b,
        Some(&bind_b),
        proposal.clone(),
        Some(reply.clone()),
        blob
    )
    .await
    .is_err());
    sqlx::query("DROP TRIGGER stage_rollback")
        .execute(b.pool())
        .await
        .unwrap();
    assert_eq!(
        b.get_local(&fb.scope.journal_key()).await.unwrap().unwrap(),
        before
    );
    let (r, reply) = ProtectedResponderStage::respond(&bi, &scope, &proposal, 0, 1, now()).unwrap();
    let rb = reply.protected_binding();
    let bind_b = fb.permit(
        AuthorizedAction::BindReply {
            id: bid,
            reply_digest: rb.digest,
            generation: rb.generation,
        },
        2,
        1,
    );
    assert_eq!(
        stage::persist_new(
            &b,
            &bv,
            &bi,
            &prepare_b,
            Some(&bind_b),
            proposal.clone(),
            Some(reply.clone()),
            r.into_protected_bytes().unwrap(),
        )
        .await
        .unwrap()
        .phase,
        Phase::ReplyBound
    );
    drop(bv);
    b.pool().close().await;
    drop(b);
    let b = Store::open(&b_path).await.unwrap();
    let bv = Vault::load(b_dir.path(), &bi).unwrap();
    let read_b3 = fb.permit(AuthorizedAction::ReadStage { id: bid }, 3, 1);
    let LoadedStage::Responder {
        proposal: bp,
        reply: br,
        ..
    } = stage::read_stage(&b, &bv, &bi, &read_b3).await.unwrap()
    else {
        return Err(JournalError::Corrupt);
    };
    assert_eq!(bp, proposal);
    assert_eq!(br, reply);

    let bind_a = fa.permit(
        AuthorizedAction::BindReply {
            id: aid,
            reply_digest: rb.digest,
            generation: rb.generation,
        },
        2,
        1,
    );
    assert_eq!(
        stage::bind_initiator_reply(&a, &av, &ai, &bind_a, reply.clone())
            .await
            .unwrap()
            .phase,
        Phase::ReplyBound
    );
    let a_second = a.get_local(&fa.scope.journal_key()).await.unwrap().unwrap();
    assert!(stage::read_stage(&a, &av, &ai, &read_a2).await.is_err());

    // Replaying the previous phase's ciphertext+nonce alone with current
    // public metadata must fail AEAD authentication, even with correct key.
    let old_json: serde_json::Value = serde_json::from_str(&a_first).unwrap();
    let mut forged: serde_json::Value = serde_json::from_str(&a_second).unwrap();
    for k in ["nonce", "ciphertext"] {
        forged["protected_stage"][k] = old_json["protected_stage"][k].clone();
    }
    a.set_local(&fa.scope.journal_key(), &forged.to_string())
        .await
        .unwrap();
    let read_a3 = fa.permit(AuthorizedAction::ReadStage { id: aid }, 3, 1);
    assert!(stage::read_stage(&a, &av, &ai, &read_a3).await.is_err());
    a.set_local(&fa.scope.journal_key(), &a_second)
        .await
        .unwrap();
    drop(av);
    a.pool().close().await;
    drop(a);
    let a = Store::open(&a_path).await.unwrap();
    let av = Vault::load(a_dir.path(), &ai).unwrap();
    let LoadedStage::Initiator {
        proposal: ap,
        reply: Some(ar),
        prior_remote_floor,
        stage: i,
    } = stage::read_stage(&a, &av, &ai, &read_a3).await.unwrap()
    else {
        return Err(JournalError::Corrupt);
    };
    assert_eq!(ap, proposal);
    assert_eq!(ar, reply);
    let (ca, confirmation) = i.confirm(&ai, &ar, rb, prior_remote_floor, now()).unwrap();

    // Modification after valid read is caught again by the install transaction.
    let mut forged: serde_json::Value = serde_json::from_str(&a_second).unwrap();
    let cipher = forged["protected_stage"]["ciphertext"]
        .as_str()
        .unwrap()
        .to_owned();
    let first = if cipher.starts_with('0') { "1" } else { "0" };
    forged["protected_stage"]["ciphertext"] = serde_json::json!(format!("{first}{}", &cipher[1..]));
    a.set_local(&fa.scope.journal_key(), &forged.to_string())
        .await
        .unwrap();
    let install_a = fa.permit(AuthorizedAction::CommitCandidate { id: aid }, 3, 1);
    assert!(
        commit::install_candidate_with_vault(&a, &install_a, &ai, ca, &av)
            .await
            .is_err()
    );
    assert_eq!(
        a.get_local(&fa.scope.session_key()).await.unwrap().unwrap(),
        fa.session
    );
    a.set_local(&fa.scope.journal_key(), &a_second)
        .await
        .unwrap();

    let LoadedStage::Initiator {
        reply: Some(ar),
        prior_remote_floor,
        stage: i,
        ..
    } = stage::read_stage(&a, &av, &ai, &read_a3).await.unwrap()
    else {
        return Err(JournalError::Corrupt);
    };
    let (ca, confirmed_again) = i.confirm(&ai, &ar, rb, prior_remote_floor, now()).unwrap();
    assert_eq!(confirmed_again, confirmation);
    let receipt_a = commit::install_candidate_with_vault(&a, &install_a, &ai, ca, &av)
        .await
        .unwrap();
    let LoadedStage::Responder { stage: r, .. } =
        stage::read_stage(&b, &bv, &bi, &read_b3).await.unwrap()
    else {
        return Err(JournalError::Corrupt);
    };
    let cb = r.finish(&receipt_a.confirmation, now()).unwrap();
    let install_b = fb.permit(AuthorizedAction::CommitCandidate { id: bid }, 3, 1);
    let receipt_b = commit::install_candidate_with_vault(&b, &install_b, &bi, cb, &bv)
        .await
        .unwrap();
    for (db, f) in [(&a, &fa), (&b, &fb)] {
        let raw = db.get_local(&f.scope.journal_key()).await.unwrap().unwrap();
        let j: Journal = serde_json::from_str(&raw).unwrap();
        assert_eq!(j.phase, Phase::CommittedFenced);
        assert!(j.protected_stage.is_none());
        assert_ne!(
            db.get_local(&f.scope.session_key()).await.unwrap().unwrap(),
            f.session
        );
    }
    assert!(crate::bound_auth::check_normal_replica_start(&a_path)
        .await
        .is_err());
    assert!(crate::bound_auth::check_normal_replica_start(&b_path)
        .await
        .is_err());
    let accept_a = installed_permit(&fa, &a, AuthorizedAction::AcceptReceipt { id: aid }, 4).await;
    let accept_b = installed_permit(&fb, &b, AuthorizedAction::AcceptReceipt { id: bid }, 4).await;
    commit::accept_peer_receipt(&a, &accept_a, &receipt_b.receipt)
        .await
        .unwrap();
    commit::accept_peer_receipt(&b, &accept_b, &receipt_a.receipt)
        .await
        .unwrap();
    assert!(crate::bound_auth::check_normal_replica_start(&a_path)
        .await
        .is_ok());
    assert!(crate::bound_auth::check_normal_replica_start(&b_path)
        .await
        .is_ok());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn protected_vault_rejects_missing_unsafe_wrong_identity_and_wrong_replica_key() {
    use peerpact_crypto::repair::{ProtectedInitiatorStage, RepairScope};
    use stage::Vault;
    use std::os::unix::{fs::symlink, fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let own = Identity::generate();
    let peer = Identity::generate();
    crate::identity::save(&crate::identity::identity_path(dir.path()), &own).unwrap();
    let store = Store::open(&path).await.unwrap();
    let f = Fixture::create_with(&store, &own, &peer).await;
    let key_path = dir.path().join("pinned-repair-vault-v1.key");
    for name in [
        "pinned-repair-vault-v1.key",
        ".pinned-repair-vault-crash-orphan.key",
    ] {
        assert!(peerpact_sync::is_secret_path(
            std::path::Path::new(name),
            &Default::default()
        ));
    }
    let init = f.permit(AuthorizedAction::Initialize, 0, 1);
    let vault = Vault::initialize(&store, dir.path(), &own, &init)
        .await
        .unwrap();
    assert!(Vault::load(dir.path(), &peer).is_err());
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Vault::load(dir.path(), &own).is_err());
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("vault-hardlink-test");
    std::fs::hard_link(&key_path, &link).unwrap();
    assert!(Vault::load(dir.path(), &own).is_err());
    std::fs::remove_file(&link).unwrap();
    assert!(Vault::load(dir.path(), &own).is_ok());

    persist_metadata(&store, &init).await.unwrap();
    let id = [33; 32];
    let expires = now() + 60_000;
    persist_metadata(
        &store,
        &f.permit(
            AuthorizedAction::Reserve {
                id,
                incoming: None,
                expires_at_ms: expires,
            },
            0,
            1,
        ),
    )
    .await
    .unwrap();
    let scope = RepairScope::new(
        f.scope.project.clone(),
        own.public(),
        peer.public(),
        f.scope.bound_digest,
    )
    .unwrap();
    let (i, p) = ProtectedInitiatorStage::propose(&own, scope, 1, now(), expires).unwrap();
    let prepare = f.permit(
        AuthorizedAction::PrepareExport {
            id,
            proposal_digest: p.protected_binding().unwrap().digest,
            local_initiator: true,
        },
        1,
        1,
    );
    stage::persist_new(
        &store,
        &vault,
        &own,
        &prepare,
        None,
        p,
        None,
        i.into_protected_bytes().unwrap(),
    )
    .await
    .unwrap();
    let read = f.permit(AuthorizedAction::ReadStage { id }, 2, 1);
    let unrelated = Store::open(&dir.path().join("other.db")).await.unwrap();
    assert!(stage::read_stage(&unrelated, &vault, &own, &read)
        .await
        .is_err());

    // A different key under the same filename and identity header must not
    // restore a stage, either through a reloaded or already-open vault.
    let good_key = zeroize::Zeroizing::new(std::fs::read(&key_path).unwrap());
    let mut wrong_key = zeroize::Zeroizing::new(good_key.to_vec());
    let end = wrong_key.len() - 1;
    wrong_key[end] ^= 1;
    std::fs::write(&key_path, &wrong_key[..]).unwrap();
    let wrong_vault = Vault::load(dir.path(), &own).unwrap();
    assert!(stage::read_stage(&store, &wrong_vault, &own, &read)
        .await
        .is_err());
    assert!(stage::read_stage(&store, &vault, &own, &read)
        .await
        .is_err());
    std::fs::write(&key_path, &good_key[..]).unwrap();
    drop(wrong_vault);

    // Relocate original key in the same disposable private dir; no live
    // mutation. Symlink or missing key is not accepted or recreated.
    let moved = dir.path().join("vault-original");
    std::fs::rename(&key_path, &moved).unwrap();
    symlink(&moved, &key_path).unwrap();
    assert!(Vault::load(dir.path(), &own).is_err());
    assert!(stage::read_stage(&store, &vault, &own, &read)
        .await
        .is_err());
    std::fs::remove_file(&key_path).unwrap();
    assert!(Vault::load(dir.path(), &own).is_err());
    assert!(Vault::initialize(&store, dir.path(), &own, &init)
        .await
        .is_err());
    assert!(!key_path.exists());
    std::fs::rename(&moved, &key_path).unwrap();
    assert!(stage::read_stage(&store, &vault, &own, &read).await.is_ok());
}

#[cfg(not(unix))]
#[test]
fn protected_vault_unimplemented_platform_load_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    assert!(stage::Vault::load(dir.path(), &Identity::generate()).is_err());
}

// Actual application transport gate, not another direct AEAD-only assertion.
// All identities, DBs, old counters, permissions and relay here are disposable
// synthetic fixtures. No real agent, endpoint, Auth Card or live model.
async fn fixture_old_counters(store: &Store, fixture: &mut Fixture, tx: u64, rx: u64) {
    let mut raw: serde_json::Value = serde_json::from_str(&fixture.session).unwrap();
    raw["snapshot"]["send_counter"] = serde_json::json!(tx);
    raw["snapshot"]["recv_counter"] = serde_json::json!(rx);
    fixture.session = raw.to_string();
    store
        .set_local(&fixture.scope.session_key(), &fixture.session)
        .await
        .unwrap();
}

async fn open_repaired_node(
    dir: &std::path::Path,
    fixture: &Fixture,
    sink: std::sync::Arc<dyn crate::FrameSink>,
) -> crate::Node {
    // Mimic the actual guarded startup order: read-only fence first, then
    // ordinary DB open/migration and load the exact existing identity.
    let path = dir.join("replica.db");
    crate::bound_auth::check_normal_replica_start(&path)
        .await
        .unwrap();
    let store = Store::open_with_additive_migrations(&path).await.unwrap();
    let (id, fp) = crate::identity::load(&crate::identity::identity_path(dir)).unwrap();
    assert_eq!(id.public(), fixture.scope.own_identity);
    assert_eq!(fp, fixture.scope.own_identity.fingerprint.to_hex());
    assert_eq!(
        store
            .get_local(crate::identity::DEVICE_FP_KEY)
            .await
            .unwrap()
            .as_deref(),
        Some(fp.as_str())
    );
    let mut node =
        crate::Node::with_identity(store, crate::Ports::default(), id, None, dir.join("blobs"))
            .unwrap();
    node.direct_wake_enabled = false;
    node.kill_switch.restore(&node.store).await.unwrap();
    node.restore_persisted_pairing_state().await.unwrap();
    assert_eq!(node.restore_persisted_sessions().await.unwrap(), 1);
    node.restore_event_cursor().await.unwrap();
    node.set_sink(sink);
    assert_eq!(node.identity().public(), fixture.scope.own_identity);
    assert_eq!(node.device_fp, fp);
    assert_eq!(
        node.store
            .get_local(&fixture.scope.marker_key())
            .await
            .unwrap()
            .as_deref(),
        Some(fixture.marker.as_str())
    );
    let roster: Vec<(String, String, Vec<u8>, String)> =
        sqlx::query_as("SELECT fingerprint,role,pubkey,trust_state FROM peers WHERE project_id=?")
            .bind(&fixture.scope.project)
            .fetch_all(node.store.pool())
            .await
            .unwrap();
    assert_eq!(
        roster,
        vec![(
            fixture.scope.fp(),
            fixture.scope.role.clone(),
            hex::decode(&fixture.scope.peer_identity.signing_key).unwrap(),
            "pinned".to_owned()
        )]
    );
    node
}

async fn repaired_board_count(node: &crate::Node, project: &str, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM messages WHERE project_id=? AND channel_id=? AND msg_id=?",
    )
    .bind(project)
    .bind(format!("{project}:general"))
    .bind(id)
    .fetch_one(node.store.pool())
    .await
    .unwrap()
}

/// Verify one exact ordinary Board row through the public read surface and
/// SQLite commit, never by manually inserting a messages row.
async fn repaired_board_exact(
    node: &crate::Node,
    project: &str,
    id: &str,
    author: &str,
    text: &str,
    expected_parent: Option<i64>,
) -> i64 {
    let response = node
        .call(
            "peerpact_board_read",
            &serde_json::json!({
                "project_id":project,"channel":"general"
            }),
        )
        .await;
    assert!(crate::mcp::is_ok(&response));
    let messages = response["data"]["messages"].as_array().unwrap();
    let matching: Vec<_> = messages
        .iter()
        .filter(|message| message["msg_id"].as_str() == Some(id))
        .collect();
    assert_eq!(matching.len(), 1);
    let message = matching[0];
    assert_eq!(message["author_fp"].as_str(), Some(author));
    assert_eq!(message["kind"].as_str(), Some("board"));
    assert_eq!(message["ref_seq"].as_i64(), expected_parent);
    let body: serde_json::Value = serde_json::from_str(message["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["text"].as_str(), Some(text));
    let local_seq = message["seq"].as_i64().unwrap();
    let row: (String, String, String, i64, Option<i64>) = sqlx::query_as(
        "SELECT author_fp,kind,body_json,seq,ref_seq FROM messages WHERE project_id=? AND channel_id=? AND msg_id=?",
    ).bind(project).bind(format!("{project}:general")).bind(id).fetch_one(node.store.pool()).await.unwrap();
    assert_eq!(repaired_board_count(node, project, id).await, 1);
    assert_eq!(row.0, author);
    assert_eq!(row.1, "board");
    assert_eq!(row.2, message["body"].as_str().unwrap());
    assert_eq!(row.3, local_seq);
    assert_eq!(row.4, expected_parent);
    local_seq
}

async fn repaired_board_post(
    from: &crate::Node,
    project: &str,
    recipient: &str,
    body: &str,
    parent: Option<i64>,
) -> String {
    let mut args = serde_json::json!({
        "project_id":project,"channel":"general","to":recipient,"text":body,
        "observe_graph":false
    });
    if let Some(seq) = parent {
        args["ref_seq"] = serde_json::json!(seq);
    }
    let response = from.call("peerpact_board_post", &args).await;
    assert!(
        crate::mcp::is_ok(&response),
        "ordinary Board post failed: {response}"
    );
    assert_eq!(response["data"]["local_persisted"], true);
    // Relay acceptance is deliberately not misrepresented as a remote receipt.
    assert_eq!(response["data"]["remote_delivery_verified"], false);
    response["data"]["msg_id"].as_str().unwrap().to_owned()
}

async fn repaired_board_deliver(
    relay: &peerpact_relay::Relay,
    receiver: &crate::Node,
    sender_fp: &str,
    project: &str,
    id: &str,
    body: &str,
) {
    use crate::graph::DeliveryEvidence;
    assert_eq!(repaired_board_count(receiver, project, id).await, 0);
    let forwarded = relay.drain_in(project, &receiver.device_fp).unwrap();
    assert!(!forwarded.is_empty());
    let mut boards = 0;
    // Process in mailbox order: do not skip other sealed frames or fabricate
    // recipient persistence by acknowledging before the application commit.
    for f in forwarded {
        assert_eq!(f.project_id, project);
        assert_eq!(f.peer, sender_fp);
        let sealed: crate::SealedFrame = serde_json::from_slice(&f.ciphertext).unwrap();
        assert_eq!(sealed.header.sender, sender_fp);
        assert_eq!(sealed.header.recipient, receiver.device_fp);
        assert_eq!(sealed.header.project_id, project);
        if sealed.header.kind == peerpact_proto::FrameKind::Board {
            boards += 1;
            assert!(!sealed
                .ciphertext
                .windows(body.len())
                .any(|w| w == body.as_bytes()));
        }
        let outcome = receiver.handle_inbound_frame(&sealed).await.unwrap();
        if sealed.header.kind == peerpact_proto::FrameKind::Board {
            assert_eq!(outcome.written, 1);
            let event = outcome.event.unwrap();
            assert_eq!(event.kind, "board.post");
            assert_eq!(event.author_fp, sender_fp);
            assert_eq!(event.project_id, project);
            assert_eq!(event.channel_id, format!("{project}:general"));
            assert_eq!(event.body, body);
        }
        relay
            .ack_in(project, &receiver.device_fp, f.delivery_seq)
            .unwrap();
    }
    assert_eq!(boards, 1);
    assert_eq!(repaired_board_count(receiver, project, id).await, 1);
    assert!(receiver
        .recent_flow_events(Some(project))
        .iter()
        .any(|ev| ev.ref_id.as_deref() == Some(id)
            && ev.from_fp == sender_fp
            && ev.delivery_evidence == Some(DeliveryEvidence::RecipientPersistedLocal)));
    assert!(relay
        .drain_in(project, &receiver.device_fp)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn authentic_repair_reopens_original_bound_identities_and_delivers_real_board_both_ways() {
    use crate::bound_auth::check_normal_replica_start;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let da = dir.path().join("a");
    let db = dir.path().join("b");
    let pa = da.join("replica.db");
    let pb = db.join("replica.db");
    let (ai, afp) = crate::identity::load_or_create(&crate::identity::identity_path(&da)).unwrap();
    let (bi, bfp) = crate::identity::load_or_create(&crate::identity::identity_path(&db)).unwrap();
    let a = Store::open_with_additive_migrations(&pa).await.unwrap();
    let b = Store::open_with_additive_migrations(&pb).await.unwrap();
    a.set_local(crate::identity::DEVICE_FP_KEY, &afp)
        .await
        .unwrap();
    b.set_local(crate::identity::DEVICE_FP_KEY, &bfp)
        .await
        .unwrap();
    let mut fa = Fixture::create_with(&a, &ai, &bi).await;
    let bound: StrictMarker = serde_json::from_str(&fa.marker).unwrap();
    let mut fb = Fixture::install(&b, &bi, &ai, bound.reply, "collaborator").await;

    // Artificially restore the exact old traffic pair beyond bounded Hello
    // recovery distance. The old keys/pins remain the original signed V2
    // pairing, but each direction has diverged by >8 counters.
    fixture_old_counters(&a, &mut fa, 29, 3).await;
    fixture_old_counters(&b, &mut fb, 23, 1).await;
    let old_a: SessionRecord = serde_json::from_str(&fa.session).unwrap();
    let old_b: SessionRecord = serde_json::from_str(&fb.session).unwrap();
    let old_a_snapshot = old_a.snapshot.as_ref().unwrap();
    let old_b_snapshot = old_b.snapshot.as_ref().unwrap();
    assert!(old_a_snapshot.send_counter - old_b_snapshot.recv_counter > 8);
    assert!(old_b_snapshot.send_counter - old_a_snapshot.recv_counter > 8);
    let mut obsolete_a = Session::from_snapshot(old_a_snapshot);
    let mut obsolete_b = Session::from_snapshot(old_b_snapshot);
    let lost_ab = obsolete_a
        .seal_frame(b"synthetic", b"obsolete traffic A")
        .unwrap();
    let lost_ba = obsolete_b
        .seal_frame(b"synthetic", b"obsolete traffic B")
        .unwrap();
    assert!(obsolete_b.open_frame(b"synthetic", &lost_ab).is_err());
    assert!(obsolete_a.open_frame(b"synthetic", &lost_ba).is_err());

    let (ca, responder_stage) = prepared_candidate_pair(&a, &b, &fa, &fb, &ai, &bi).await;
    assert!(check_normal_replica_start(&pa).await.is_err());
    assert!(check_normal_replica_start(&pb).await.is_err());
    let ra = commit::install_candidate(
        &a,
        &fa.permit(AuthorizedAction::CommitCandidate { id: [5; 32] }, 3, 1),
        &ai,
        ca,
    )
    .await
    .unwrap();
    assert!(check_normal_replica_start(&pa).await.is_err());
    let cb = responder_stage.finish(&ra.confirmation, now()).unwrap();
    let rb = commit::install_candidate(
        &b,
        &fb.permit(AuthorizedAction::CommitCandidate { id: [6; 32] }, 3, 1),
        &bi,
        cb,
    )
    .await
    .unwrap();
    assert!(check_normal_replica_start(&pb).await.is_err());
    let aa = installed_permit(&fa, &a, AuthorizedAction::AcceptReceipt { id: [5; 32] }, 4).await;
    let ba = installed_permit(&fb, &b, AuthorizedAction::AcceptReceipt { id: [6; 32] }, 4).await;
    assert_eq!(
        commit::accept_peer_receipt(&a, &aa, &rb.receipt)
            .await
            .unwrap()
            .phase,
        Phase::Completed
    );
    assert!(check_normal_replica_start(&pa).await.is_ok());
    assert!(check_normal_replica_start(&pb).await.is_err());
    assert_eq!(
        commit::accept_peer_receipt(&b, &ba, &ra.receipt)
            .await
            .unwrap()
            .phase,
        Phase::Completed
    );
    assert!(check_normal_replica_start(&pb).await.is_ok());
    a.pool().close().await;
    b.pool().close().await;
    drop(a);
    drop(b);
    drop(ai);
    drop(bi);

    let relay = peerpact_relay::Relay::new();
    let project = fa.scope.project.as_str();
    relay.register_in(project, &afp).unwrap();
    relay.register_in(project, &bfp).unwrap();
    let sink_a: Arc<dyn crate::FrameSink> =
        Arc::new(crate::InProcessRelaySink::new(relay.clone(), afp.clone()));
    let sink_b: Arc<dyn crate::FrameSink> =
        Arc::new(crate::InProcessRelaySink::new(relay.clone(), bfp.clone()));
    let a = open_repaired_node(&da, &fa, Arc::clone(&sink_a)).await;
    // B is intentionally not running yet. This Board must live in the relay
    // mailbox until B restores the same persisted candidate and identity.
    let text_a = "synthetic repaired ordinary Board A to B";
    let id_a = repaired_board_post(&a, project, &bfp, text_a, None).await;
    let seq_a = repaired_board_exact(&a, project, &id_a, &afp, text_a, None).await;
    let b = open_repaired_node(&db, &fb, Arc::clone(&sink_b)).await;
    repaired_board_deliver(&relay, &b, &afp, project, &id_a, text_a).await;
    let seq_b_received = repaired_board_exact(&b, project, &id_a, &afp, text_a, None).await;

    // Reopen the recipient's real persisted replica before replying.
    b.store.pool().close().await;
    drop(b);
    let b = open_repaired_node(&db, &fb, Arc::clone(&sink_b)).await;
    assert_eq!(
        repaired_board_exact(&b, project, &id_a, &afp, text_a, None).await,
        seq_b_received
    );
    let text_b = "synthetic repaired ordinary Board B reply to A";
    let id_b = repaired_board_post(&b, project, &afp, text_b, Some(seq_b_received)).await;
    assert_ne!(id_b, id_a);
    repaired_board_exact(&b, project, &id_b, &bfp, text_b, Some(seq_b_received)).await;
    repaired_board_deliver(&relay, &a, &bfp, project, &id_b, text_b).await;
    repaired_board_exact(&a, project, &id_b, &bfp, text_b, Some(seq_a)).await;
    a.store.pool().close().await;
    b.store.pool().close().await;
    drop(a);
    drop(b);

    // A second real reopen proves both exact authored logical IDs survived
    // SQLite commit, without new pairing or a direct Board row insert.
    let a = open_repaired_node(&da, &fa, sink_a).await;
    let b = open_repaired_node(&db, &fb, sink_b).await;
    for (node, parent_seq, fixture) in [(&a, seq_a, &fa), (&b, seq_b_received, &fb)] {
        assert_eq!(
            repaired_board_exact(node, project, &id_a, &afp, text_a, None).await,
            parent_seq
        );
        repaired_board_exact(node, project, &id_b, &bfp, text_b, Some(parent_seq)).await;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE project_id=? AND kind='board'")
                .bind(project)
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(count, 2);
        let current: SessionRecord = serde_json::from_str(
            &node
                .store
                .get_local(&fixture.scope.session_key())
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(current.session_epoch, 1);
        assert!(!current.revoked);
        let snapshot = current.snapshot.as_ref().unwrap();
        assert!(snapshot.send_counter > 0 && snapshot.recv_counter > 0);
    }
}
