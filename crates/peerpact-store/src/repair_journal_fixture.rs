//! Synthetic-only repair transition/CAS experiment. Deliberately NOT a production
//! Store API. No real session/candidate secrets, signatures, or live transport
//! paths. The caller's verified authorization, ledger reconciliation and durable
//! fence must be implemented/reviewed before any code is promoted from this module.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::Store;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqliteConnection};

const JOURNAL: &str = "fixture.repair.journal";
const MARKER: &str = "fixture.repair.marker";
const SESSION: &str = "fixture.repair.session";
const CANDIDATE: &str = "fixture.repair.candidate";
const MAX_TTL: u64 = 600_000;

type Digest = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reject {
    Policy,
    Pending,
    InFlight,
    Uncertain,
    Stale,
    Invalid,
    Database,
}

impl From<sqlx::Error> for Reject {
    fn from(_: sqlx::Error) -> Self {
        Self::Database
    }
}

fn digest(bytes: &[u8]) -> Digest {
    *blake3::hash(bytes).as_bytes()
}

fn json<T: Serialize>(value: &T) -> Result<String, Reject> {
    serde_json::to_string(value).map_err(|_| Reject::Invalid)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    project: String,
    peer_fp: String,
    peer_signing: Digest,
    peer_static: Digest,
    own_signing: Digest,
    own_static: Digest,
    bound_digest: Digest,
    role: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Idle,
    Offered,
    ReplyStaged,
    ConfirmIntent,
    ResponderCommitted,
    InitiatorCommitted,
    Complete,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    id: Digest,
    expires: u64,
    old_session: Digest,
    transcript: Option<Digest>,
    candidate: Option<Digest>,
    events: Vec<Receipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    // Synthetic digest of exact checked action; real callers must bind canonical
    // signed public envelopes (not candidate secret bytes).
    action: Digest,
    response: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u64,
    scope: Scope,
    revision: u64,
    local_floor: u64,
    remote_floor: u64,
    phase: Phase,
    attempt: Option<Attempt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
enum Step {
    Propose {
        id: Digest,
        local_generation: u64,
        expires: u64,
        response: Digest,
    },
    Respond {
        id: Digest,
        local_generation: u64,
        remote_generation: u64,
        expires: u64,
        transcript: Digest,
        // Only a fake snapshot marker in these tests; no actual key bytes.
        candidate: String,
        response: Digest,
    },
    Confirm {
        id: Digest,
        remote_generation: u64,
        transcript: Digest,
        candidate: String,
        response: Digest,
    },
    Commit {
        id: Digest,
        transcript: Digest,
        remote_proof: Digest,
        response: Digest,
    },
    Complete {
        id: Digest,
        transcript: Digest,
        remote_proof: Digest,
        response: Digest,
    },
    AbortOffered {
        id: Digest,
        mutually_authorized_abort: Digest,
        response: Digest,
    },
}

impl Step {
    fn id(&self) -> Digest {
        match self {
            Self::Propose { id, .. }
            | Self::Respond { id, .. }
            | Self::Confirm { id, .. }
            | Self::Commit { id, .. }
            | Self::Complete { id, .. }
            | Self::AbortOffered { id, .. } => *id,
        }
    }

    fn response(&self) -> Digest {
        match self {
            Self::Propose { response, .. }
            | Self::Respond { response, .. }
            | Self::Confirm { response, .. }
            | Self::Commit { response, .. }
            | Self::Complete { response, .. }
            | Self::AbortOffered { response, .. } => *response,
        }
    }

    fn action_digest(&self) -> Result<Digest, Reject> {
        Ok(digest(json(self)?.as_bytes()))
    }
}

// These booleans are ONLY synthetic inputs. Production must use an unforgeable
// checked context from the real membership/peer locks, never a request body or
// ordinary network message. The old receipt ledger is mandatory, even if
// every transport row has acked_at set.
struct Preconditions<'a> {
    scope: &'a Scope,
    marker: &'a str,
    consent: bool,
    fence_held: bool,
    kill_or_revoked: bool,
    in_flight: bool,
    old_receipts_reconciled: bool,
    verified_envelope: bool,
}

impl Preconditions<'_> {
    fn check(&self) -> Result<(), Reject> {
        if !self.consent || !self.fence_held || self.kill_or_revoked || !self.verified_envelope {
            return Err(Reject::Policy);
        }
        if self.in_flight {
            return Err(Reject::InFlight);
        }
        if !self.old_receipts_reconciled {
            return Err(Reject::Uncertain);
        }
        Ok(())
    }
}

fn nonzero(value: &Digest) -> bool {
    *value != [0; 32]
}

fn fresh(now: u64, expires: u64) -> bool {
    expires > now && expires - now <= MAX_TTL
}

fn candidate_digest(candidate: &str) -> Result<Digest, Reject> {
    // This fixture intentionally cannot store real session snapshots.
    if !candidate.starts_with("synthetic-candidate-") || candidate.len() > 128 {
        return Err(Reject::Invalid);
    }
    Ok(digest(candidate.as_bytes()))
}

impl Journal {
    fn validate(&self) -> Result<(), Reject> {
        if self.version != 1 {
            return Err(Reject::Invalid);
        }
        let Some(attempt) = &self.attempt else {
            return if self.phase == Phase::Idle
                && self.revision == 0
                && self.local_floor == 0
                && self.remote_floor == 0
            {
                Ok(())
            } else {
                Err(Reject::Invalid)
            };
        };
        if self.phase == Phase::Idle
            || self.revision == 0
            || self.local_floor == 0
            || !nonzero(&attempt.id)
            || !nonzero(&attempt.old_session)
            || attempt.events.is_empty()
            || attempt.events.len() > 4
            || attempt
                .events
                .iter()
                .any(|r| !nonzero(&r.action) || !nonzero(&r.response))
        {
            return Err(Reject::Invalid);
        }
        let event_count = attempt.events.len();
        let count_valid = match self.phase {
            Phase::Idle => false,
            Phase::Offered | Phase::ReplyStaged => event_count == 1,
            Phase::ConfirmIntent | Phase::ResponderCommitted | Phase::Aborted => event_count == 2,
            Phase::InitiatorCommitted => event_count == 3,
            Phase::Complete => matches!(event_count, 3 | 4),
        };
        if !count_valid
            || attempt.events.iter().enumerate().any(|(index, receipt)| {
                attempt.events[..index]
                    .iter()
                    .any(|prior| prior.action == receipt.action)
            })
        {
            return Err(Reject::Invalid);
        }
        let staged = matches!(
            self.phase,
            Phase::ReplyStaged
                | Phase::ConfirmIntent
                | Phase::ResponderCommitted
                | Phase::InitiatorCommitted
                | Phase::Complete
        );
        if staged
            != (attempt.transcript.is_some()
                && attempt.candidate.is_some()
                && self.remote_floor > 0)
            || (!staged && (attempt.transcript.is_some() || attempt.candidate.is_some()))
            || attempt.transcript.is_some_and(|d| !nonzero(&d))
            || attempt
                .candidate
                .is_some_and(|d| !nonzero(&d) || d == attempt.old_session)
        {
            return Err(Reject::Invalid);
        }
        Ok(())
    }

    fn cached(&self, step: &Step) -> Result<Option<Digest>, Reject> {
        let action = step.action_digest()?;
        Ok(self
            .attempt
            .as_ref()
            .filter(|a| a.id == step.id())
            .and_then(|a| {
                a.events
                    .iter()
                    .find(|r| r.action == action)
                    .map(|r| r.response)
            }))
    }

    fn advance(&self, session: &str, step: &Step, now: u64) -> Result<Self, Reject> {
        self.validate()?;
        if !nonzero(&step.id()) || !nonzero(&step.response()) {
            return Err(Reject::Invalid);
        }
        let mut next = self.clone();
        next.revision = next.revision.checked_add(1).ok_or(Reject::Invalid)?;
        let idle = matches!(self.phase, Phase::Idle | Phase::Complete | Phase::Aborted);
        match step {
            Step::Propose {
                id,
                local_generation,
                expires,
                ..
            } if idle => {
                if !fresh(now, *expires)
                    || Some(*local_generation) != self.local_floor.checked_add(1)
                    || self.attempt.as_ref().is_some_and(|a| a.id == *id)
                {
                    return Err(Reject::Stale);
                }
                next.local_floor = *local_generation;
                next.phase = Phase::Offered;
                next.attempt = Some(Attempt {
                    id: *id,
                    expires: *expires,
                    old_session: digest(session.as_bytes()),
                    transcript: None,
                    candidate: None,
                    events: vec![],
                });
            }
            Step::Respond {
                id,
                local_generation,
                remote_generation,
                expires,
                transcript,
                candidate,
                ..
            } if idle => {
                if !fresh(now, *expires)
                    || !nonzero(transcript)
                    || Some(*local_generation) != self.local_floor.checked_add(1)
                    || *remote_generation <= self.remote_floor
                    || self.attempt.as_ref().is_some_and(|a| a.id == *id)
                {
                    return Err(Reject::Stale);
                }
                next.local_floor = *local_generation;
                next.remote_floor = *remote_generation;
                next.phase = Phase::ReplyStaged;
                next.attempt = Some(Attempt {
                    id: *id,
                    expires: *expires,
                    old_session: digest(session.as_bytes()),
                    transcript: Some(*transcript),
                    candidate: Some(candidate_digest(candidate)?),
                    events: vec![],
                });
            }
            Step::Confirm {
                id,
                remote_generation,
                transcript,
                candidate,
                ..
            } if self.phase == Phase::Offered => {
                let attempt = next.attempt.as_mut().ok_or(Reject::Invalid)?;
                if attempt.id != *id
                    || now >= attempt.expires
                    || *remote_generation <= self.remote_floor
                    || !nonzero(transcript)
                {
                    return Err(Reject::Stale);
                }
                next.remote_floor = *remote_generation;
                attempt.transcript = Some(*transcript);
                attempt.candidate = Some(candidate_digest(candidate)?);
                next.phase = Phase::ConfirmIntent;
            }
            Step::Commit {
                id,
                transcript,
                remote_proof,
                ..
            } if matches!(self.phase, Phase::ReplyStaged | Phase::ConfirmIntent) => {
                let attempt = next.attempt.as_ref().ok_or(Reject::Invalid)?;
                if attempt.id != *id
                    || attempt.transcript != Some(*transcript)
                    || !nonzero(remote_proof)
                    || (self.phase == Phase::ReplyStaged && now >= attempt.expires)
                {
                    return Err(Reject::Stale);
                }
                // After durable confirm intent, an authenticated commit receipt
                // remains resolvable even after proposal TTL. Never abort on timeout.
                next.phase = if self.phase == Phase::ReplyStaged {
                    Phase::ResponderCommitted
                } else {
                    Phase::InitiatorCommitted
                };
            }
            Step::Complete {
                id,
                transcript,
                remote_proof,
                ..
            } if matches!(
                self.phase,
                Phase::ResponderCommitted | Phase::InitiatorCommitted
            ) =>
            {
                let attempt = next.attempt.as_ref().ok_or(Reject::Invalid)?;
                if attempt.id != *id
                    || attempt.transcript != Some(*transcript)
                    || !nonzero(remote_proof)
                {
                    return Err(Reject::Stale);
                }
                next.phase = Phase::Complete;
            }
            Step::AbortOffered {
                id,
                mutually_authorized_abort,
                ..
            } if self.phase == Phase::Offered => {
                let attempt = next.attempt.as_ref().ok_or(Reject::Invalid)?;
                if attempt.id != *id || !nonzero(mutually_authorized_abort) {
                    return Err(Reject::Stale);
                }
                // Even this restricted offered-only abort requires external
                // coordinated proof. A staged reply/confirm cannot simply expire.
                next.phase = Phase::Aborted;
            }
            _ => return Err(Reject::Stale),
        }
        next.attempt
            .as_mut()
            .ok_or(Reject::Invalid)?
            .events
            .push(Receipt {
                action: step.action_digest()?,
                response: step.response(),
            });
        next.validate()?;
        Ok(next)
    }
}

async fn read(conn: &mut SqliteConnection, key: &str) -> Result<Option<String>, Reject> {
    Ok(sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
        .bind(key)
        .fetch_optional(conn)
        .await?)
}

async fn cas(conn: &mut SqliteConnection, key: &str, old: &str, new: &str) -> Result<(), Reject> {
    let changed = sqlx::query("UPDATE local_device SET v=? WHERE k=? AND v=?")
        .bind(new)
        .bind(key)
        .bind(old)
        .execute(conn)
        .await?;
    if changed.rows_affected() != 1 {
        return Err(Reject::Stale);
    }
    Ok(())
}

async fn validate_context(
    conn: &mut SqliteConnection,
    checked: &Preconditions<'_>,
) -> Result<(), Reject> {
    checked.check()?;
    let marker = read(conn, MARKER).await?.ok_or(Reject::Invalid)?;
    // Synthetic marker is exactly scope JSON; real bound transcript verification
    // belongs in node, including full-pin orientation and canonical signature.
    if marker != checked.marker || marker != json(checked.scope)? {
        return Err(Reject::Policy);
    }
    let peers = sqlx::query(
        "SELECT project_id,role,pubkey,trust_state FROM peers WHERE LOWER(fingerprint)=?",
    )
    .bind(&checked.scope.peer_fp)
    .fetch_all(&mut *conn)
    .await?;
    if peers.len() != 1
        || peers[0].try_get::<String, _>("project_id")? != checked.scope.project
        || peers[0].try_get::<String, _>("role")? != checked.scope.role
        || peers[0].try_get::<String, _>("trust_state")? != "pinned"
        || peers[0].try_get::<Vec<u8>, _>("pubkey")?.as_slice() != checked.scope.peer_signing
    {
        return Err(Reject::Policy);
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL AND (LOWER(peer_fp)=? OR peer_fp IS NULL)"
    ).bind(&checked.scope.peer_fp).fetch_one(conn).await?;
    if pending != 0 {
        return Err(Reject::Pending);
    }
    Ok(())
}

async fn mutate(
    conn: &mut SqliteConnection,
    checked: &Preconditions<'_>,
    expected: &str,
    step: &Step,
    now: u64,
    inject_rollback: bool,
) -> Result<Digest, Reject> {
    validate_context(conn, checked).await?;
    let stored = read(conn, JOURNAL).await?.ok_or(Reject::Invalid)?;
    if stored.len() > 8192 {
        return Err(Reject::Invalid);
    }
    let journal: Journal = serde_json::from_str(&stored).map_err(|_| Reject::Invalid)?;
    journal.validate()?;
    if journal.scope != *checked.scope {
        return Err(Reject::Policy);
    }
    let session = read(conn, SESSION).await?.ok_or(Reject::Invalid)?;
    let stage = read(conn, CANDIDATE).await?.ok_or(Reject::Invalid)?;
    if let Some(attempt) = &journal.attempt {
        let committed = matches!(
            journal.phase,
            Phase::ResponderCommitted | Phase::InitiatorCommitted | Phase::Complete
        );
        let expected_digest = if committed {
            attempt.candidate.ok_or(Reject::Invalid)?
        } else {
            attempt.old_session
        };
        if digest(session.as_bytes()) != expected_digest {
            return Err(Reject::Stale);
        }
        if let Some(candidate) = attempt.candidate {
            if candidate_digest(&stage)? != candidate {
                return Err(Reject::Invalid);
            }
        }
    }
    if let Some(receipt) = journal.cached(step)? {
        return Ok(receipt);
    }
    if stored != expected {
        return Err(Reject::Stale);
    }
    let next = journal.advance(&session, step, now)?;
    match step {
        Step::Respond { candidate, .. } | Step::Confirm { candidate, .. } => {
            cas(conn, CANDIDATE, &stage, candidate).await?;
        }
        Step::Commit { .. } => {
            let expected_candidate = next
                .attempt
                .as_ref()
                .and_then(|a| a.candidate)
                .ok_or(Reject::Invalid)?;
            if candidate_digest(&stage)? != expected_candidate {
                return Err(Reject::Invalid);
            }
            cas(conn, SESSION, &session, &stage).await?;
        }
        _ => {}
    }
    cas(conn, JOURNAL, &stored, &json(&next)?).await?;
    if inject_rollback {
        return Err(Reject::Database);
    }
    Ok(step.response())
}

async fn apply(
    store: &Store,
    checked: &Preconditions<'_>,
    expected: &str,
    step: &Step,
    now: u64,
    inject_rollback: bool,
) -> Result<Digest, Reject> {
    let mut conn = store.pool.acquire().await?;
    // FULL scope applies on this connection; fixture guarantees no production
    // writer uses it. Production must audit cancellation/pooled restoration.
    sqlx::query("PRAGMA synchronous=FULL")
        .execute(&mut *conn)
        .await?;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
    match mutate(&mut conn, checked, expected, step, now, inject_rollback).await {
        Ok(receipt) => {
            sqlx::query("COMMIT").execute(&mut *conn).await?;
            Ok(receipt)
        }
        Err(error) => {
            sqlx::query("ROLLBACK").execute(&mut *conn).await?;
            Err(error)
        }
    }
}

async fn fixture(store: &Store) -> (Scope, String) {
    let scope = Scope {
        project: "synthetic-repair".into(),
        peer_fp: "ab123456".into(),
        peer_signing: [1; 32],
        peer_static: [2; 32],
        own_signing: [3; 32],
        own_static: [4; 32],
        bound_digest: [5; 32],
        role: "collaborator".into(),
    };
    sqlx::query("INSERT INTO projects(project_id,name,created_at,updated_at) VALUES(?,?,0,0)")
        .bind(&scope.project)
        .bind(&scope.project)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,'synthetic','test',?,?,0,'pinned')")
        .bind(&scope.project).bind(&scope.peer_fp).bind(&scope.role)
        .bind(scope.peer_signing.as_slice()).execute(store.pool()).await.unwrap();
    let marker = json(&scope).unwrap();
    store.set_local(MARKER, &marker).await.unwrap();
    store
        .set_local(SESSION, "synthetic-old-session")
        .await
        .unwrap();
    store.set_local(CANDIDATE, "").await.unwrap();
    store
        .set_local(
            JOURNAL,
            &json(&Journal {
                version: 1,
                scope: scope.clone(),
                revision: 0,
                local_floor: 0,
                remote_floor: 0,
                phase: Phase::Idle,
                attempt: None,
            })
            .unwrap(),
        )
        .await
        .unwrap();
    (scope, marker)
}

fn checked<'a>(scope: &'a Scope, marker: &'a str) -> Preconditions<'a> {
    Preconditions {
        scope,
        marker,
        consent: true,
        fence_held: true,
        kill_or_revoked: false,
        in_flight: false,
        old_receipts_reconciled: true,
        verified_envelope: true,
    }
}

async fn current(store: &Store, key: &str) -> String {
    store.get_local(key).await.unwrap().unwrap()
}

fn proposal() -> Step {
    Step::Propose {
        id: [6; 32],
        local_generation: 1,
        expires: 500,
        response: [7; 32],
    }
}

fn confirm() -> Step {
    Step::Confirm {
        id: [6; 32],
        remote_generation: 9,
        transcript: [8; 32],
        candidate: "synthetic-candidate-new".into(),
        response: [9; 32],
    }
}

fn commit() -> Step {
    Step::Commit {
        id: [6; 32],
        transcript: [8; 32],
        remote_proof: [10; 32],
        response: [11; 32],
    }
}

#[tokio::test]
async fn restart_atomic_commit_and_exact_duplicate_after_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.db");
    let store = Store::open(&path).await.unwrap();
    let (scope, marker) = fixture(&store).await;
    let context = checked(&scope, &marker);
    let initial = current(&store, JOURNAL).await;
    assert_eq!(
        apply(&store, &context, &initial, &proposal(), 100, false).await,
        Ok([7; 32])
    );
    let offered = current(&store, JOURNAL).await;
    assert_eq!(
        apply(&store, &context, &offered, &confirm(), 120, false).await,
        Ok([9; 32])
    );
    let intent = current(&store, JOURNAL).await;
    let stage_before = current(&store, CANDIDATE).await;
    assert_eq!(current(&store, SESSION).await, "synthetic-old-session");
    store.pool().close().await;
    drop(store);
    let store = Store::open(&path).await.unwrap();
    assert_eq!(current(&store, JOURNAL).await, intent);
    assert_eq!(current(&store, CANDIDATE).await, stage_before);
    assert_eq!(
        apply(&store, &context, &intent, &commit(), 501, true).await,
        Err(Reject::Database)
    );
    assert_eq!(current(&store, JOURNAL).await, intent);
    assert_eq!(current(&store, SESSION).await, "synthetic-old-session");
    assert_eq!(
        apply(&store, &context, &intent, &commit(), 501, false).await,
        Ok([11; 32])
    );
    let committed = current(&store, JOURNAL).await;
    assert_eq!(current(&store, SESSION).await, stage_before);
    store.pool().close().await;
    drop(store);
    let store = Store::open(&path).await.unwrap();
    assert_eq!(
        apply(&store, &context, &intent, &commit(), 999, false).await,
        Ok([11; 32])
    );
    assert_eq!(current(&store, JOURNAL).await, committed);
    let changed = Step::Commit {
        id: [6; 32],
        transcript: [8; 32],
        remote_proof: [12; 32],
        response: [11; 32],
    };
    assert_eq!(
        apply(&store, &context, &committed, &changed, 999, false).await,
        Err(Reject::Stale)
    );
    let complete = Step::Complete {
        id: [6; 32],
        transcript: [8; 32],
        remote_proof: [13; 32],
        response: [14; 32],
    };
    assert_eq!(
        apply(&store, &context, &committed, &complete, 999, false).await,
        Ok([14; 32])
    );
    let terminal: Journal = serde_json::from_str(&current(&store, JOURNAL).await).unwrap();
    assert_eq!(terminal.phase, Phase::Complete);
    assert_eq!((terminal.local_floor, terminal.remote_floor), (1, 9));
    assert_eq!(terminal.revision, 4);
}

#[tokio::test]
async fn refuses_pending_inflight_unknown_receipts_wrong_scope_and_revocation() {
    let store = Store::open_in_memory().await.unwrap();
    let (scope, marker) = fixture(&store).await;
    let start = current(&store, JOURNAL).await;
    let mut context = checked(&scope, &marker);
    context.in_flight = true;
    assert_eq!(
        apply(&store, &context, &start, &proposal(), 100, false).await,
        Err(Reject::InFlight)
    );
    context.in_flight = false;
    context.old_receipts_reconciled = false;
    sqlx::query("INSERT INTO outbox(msg_id,project_id,peer_fp,frame_blob,next_attempt_at,acked_at,created_at) VALUES('old',?,?,X'01',0,1,0)")
        .bind(&scope.project).bind(&scope.peer_fp).execute(store.pool()).await.unwrap();
    assert_eq!(
        apply(&store, &context, &start, &proposal(), 100, false).await,
        Err(Reject::Uncertain)
    );
    context.old_receipts_reconciled = true;
    sqlx::query("INSERT INTO outbox(msg_id,project_id,peer_fp,frame_blob,next_attempt_at,created_at) VALUES('pending',?,NULL,X'02',0,0)")
        .bind(&scope.project).execute(store.pool()).await.unwrap();
    assert_eq!(
        apply(&store, &context, &start, &proposal(), 100, false).await,
        Err(Reject::Pending)
    );
    // Make test fixture quiescent through transport ACK only; the explicit external
    // receipt precondition is still required and not inferred from this update.
    sqlx::query("UPDATE outbox SET acked_at=2 WHERE msg_id='pending'")
        .execute(store.pool())
        .await
        .unwrap();
    let mut wrong = scope.clone();
    wrong.peer_static[0] ^= 1;
    assert_eq!(
        apply(
            &store,
            &checked(&wrong, &marker),
            &start,
            &proposal(),
            100,
            false
        )
        .await,
        Err(Reject::Policy)
    );
    sqlx::query("UPDATE peers SET trust_state='revoked' WHERE fingerprint=?")
        .bind(&scope.peer_fp)
        .execute(store.pool())
        .await
        .unwrap();
    assert_eq!(
        apply(&store, &context, &start, &proposal(), 100, false).await,
        Err(Reject::Policy)
    );
    assert_eq!(current(&store, JOURNAL).await, start);
    assert_eq!(current(&store, SESSION).await, "synthetic-old-session");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn same_generation_competing_writers_and_responder_timeout_stays_fenced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.db");
    let a = Store::open(&path).await.unwrap();
    let (scope, marker) = fixture(&a).await;
    let b = Store::open(&path).await.unwrap();
    let context = checked(&scope, &marker);
    let start = current(&a, JOURNAL).await;
    let step_a = Step::Respond {
        id: [6; 32],
        local_generation: 1,
        remote_generation: 9,
        expires: 500,
        transcript: [8; 32],
        candidate: "synthetic-candidate-new".into(),
        response: [10; 32],
    };
    let step_b = Step::Respond {
        id: [12; 32],
        local_generation: 1,
        remote_generation: 9,
        expires: 500,
        transcript: [8; 32],
        candidate: "synthetic-candidate-competing".into(),
        response: [13; 32],
    };
    let (x, y) = tokio::join!(
        apply(&a, &context, &start, &step_a, 100, false),
        apply(&b, &context, &start, &step_b, 100, false)
    );
    assert!(matches!(
        (x, y),
        (Ok(_), Err(Reject::Stale)) | (Err(Reject::Stale), Ok(_))
    ));
    let staged = current(&a, JOURNAL).await;
    let journal: Journal = serde_json::from_str(&staged).unwrap();
    assert_eq!(journal.phase, Phase::ReplyStaged);
    let id = journal.attempt.unwrap().id;
    let commit = Step::Commit {
        id,
        transcript: [8; 32],
        remote_proof: [10; 32],
        response: [11; 32],
    };
    assert_eq!(
        apply(&a, &context, &staged, &commit, 500, false).await,
        Err(Reject::Stale)
    );
    let abort = Step::AbortOffered {
        id,
        mutually_authorized_abort: [12; 32],
        response: [13; 32],
    };
    assert_eq!(
        apply(&a, &context, &staged, &abort, 501, false).await,
        Err(Reject::Stale)
    );
    assert_eq!(current(&a, JOURNAL).await, staged);
    assert_eq!(current(&a, SESSION).await, "synthetic-old-session");
}

#[tokio::test]
async fn stale_session_cas_and_corrupted_journal_fail_closed() {
    let store = Store::open_in_memory().await.unwrap();
    let (scope, marker) = fixture(&store).await;
    let context = checked(&scope, &marker);
    let start = current(&store, JOURNAL).await;
    apply(&store, &context, &start, &proposal(), 100, false)
        .await
        .unwrap();
    let offered = current(&store, JOURNAL).await;
    store
        .set_local(SESSION, "synthetic-unexpected-session")
        .await
        .unwrap();
    assert_eq!(
        apply(&store, &context, &offered, &confirm(), 120, false).await,
        Err(Reject::Stale)
    );
    assert_eq!(current(&store, JOURNAL).await, offered);
    store.set_local(JOURNAL, "{invalid").await.unwrap();
    assert_eq!(
        apply(&store, &context, &offered, &confirm(), 120, false).await,
        Err(Reject::Invalid)
    );
    assert_eq!(current(&store, JOURNAL).await, "{invalid");
}

#[tokio::test]
async fn responder_commit_before_expiry_duplicate_receipt_after_restart_and_no_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.db");
    let store = Store::open(&path).await.unwrap();
    let (scope, marker) = fixture(&store).await;
    let context = checked(&scope, &marker);
    let initial = current(&store, JOURNAL).await;
    let respond = Step::Respond {
        id: [6; 32],
        local_generation: 1,
        remote_generation: 9,
        expires: 500,
        transcript: [8; 32],
        candidate: "synthetic-candidate-responder".into(),
        response: [10; 32],
    };
    apply(&store, &context, &initial, &respond, 100, false)
        .await
        .unwrap();
    let staged = current(&store, JOURNAL).await;
    apply(&store, &context, &staged, &commit(), 120, false)
        .await
        .unwrap();
    let committed = current(&store, JOURNAL).await;
    store.pool().close().await;
    drop(store);
    let store = Store::open(&path).await.unwrap();
    assert_eq!(
        current(&store, SESSION).await,
        "synthetic-candidate-responder"
    );
    assert_eq!(
        apply(&store, &context, &staged, &commit(), 501, false).await,
        Ok([11; 32])
    );
    assert_eq!(
        apply(&store, &context, &initial, &respond, 501, false).await,
        Ok([10; 32])
    );
    let abort = Step::AbortOffered {
        id: [6; 32],
        mutually_authorized_abort: [12; 32],
        response: [13; 32],
    };
    assert_eq!(
        apply(&store, &context, &committed, &abort, 501, false).await,
        Err(Reject::Stale)
    );
    assert_eq!(current(&store, JOURNAL).await, committed);
    let complete = Step::Complete {
        id: [6; 32],
        transcript: [8; 32],
        remote_proof: [13; 32],
        response: [14; 32],
    };
    apply(&store, &context, &committed, &complete, 501, false)
        .await
        .unwrap();
    let terminal = current(&store, JOURNAL).await;
    let lower = Step::Respond {
        id: [15; 32],
        local_generation: 2,
        remote_generation: 9,
        expires: 900,
        transcript: [15; 32],
        candidate: "synthetic-candidate-replayed".into(),
        response: [16; 32],
    };
    assert_eq!(
        apply(&store, &context, &terminal, &lower, 502, false).await,
        Err(Reject::Stale)
    );
    assert_eq!(current(&store, JOURNAL).await, terminal);
}

#[tokio::test]
async fn preconfirm_abort_retains_generation_and_no_automatic_reissue() {
    let store = Store::open_in_memory().await.unwrap();
    let (scope, marker) = fixture(&store).await;
    let context = checked(&scope, &marker);
    let initial = current(&store, JOURNAL).await;
    apply(&store, &context, &initial, &proposal(), 100, false)
        .await
        .unwrap();
    let offered = current(&store, JOURNAL).await;
    let new_attempt = Step::Propose {
        id: [15; 32],
        local_generation: 2,
        expires: 900,
        response: [16; 32],
    };
    assert_eq!(
        apply(&store, &context, &offered, &new_attempt, 501, false).await,
        Err(Reject::Stale)
    );
    let abort = Step::AbortOffered {
        id: [6; 32],
        mutually_authorized_abort: [17; 32],
        response: [18; 32],
    };
    apply(&store, &context, &offered, &abort, 501, false)
        .await
        .unwrap();
    let aborted = current(&store, JOURNAL).await;
    let stale = Step::Propose {
        id: [15; 32],
        local_generation: 1,
        expires: 900,
        response: [16; 32],
    };
    assert_eq!(
        apply(&store, &context, &aborted, &stale, 502, false).await,
        Err(Reject::Stale)
    );
    apply(&store, &context, &aborted, &new_attempt, 502, false)
        .await
        .unwrap();
    let next: Journal = serde_json::from_str(&current(&store, JOURNAL).await).unwrap();
    assert_eq!(next.local_floor, 2);
    assert_eq!(next.phase, Phase::Offered);
}
