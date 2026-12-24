//! Private, pre-export metadata journal for an existing pinned V2 session.
//!
//! Metadata mutation remains unreachable from runtime/control/network paths.
//! Ordinary startup may only invoke the read-only fail-closed fence.
//! The checked permit has no production constructor until the offline exclusive replica-mode fence,
//! recipient consent and verified receiver-persistence ledger exist. Only
//! initialization, generation reservation, pre-export abort, export/reply intent,
//! protected candidate installation and signed terminal receipt are implemented.
//! Private Unix protected-stage storage is available behind the same
//! unconstructible permit; wire export remains unavailable.
//! Never remove that boundary just to make repair reachable.
#![allow(dead_code)] // Private foundation awaiting the independently reviewed gate.

use super::{BoundReply, MAX_CARD_BYTES};
use crate::tools::{PersistedCandidateSpec, PersistedPreviousSnapshot, PersistedProbeRollback};
use peerpact_crypto::session::SessionSnapshot;
use peerpact_crypto::PublicIdentity;
use peerpact_store::Store;
mod commit;
mod stage;
use commit::{CommitRecord, ExportRecord};
use serde::{Deserialize, Serialize};
use sqlx::{Connection, Row, SqliteConnection};

type Digest = [u8; 32];
const MAX_JOURNAL_BYTES: usize = 16_384;
const MAX_SESSION_BYTES: usize = 131_072;
const MAX_TTL_MS: u64 = 600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum JournalError {
    #[error("repair authorization or scope invalid")]
    Policy,
    #[error("repair local state malformed or absent")]
    Corrupt,
    #[error("repair generation or revision stale")]
    Stale,
    #[error("repair blocked by existing pending transport")]
    Pending,
    #[error("repair journal storage unavailable")]
    Database,
}

impl From<sqlx::Error> for JournalError {
    fn from(_: sqlx::Error) -> Self {
        // No SQL text, session payload, keys or lower-level error is logged/exported.
        Self::Database
    }
}

fn hash(value: &str) -> Digest {
    *blake3::hash(value.as_bytes()).as_bytes()
}

fn nonzero(value: &Digest) -> bool {
    *value != [0; 32]
}

fn encoded<T: Serialize>(value: &T) -> Result<String, JournalError> {
    serde_json::to_string(value).map_err(|_| JournalError::Corrupt)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    project: String,
    own_identity: PublicIdentity,
    peer_identity: PublicIdentity,
    bound_digest: Digest,
    role: String,
}

impl Scope {
    fn validate(&self) -> Result<(), JournalError> {
        if self.project.is_empty()
            || self.project.len() > 256
            || self.own_identity.fingerprint == self.peer_identity.fingerprint
            || !nonzero(&self.bound_digest)
            || !matches!(self.role.as_str(), "owner" | "collaborator" | "observer")
        {
            return Err(JournalError::Policy);
        }
        for identity in [&self.own_identity, &self.peer_identity] {
            for key in [&identity.signing_key, &identity.static_key] {
                let bytes = hex::decode(key).map_err(|_| JournalError::Policy)?;
                if bytes.len() != 32 || hex::encode(&bytes) != *key {
                    return Err(JournalError::Policy);
                }
            }
        }
        // The full canonical identities are checked against the actual signed
        // BoundReply, durable session and the current SQL roster in every write.
        Ok(())
    }

    fn fp(&self) -> String {
        self.peer_identity.fingerprint.to_hex()
    }

    fn journal_key(&self) -> String {
        format!("pinned_repair.v1.{}", self.fp())
    }

    fn sentinel_key(&self) -> String {
        format!("pinned_repair.v1.initialized.{}", self.fp())
    }

    fn marker_key(&self) -> String {
        format!("bound_pair.v2.{}", self.fp())
    }

    fn session_key(&self) -> String {
        format!("session.{}", self.fp())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictMarker {
    reply: BoundReply,
    local_role: String,
}

// Exact existing RC session envelope, consumed only to validate identity,
// role, quiescence, and session presence. There is no candidate serialization
// and no API returns a SessionSnapshot or verbatim session JSON.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRecord {
    identity: PublicIdentity,
    role: String,
    project_id: String,
    revoked: bool,
    snapshot: Option<SessionSnapshot>,
    #[serde(default)]
    session_epoch: u64,
    #[serde(default)]
    previous_snapshots: Vec<PersistedPreviousSnapshot>,
    #[serde(default)]
    candidate_specs: Vec<PersistedCandidateSpec>,
    #[serde(default)]
    unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
    #[serde(default)]
    probe_rollback: Option<PersistedProbeRollback>,
    #[serde(default)]
    rotated_by_reply: bool,
    #[serde(default)]
    pending_reseal_snapshots: Vec<SessionSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Idle,
    ReservedPreExport,
    AbortedPreExport,
    ExportIntent,
    ReplyBound,
    CommittedFenced,
    Completed,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    id: Digest,
    local_generation: u64,
    incoming: Option<Incoming>,
    expires_at_ms: u64,
    fence_revision: u64,
    old_session_digest: Digest,
    old_session_epoch: u64,
    marker_digest: Digest,
    receiver_ledger_digest: Digest,
    reserved_revision: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Incoming {
    // Metadata must originate from the verified *exact* remote proposal, not
    // a caller's arbitrary high-water value or a Board message.
    generation: u64,
    proposal_digest: Digest,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u64,
    scope: Scope,
    revision: u64,
    local_floor: u64,
    remote_floor: u64,
    phase: Phase,
    reservation: Option<Reservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    export: Option<ExportRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit: Option<CommitRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protected_stage: Option<stage::StoredStage>,
}

impl Journal {
    fn validate(&self, expected: &Scope) -> Result<(), JournalError> {
        if self.version != 1 || &self.scope != expected {
            return Err(JournalError::Corrupt);
        }
        self.scope.validate()?;
        stage::validate(self)?;
        match (&self.reservation, self.phase) {
            (None, Phase::Idle)
                if self.revision == 0
                    && self.local_floor == 0
                    && self.remote_floor == 0
                    && self.export.is_none()
                    && self.commit.is_none() =>
            {
                Ok(())
            }
            (Some(reservation), phase) if phase != Phase::Idle => {
                let expected_revision = match self.phase {
                    Phase::ReservedPreExport => Some(reservation.reserved_revision),
                    Phase::AbortedPreExport | Phase::ExportIntent => {
                        reservation.reserved_revision.checked_add(1)
                    }
                    Phase::ReplyBound => reservation.reserved_revision.checked_add(2),
                    Phase::CommittedFenced => reservation.reserved_revision.checked_add(3),
                    Phase::Completed => reservation.reserved_revision.checked_add(4),
                    Phase::Idle => None,
                };
                if expected_revision != Some(self.revision)
                    || reservation.reserved_revision == 0
                    || reservation.local_generation == 0
                    || reservation.local_generation != self.local_floor
                    || reservation.fence_revision == 0
                    || !nonzero(&reservation.id)
                    || !nonzero(&reservation.marker_digest)
                    || !nonzero(&reservation.old_session_digest)
                    || !nonzero(&reservation.receiver_ledger_digest)
                    || reservation.expires_at_ms == 0
                    || reservation.incoming.as_ref().is_some_and(|p| {
                        p.generation == 0
                            || p.generation != self.remote_floor
                            || !nonzero(&p.proposal_digest)
                    })
                {
                    return Err(JournalError::Corrupt);
                }
                commit::validate_post_state(self, reservation)
            }
            _ => Err(JournalError::Corrupt),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum AuthorizedAction {
    Initialize,
    Reserve {
        id: Digest,
        incoming: Option<Incoming>,
        expires_at_ms: u64,
    },
    AbortBeforeExport {
        id: Digest,
    },
    PrepareExport {
        id: Digest,
        proposal_digest: Digest,
        local_initiator: bool,
    },
    BindReply {
        id: Digest,
        reply_digest: Digest,
        generation: u64,
    },
    CommitCandidate {
        id: Digest,
    },
    AcceptReceipt {
        id: Digest,
    },
    ReadReceipt {
        id: Digest,
    },
    ReadStage {
        id: Digest,
    },
}

/// Opaque capability scoped to one exact checked local operation. No production
/// constructor exists yet. Must eventually be minted while borrowing a typed
/// exclusive replica-mode guard, AFTER local consent, bilateral ledger
/// reconciliation, writer quiescence, and kill/revocation checks. No Node or
/// transport sink is needed or allowed by this offline-first API.
/// Do not deserialize, make public fields, or accept bools from an HTTP request.
pub(super) struct VerifiedPermit<'fence> {
    scope: Scope,
    action: AuthorizedAction,
    expected_revision: u64,
    fence_revision: u64,
    session_digest: Digest,
    session_epoch: u64,
    marker_digest: Digest,
    receiver_ledger_digest: Digest,
    consent_until_ms: u64,
    // Type placeholder only; future constructor must borrow the actual
    // exclusive replica-mode guard instead of PhantomData over ().
    _exclusive_replica_lifetime: std::marker::PhantomData<&'fence ()>,
}

/// Public-metadata result only. A reservation is NOT permission to export a
/// signed envelope and does not establish a session or change membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MetadataResult {
    revision: u64,
    local_floor: u64,
    remote_floor: u64,
    phase: Phase,
}

fn metadata(journal: &Journal) -> MetadataResult {
    MetadataResult {
        revision: journal.revision,
        local_floor: journal.local_floor,
        remote_floor: journal.remote_floor,
        phase: journal.phase,
    }
}

// A case-folded lookup detects ambiguous historical aliases; never normalize
// away or delete old entries. No raw value is returned outside this module.
async fn exact_value(
    conn: &mut SqliteConnection,
    key: &str,
    max: usize,
) -> Result<Option<String>, JournalError> {
    let rows = sqlx::query(
        "SELECT k,length(CAST(v AS BLOB)) AS n FROM local_device WHERE LOWER(k)=? LIMIT 2",
    )
    .bind(key)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1
        || rows[0].try_get::<String, _>("k")? != key
        || usize::try_from(rows[0].try_get::<i64, _>("n")?).map_or(true, |n| n > max)
    {
        return Err(JournalError::Corrupt);
    }
    // Writer lock held; same exact row cannot change between size check/read.
    Ok(Some(
        sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
            .bind(key)
            .fetch_one(conn)
            .await?,
    ))
}

/// Check every durable repair namespace entry in a consistent read transaction.
/// The caller holds the cooperative replica lifecycle lock before opening the DB.
/// Unknown versions, aliases, incomplete pairs, corrupt values and all nonterminal
/// phases fail closed. Expiration alone never releases a reserved attempt.
pub(super) async fn check_normal_start(conn: &mut SqliteConnection) -> Result<(), JournalError> {
    let rows = sqlx::query(
        "SELECT CASE WHEN length(CAST(k AS BLOB)) <= 96 THEN k ELSE NULL END AS k          FROM local_device WHERE substr(lower(k),1,14)='pinned_repair.' LIMIT 2049",
    )
    .fetch_all(&mut *conn)
    .await?;
    if rows.len() > 2048 {
        return Err(JournalError::Corrupt);
    }
    let mut fps = std::collections::BTreeSet::new();
    for row in &rows {
        let key = row
            .try_get::<Option<String>, _>("k")?
            .ok_or(JournalError::Corrupt)?;
        let fp = key
            .strip_prefix("pinned_repair.v1.initialized.")
            .or_else(|| key.strip_prefix("pinned_repair.v1."))
            .ok_or(JournalError::Corrupt)?;
        if fp.len() != 8
            || !fp
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(JournalError::Corrupt);
        }
        fps.insert(fp.to_owned());
    }
    if rows.len() != fps.len() * 2 {
        return Err(JournalError::Corrupt);
    }
    for fp in fps {
        let key = format!("pinned_repair.v1.{fp}");
        let sentinel_key = format!("pinned_repair.v1.initialized.{fp}");
        let raw = exact_value(conn, &key, MAX_JOURNAL_BYTES)
            .await?
            .ok_or(JournalError::Corrupt)?;
        let journal: Journal = serde_json::from_str(&raw).map_err(|_| JournalError::Corrupt)?;
        journal.validate(&journal.scope)?;
        if journal.scope.journal_key() != key || journal.scope.sentinel_key() != sentinel_key {
            return Err(JournalError::Corrupt);
        }
        let sentinel = exact_value(conn, &sentinel_key, 64)
            .await?
            .ok_or(JournalError::Corrupt)?;
        if sentinel != hex::encode(hash(&encoded(&journal.scope)?)) {
            return Err(JournalError::Corrupt);
        }
        if !matches!(
            journal.phase,
            Phase::Idle | Phase::AbortedPreExport | Phase::Completed
        ) {
            return Err(JournalError::Pending);
        }
    }
    Ok(())
}

async fn check_scope(
    conn: &mut SqliteConnection,
    permit: &VerifiedPermit<'_>,
    now: u64,
    require_quiescence: bool,
) -> Result<String, JournalError> {
    let scope = &permit.scope;
    scope.validate()?;
    if now >= permit.consent_until_ms
        || permit.fence_revision == 0
        || !nonzero(&permit.receiver_ledger_digest)
    {
        return Err(JournalError::Policy);
    }
    let marker = exact_value(conn, &scope.marker_key(), MAX_CARD_BYTES)
        .await?
        .ok_or(JournalError::Corrupt)?;
    if hash(&marker) != permit.marker_digest {
        return Err(JournalError::Stale);
    }
    let record: StrictMarker = serde_json::from_str(&marker).map_err(|_| JournalError::Corrupt)?;
    if record.local_role != scope.role
        || record.reply.opening().issuer().project_id != scope.project
        || record.reply.responder().project_id != scope.project
    {
        return Err(JournalError::Policy);
    }
    // Verify *historical* signed pairing provenance, not an expiring invitation
    // as current authority. Today's exact pinned roster/session provide authority.
    let opening_exp = record
        .reply
        .opening()
        .issuer()
        .expires_at_ms
        .ok_or(JournalError::Corrupt)?;
    let reply_exp = record
        .reply
        .responder()
        .expires_at_ms
        .ok_or(JournalError::Corrupt)?;
    let historical = opening_exp
        .min(reply_exp)
        .checked_sub(1)
        .ok_or(JournalError::Corrupt)?;
    if historical < 0 {
        return Err(JournalError::Corrupt);
    }
    let checked_time = historical.min(i64::try_from(now).map_err(|_| JournalError::Policy)?);
    let (opening, responder) = record
        .reply
        .verify(checked_time)
        .map_err(|_| JournalError::Policy)?;
    if !((&opening == &scope.own_identity && &responder == &scope.peer_identity)
        || (&responder == &scope.own_identity && &opening == &scope.peer_identity))
        || record
            .reply
            .session_salt()
            .map_err(|_| JournalError::Policy)?
            .as_slice()
            != scope.bound_digest
    {
        return Err(JournalError::Policy);
    }
    let rows = sqlx::query(
        "SELECT fingerprint,project_id,role,pubkey,trust_state FROM peers WHERE LOWER(fingerprint)=? LIMIT 2",
    )
    .bind(scope.fp())
    .fetch_all(&mut *conn)
    .await?;
    let signing =
        hex::decode(&scope.peer_identity.signing_key).map_err(|_| JournalError::Policy)?;
    if rows.len() != 1
        || rows[0].try_get::<String, _>("fingerprint")? != scope.fp()
        || rows[0].try_get::<String, _>("project_id")? != scope.project
        || rows[0].try_get::<String, _>("role")? != scope.role
        || rows[0].try_get::<String, _>("trust_state")? != "pinned"
        || rows[0].try_get::<Vec<u8>, _>("pubkey")? != signing
    {
        return Err(JournalError::Policy);
    }
    // The durable payload contains existing session keys. Read only within
    // this scope under existing protected local_device semantics; never log,
    // copy into the journal, expose, or create another secret-bearing record.
    let session = exact_value(conn, &scope.session_key(), MAX_SESSION_BYTES)
        .await?
        .ok_or(JournalError::Corrupt)?;
    if hash(&session) != permit.session_digest {
        return Err(JournalError::Stale);
    }
    let record: SessionRecord =
        serde_json::from_str(&session).map_err(|_| JournalError::Corrupt)?;
    if record.identity != scope.peer_identity
        || record.project_id != scope.project
        || record.role != scope.role
        || record.revoked
        || record.snapshot.as_ref().is_none_or(|snapshot| {
            snapshot.send
                != peerpact_crypto::session::direction_for_pair(
                    &scope.own_identity.fingerprint,
                    &scope.peer_identity.fingerprint,
                )
        })
        || record.session_epoch != permit.session_epoch
    {
        return Err(JournalError::Policy);
    }
    if require_quiescence
        && (!record.previous_snapshots.is_empty()
            || !record.candidate_specs.is_empty()
            || record.unconfirmed_candidate_spec.is_some()
            || record.probe_rollback.is_some()
            || record.rotated_by_reply
            || !record.pending_reseal_snapshots.is_empty())
    {
        return Err(JournalError::Pending);
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL AND (LOWER(peer_fp)=? OR peer_fp IS NULL)",
    )
    .bind(scope.fp())
    .fetch_one(conn)
    .await?;
    if require_quiescence && pending != 0 {
        return Err(JournalError::Pending);
    }
    // acked_at is transport evidence only. The permit's verified
    // receiver_ledger_digest cannot be minted until real bilateral receiver
    // persistence evidence is reconciled under the real fence.
    Ok(session)
}

async fn insert(conn: &mut SqliteConnection, key: &str, value: &str) -> Result<(), JournalError> {
    let result = sqlx::query("INSERT INTO local_device(k,v) VALUES(?,?)")
        .bind(key)
        .bind(value)
        .execute(conn)
        .await?;
    if result.rows_affected() != 1 {
        return Err(JournalError::Stale);
    }
    Ok(())
}

async fn update(
    conn: &mut SqliteConnection,
    key: &str,
    old: &str,
    next: &Journal,
) -> Result<(), JournalError> {
    let next = encoded(next)?;
    if next.len() > MAX_JOURNAL_BYTES {
        return Err(JournalError::Corrupt);
    }
    let result = sqlx::query("UPDATE local_device SET v=? WHERE k=? AND v=?")
        .bind(next)
        .bind(key)
        .bind(old)
        .execute(conn)
        .await?;
    if result.rows_affected() != 1 {
        return Err(JournalError::Stale);
    }
    Ok(())
}

async fn mutate(
    conn: &mut SqliteConnection,
    permit: &VerifiedPermit<'_>,
    now: u64,
) -> Result<MetadataResult, JournalError> {
    check_scope(conn, permit, now, true).await?;
    let key = permit.scope.journal_key();
    let sentinel_key = permit.scope.sentinel_key();
    let stored = exact_value(conn, &key, MAX_JOURNAL_BYTES).await?;
    let sentinel = exact_value(conn, &sentinel_key, 64).await?;
    let expected_sentinel = hex::encode(hash(&encoded(&permit.scope)?));

    if permit.action == AuthorizedAction::Initialize {
        if permit.expected_revision != 0 {
            return Err(JournalError::Stale);
        }
        // Refuse missing half/corruption; a missing initialized journal must
        // never be silently re-created or the generation floor resets.
        if let (Some(raw), Some(sentinel)) = (&stored, &sentinel) {
            let journal: Journal = serde_json::from_str(raw).map_err(|_| JournalError::Corrupt)?;
            journal.validate(&permit.scope)?;
            if sentinel != &expected_sentinel || journal.phase != Phase::Idle {
                return Err(JournalError::Stale);
            }
            return Ok(metadata(&journal));
        }
        if stored.is_some() || sentinel.is_some() {
            return Err(JournalError::Corrupt);
        }
        let journal = Journal {
            version: 1,
            scope: permit.scope.clone(),
            revision: 0,
            local_floor: 0,
            remote_floor: 0,
            phase: Phase::Idle,
            reservation: None,
            export: None,
            commit: None,
            protected_stage: None,
        };
        journal.validate(&permit.scope)?;
        insert(conn, &sentinel_key, &expected_sentinel).await?;
        insert(conn, &key, &encoded(&journal)?).await?;
        return Ok(metadata(&journal));
    }

    if sentinel.as_deref() != Some(expected_sentinel.as_str()) {
        return Err(JournalError::Corrupt);
    }
    let stored = stored.ok_or(JournalError::Corrupt)?;
    let mut journal: Journal = serde_json::from_str(&stored).map_err(|_| JournalError::Corrupt)?;
    journal.validate(&permit.scope)?;
    let next_revision = permit
        .expected_revision
        .checked_add(1)
        .ok_or(JournalError::Stale)?;
    match &permit.action {
        AuthorizedAction::Reserve {
            id,
            incoming,
            expires_at_ms,
        } => {
            if !nonzero(id)
                || *expires_at_ms <= now
                || *expires_at_ms - now > MAX_TTL_MS
                || *expires_at_ms > permit.consent_until_ms
                || incoming
                    .as_ref()
                    .is_some_and(|i| i.generation == 0 || !nonzero(&i.proposal_digest))
            {
                return Err(JournalError::Policy);
            }

            // ONLY exact current reservation retries can return the same metadata.
            // No signed public envelope has been exported by this phase.
            if journal.phase == Phase::ReservedPreExport {
                let active = journal.reservation.as_ref().ok_or(JournalError::Corrupt)?;
                if active.id == *id
                    && active.incoming == *incoming
                    && active.expires_at_ms == *expires_at_ms
                    && active.fence_revision == permit.fence_revision
                    && active.old_session_digest == permit.session_digest
                    && active.old_session_epoch == permit.session_epoch
                    && active.marker_digest == permit.marker_digest
                    && active.receiver_ledger_digest == permit.receiver_ledger_digest
                    && active.reserved_revision == next_revision
                {
                    return Ok(metadata(&journal));
                }
                return Err(JournalError::Stale);
            }
            // Keep the terminal receipt until a separate authenticated retirement protocol exists.
            if !matches!(journal.phase, Phase::Idle | Phase::AbortedPreExport)
                || journal.revision != permit.expected_revision
                || journal.reservation.as_ref().is_some_and(|prior| {
                    prior.id == *id || prior.fence_revision >= permit.fence_revision
                })
                || incoming
                    .as_ref()
                    .is_some_and(|i| i.generation <= journal.remote_floor)
            {
                return Err(JournalError::Stale);
            }
            journal.local_floor = journal
                .local_floor
                .checked_add(1)
                .ok_or(JournalError::Stale)?;
            if let Some(incoming) = incoming {
                journal.remote_floor = incoming.generation;
            }
            journal.revision = next_revision;
            journal.phase = Phase::ReservedPreExport;
            journal.export = None;
            journal.commit = None;
            journal.reservation = Some(Reservation {
                id: *id,
                local_generation: journal.local_floor,
                incoming: incoming.clone(),
                expires_at_ms: *expires_at_ms,
                fence_revision: permit.fence_revision,
                old_session_digest: permit.session_digest,
                old_session_epoch: permit.session_epoch,
                marker_digest: permit.marker_digest,
                receiver_ledger_digest: permit.receiver_ledger_digest,
                reserved_revision: next_revision,
            });
        }
        AuthorizedAction::AbortBeforeExport { id } => {
            let active = journal.reservation.as_ref().ok_or(JournalError::Stale)?;
            if active.id != *id
                || active.fence_revision != permit.fence_revision
                || active.old_session_digest != permit.session_digest
                || active.old_session_epoch != permit.session_epoch
                || active.marker_digest != permit.marker_digest
                || active.receiver_ledger_digest != permit.receiver_ledger_digest
            {
                return Err(JournalError::Stale);
            }
            if journal.phase == Phase::AbortedPreExport
                && journal.revision == next_revision
                && permit.expected_revision == active.reserved_revision
            {
                return Ok(metadata(&journal));
            }
            // This revision never exports. Once any message can escape, a
            // different signed coordinated abort/decision protocol is mandatory.
            if journal.phase != Phase::ReservedPreExport
                || journal.revision != permit.expected_revision
            {
                return Err(JournalError::Stale);
            }
            journal.revision = next_revision;
            journal.phase = Phase::AbortedPreExport;
        }
        AuthorizedAction::PrepareExport { .. } | AuthorizedAction::BindReply { .. } => {
            // These old metadata-only transitions exist only for synthetic
            // fixture coverage. Live maintenance must use the atomic stage API.
            #[cfg(test)]
            commit::prepare_metadata(&mut journal, permit, now)?;
            #[cfg(not(test))]
            return Err(JournalError::Policy);
        }
        AuthorizedAction::Initialize
        | AuthorizedAction::CommitCandidate { .. }
        | AuthorizedAction::AcceptReceipt { .. }
        | AuthorizedAction::ReadReceipt { .. }
        | AuthorizedAction::ReadStage { .. } => return Err(JournalError::Stale),
    }
    journal.validate(&permit.scope)?;
    update(conn, &key, &stored, &journal).await?;
    Ok(metadata(&journal))
}

/// Metadata-only SQLite transaction. Session commit uses the separate
/// private commit function; the permit constructor is a future gate.
pub(super) async fn persist_metadata(
    store: &Store,
    permit: &VerifiedPermit<'_>,
) -> Result<MetadataResult, JournalError> {
    let mut conn = store.pool().acquire().await?;
    sqlx::query("PRAGMA synchronous=FULL")
        .execute(&mut *conn)
        .await?;
    let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(&mut *conn)
        .await?;
    if synchronous < 2 {
        return Err(JournalError::Database);
    }
    // Transaction guard rolls back on errors or cancellation; SQLx handles
    // the connection cleanup before reuse. FULL remains on this connection.
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let now = u64::try_from(peerpact_store::now_ms()).map_err(|_| JournalError::Policy)?;
    let result = mutate(&mut tx, permit, now).await?;
    tx.commit().await?;
    Ok(result)
}

#[cfg(test)]
mod tests;
