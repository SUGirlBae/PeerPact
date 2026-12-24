//! Unreachable offline terminal protocol. No network, public constructor,
//! actual consent authority or transport reconciliation. Protected-stage
//! ciphertext is managed by the private sibling stage module.
//! Both replicas install their exact authenticated candidate while fenced and
//! save the local signed receipt atomically. Only peer receipt allows ordinary
//! startup. A terminal receipt remains retrievable; never overwrite or discard
//! it until a separate authenticated retirement protocol exists.
use super::*;
use peerpact_crypto::repair::{
    RepairCandidate, RepairCommitBinding, RepairCommitReceipt, RepairConfirmation, RepairScope,
};
use peerpact_crypto::Identity;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportRecord {
    pub(super) local_initiator: bool,
    pub(super) proposal_digest: Digest,
    pub(super) reply: Option<ReplyRecord>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplyRecord {
    pub(super) digest: Digest,
    pub(super) generation: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CommitRecord {
    binding: RepairCommitBinding,
    confirmation: RepairConfirmation,
    own_receipt: RepairCommitReceipt,
    peer_receipt: Option<RepairCommitReceipt>,
    session_digest: Digest,
    session_epoch: u64,
}

/// The only public data returned after durable commit; no candidate key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DurableCommitEnvelope {
    pub(super) confirmation: RepairConfirmation,
    pub(super) receipt: RepairCommitReceipt,
}

fn verify_binding(j: &Journal, binding: &RepairCommitBinding) -> Result<(), JournalError> {
    let export = j.export.as_ref().ok_or(JournalError::Corrupt)?;
    let reply = export.reply.as_ref().ok_or(JournalError::Corrupt)?;
    let scope = &j.scope;
    let (initiator, responder, i_generation) = if export.local_initiator {
        (&scope.own_identity, &scope.peer_identity, j.local_floor)
    } else {
        (&scope.peer_identity, &scope.own_identity, j.remote_floor)
    };
    let expected = RepairScope::new(
        scope.project.clone(),
        initiator.clone(),
        responder.clone(),
        scope.bound_digest,
    )
    .map_err(|_| JournalError::Policy)?;
    let p = binding.proposal_binding();
    let r = binding.reply_binding();
    if binding.scope() != &expected
        || p.digest != export.proposal_digest
        || p.generation != i_generation
        || r.digest != reply.digest
        || r.generation != reply.generation
    {
        return Err(JournalError::Policy);
    }
    Ok(())
}

pub(super) fn validate_post_state(
    j: &Journal,
    reservation: &Reservation,
) -> Result<(), JournalError> {
    if matches!(j.phase, Phase::ReservedPreExport | Phase::AbortedPreExport) {
        return if j.export.is_none() && j.commit.is_none() {
            Ok(())
        } else {
            Err(JournalError::Corrupt)
        };
    }
    let export = j.export.as_ref().ok_or(JournalError::Corrupt)?;
    if !nonzero(&export.proposal_digest)
        || export.local_initiator != reservation.incoming.is_none()
        || reservation
            .incoming
            .as_ref()
            .is_some_and(|i| i.proposal_digest != export.proposal_digest)
    {
        return Err(JournalError::Corrupt);
    }
    if j.phase == Phase::ExportIntent {
        return if export.reply.is_none() && j.commit.is_none() {
            Ok(())
        } else {
            Err(JournalError::Corrupt)
        };
    }
    let reply = export.reply.as_ref().ok_or(JournalError::Corrupt)?;
    if !nonzero(&reply.digest)
        || reply.generation == 0
        || reply.generation
            != if export.local_initiator {
                j.remote_floor
            } else {
                j.local_floor
            }
    {
        return Err(JournalError::Corrupt);
    }
    if j.phase == Phase::ReplyBound {
        return if j.commit.is_none() {
            Ok(())
        } else {
            Err(JournalError::Corrupt)
        };
    }
    let c = j.commit.as_ref().ok_or(JournalError::Corrupt)?;
    verify_binding(j, &c.binding)?;
    c.binding
        .verify_confirmation(&c.confirmation)
        .map_err(|_| JournalError::Corrupt)?;
    if !nonzero(&c.session_digest)
        || reservation.old_session_epoch.checked_add(1) != Some(c.session_epoch)
        || c.own_receipt
            .verify_from(&c.binding, &j.scope.own_identity)
            .is_err()
    {
        return Err(JournalError::Corrupt);
    }
    match (&c.peer_receipt, j.phase) {
        (None, Phase::CommittedFenced) => Ok(()),
        (Some(receipt), Phase::Completed) => receipt
            .verify_from(&c.binding, &j.scope.peer_identity)
            .map_err(|_| JournalError::Corrupt),
        _ => Err(JournalError::Corrupt),
    }
}

pub(super) fn old_attempt(
    j: &Journal,
    permit: &VerifiedPermit<'_>,
    id: &Digest,
) -> Result<(), JournalError> {
    let a = j.reservation.as_ref().ok_or(JournalError::Stale)?;
    if a.id != *id
        || a.fence_revision != permit.fence_revision
        || a.old_session_digest != permit.session_digest
        || a.old_session_epoch != permit.session_epoch
        || a.marker_digest != permit.marker_digest
        || a.receiver_ledger_digest != permit.receiver_ledger_digest
    {
        return Err(JournalError::Stale);
    }
    Ok(())
}

pub(super) fn prepare_metadata(
    j: &mut Journal,
    permit: &VerifiedPermit<'_>,
    now: u64,
) -> Result<(), JournalError> {
    let next = permit
        .expected_revision
        .checked_add(1)
        .ok_or(JournalError::Stale)?;
    match &permit.action {
        AuthorizedAction::PrepareExport {
            id,
            proposal_digest,
            local_initiator,
        } => {
            old_attempt(j, permit, id)?;
            let reservation = j.reservation.as_ref().ok_or(JournalError::Stale)?;
            if now >= reservation.expires_at_ms
                || !nonzero(proposal_digest)
                || *local_initiator != reservation.incoming.is_none()
                || reservation
                    .incoming
                    .as_ref()
                    .is_some_and(|i| i.proposal_digest != *proposal_digest)
            {
                return Err(JournalError::Policy);
            }
            if j.phase == Phase::ExportIntent
                && j.revision == next
                && j.export.as_ref().is_some_and(|e| {
                    e.proposal_digest == *proposal_digest && e.local_initiator == *local_initiator
                })
            {
                return Ok(());
            }
            if j.phase != Phase::ReservedPreExport || j.revision != permit.expected_revision {
                return Err(JournalError::Stale);
            }
            j.export = Some(ExportRecord {
                local_initiator: *local_initiator,
                proposal_digest: *proposal_digest,
                reply: None,
            });
            // This transition must commit before *any* proposal or reply
            // can leave the protected offline authority; no local abort after.
            j.phase = Phase::ExportIntent;
        }
        AuthorizedAction::BindReply {
            id,
            reply_digest,
            generation,
        } => {
            old_attempt(j, permit, id)?;
            let reservation = j.reservation.as_ref().ok_or(JournalError::Stale)?;
            if now >= reservation.expires_at_ms || !nonzero(reply_digest) || *generation == 0 {
                return Err(JournalError::Policy);
            }
            let e = j.export.as_mut().ok_or(JournalError::Stale)?;
            if j.phase == Phase::ReplyBound
                && j.revision == next
                && e.reply
                    .as_ref()
                    .is_some_and(|r| r.digest == *reply_digest && r.generation == *generation)
            {
                return Ok(());
            }
            if j.phase != Phase::ExportIntent || j.revision != permit.expected_revision {
                return Err(JournalError::Stale);
            }
            if e.local_initiator {
                if *generation <= j.remote_floor {
                    return Err(JournalError::Stale);
                }
                j.remote_floor = *generation;
            } else if *generation != j.local_floor {
                return Err(JournalError::Stale);
            }
            e.reply = Some(ReplyRecord {
                digest: *reply_digest,
                generation: *generation,
            });
            j.phase = Phase::ReplyBound;
        }
        _ => return Err(JournalError::Policy),
    }
    j.revision = next;
    Ok(())
}

pub(super) fn wall_now() -> Result<u64, JournalError> {
    u64::try_from(peerpact_store::now_ms()).map_err(|_| JournalError::Policy)
}

pub(super) async fn checked_journal(
    conn: &mut SqliteConnection,
    permit: &VerifiedPermit<'_>,
    quiescent: bool,
    now: u64,
) -> Result<(String, Journal, String, u64), JournalError> {
    let session = check_scope(conn, permit, now, quiescent).await?;
    let raw = exact_value(conn, &permit.scope.journal_key(), MAX_JOURNAL_BYTES)
        .await?
        .ok_or(JournalError::Corrupt)?;
    let j: Journal = serde_json::from_str(&raw).map_err(|_| JournalError::Corrupt)?;
    j.validate(&permit.scope)?;
    if exact_value(conn, &permit.scope.sentinel_key(), 64)
        .await?
        .as_deref()
        != Some(hex::encode(hash(&encoded(&permit.scope)?)).as_str())
    {
        return Err(JournalError::Corrupt);
    }
    Ok((raw, j, session, now))
}

pub(super) async fn full_conn(
    store: &Store,
) -> Result<sqlx::pool::PoolConnection<sqlx::Sqlite>, JournalError> {
    let mut conn = store.pool().acquire().await?;
    sqlx::query("PRAGMA synchronous=FULL")
        .execute(&mut *conn)
        .await?;
    let sync: i64 = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(&mut *conn)
        .await?;
    if sync < 2 {
        return Err(JournalError::Database);
    }
    Ok(conn)
}

// Exact existing envelope, without introducing a second secret-bearing record.
// All previous/speculative/residual session fields were independently required
// empty by check_scope. Omitted defaults restore as empty in the node.
#[derive(Serialize)]
struct Installed<'a> {
    identity: &'a PublicIdentity,
    role: &'a str,
    project_id: &'a str,
    revoked: bool,
    snapshot: &'a SessionSnapshot,
    session_epoch: u64,
}

/// Install the exact cryptographically confirmed protected candidate under a
/// private, exact permit. The receipt is not returned until SQLite commits.
/// This never clears the startup fence. A restart retrieves the cached signed
/// receipt instead of restoring or re-deriving a consumed candidate.
#[cfg(test)]
pub(super) async fn install_candidate(
    store: &Store,
    permit: &VerifiedPermit<'_>,
    own: &Identity,
    candidate: RepairCandidate,
) -> Result<DurableCommitEnvelope, JournalError> {
    install_candidate_inner(store, permit, own, candidate, None).await
}

pub(super) async fn install_candidate_with_vault(
    store: &Store,
    permit: &VerifiedPermit<'_>,
    own: &Identity,
    candidate: RepairCandidate,
    vault: &stage::Vault,
) -> Result<DurableCommitEnvelope, JournalError> {
    install_candidate_inner(store, permit, own, candidate, Some(vault)).await
}

async fn install_candidate_inner(
    store: &Store,
    permit: &VerifiedPermit<'_>,
    own: &Identity,
    candidate: RepairCandidate,
    vault: Option<&stage::Vault>,
) -> Result<DurableCommitEnvelope, JournalError> {
    let AuthorizedAction::CommitCandidate { id } = &permit.action else {
        return Err(JournalError::Policy);
    };
    let mut conn = full_conn(store).await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let (raw, mut j, old_session, now) =
        checked_journal(&mut tx, permit, true, wall_now()?).await?;
    old_attempt(&j, permit, id)?;
    let reservation = j.reservation.as_ref().ok_or(JournalError::Stale)?;
    if j.phase != Phase::ReplyBound
        || permit.expected_revision != j.revision
        || now >= reservation.expires_at_ms
        || own.public() != j.scope.own_identity
    {
        return Err(JournalError::Stale);
    }
    if let Some(vault) = vault {
        stage::verify_before_install(&mut tx, vault, own, permit, &j, now).await?;
    } else {
        // Only the pre-existing disposable cryptographic fixture may skip
        // protected-stage storage. It cannot install a vault-backed phase.
        if j.protected_stage.is_some() || !cfg!(test) {
            return Err(JournalError::Policy);
        }
    }
    let binding = candidate
        .commit_binding()
        .map_err(|_| JournalError::Policy)?
        .clone();
    verify_binding(&j, &binding)?;
    let confirmation = candidate
        .commit_confirmation()
        .map_err(|_| JournalError::Policy)?
        .clone();
    binding
        .verify_confirmation(&confirmation)
        .map_err(|_| JournalError::Policy)?;
    let receipt = candidate
        .prepare_commit_receipt(own)
        .map_err(|_| JournalError::Policy)?;
    receipt
        .verify_from(&binding, &j.scope.own_identity)
        .map_err(|_| JournalError::Policy)?;
    let snapshot = candidate.snapshot();
    if snapshot.send_counter != 0 || snapshot.recv_counter != 0 {
        return Err(JournalError::Policy);
    }
    let old_record: SessionRecord =
        serde_json::from_str(&old_session).map_err(|_| JournalError::Corrupt)?;
    let old_snapshot = old_record.snapshot.as_ref().ok_or(JournalError::Corrupt)?;
    // Resetting counters with either old directional key would reuse nonce
    // space. Independent fresh authenticated agreement should never collide.
    if [
        &snapshot.initiator_to_responder,
        &snapshot.responder_to_initiator,
    ]
    .iter()
    .any(|key| {
        *key == &old_snapshot.initiator_to_responder || *key == &old_snapshot.responder_to_initiator
    }) {
        return Err(JournalError::Policy);
    }
    let epoch = reservation
        .old_session_epoch
        .checked_add(1)
        .ok_or(JournalError::Stale)?;
    let replacement = encoded(&Installed {
        identity: &j.scope.peer_identity,
        role: &j.scope.role,
        project_id: &j.scope.project,
        revoked: false,
        snapshot,
        session_epoch: epoch,
    })?;
    if replacement.len() > MAX_SESSION_BYTES || hash(&replacement) == permit.session_digest {
        return Err(JournalError::Policy);
    }
    j.commit = Some(CommitRecord {
        binding,
        confirmation: confirmation.clone(),
        own_receipt: receipt.clone(),
        peer_receipt: None,
        session_digest: hash(&replacement),
        session_epoch: epoch,
    });
    // The ciphertext is retired in the exact same transaction as the
    // confirmed candidate. A failed SQL update leaves the previous stage
    // intact. SQLite historical ciphertext may remain; never claim erasure.
    j.protected_stage = None;
    j.phase = Phase::CommittedFenced;
    j.revision = j.revision.checked_add(1).ok_or(JournalError::Stale)?;
    j.validate(&permit.scope)?;
    let changed = sqlx::query("UPDATE local_device SET v=? WHERE k=? AND v=?")
        .bind(&replacement)
        .bind(j.scope.session_key())
        .bind(&old_session)
        .execute(&mut *tx)
        .await?;
    if changed.rows_affected() != 1 {
        return Err(JournalError::Stale);
    }
    update(&mut tx, &j.scope.journal_key(), &raw, &j).await?;
    tx.commit().await?;
    Ok(DurableCommitEnvelope {
        confirmation,
        receipt,
    })
}

fn committed_attempt(
    j: &Journal,
    permit: &VerifiedPermit<'_>,
    id: &Digest,
) -> Result<(), JournalError> {
    let a = j.reservation.as_ref().ok_or(JournalError::Stale)?;
    if a.id != *id
        || a.fence_revision != permit.fence_revision
        || a.marker_digest != permit.marker_digest
        || a.receiver_ledger_digest != permit.receiver_ledger_digest
    {
        return Err(JournalError::Stale);
    }
    Ok(())
}

fn exact_installed(j: &Journal, permit: &VerifiedPermit<'_>) -> Result<(), JournalError> {
    let c = j.commit.as_ref().ok_or(JournalError::Stale)?;
    if c.session_digest != permit.session_digest || c.session_epoch != permit.session_epoch {
        return Err(JournalError::Stale);
    }
    Ok(())
}

/// Receipt verification remains possible after original TTL elapsed: a real
/// fresh checked permit is still required. Never abort or roll back this stage.
pub(super) async fn accept_peer_receipt(
    store: &Store,
    permit: &VerifiedPermit<'_>,
    receipt: &RepairCommitReceipt,
) -> Result<MetadataResult, JournalError> {
    accept_peer_receipt_at(store, permit, receipt, wall_now()?).await
}

#[cfg(test)]
pub(super) async fn accept_peer_receipt_test_at(
    store: &Store,
    permit: &VerifiedPermit<'_>,
    receipt: &RepairCommitReceipt,
    now: u64,
) -> Result<MetadataResult, JournalError> {
    accept_peer_receipt_at(store, permit, receipt, now).await
}

// Private explicit time seam for deterministic expiry regression; actual
// authority only uses the wall-clock wrapper above.
async fn accept_peer_receipt_at(
    store: &Store,
    permit: &VerifiedPermit<'_>,
    receipt: &RepairCommitReceipt,
    now: u64,
) -> Result<MetadataResult, JournalError> {
    let AuthorizedAction::AcceptReceipt { id } = &permit.action else {
        return Err(JournalError::Policy);
    };
    let mut conn = full_conn(store).await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let (raw, mut j, _, _) = checked_journal(&mut tx, permit, true, now).await?;
    committed_attempt(&j, permit, id)?;
    let c = j.commit.as_ref().ok_or(JournalError::Stale)?;
    receipt
        .verify_from(&c.binding, &j.scope.peer_identity)
        .map_err(|_| JournalError::Policy)?;
    let next = permit
        .expected_revision
        .checked_add(1)
        .ok_or(JournalError::Stale)?;
    if j.phase == Phase::Completed && j.revision == next && c.peer_receipt.as_ref() == Some(receipt)
    {
        tx.commit().await?;
        return Ok(metadata(&j));
    }
    if j.phase != Phase::CommittedFenced || j.revision != permit.expected_revision {
        return Err(JournalError::Stale);
    }
    exact_installed(&j, permit)?;
    j.commit.as_mut().ok_or(JournalError::Corrupt)?.peer_receipt = Some(receipt.clone());
    j.phase = Phase::Completed;
    j.revision = next;
    j.validate(&permit.scope)?;
    update(&mut tx, &j.scope.journal_key(), &raw, &j).await?;
    tx.commit().await?;
    Ok(metadata(&j))
}

/// New checked permit and same committed attempt only. A completed receipt is
/// intentionally still retrievable even if ordinary traffic has advanced the
/// installed session. It is never regenerated from a candidate.
pub(super) async fn cached_receipt(
    store: &Store,
    permit: &VerifiedPermit<'_>,
) -> Result<DurableCommitEnvelope, JournalError> {
    let AuthorizedAction::ReadReceipt { id } = &permit.action else {
        return Err(JournalError::Policy);
    };
    let mut conn = full_conn(store).await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let (_, j, _, _) = checked_journal(&mut tx, permit, false, wall_now()?).await?;
    committed_attempt(&j, permit, id)?;
    if permit.expected_revision != j.revision
        || !matches!(j.phase, Phase::CommittedFenced | Phase::Completed)
    {
        return Err(JournalError::Stale);
    }
    if j.phase == Phase::CommittedFenced {
        exact_installed(&j, permit)?;
    }
    let c = j.commit.as_ref().ok_or(JournalError::Corrupt)?;
    let envelope = DurableCommitEnvelope {
        confirmation: c.confirmation.clone(),
        receipt: c.own_receipt.clone(),
    };
    tx.commit().await?;
    Ok(envelope)
}
