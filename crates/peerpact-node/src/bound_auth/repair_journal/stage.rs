//! Offline protected stage storage (Unix). No permit constructor or public
//! control path. The random vault key is independent of all node/session keys.
//! AEAD ciphertext, exact public envelopes and phase are committed together in
//! the existing journal CAS. A missing/changed key or blob fails closed.
//! Windows/non-Unix are unsupported until an equally checked adapter exists.
use super::*;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use peerpact_crypto::{
    repair::{
        ProtectedInitiatorStage, ProtectedProposalBinding, ProtectedRepairBytes,
        ProtectedResponderStage, RepairProposal, RepairReply, RepairScope,
    },
    Identity,
};
use rand::RngCore;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const VAULT_FILE: &str = "pinned-repair-vault-v1.key";
const KEY_MAGIC: &[u8; 8] = b"PPVLT001";
const BLOB_BYTES: usize = 113;
const CIPHER_BYTES: usize = BLOB_BYTES + 16;
const MAX_AAD: usize = 16_384;

// Intentional non-Debug/non-Clone. No raw key accessor.
pub(super) struct Vault {
    own: PublicIdentity,
    replica: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

fn identity_digest(own: &PublicIdentity) -> Result<Digest, JournalError> {
    let mut h = blake3::Hasher::new();
    h.update(b"peerpact-pinned-repair-vault-identity-v1\0");
    h.update(encoded(own)?.as_bytes());
    Ok(*h.finalize().as_bytes())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::{
        fs::{self, File},
        io::{Read, Write},
        os::unix::fs::MetadataExt,
    };

    fn private_dir(path: &Path) -> Result<(PathBuf, u32), JournalError> {
        let m = fs::symlink_metadata(path).map_err(|_| JournalError::Database)?;
        if !m.is_dir() || m.mode() & 0o077 != 0 {
            return Err(JournalError::Policy);
        }
        let full = fs::canonicalize(path).map_err(|_| JournalError::Database)?;
        let canonical = fs::symlink_metadata(&full).map_err(|_| JournalError::Database)?;
        if (m.dev(), m.ino()) != (canonical.dev(), canonical.ino()) {
            return Err(JournalError::Policy);
        }
        private_regular(&full.join(crate::identity::IDENTITY_FILE), m.uid())?;
        replica_regular(&full.join("replica.db"), m.uid())?;
        Ok((full, m.uid()))
    }

    fn replica_regular(path: &Path, uid: u32) -> Result<fs::Metadata, JournalError> {
        let m = fs::symlink_metadata(path).map_err(|_| JournalError::Database)?;
        if !m.is_file() || m.uid() != uid || m.nlink() != 1 {
            return Err(JournalError::Policy);
        }
        Ok(m)
    }

    fn private_regular(path: &Path, uid: u32) -> Result<fs::Metadata, JournalError> {
        let m = replica_regular(path, uid)?;
        if m.mode() & 0o077 != 0 {
            return Err(JournalError::Policy);
        }
        Ok(m)
    }

    pub(super) fn load(path: &Path, own: &Identity) -> Result<Vault, JournalError> {
        let (dir, uid) = private_dir(path)?;
        let key_path = dir.join(VAULT_FILE);
        let before = private_regular(&key_path, uid)?;
        // Directory is already owner-only. Check opened and final inode as in
        // the existing hosted-renewal adapter; no symlink/key-file replacement.
        let mut file = File::open(&key_path).map_err(|_| JournalError::Database)?;
        let opened = file.metadata().map_err(|_| JournalError::Database)?;
        let after = private_regular(&key_path, uid)?;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino())
            || (after.dev(), after.ino()) != (opened.dev(), opened.ino())
            || !opened.is_file()
            || opened.uid() != uid
            || opened.mode() & 0o077 != 0
            || opened.nlink() != 1
            || opened.len() != 72
        {
            return Err(JournalError::Policy);
        }
        let mut raw = Zeroizing::new([0u8; 72]);
        file.read_exact(&mut raw[..])
            .map_err(|_| JournalError::Database)?;
        // The local identity is supplied by the checked offline authority;
        // the stable private identity is not a vault key derivation source.
        let public = own.public();
        if &raw[..8] != KEY_MAGIC || raw[8..40] != identity_digest(&public)? {
            return Err(JournalError::Policy);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw[40..]);
        if *key == [0; 32] {
            return Err(JournalError::Corrupt);
        }
        // A preceding provisioning attempt may have published the name but
        // lost its completion response. Ensure both file and directory are
        // durable before using this existing key for a new SQL commitment.
        file.sync_all().map_err(|_| JournalError::Database)?;
        File::open(&dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| JournalError::Database)?;
        Ok(Vault {
            own: public,
            replica: dir.join("replica.db"),
            key,
        })
    }

    pub(super) async fn initialize(
        store: &Store,
        path: &Path,
        own: &Identity,
        permit: &VerifiedPermit<'_>,
    ) -> Result<Vault, JournalError> {
        if permit.action != AuthorizedAction::Initialize
            || permit.expected_revision != 0
            || permit.scope.own_identity != own.public()
        {
            return Err(JournalError::Policy);
        }
        let (dir, uid) = private_dir(path)?;
        let key_path = dir.join(VAULT_FILE);
        let mut conn = commit::full_conn(store).await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        check_replica(&mut tx, &dir.join("replica.db")).await?;
        drop(check_scope(&mut tx, permit, commit::wall_now()?, true).await?);
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_device WHERE substr(lower(k),1,14)='pinned_repair.'",
        )
        .fetch_one(&mut *tx)
        .await?;
        // Explicit first-time provisioning only, BEFORE any repair journal.
        // A missing vault must never generate a replacement for prior state.
        if n != 0
            || !matches!(fs::symlink_metadata(&key_path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(JournalError::Stale);
        }
        let mut raw = Zeroizing::new([0u8; 72]);
        raw[..8].copy_from_slice(KEY_MAGIC);
        raw[8..40].copy_from_slice(&identity_digest(&own.public())?);
        rand::rngs::OsRng
            .try_fill_bytes(&mut raw[40..])
            .map_err(|_| JournalError::Database)?;
        if raw[40..] == [0; 32] {
            return Err(JournalError::Corrupt);
        }
        // Private temp file, sync contents then atomically publish without
        // overwriting an existing key. Crash before journal writes may leave
        // this already valid key; the next caller loads it, never replaces it.
        // Also use the existing *.key exclusion for a crash-left temp name;
        // even a custom state directory inside a workspace must not offer it.
        let mut temp = tempfile::Builder::new()
            .prefix(".pinned-repair-vault-")
            .suffix(".key")
            .tempfile_in(&dir)
            .map_err(|_| JournalError::Database)?;
        let m = temp
            .as_file()
            .metadata()
            .map_err(|_| JournalError::Database)?;
        if !m.is_file() || m.uid() != uid || m.nlink() != 1 || m.mode() & 0o077 != 0 {
            return Err(JournalError::Policy);
        }
        temp.write_all(&raw[..])
            .map_err(|_| JournalError::Database)?;
        temp.as_file()
            .sync_all()
            .map_err(|_| JournalError::Database)?;
        let published = temp
            .persist_noclobber(&key_path)
            .map_err(|_| JournalError::Database)?;
        published.sync_all().map_err(|_| JournalError::Database)?;
        drop(published);
        File::open(&dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| JournalError::Database)?;
        let vault = load(&dir, own)?;
        tx.commit().await?;
        Ok(vault)
    }
}

impl Vault {
    /// Offline provisioning only, with no journal present and an existing
    /// private identity/replica directory. The caller must hold the exclusive
    /// lifecycle guard. Never calls load-or-create.
    pub(super) async fn initialize(
        store: &Store,
        path: &Path,
        own: &Identity,
        permit: &VerifiedPermit<'_>,
    ) -> Result<Self, JournalError> {
        #[cfg(unix)]
        {
            unix::initialize(store, path, own, permit).await
        }
        #[cfg(not(unix))]
        {
            let _ = (store, path, own, permit);
            Err(JournalError::Policy)
        }
    }

    /// Existing key only. Missing key is an error, never an implicit reset.
    pub(super) fn load(path: &Path, own: &Identity) -> Result<Self, JournalError> {
        #[cfg(unix)]
        {
            unix::load(path, own)
        }
        #[cfg(not(unix))]
        {
            let _ = (path, own);
            Err(JournalError::Policy)
        }
    }

    async fn check(
        &self,
        conn: &mut SqliteConnection,
        permit: &VerifiedPermit<'_>,
        own: &Identity,
    ) -> Result<(), JournalError> {
        if self.own != permit.scope.own_identity || self.own != own.public() {
            return Err(JournalError::Policy);
        }
        // Revalidate the durable key immediately before every journal
        // operation. A removed, replaced or loosened key cannot silently
        // commit a stage that would no longer be restoreable after a crash.
        let directory = self.replica.parent().ok_or(JournalError::Policy)?;
        let current = Self::load(directory, own)?;
        if current.replica != self.replica || !bool::from(current.key[..].ct_eq(&self.key[..])) {
            return Err(JournalError::Stale);
        }
        check_replica(conn, &self.replica).await
    }

    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<(String, String), JournalError> {
        if plain.len() != BLOB_BYTES || aad.len() > MAX_AAD {
            return Err(JournalError::Policy);
        }
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| JournalError::Database)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(&self.key[..]).map_err(|_| JournalError::Corrupt)?;
        let bytes = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
            .map_err(|_| JournalError::Corrupt)?;
        if bytes.len() != CIPHER_BYTES {
            return Err(JournalError::Corrupt);
        }
        Ok((hex::encode(nonce), hex::encode(bytes)))
    }

    fn open(&self, aad: &[u8], stage: &StoredStage) -> Result<Zeroizing<Vec<u8>>, JournalError> {
        if aad.len() > MAX_AAD {
            return Err(JournalError::Corrupt);
        }
        let nonce = strict_hex::<24>(&stage.nonce)?;
        let bytes = strict_hex::<CIPHER_BYTES>(&stage.ciphertext)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(&self.key[..]).map_err(|_| JournalError::Corrupt)?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(&nonce), Payload { msg: &bytes, aad })
                .map_err(|_| JournalError::Corrupt)?,
        );
        if plain.len() != BLOB_BYTES {
            return Err(JournalError::Corrupt);
        }
        Ok(plain)
    }
}

async fn check_replica(conn: &mut SqliteConnection, expected: &Path) -> Result<(), JournalError> {
    let rows = sqlx::query("PRAGMA database_list")
        .fetch_all(&mut *conn)
        .await?;
    let mut found = false;
    for row in rows {
        if row.try_get::<String, _>("name")? == "main" {
            if found {
                return Err(JournalError::Policy);
            }
            let file = row.try_get::<String, _>("file")?;
            if file.is_empty()
                || std::fs::canonicalize(file)
                    .map_err(|_| JournalError::Database)?
                    .as_path()
                    != expected
            {
                return Err(JournalError::Policy);
            }
            found = true;
        }
    }
    if !found {
        return Err(JournalError::Policy);
    }
    Ok(())
}

fn strict_hex<const N: usize>(value: &str) -> Result<[u8; N], JournalError> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(JournalError::Corrupt);
    }
    let mut out = [0; N];
    hex::decode_to_slice(value, &mut out).map_err(|_| JournalError::Corrupt)?;
    Ok(out)
}

/// Only ciphertext and exact signed PUBLIC envelopes are serialized.
/// No plaintext stage bytes or vault secret enters SQLite even temporarily.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredStage {
    proposal: RepairProposal,
    reply: Option<RepairReply>,
    prior_remote_floor: u64,
    nonce: String,
    ciphertext: String,
}

fn aad(j: &Journal, stage: &StoredStage) -> Result<Vec<u8>, JournalError> {
    // This tuple is serialized by local typed serde, never a received arbitrary
    // encoding; both write/read reconstruct exactly the authoritative state.
    let encoded = encoded(&(
        "peerpact-pinned-repair-vault-stage-v1",
        &j.scope,
        &j.reservation,
        j.revision,
        j.local_floor,
        j.remote_floor,
        j.phase,
        &j.export,
        &stage.proposal,
        &stage.reply,
        stage.prior_remote_floor,
    ))?;
    if encoded.len() > MAX_AAD {
        return Err(JournalError::Corrupt);
    }
    Ok(encoded.into_bytes())
}

fn expected_scope(j: &Journal) -> Result<RepairScope, JournalError> {
    let export = j.export.as_ref().ok_or(JournalError::Corrupt)?;
    let scope = &j.scope;
    let (i, r) = if export.local_initiator {
        (&scope.own_identity, &scope.peer_identity)
    } else {
        (&scope.peer_identity, &scope.own_identity)
    };
    RepairScope::new(
        scope.project.clone(),
        i.clone(),
        r.clone(),
        scope.bound_digest,
    )
    .map_err(|_| JournalError::Policy)
}

fn proposal_binding(j: &Journal) -> Result<ProtectedProposalBinding, JournalError> {
    let export = j.export.as_ref().ok_or(JournalError::Corrupt)?;
    Ok(ProtectedProposalBinding {
        digest: export.proposal_digest,
        generation: if export.local_initiator {
            j.local_floor
        } else {
            j.remote_floor
        },
    })
}

fn validate_metadata(j: &Journal, s: &StoredStage) -> Result<(), JournalError> {
    let export = j.export.as_ref().ok_or(JournalError::Corrupt)?;
    let reservation = j.reservation.as_ref().ok_or(JournalError::Corrupt)?;
    // A locally originated proposal must not outlive its authorized local
    // reservation. A responder may independently impose a shorter horizon.
    if export.local_initiator && s.proposal.protected_expires_at_ms() > reservation.expires_at_ms {
        return Err(JournalError::Policy);
    }
    if s.proposal
        .protected_binding()
        .map_err(|_| JournalError::Corrupt)?
        != proposal_binding(j)?
    {
        return Err(JournalError::Corrupt);
    }
    match (j.phase, export.local_initiator, &s.reply, &export.reply) {
        (Phase::ExportIntent, true, None, None) if s.prior_remote_floor == j.remote_floor => Ok(()),
        (Phase::ReplyBound, local_initiator, Some(reply), Some(expected)) => {
            let actual = reply.protected_binding();
            if actual.digest != expected.digest
                || actual.generation != expected.generation
                || (local_initiator && s.prior_remote_floor >= actual.generation)
                || (!local_initiator && s.prior_remote_floor != 0)
            {
                return Err(JournalError::Corrupt);
            }
            Ok(())
        }
        _ => Err(JournalError::Corrupt),
    }
}

pub(super) fn validate(j: &Journal) -> Result<(), JournalError> {
    match &j.protected_stage {
        Some(s) => {
            validate_metadata(j, s)?;
            strict_hex::<24>(&s.nonce)?;
            strict_hex::<CIPHER_BYTES>(&s.ciphertext)?;
            Ok(())
        }
        None => {
            // Prior source-only fixture journals can exercise terminal crypto
            // without a vault. Production acceptance must not load them.
            #[cfg(not(test))]
            if matches!(j.phase, Phase::ExportIntent | Phase::ReplyBound) {
                return Err(JournalError::Corrupt);
            }
            Ok(())
        }
    }
}

/// Stage restored under the exact current journal and checked identity.
/// Not Clone, Debug or serialization. A returned public envelope is only
/// usable after durable stage transaction and the caller's consent checks.
pub(super) enum LoadedStage {
    Initiator {
        proposal: RepairProposal,
        reply: Option<RepairReply>,
        prior_remote_floor: u64,
        stage: ProtectedInitiatorStage,
    },
    Responder {
        proposal: RepairProposal,
        reply: RepairReply,
        stage: ProtectedResponderStage,
    },
}

fn restore(
    j: &Journal,
    s: &StoredStage,
    own: &Identity,
    plain: &[u8],
    now: u64,
) -> Result<LoadedStage, JournalError> {
    validate_metadata(j, s)?;
    let reservation = j.reservation.as_ref().ok_or(JournalError::Corrupt)?;
    if own.public() != j.scope.own_identity || now >= reservation.expires_at_ms {
        return Err(JournalError::Policy);
    }
    let scope = expected_scope(j)?;
    let binding = proposal_binding(j)?;
    let e = j.export.as_ref().ok_or(JournalError::Corrupt)?;
    if e.local_initiator {
        let stage = ProtectedInitiatorStage::restore(own, &scope, &s.proposal, binding, plain, now)
            .map_err(|_| JournalError::Policy)?;
        if let Some(reply) = &s.reply {
            // Verify the exact durable reply signature, tag, prior floor and
            // DH now, using an independent restored ephemeral. Drop candidate
            // before returning the still-bound stage for actual installation.
            let verifier =
                ProtectedInitiatorStage::restore(own, &scope, &s.proposal, binding, plain, now)
                    .map_err(|_| JournalError::Policy)?;
            drop(
                verifier
                    .confirm(
                        own,
                        reply,
                        reply.protected_binding(),
                        s.prior_remote_floor,
                        now,
                    )
                    .map_err(|_| JournalError::Policy)?,
            );
        }
        Ok(LoadedStage::Initiator {
            proposal: s.proposal.clone(),
            reply: s.reply.clone(),
            prior_remote_floor: s.prior_remote_floor,
            stage,
        })
    } else {
        let reply = s.reply.as_ref().ok_or(JournalError::Corrupt)?;
        let stage = ProtectedResponderStage::restore(
            own,
            &scope,
            &s.proposal,
            binding,
            reply,
            reply.protected_binding(),
            plain,
            now,
        )
        .map_err(|_| JournalError::Policy)?;
        Ok(LoadedStage::Responder {
            proposal: s.proposal.clone(),
            reply: reply.clone(),
            stage,
        })
    }
}

fn seal_stage(
    j: &Journal,
    vault: &Vault,
    own: &Identity,
    mut s: StoredStage,
    plain: &[u8],
    now: u64,
) -> Result<StoredStage, JournalError> {
    drop(restore(j, &s, own, plain, now)?);
    let (nonce, ciphertext) = vault.seal(&aad(j, &s)?, plain)?;
    s.nonce = nonce;
    s.ciphertext = ciphertext;
    Ok(s)
}

async fn checked(
    conn: &mut SqliteConnection,
    vault: &Vault,
    permit: &VerifiedPermit<'_>,
    own: &Identity,
) -> Result<(String, Journal, u64), JournalError> {
    vault.check(conn, permit, own).await?;
    let (raw, j, _, now) = commit::checked_journal(conn, permit, true, commit::wall_now()?).await?;
    Ok((raw, j, now))
}

fn action_id(action: &AuthorizedAction) -> Result<Digest, JournalError> {
    match action {
        AuthorizedAction::PrepareExport { id, .. }
        | AuthorizedAction::BindReply { id, .. }
        | AuthorizedAction::ReadStage { id } => Ok(*id),
        _ => Err(JournalError::Policy),
    }
}

fn check_fresh(j: &Journal, permit: &VerifiedPermit<'_>) -> Result<(), JournalError> {
    let now = commit::wall_now()?;
    let reservation = j.reservation.as_ref().ok_or(JournalError::Corrupt)?;
    let stage = j.protected_stage.as_ref().ok_or(JournalError::Corrupt)?;
    if now >= reservation.expires_at_ms
        || now >= stage.proposal.protected_expires_at_ms()
        || now >= permit.consent_until_ms
    {
        return Err(JournalError::Policy);
    }
    Ok(())
}

fn check_exact_revision(j: &Journal, permit: &VerifiedPermit<'_>) -> Result<(), JournalError> {
    commit::old_attempt(j, permit, &action_id(&permit.action)?)?;
    if j.revision != permit.expected_revision {
        return Err(JournalError::Stale);
    }
    Ok(())
}

/// Write one initial initiator or responder stage. In responder mode the two
/// exact transitions are committed in ONE transaction, so the reply cannot
/// be durably exportable without its encrypted ephemeral. Replays must call
/// read_stage with a new exact checked permit, never replace ciphertext.
#[allow(clippy::too_many_arguments)]
pub(super) async fn persist_new(
    store: &Store,
    vault: &Vault,
    own: &Identity,
    prepare: &VerifiedPermit<'_>,
    bind: Option<&VerifiedPermit<'_>>,
    proposal: RepairProposal,
    reply: Option<RepairReply>,
    blob: ProtectedRepairBytes,
) -> Result<MetadataResult, JournalError> {
    let AuthorizedAction::PrepareExport {
        local_initiator, ..
    } = &prepare.action
    else {
        return Err(JournalError::Policy);
    };
    let mut conn = commit::full_conn(store).await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let (raw, mut j, now) = checked(&mut tx, vault, prepare, own).await?;
    check_exact_revision(&j, prepare)?;
    if j.phase != Phase::ReservedPreExport || j.protected_stage.is_some() {
        return Err(JournalError::Stale);
    }
    let prior_remote_floor = if *local_initiator { j.remote_floor } else { 0 };
    commit::prepare_metadata(&mut j, prepare, now)?;
    match (*local_initiator, bind, &reply) {
        (true, None, None) => {}
        (false, Some(bind), Some(_)) => {
            if !matches!(bind.action, AuthorizedAction::BindReply { .. })
                || bind.scope != prepare.scope
            {
                return Err(JournalError::Policy);
            }
            vault.check(&mut tx, bind, own).await?;
            drop(check_scope(&mut tx, bind, now, true).await?);
            check_exact_revision(&j, bind)?;
            commit::prepare_metadata(&mut j, bind, now)?;
        }
        _ => return Err(JournalError::Policy),
    }
    let stored = StoredStage {
        proposal,
        reply,
        prior_remote_floor,
        nonce: String::new(),
        ciphertext: String::new(),
    };
    j.protected_stage = Some(seal_stage(
        &j,
        vault,
        own,
        stored,
        blob.as_bytes_for_protected_storage(),
        now,
    )?);
    j.validate(&prepare.scope)?;
    check_fresh(&j, prepare)?;
    if let Some(bind) = bind {
        check_fresh(&j, bind)?;
    }
    update(&mut tx, &j.scope.journal_key(), &raw, &j).await?;
    tx.commit().await?;
    Ok(metadata(&j))
}

/// Atomically bind the exact verified reply to the existing initiator stage.
/// Old ciphertext is authenticated against the old phase then re-encrypted
/// with a fresh nonce and current authoritative AAD; no scalar is regenerated.
pub(super) async fn bind_initiator_reply(
    store: &Store,
    vault: &Vault,
    own: &Identity,
    permit: &VerifiedPermit<'_>,
    reply: RepairReply,
) -> Result<MetadataResult, JournalError> {
    if !matches!(permit.action, AuthorizedAction::BindReply { .. }) {
        return Err(JournalError::Policy);
    }
    let mut conn = commit::full_conn(store).await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let (raw, mut j, now) = checked(&mut tx, vault, permit, own).await?;
    check_exact_revision(&j, permit)?;
    if j.phase != Phase::ExportIntent || !j.export.as_ref().is_some_and(|e| e.local_initiator) {
        return Err(JournalError::Stale);
    }
    let old = j.protected_stage.as_ref().ok_or(JournalError::Corrupt)?;
    let plain = vault.open(&aad(&j, old)?, old)?;
    drop(restore(&j, old, own, &plain, now)?);
    let next = StoredStage {
        proposal: old.proposal.clone(),
        reply: Some(reply),
        prior_remote_floor: old.prior_remote_floor,
        nonce: String::new(),
        ciphertext: String::new(),
    };
    commit::prepare_metadata(&mut j, permit, now)?;
    j.protected_stage = Some(seal_stage(&j, vault, own, next, &plain, now)?);
    j.validate(&permit.scope)?;
    check_fresh(&j, permit)?;
    update(&mut tx, &j.scope.journal_key(), &raw, &j).await?;
    tx.commit().await?;
    Ok(metadata(&j))
}

/// Reopen only the current exact journal phase, under fresh checked consent.
pub(super) async fn read_stage(
    store: &Store,
    vault: &Vault,
    own: &Identity,
    permit: &VerifiedPermit<'_>,
) -> Result<LoadedStage, JournalError> {
    if !matches!(permit.action, AuthorizedAction::ReadStage { .. }) {
        return Err(JournalError::Policy);
    }
    let mut conn = commit::full_conn(store).await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let (_, j, now) = checked(&mut tx, vault, permit, own).await?;
    check_exact_revision(&j, permit)?;
    let loaded = open_current(vault, own, &j, now)?;
    check_fresh(&j, permit)?;
    tx.commit().await?;
    Ok(loaded)
}

fn open_current(
    vault: &Vault,
    own: &Identity,
    j: &Journal,
    now: u64,
) -> Result<LoadedStage, JournalError> {
    let s = j.protected_stage.as_ref().ok_or(JournalError::Corrupt)?;
    let plain = vault.open(&aad(j, s)?, s)?;
    restore(j, s, own, &plain, now)
}

/// Called within the candidate-install transaction: authenticate the persisted
/// stage again before consuming it, even if the earlier read was valid.
pub(super) async fn verify_before_install(
    conn: &mut SqliteConnection,
    vault: &Vault,
    own: &Identity,
    permit: &VerifiedPermit<'_>,
    j: &Journal,
    now: u64,
) -> Result<(), JournalError> {
    vault.check(conn, permit, own).await?;
    if j.phase != Phase::ReplyBound {
        return Err(JournalError::Stale);
    }
    drop(open_current(vault, own, j, now)?);
    check_fresh(j, permit)?;
    Ok(())
}
