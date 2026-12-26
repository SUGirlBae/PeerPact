//! Project-scoped, owner-sponsored discovery snapshots. A roster is not a
//! membership grant: it never writes a peer pin, installs a session, dials a
//! route, or executes agent instructions.

use std::collections::HashSet;

pub use peerpact_crypto::membership::{
    MembershipError, MembershipOp, MembershipRole, MembershipTerm, SignedMembershipRecord,
};
use peerpact_crypto::session::Session;
use peerpact_crypto::{fingerprint_of, Fingerprint, Identity, PublicIdentity};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::manual_auth::{
    scan_secrets, AuthFormat, ManualPeerAuthCard, MAX_AUTH_IMPORT_BYTES, MAX_BULK_AUTH_CARDS,
};
use crate::tools::Node;

const SCHEMA: &str = "peerpact-sponsored-roster-v1";
const DOMAIN: &[u8] = b"peerpact-sponsored-roster-v1:";
const TTL_MS: i64 = 10 * 60 * 1000;
const FUTURE_SKEW_MS: i64 = 30 * 1000;

/// A recipient-bound roster of signed peer auth cards. No roles are granted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRoster {
    /// Format discriminator.
    pub schema: String,
    /// Exact project scope.
    pub project_id: String,
    /// The issuer's complete public identity.
    pub sponsor: PublicIdentity,
    /// Intended recipient's complete public identity.
    pub recipient: PublicIdentity,
    /// Issuance timestamp (Unix milliseconds).
    pub issued_at_ms: i64,
    /// Expiration, no more than ten minutes after issuance.
    pub expires_at_ms: i64,
    /// Independently signed auth cards, not role grants.
    pub members: Vec<ManualPeerAuthCard>,
    /// Ed25519 signature over the canonical roster.
    pub signature: String,
}

#[derive(Serialize)]
struct CanonicalRoster<'a> {
    schema: &'a str,
    project_id: &'a str,
    sponsor: &'a PublicIdentity,
    recipient: &'a PublicIdentity,
    issued_at_ms: i64,
    expires_at_ms: i64,
    members: &'a [ManualPeerAuthCard],
}

impl SignedRoster {
    fn signing_bytes(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(
            serde_json::to_vec(&CanonicalRoster {
                schema: &self.schema,
                project_id: &self.project_id,
                sponsor: &self.sponsor,
                recipient: &self.recipient,
                issued_at_ms: self.issued_at_ms,
                expires_at_ms: self.expires_at_ms,
                members: &self.members,
            })
            .map_err(|_| ErrorCode::HashMismatch)?,
        );
        Ok(bytes)
    }

    fn sign(mut self, identity: &Identity) -> Result<Self, ErrorCode> {
        self.signature = hex::encode(identity.sign(&self.signing_bytes()?));
        Ok(self)
    }

    fn verify_envelope(
        &self,
        now_ms: i64,
        expected_project: &str,
        recipient: &PublicIdentity,
        sponsor: &PublicIdentity,
    ) -> Result<(), ErrorCode> {
        if self.schema != SCHEMA
            || self.project_id != expected_project
            || self.recipient != *recipient
            || self.sponsor != *sponsor
            || self.sponsor == self.recipient
            || self.members.len() > MAX_BULK_AUTH_CARDS
        {
            return Err(ErrorCode::ConsentRequired);
        }
        if self.issued_at_ms < 0
            || self.issued_at_ms > now_ms.saturating_add(FUTURE_SKEW_MS)
            || self.expires_at_ms <= now_ms
            || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms > self.issued_at_ms.saturating_add(TTL_MS)
        {
            return Err(ErrorCode::VersionUnsupported);
        }
        let signature = hex::decode(&self.signature).map_err(|_| ErrorCode::HashMismatch)?;
        sponsor
            .verify(&self.signing_bytes()?, &signature)
            .map_err(|_| ErrorCode::HashMismatch)
    }
}

/// An accepted discovery view. Candidate cards remain untrusted until the local
/// operator explicitly imports/pins them. The roster can be replaced later.
#[derive(Debug, Serialize)]
pub struct RosterDiscovery {
    /// Project selected by the local operator.
    pub project_id: String,
    /// Already trusted owner who signed the snapshot.
    pub sponsor_fp: String,
    /// Snapshot issue time.
    pub issued_at_ms: i64,
    /// View expiration time.
    pub expires_at_ms: i64,
    /// Untrusted cards suitable for explicit manual review and import.
    pub candidate_cards: Vec<ManualPeerAuthCard>,
    /// Already pinned matching identities.
    pub already_pinned: usize,
    /// Self/issuer cards and locally denied/revoked/conflicting identities.
    pub excluded: usize,
    /// Always false: discovery does not grant memberships.
    pub trusted: bool,
}

fn validate_project(project: &str) -> Result<(), ErrorCode> {
    if project.is_empty()
        || project.len() > 128
        || project.trim() != project
        || project.chars().any(char::is_control)
    {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(())
}

fn parse_members(raw: &str) -> Result<Vec<ManualPeerAuthCard>, ErrorCode> {
    if raw.len() > MAX_AUTH_IMPORT_BYTES {
        return Err(ErrorCode::ConsentRequired);
    }
    scan_secrets(raw).map_err(|_| ErrorCode::ConsentRequired)?;
    let entries: Vec<Box<serde_json::value::RawValue>> =
        serde_json::from_str(raw).map_err(|_| ErrorCode::HashMismatch)?;
    if entries.len() > MAX_BULK_AUTH_CARDS {
        return Err(ErrorCode::ConsentRequired);
    }
    entries
        .iter()
        .map(|v| ManualPeerAuthCard::parse(v.get(), Some(AuthFormat::Json)).map_err(|e| e.code()))
        .collect()
}

fn validate_members(
    identity: &Identity,
    cards: &[ManualPeerAuthCard],
    project: &str,
    now: i64,
) -> Result<Vec<PublicIdentity>, ErrorCode> {
    if cards.len() > MAX_BULK_AUTH_CARDS {
        return Err(ErrorCode::ConsentRequired);
    }
    let mut seen_fps = HashSet::new();
    let mut seen_keys = HashSet::new();
    let mut peers = Vec::with_capacity(cards.len());
    for card in cards {
        // Do not forward a pairing code, even if the original issuer signed it.
        if card.project_id != project || card.pair_code.is_some() {
            return Err(ErrorCode::ConsentRequired);
        }
        let public = card.verify(now).map_err(|e| e.code())?;
        // Verify X25519 low-order points using the existing session validation.
        let _session = Session::establish_salted_static(identity, &public, &[0u8; 16])
            .map_err(|_| ErrorCode::HashMismatch)?;
        if !seen_fps.insert(public.fingerprint.to_hex())
            || !seen_keys.insert(public.signing_key.to_ascii_lowercase())
        {
            return Err(ErrorCode::HashMismatch);
        }
        peers.push(public);
    }
    Ok(peers)
}

// Check full-key persisted session metadata AND durable project membership. A short
// fingerprint alone cannot establish authorization; fail closed on ambiguity,
// stale state, pending pins, and revocation. The caller holds membership_lock.
pub(crate) async fn pinned_member(
    node: &Node,
    project: &str,
    fp: &str,
    require_owner: bool,
) -> Result<PublicIdentity, ErrorCode> {
    let canonical = Fingerprint::parse(fp)
        .map_err(|_| ErrorCode::NotPaired)?
        .to_hex();
    let live = match node.pinned_peer_identity(&canonical) {
        Ok(info) => {
            if !node
                .live_peer_session_status(&canonical)
                .is_some_and(|status| status.has_session && !status.revoked)
            {
                return Err(ErrorCode::NotPaired);
            }
            Some(info)
        }
        Err(ErrorCode::NotPaired) => None,
        Err(code) => return Err(code),
    };
    let (identity, _session_role, local_project) =
        crate::manual_auth::persisted_roster_membership(node, &canonical)
            .await?
            .ok_or(ErrorCode::NotPaired)?;
    // The local peer table is the authority for role, including explicit
    // approval/demotion since session persistence. The session supplies full
    // identity and project, never a role grant.
    if local_project != project
        || live.as_ref().is_some_and(|(live_id, _, live_project)| {
            live_id != &identity || live_project != project
        })
    {
        return Err(ErrorCode::ConsentRequired);
    }
    let rows = sqlx::query(
        "SELECT project_id, role, pubkey, trust_state FROM peers WHERE LOWER(fingerprint) = ?",
    )
    .bind(&canonical)
    .fetch_all(node.store.pool())
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if rows
        .iter()
        .any(|r| r.get::<String, _>("trust_state") == "revoked")
    {
        return Err(ErrorCode::PeerRevoked);
    }
    if rows.len() != 1 {
        return Err(ErrorCode::NotPaired);
    }
    let row = &rows[0];
    let db_signing = hex::encode(row.get::<Vec<u8>, _>("pubkey"));
    if row.get::<String, _>("project_id") != project
        || row.get::<String, _>("trust_state") != "pinned"
        || (require_owner && row.get::<String, _>("role") != "owner")
        || !db_signing.eq_ignore_ascii_case(&identity.signing_key)
        || identity.fingerprint.to_hex() != canonical
    {
        return Err(ErrorCode::ConsentRequired);
    }
    enforce_node_boundary(node, project, &identity).await?;
    Ok(identity)
}

fn cache_key(project: &str, sponsor: &PublicIdentity) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"peerpact-roster-cache-v1:");
    hash.update(project.as_bytes());
    hash.update(&[0]);
    hash.update(sponsor.signing_key.as_bytes());
    hash.update(&[0]);
    hash.update(sponsor.static_key.as_bytes());
    format!("roster.discovery.{}", hash.finalize().to_hex())
}

fn parse_roster(raw: &str) -> Result<SignedRoster, ErrorCode> {
    if raw.len() > MAX_AUTH_IMPORT_BYTES {
        return Err(ErrorCode::ConsentRequired);
    }
    scan_secrets(raw).map_err(|_| ErrorCode::ConsentRequired)?;
    serde_json::from_str(raw).map_err(|_| ErrorCode::HashMismatch)
}

/// Sign a roster for one already-pinned project recipient. Only explicitly
/// supplied, current, independently signed cards of currently pinned members
/// may be included. No network I/O occurs.
///
/// # Errors
/// Refuses missing/ambiguous memberships, invalid cards, expired keys and
/// oversized snapshots; no roster is returned if any card fails verification.
pub async fn export_roster(
    node: &Node,
    project: &str,
    recipient_fp: &str,
    cards_json: &str,
) -> Result<SignedRoster, ErrorCode> {
    validate_project(project)?;
    let cards = parse_members(cards_json)?;
    let guard = node.auth_membership_lock.lock().await;
    let now = peerpact_store::now_ms();
    let recipient = pinned_member(node, project, recipient_fp, false).await?;
    let sponsor = node.identity_ref().public();
    let members = validate_members(node.identity_ref(), &cards, project, now)?;
    for member in &members {
        if member == &sponsor {
            return Err(ErrorCode::ConsentRequired);
        }
        let pinned = pinned_member(node, project, &member.fingerprint.to_hex(), false).await?;
        if *member != pinned {
            return Err(ErrorCode::HashMismatch);
        }
    }
    let expires_at_ms = cards
        .iter()
        .filter_map(|c| c.expires_at_ms)
        .fold(now.saturating_add(TTL_MS), i64::min);
    if expires_at_ms <= now {
        return Err(ErrorCode::VersionUnsupported);
    }
    let roster = SignedRoster {
        schema: SCHEMA.to_owned(),
        project_id: project.to_owned(),
        sponsor,
        recipient,
        issued_at_ms: now,
        expires_at_ms,
        members: cards,
        signature: String::new(),
    }
    .sign(node.identity_ref())?;
    let encoded = serde_json::to_string(&roster).map_err(|_| ErrorCode::HashMismatch)?;
    if encoded.len() > MAX_AUTH_IMPORT_BYTES {
        return Err(ErrorCode::ConsentRequired);
    }
    scan_secrets(&encoded).map_err(|_| ErrorCode::ConsentRequired)?;
    drop(guard);
    Ok(roster)
}

async fn discovery(
    node: &Node,
    roster: &SignedRoster,
    sponsor: &PublicIdentity,
    now: i64,
) -> Result<RosterDiscovery, ErrorCode> {
    roster.verify_envelope(
        now,
        &roster.project_id,
        &node.identity_ref().public(),
        sponsor,
    )?;
    let members = validate_members(
        node.identity_ref(),
        &roster.members,
        &roster.project_id,
        now,
    )?;
    let mut candidate_cards = Vec::new();
    let mut already_pinned = 0;
    let mut excluded = 0;
    for (card, member) in roster.members.iter().zip(members) {
        if member == node.identity_ref().public() || member == *sponsor {
            excluded += 1;
            continue;
        }
        let fp = member.fingerprint.to_hex();
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE LOWER(fingerprint) = ?")
                .bind(&fp)
                .fetch_one(node.store.pool())
                .await
                .map_err(|_| ErrorCode::HashMismatch)?;
        if count != 0 {
            match pinned_member(node, &roster.project_id, &fp, false).await {
                Ok(pinned) if pinned == member => already_pinned += 1,
                _ => excluded += 1,
            }
        } else if node.live_peer_session_status(&fp).is_some()
            || node
                .store
                .get_local(&format!("session.{fp}"))
                .await
                .map_err(|_| ErrorCode::HashMismatch)?
                .is_some()
        {
            excluded += 1;
        } else {
            candidate_cards.push(card.clone());
        }
    }
    Ok(RosterDiscovery {
        project_id: roster.project_id.clone(),
        sponsor_fp: sponsor.fingerprint.to_hex(),
        issued_at_ms: roster.issued_at_ms,
        expires_at_ms: roster.expires_at_ms,
        candidate_cards,
        already_pinned,
        excluded,
        trusted: false,
    })
}

/// Verify a roster from a locally chosen, already-pinned **owner** sponsor,
/// cache it as discovery only, and refuse older or conflicting snapshots.
///
/// # Errors
/// Refuses wrong project/recipient, invalid signatures, expired snapshots,
/// stale replay, missing/revoked sponsor and local store errors.
pub async fn import_roster(
    node: &Node,
    project: &str,
    sponsor_fp: &str,
    raw: &str,
) -> Result<RosterDiscovery, ErrorCode> {
    validate_project(project)?;
    let roster = parse_roster(raw)?;
    let _guard = node.auth_membership_lock.lock().await;
    let sponsor = pinned_member(node, project, sponsor_fp, true).await?;
    if roster.project_id != project {
        return Err(ErrorCode::ConsentRequired);
    }
    let now = peerpact_store::now_ms();
    let view = discovery(node, &roster, &sponsor, now).await?;
    let key = cache_key(project, &sponsor);
    let canonical = serde_json::to_string(&roster).map_err(|_| ErrorCode::HashMismatch)?;
    // Atomic compare-and-replace on the durable row, not a process-local
    // read/write sequence. Standalone CLI processes can share a replica.
    let updated = sqlx::query(
        "INSERT INTO local_device (k, v) VALUES (?, ?)
         ON CONFLICT(k) DO UPDATE SET v = excluded.v
         WHERE json_extract(local_device.v, '$.issued_at_ms') < ?",
    )
    .bind(&key)
    .bind(&canonical)
    .bind(roster.issued_at_ms)
    .execute(node.store.pool())
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if updated.rows_affected() == 0 {
        let previous = node
            .store
            .get_local(&key)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
            .ok_or(ErrorCode::HashMismatch)?;
        let previous = parse_roster(&previous)?;
        if previous.issued_at_ms != roster.issued_at_ms
            || previous.signing_bytes()? != roster.signing_bytes()?
        {
            return Err(ErrorCode::VersionUnsupported);
        }
    }
    Ok(view)
}

/// Revalidate a cached snapshot, including the sponsor pin/role and current
/// local revocations; expired/revoked snapshots cannot return candidates.
///
/// # Errors
/// Returns an error for absent, expired or no-longer-authorized rosters.
pub async fn list_roster(
    node: &Node,
    project: &str,
    sponsor_fp: &str,
) -> Result<RosterDiscovery, ErrorCode> {
    validate_project(project)?;
    let _guard = node.auth_membership_lock.lock().await;
    let sponsor = pinned_member(node, project, sponsor_fp, true).await?;
    let raw = node
        .store
        .get_local(&cache_key(project, &sponsor))
        .await
        .map_err(|_| ErrorCode::HashMismatch)?
        .ok_or(ErrorCode::NotPaired)?;
    let roster = parse_roster(&raw)?;
    if roster.project_id != project {
        return Err(ErrorCode::ConsentRequired);
    }
    discovery(node, &roster, &sponsor, peerpact_store::now_ms()).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn signed_snapshot(
        sponsor: &Identity,
        recipient: &Identity,
        issued: i64,
        expires: i64,
    ) -> SignedRoster {
        SignedRoster {
            schema: SCHEMA.to_owned(),
            project_id: "p".to_owned(),
            sponsor: sponsor.public(),
            recipient: recipient.public(),
            issued_at_ms: issued,
            expires_at_ms: expires,
            members: Vec::new(),
            signature: String::new(),
        }
        .sign(sponsor)
        .unwrap()
    }

    #[test]
    fn roster_signed_expired_future_and_excess_lifetime_are_refused() {
        let sponsor = Identity::generate();
        let recipient = Identity::generate();
        let now = 1_000_000;
        let valid = signed_snapshot(&sponsor, &recipient, now, now + TTL_MS);
        assert!(valid
            .verify_envelope(now, "p", &recipient.public(), &sponsor.public())
            .is_ok());
        for (issued, expires) in [
            (now - TTL_MS - 1, now - 1),
            (now + FUTURE_SKEW_MS + 1, now + FUTURE_SKEW_MS + TTL_MS),
            (now, now + TTL_MS + 1),
        ] {
            let roster = signed_snapshot(&sponsor, &recipient, issued, expires);
            assert_eq!(
                roster.verify_envelope(now, "p", &recipient.public(), &sponsor.public()),
                Err(ErrorCode::VersionUnsupported)
            );
        }
        assert_eq!(
            valid.verify_envelope(now, "other", &recipient.public(), &sponsor.public()),
            Err(ErrorCode::ConsentRequired)
        );
        let attacker = Identity::generate();
        assert_eq!(
            valid.verify_envelope(now, "p", &recipient.public(), &attacker.public()),
            Err(ErrorCode::ConsentRequired)
        );
    }

    #[test]
    fn roster_bounds_and_pair_codes_cannot_be_forwarded() {
        let member = Identity::generate();
        let own = Identity::generate();
        let now = peerpact_store::now_ms();
        let card = ManualPeerAuthCard::create_signed(
            &member,
            "p",
            "member",
            None,
            "linux/x86_64",
            None,
            None,
            "00112233445566778899aabbccddeeff",
            Some("ABC123".to_owned()),
            None,
        )
        .unwrap();
        assert_eq!(
            validate_members(&own, std::slice::from_ref(&card), "p", now),
            Err(ErrorCode::ConsentRequired)
        );
        assert_eq!(
            parse_members(&format!("[{}]", " ".repeat(MAX_AUTH_IMPORT_BYTES))),
            Err(ErrorCode::ConsentRequired)
        );
        let entries = vec![card; MAX_BULK_AUTH_CARDS + 1];
        assert_eq!(
            parse_members(&serde_json::to_string(&entries).unwrap()),
            Err(ErrorCode::ConsentRequired)
        );
    }
}

// ============================================================================
// Project-Scoped Timed Membership & Authority (`schema_v7` backed)
// ============================================================================

/// Telemetry `kind` used when synchronizing signed membership records over `PeerFrame::Telemetry`.
pub const MEMBERSHIP_RECORD_KIND: &str = "membership.record.v1";

const AUTHORITY_KEY_PREFIX: &str = "project_membership_authority.v1.";
const PROJECT_CLOCK_SENTINEL: &str = "__project_clock__";
const MAX_MEMBERSHIP_JSON_BYTES: usize = 16_384;

/// Pinned project membership authority stored in `local_device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAuthorityPin {
    /// Exact project scope.
    pub project_id: String,
    /// Full 64-hex lowercase Ed25519 verifying key of the project's pinned authority.
    pub authority_pubkey: String,
    /// 8-hex lowercase fingerprint derived from `authority_pubkey`.
    pub authority_fp: String,
    /// Local timestamp (ms) when the authority was pinned.
    pub pinned_at_ms: i64,
}

/// Outcome of applying a [`SignedMembershipRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipApplyOutcome {
    /// Record was newly persisted or superseded a lower generation.
    Applied,
    /// Identical canonical record was already persisted at this generation.
    IdempotentReplay,
}

/// Evaluated project-scoped membership state for a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipState {
    /// Legacy project with no pinned membership authority and no `project_memberships` rows.
    LegacyUnconfigured,
    /// Active, authority-signed, non-expired grant (and not locally revoked).
    Active,
    /// Timed grant passed `expires_at_ms`.
    Expired,
    /// Distributed authority-signed ejection tombstone (`op = 'revoke'`).
    RevokedByAuthority,
    /// Subject-signed departure tombstone (`op = 'leave'`).
    LeftBySubject,
    /// Project requires timed/authority membership, but subject has no grant.
    MissingGrant,
    /// Local clock moved backwards relative to persisted monotonic watermark.
    ClockRollback,
    /// Corrupt state, tampered DB row, or full-key/fingerprint mismatch (fail closed).
    Invalid,
}

/// Detailed membership status distinguishing local trust revocation from
/// distributed project-wide authority ejection and self-leave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipStatusView {
    /// Exact project identifier.
    pub project_id: String,
    /// Whether this project enforces authority-signed timed membership.
    pub timed_policy_enabled: bool,
    /// Pinned authority public key when `timed_policy_enabled`.
    pub authority_pubkey: Option<String>,
    /// Pinned authority fingerprint when `timed_policy_enabled`.
    pub authority_fp: Option<String>,
    /// Full 64-hex lowercase Ed25519 subject public key.
    pub subject_pubkey: String,
    /// 8-hex lowercase subject fingerprint.
    pub subject_fp: String,
    /// Evaluated membership state.
    pub state: MembershipState,
    /// Effective role (`owner`, `collaborator`, or `observer`) if known.
    pub role: Option<String>,
    /// Highest persisted generation for this `(project_id, subject_pubkey)`.
    pub generation: Option<u64>,
    /// Record issuance timestamp (ms).
    pub issued_at_ms: Option<i64>,
    /// Grant expiration timestamp (ms), or `None` for manual-only / tombstones.
    pub expires_at_ms: Option<i64>,
    /// Local `peers.trust_state` (`"pinned"`, `"pending"`, `"revoked"`), if paired locally.
    pub local_trust_state: Option<String>,
    /// `true` when this local node marked the peer revoked locally while no
    /// project-wide `revoke`/`leave` tombstone exists.
    pub local_revocation_only: bool,
    /// `true` when an authority-signed `revoke` tombstone is persisted.
    pub project_wide_ejection: bool,
    /// `true` when a subject-signed `leave` tombstone is persisted.
    pub self_left: bool,
    /// Whether communication/session/wake is currently permitted for this subject.
    pub can_communicate: bool,
}

fn validate_strict_project_id(project_id: &str) -> Result<(), ErrorCode> {
    if project_id.is_empty()
        || project_id.len() > 256
        || project_id.trim() != project_id
        || project_id
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(())
}

fn authority_key(project_id: &str) -> Result<String, ErrorCode> {
    validate_strict_project_id(project_id)?;
    Ok(format!(
        "{AUTHORITY_KEY_PREFIX}{}",
        hex::encode(project_id.as_bytes())
    ))
}

fn map_membership_err(err: &MembershipError) -> ErrorCode {
    match err {
        MembershipError::UnsupportedVersion => ErrorCode::VersionUnsupported,
        MembershipError::SignatureRejected | MembershipError::InvalidKey => ErrorCode::HashMismatch,
        MembershipError::InvalidFormat(_)
        | MembershipError::AuthorityMismatch
        | MembershipError::ProjectMismatch
        | MembershipError::FutureIssuedAt
        | MembershipError::Expired(_)
        | MembershipError::InvalidTerm(_) => ErrorCode::ConsentRequired,
    }
}

fn validate_authority_pin(
    pin: &ProjectAuthorityPin,
    expected_project: &str,
) -> Result<(), ErrorCode> {
    if pin.project_id != expected_project || pin.pinned_at_ms <= 0 {
        return Err(ErrorCode::HashMismatch);
    }
    let vk = peerpact_crypto::membership::parse_verifying_key_hex(&pin.authority_pubkey)
        .map_err(|_| ErrorCode::HashMismatch)?;
    let expected_fp = fingerprint_of(&vk.to_bytes()).to_hex();
    if pin.authority_fp != expected_fp {
        return Err(ErrorCode::HashMismatch);
    }
    Ok(())
}

/// Pin the project's membership authority explicitly. Idempotent for the exact
/// same authority; refuses silent authority replacement or orphan state.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] on invalid project/authority or conflicting
/// pinned authority, and [`ErrorCode::HashMismatch`] on corrupt storage.
pub async fn pin_project_authority(
    store: &Store,
    project_id: &str,
    authority: &PublicIdentity,
    now_ms: i64,
) -> Result<ProjectAuthorityPin, ErrorCode> {
    validate_strict_project_id(project_id)?;
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    let vk = peerpact_crypto::membership::validate_public_identity(authority)
        .map_err(|e| map_membership_err(&e))?;
    let authority_pubkey = hex::encode(vk.to_bytes());
    let authority_fp = fingerprint_of(&vk.to_bytes()).to_hex();
    let key = authority_key(project_id)?;

    store
        .apply_additive_migrations()
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;

    // Serialize before reading pin/orphan state. A deferred read followed by
    // an INSERT can otherwise fail with SQLITE_BUSY_SNAPSHOT when another
    // project commits between those statements, even for distinct keys.
    let mut tx = begin_live_membership_tx(store, project_id).await?;

    let existing_raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;

    if let Some(raw) = existing_raw {
        let existing: ProjectAuthorityPin =
            serde_json::from_str(&raw).map_err(|_| ErrorCode::HashMismatch)?;
        validate_authority_pin(&existing, project_id)?;
        if existing.authority_pubkey != authority_pubkey {
            return Err(ErrorCode::ConsentRequired);
        }
        tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
        return Ok(existing);
    }

    let orphan_memberships: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM project_memberships WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
    let orphan_watermarks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM membership_watermarks WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
    if orphan_memberships > 0 || orphan_watermarks > 0 {
        return Err(ErrorCode::HashMismatch);
    }

    let pin = ProjectAuthorityPin {
        project_id: project_id.to_owned(),
        authority_pubkey,
        authority_fp,
        pinned_at_ms: now_ms,
    };
    let encoded = serde_json::to_string(&pin).map_err(|_| ErrorCode::HashMismatch)?;
    sqlx::query("INSERT INTO local_device (k, v) VALUES (?, ?)")
        .bind(&key)
        .bind(&encoded)
        .execute(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;

    sqlx::query(
        "INSERT INTO membership_watermarks
            (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
         VALUES (?, ?, ?, 0, ?)
         ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
            max_observed_at_ms = MAX(membership_watermarks.max_observed_at_ms, excluded.max_observed_at_ms),
            updated_at_ms = excluded.updated_at_ms",
    )
    .bind(project_id)
    .bind(PROJECT_CLOCK_SENTINEL)
    .bind(now_ms)
    .bind(now_ms)
    .execute(&mut *tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    Ok(pin)
}

/// Load a project's pinned membership authority, failing closed on corruption or
/// orphan `project_memberships` / `membership_watermarks` rows.
///
/// Returns `Ok(None)` only for legacy unconfigured projects.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] for invalid project IDs and
/// [`ErrorCode::HashMismatch`] on corrupt or inconsistent ledger state.
async fn load_project_authority_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    project_id: &str,
) -> Result<Option<ProjectAuthorityPin>, ErrorCode> {
    let key = authority_key(project_id)?;
    let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(&key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table' AND name IN ('project_memberships', 'membership_watermarks')",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    if let Some(raw) = raw {
        let pin: ProjectAuthorityPin =
            serde_json::from_str(&raw).map_err(|_| ErrorCode::HashMismatch)?;
        validate_authority_pin(&pin, project_id)?;
        if table_count != 2 {
            return Err(ErrorCode::HashMismatch);
        }
        return Ok(Some(pin));
    }
    if table_count == 0 {
        return Ok(None);
    }
    if table_count != 2 {
        return Err(ErrorCode::HashMismatch);
    }
    let orphan_memberships: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM project_memberships WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
    let orphan_watermarks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM membership_watermarks WHERE project_id = ?")
            .bind(project_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
    if orphan_memberships > 0 || orphan_watermarks > 0 {
        return Err(ErrorCode::HashMismatch);
    }
    Ok(None)
}

/// Load a project's pinned membership authority, failing closed on corruption or
/// orphan `project_memberships` / `membership_watermarks` rows.
///
/// Returns `Ok(None)` only for legacy unconfigured projects.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] for invalid project IDs and
/// [`ErrorCode::HashMismatch`] on corrupt or inconsistent ledger state.
pub async fn load_project_authority(
    store: &Store,
    project_id: &str,
) -> Result<Option<ProjectAuthorityPin>, ErrorCode> {
    validate_strict_project_id(project_id)?;
    let mut tx = store
        .pool()
        .begin()
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    let pin = load_project_authority_in_tx(&mut tx, project_id).await?;
    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    Ok(pin)
}

/// Acquire SQLite's exclusive writer lock on `(project_id, __project_clock__)`
/// BEFORE sampling `peerpact_store::now_ms()`, ensuring concurrent async callers
/// can never observe out-of-order timestamps against `membership_watermarks`.
async fn acquire_project_clock_write_lock_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    project_id: &str,
) -> Result<(), ErrorCode> {
    sqlx::query(
        "INSERT INTO membership_watermarks
            (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
         VALUES (?, ?, 0, 0, 0)
         ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
            max_observed_at_ms = membership_watermarks.max_observed_at_ms",
    )
    .bind(project_id)
    .bind(PROJECT_CLOCK_SENTINEL)
    .execute(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    Ok(())
}

/// Open a SQLite write transaction for live membership checks by acquiring
/// SQLite's `RESERVED` writer lock as the VERY FIRST statement (before any `SELECT`)
/// via a non-foldable 0-row `UPDATE` on `local_device`. This prevents
/// `DEFERRED -> RESERVED` `SQLITE_BUSY` upgrades under concurrent async writers
/// without creating any sentinel rows in `membership_watermarks` or failing on
/// pre-v7 legacy stores.
async fn begin_live_membership_tx<'a>(
    store: &'a Store,
    _project_id: &str,
) -> Result<sqlx::Transaction<'a, sqlx::Sqlite>, ErrorCode> {
    let mut tx = store
        .pool()
        .begin()
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    sqlx::query("UPDATE local_device SET v = v WHERE k = ?")
        .bind("__peerpact_membership_write_lock__")
        .execute(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    Ok(tx)
}

fn parse_record_json(raw: &str) -> Result<SignedMembershipRecord, ErrorCode> {
    if raw.len() > MAX_MEMBERSHIP_JSON_BYTES {
        return Err(ErrorCode::ConsentRequired);
    }
    serde_json::from_str::<SignedMembershipRecord>(raw).map_err(|_| ErrorCode::HashMismatch)
}

async fn read_clock_floor_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    project_id: &str,
    subject_pubkey: &str,
) -> Result<(i64, u64), ErrorCode> {
    let project_floor: Option<i64> = sqlx::query_scalar(
        "SELECT max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(project_id)
    .bind(PROJECT_CLOCK_SENTINEL)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    let subject_row: Option<(i64, i64)> = sqlx::query_as(
        "SELECT max_observed_at_ms, max_generation FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(project_id)
    .bind(subject_pubkey)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    let (subj_floor, subj_gen) = match subject_row {
        Some((obs, gen_val)) => (
            obs,
            u64::try_from(gen_val).map_err(|_| ErrorCode::HashMismatch)?,
        ),
        None => (0, 0),
    };
    Ok((project_floor.unwrap_or(0).max(subj_floor), subj_gen))
}

async fn advance_clock_watermark_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    project_id: &str,
    subject_pubkey: Option<&str>,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    let project_floor: Option<i64> = sqlx::query_scalar(
        "SELECT max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(project_id)
    .bind(PROJECT_CLOCK_SENTINEL)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if project_floor.unwrap_or(0) < now_ms {
        sqlx::query(
            "INSERT INTO membership_watermarks
                (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
             VALUES (?, ?, ?, 0, ?)
             ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
                max_observed_at_ms = MAX(membership_watermarks.max_observed_at_ms, excluded.max_observed_at_ms),
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(project_id)
        .bind(PROJECT_CLOCK_SENTINEL)
        .bind(now_ms)
        .bind(now_ms)
        .execute(&mut **tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    }
    if let Some(subj) = subject_pubkey {
        let subj_floor: Option<i64> = sqlx::query_scalar(
            "SELECT max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
        )
        .bind(project_id)
        .bind(subj)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        if subj_floor.unwrap_or(0) < now_ms {
            sqlx::query(
                "INSERT INTO membership_watermarks
                    (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
                 VALUES (?, ?, ?, 0, ?)
                 ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
                    max_observed_at_ms = MAX(membership_watermarks.max_observed_at_ms, excluded.max_observed_at_ms),
                    updated_at_ms = excluded.updated_at_ms",
            )
            .bind(project_id)
            .bind(subj)
            .bind(now_ms)
            .bind(now_ms)
            .execute(&mut **tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        }
    }
    Ok(())
}

/// Apply and persist one signed membership record (`grant`, `revoke`, or `leave`)
/// atomically against `project_memberships`, `membership_watermarks`, `peers`,
/// and `local_device` session/bound-pair markers using an injectable clock `now_ms`.
///
/// # Errors
///
/// Rejects unconfigured projects, wrong authority/subject signatures, stale or
/// conflicting generations, expired grants, clock rollback, and storage errors.
pub async fn apply_membership_record_at(
    store: &Store,
    record: &SignedMembershipRecord,
    now_ms: i64,
) -> Result<MembershipApplyOutcome, ErrorCode> {
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    apply_membership_record_impl(store, record, Some(now_ms)).await
}

async fn apply_membership_record_impl(
    store: &Store,
    record: &SignedMembershipRecord,
    now_ms_override: Option<i64>,
) -> Result<MembershipApplyOutcome, ErrorCode> {
    validate_strict_project_id(&record.project_id)?;

    let mut tx = if now_ms_override.is_none() {
        begin_live_membership_tx(store, &record.project_id).await?
    } else {
        store
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
    };

    let pin_key = authority_key(&record.project_id)?;
    let pin_raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
        .bind(&pin_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    let Some(pin_raw) = pin_raw else {
        return Err(ErrorCode::ConsentRequired);
    };
    let pin: ProjectAuthorityPin =
        serde_json::from_str(&pin_raw).map_err(|_| ErrorCode::HashMismatch)?;
    validate_authority_pin(&pin, &record.project_id)?;

    let now_ms = now_ms_override.unwrap_or_else(peerpact_store::now_ms);
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }

    record
        .verify(&record.project_id, &pin.authority_pubkey, Some(now_ms))
        .map_err(|e| map_membership_err(&e))?;

    let subject_pubkey = record.subject.signing_key.clone();
    let subject_fp = record.subject.fingerprint.to_hex();
    let (clock_floor, max_gen) =
        read_clock_floor_tx(&mut tx, &record.project_id, &subject_pubkey).await?;
    if now_ms < clock_floor {
        return Err(ErrorCode::ConsentRequired);
    }

    let collision_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM project_memberships
         WHERE project_id = ? AND LOWER(subject_fp) = ? AND subject_pubkey != ?",
    )
    .bind(&record.project_id)
    .bind(&subject_fp)
    .bind(&subject_pubkey)
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if collision_count > 0 {
        return Err(ErrorCode::ConsentRequired);
    }

    let existing_row: Option<(i64, String)> = sqlx::query_as(
        "SELECT generation, record_json FROM project_memberships WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(&record.project_id)
    .bind(&subject_pubkey)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    if let Some((existing_gen_i64, existing_json)) = existing_row {
        let existing_gen = u64::try_from(existing_gen_i64).map_err(|_| ErrorCode::HashMismatch)?;
        let existing_record = parse_record_json(&existing_json)?;
        if record.generation < existing_gen || record.generation < max_gen {
            return Err(ErrorCode::VersionUnsupported);
        }
        if record.generation == existing_gen {
            let same = record
                .exact_matches(&existing_record)
                .map_err(|e| map_membership_err(&e))?;
            if same {
                // Only advance watermarks with local observed wall time; a remote
                // sender's clock skew within FUTURE_SKEW_MS must never push the
                // project clock ahead of now_ms and DoS emergency revokes.
                let new_obs = clock_floor.max(now_ms);
                if new_obs > clock_floor {
                    for subj in [PROJECT_CLOCK_SENTINEL, subject_pubkey.as_str()] {
                        sqlx::query(
                            "INSERT INTO membership_watermarks
                                (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
                             VALUES (?, ?, ?, ?, ?)
                             ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
                                max_observed_at_ms = MAX(membership_watermarks.max_observed_at_ms, excluded.max_observed_at_ms),
                                updated_at_ms = excluded.updated_at_ms",
                        )
                        .bind(&record.project_id)
                        .bind(subj)
                        .bind(new_obs)
                        .bind(if subj == PROJECT_CLOCK_SENTINEL { 0 } else { existing_gen_i64 })
                        .bind(now_ms)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| ErrorCode::HashMismatch)?;
                    }
                }
                tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
                return Ok(MembershipApplyOutcome::IdempotentReplay);
            }
            return Err(ErrorCode::HashMismatch);
        }
    } else if max_gen > 0 && record.generation <= max_gen {
        return Err(ErrorCode::VersionUnsupported);
    }

    let gen_i64 = i64::try_from(record.generation).map_err(|_| ErrorCode::ConsentRequired)?;
    let record_json = serde_json::to_string(record).map_err(|_| ErrorCode::HashMismatch)?;
    if record_json.len() > MAX_MEMBERSHIP_JSON_BYTES {
        return Err(ErrorCode::ConsentRequired);
    }

    sqlx::query(
        "INSERT INTO project_memberships (
            project_id, subject_pubkey, subject_fp, authority_pubkey,
            generation, op, role, issued_at_ms, expires_at_ms,
            record_json, signature_hex, recorded_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
            subject_fp = excluded.subject_fp,
            authority_pubkey = excluded.authority_pubkey,
            generation = excluded.generation,
            op = excluded.op,
            role = excluded.role,
            issued_at_ms = excluded.issued_at_ms,
            expires_at_ms = excluded.expires_at_ms,
            record_json = excluded.record_json,
            signature_hex = excluded.signature_hex,
            recorded_at_ms = excluded.recorded_at_ms",
    )
    .bind(&record.project_id)
    .bind(&subject_pubkey)
    .bind(&subject_fp)
    .bind(&record.authority_pubkey)
    .bind(gen_i64)
    .bind(record.op.as_str())
    .bind(record.role.as_str())
    .bind(record.issued_at_ms)
    .bind(record.expires_at_ms)
    .bind(&record_json)
    .bind(&record.signature_hex)
    .bind(now_ms)
    .execute(&mut *tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    // Only advance watermarks with local observed wall time; a remote sender's
    // clock skew within FUTURE_SKEW_MS must never push the project clock ahead
    // of now_ms and trigger a temporary ClockRollback DoS on emergency revokes.
    let new_obs = clock_floor.max(now_ms);
    for (subj, max_g) in [
        (PROJECT_CLOCK_SENTINEL, 0_i64),
        (subject_pubkey.as_str(), gen_i64),
    ] {
        sqlx::query(
            "INSERT INTO membership_watermarks
                (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(project_id, subject_pubkey) DO UPDATE SET
                max_observed_at_ms = MAX(membership_watermarks.max_observed_at_ms, excluded.max_observed_at_ms),
                max_generation = MAX(membership_watermarks.max_generation, excluded.max_generation),
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(&record.project_id)
        .bind(subj)
        .bind(new_obs)
        .bind(max_g)
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
    }

    let pubkey_bytes = hex::decode(&subject_pubkey).map_err(|_| ErrorCode::HashMismatch)?;
    match record.op {
        MembershipOp::Revoke | MembershipOp::Leave => {
            sqlx::query(
                "UPDATE peers SET trust_state = 'revoked'
                 WHERE project_id = ? AND LOWER(fingerprint) = ? AND pubkey = ?",
            )
            .bind(&record.project_id)
            .bind(&subject_fp)
            .bind(pubkey_bytes.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;

            let sess_key = format!("session.{subject_fp}");
            if let Some(raw_sess) = sqlx::query_scalar::<_, String>(
                "SELECT v FROM local_device WHERE LOWER(k) = LOWER(?)",
            )
            .bind(&sess_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
            {
                if let Ok(mut sess_val) = serde_json::from_str::<serde_json::Value>(&raw_sess) {
                    let same_project = sess_val
                        .get("project_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(record.project_id.as_str());
                    let same_key = sess_val
                        .get("identity")
                        .and_then(|id| id.get("signing_key"))
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|k| k.eq_ignore_ascii_case(&subject_pubkey));
                    if same_project && same_key {
                        if let Some(obj) = sess_val.as_object_mut() {
                            obj.insert("revoked".to_owned(), serde_json::Value::Bool(true));
                            obj.insert("snapshot".to_owned(), serde_json::Value::Null);
                            obj.insert(
                                "previous_snapshots".to_owned(),
                                serde_json::Value::Array(Vec::new()),
                            );
                            obj.insert(
                                "candidate_specs".to_owned(),
                                serde_json::Value::Array(Vec::new()),
                            );
                            obj.insert(
                                "pending_reseal_snapshots".to_owned(),
                                serde_json::Value::Array(Vec::new()),
                            );
                        }
                        let updated_sess = serde_json::to_string(&sess_val)
                            .map_err(|_| ErrorCode::HashMismatch)?;
                        sqlx::query("UPDATE local_device SET v = ? WHERE LOWER(k) = LOWER(?)")
                            .bind(&updated_sess)
                            .bind(&sess_key)
                            .execute(&mut *tx)
                            .await
                            .map_err(|_| ErrorCode::HashMismatch)?;
                    }
                }
            }
        }
        MembershipOp::Grant => {
            sqlx::query(
                "UPDATE peers SET role = ?
                 WHERE project_id = ? AND LOWER(fingerprint) = ? AND pubkey = ? AND trust_state = 'pinned'",
            )
            .bind(record.role.as_str())
            .bind(&record.project_id)
            .bind(&subject_fp)
            .bind(pubkey_bytes.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;

            let bound_key = format!("bound_pair.v2.{subject_fp}");
            if let Some(raw_bound) = sqlx::query_scalar::<_, String>(
                "SELECT v FROM local_device WHERE LOWER(k) = LOWER(?)",
            )
            .bind(&bound_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
            {
                if let Ok(mut bound_rec) =
                    serde_json::from_str::<crate::bound_auth::BoundRecord>(&raw_bound)
                {
                    let same_project = bound_rec.reply.opening().issuer().project_id
                        == record.project_id
                        && bound_rec.reply.responder().project_id == record.project_id;
                    let verified_pair = bound_rec
                        .reply
                        .responder()
                        .expires_at_ms
                        .and_then(|exp| exp.checked_sub(1))
                        .and_then(|at| bound_rec.reply.verify(at).ok());
                    if same_project
                        && verified_pair.is_some_and(|(opener, responder)| {
                            opener == record.subject || responder == record.subject
                        })
                        && bound_rec.local_role != record.role.as_str()
                    {
                        bound_rec.local_role = record.role.as_str().to_owned();
                        let updated_bound = serde_json::to_string(&bound_rec)
                            .map_err(|_| ErrorCode::HashMismatch)?;
                        sqlx::query("UPDATE local_device SET v = ? WHERE LOWER(k) = LOWER(?)")
                            .bind(&updated_bound)
                            .bind(&bound_key)
                            .execute(&mut *tx)
                            .await
                            .map_err(|_| ErrorCode::HashMismatch)?;
                    }
                }
            }
        }
    }

    let (action, actor, detail) = match record.op {
        MembershipOp::Grant => (
            "membership.grant",
            "authority",
            serde_json::json!({
                "project_id": record.project_id,
                "generation": record.generation,
                "role": record.role.as_str(),
                "expires_at_ms": record.expires_at_ms,
                "scope": "project_wide",
            }),
        ),
        MembershipOp::Revoke => (
            "membership.project_eject",
            "authority",
            serde_json::json!({
                "project_id": record.project_id,
                "generation": record.generation,
                "scope": "project_wide",
                "local_revocation_only": false,
            }),
        ),
        MembershipOp::Leave => (
            "membership.subject_leave",
            "subject",
            serde_json::json!({
                "project_id": record.project_id,
                "generation": record.generation,
                "scope": "project_wide",
                "self_leave": true,
            }),
        ),
    };
    sqlx::query(
        "INSERT INTO audit_log (actor, action, target, result, detail_json, created_at)
         VALUES (?, ?, ?, 'ok', ?, ?)",
    )
    .bind(actor)
    .bind(action)
    .bind(&subject_fp)
    .bind(detail.to_string())
    .bind(now_ms)
    .execute(&mut *tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    Ok(MembershipApplyOutcome::Applied)
}

/// Apply a [`SignedMembershipRecord`] using a serialized live wall-clock read.
///
/// # Errors
///
/// Same errors as [`apply_membership_record_at`].
pub async fn apply_membership_record(
    store: &Store,
    record: &SignedMembershipRecord,
) -> Result<MembershipApplyOutcome, ErrorCode> {
    apply_membership_record_impl(store, record, None).await
}

/// Apply a [`SignedMembershipRecord`] to a running [`Node`], synchronizing the
/// durable ledger, live in-memory session state, outbox revocation purging, and
/// export salt retirement under `node.auth_membership_lock`.
///
/// # Errors
///
/// Returns [`ErrorCode`] on verification, rollback, stale generation, or store failure.
pub async fn apply_node_membership_record_at(
    node: &Node,
    record: &SignedMembershipRecord,
    now_ms: i64,
) -> Result<MembershipApplyOutcome, ErrorCode> {
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    apply_node_membership_record_impl(node, record, Some(now_ms)).await
}

async fn apply_node_membership_record_impl(
    node: &Node,
    record: &SignedMembershipRecord,
    now_ms_override: Option<i64>,
) -> Result<MembershipApplyOutcome, ErrorCode> {
    let subject_fp = record.subject.fingerprint.to_hex();
    let mut purge_failed = false;
    let outcome = {
        let _membership_guard = node.auth_membership_lock.lock().await;
        let outcome = apply_membership_record_impl(&node.store, record, now_ms_override).await?;
        if matches!(record.op, MembershipOp::Revoke | MembershipOp::Leave) {
            crate::manual_auth::retire_export_salts_for_peer(node, &subject_fp).await;
            if let Err(err) = sqlx::query(
                "DELETE FROM outbox WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = ?",
            )
            .bind(&record.project_id)
            .bind(&subject_fp)
            .execute(node.store.pool())
            .await
            {
                tracing::error!(
                    error = %err,
                    project_id = %record.project_id,
                    subject_fp = %subject_fp,
                    "failed to purge unacked outbox rows after membership revoke/leave"
                );
                purge_failed = true;
            }
        }
        outcome
    };
    if matches!(record.op, MembershipOp::Revoke | MembershipOp::Leave) {
        node.clear_peer_backoff(&subject_fp).await;
        let _restored = match now_ms_override {
            Some(ts) => node.restore_persisted_sessions_at(ts).await?,
            None => node.restore_persisted_sessions().await?,
        };
        if purge_failed {
            return Err(ErrorCode::HashMismatch);
        }
    } else if record.op == MembershipOp::Grant {
        let _updated = node
            .update_established_peer_metadata(
                &record.subject,
                &record.project_id,
                record.role.as_str(),
            )
            .await;
        if node
            .live_peer_session_status(&subject_fp)
            .is_some_and(|st| st.project_id == record.project_id && !st.revoked)
        {
            let _saved = node.save_peer_session(&subject_fp).await;
        }
    }
    Ok(outcome)
}

/// Apply a [`SignedMembershipRecord`] to a running [`Node`] using a serialized
/// live wall-clock read.
///
/// # Errors
///
/// Same errors as [`apply_node_membership_record_at`].
pub async fn apply_node_membership_record(
    node: &Node,
    record: &SignedMembershipRecord,
) -> Result<MembershipApplyOutcome, ErrorCode> {
    apply_node_membership_record_impl(node, record, None).await
}

/// Explicitly mark a peer locally untrusted/revoked on **this node only** without
/// claiming or forging a project-wide authority ejection.
///
/// # Errors
///
/// Returns [`ErrorCode::NotPaired`] if no matching peer exists in `project_id`,
/// or [`ErrorCode::HashMismatch`] on storage failure.
pub async fn revoke_local_trust(
    node: &Node,
    project_id: &str,
    peer_fp: &str,
) -> Result<MembershipStatusView, ErrorCode> {
    validate_strict_project_id(project_id)?;
    let canonical_fp = Fingerprint::parse(peer_fp.trim())
        .map_err(|_| ErrorCode::NotPaired)?
        .to_hex();
    let now_ms = peerpact_store::now_ms();
    let pubkey_hex = {
        let _membership_guard = node.auth_membership_lock.lock().await;
        let row: Option<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT pubkey, trust_state FROM peers WHERE project_id = ? AND LOWER(fingerprint) = ?",
        )
        .bind(project_id)
        .bind(&canonical_fp)
        .fetch_optional(node.store.pool())
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        let Some((pubkey_bytes, _)) = row else {
            return Err(ErrorCode::NotPaired);
        };
        let pubkey_hex = hex::encode(&pubkey_bytes);
        let mut tx = node
            .store
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::HashMismatch)?;
        sqlx::query(
            "UPDATE peers SET trust_state = 'revoked' WHERE project_id = ? AND LOWER(fingerprint) = ?",
        )
        .bind(project_id)
        .bind(&canonical_fp)
        .execute(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;

        let sess_key = format!("session.{canonical_fp}");
        if let Some(raw_sess) =
            sqlx::query_scalar::<_, String>("SELECT v FROM local_device WHERE LOWER(k) = LOWER(?)")
                .bind(&sess_key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| ErrorCode::HashMismatch)?
        {
            if let Ok(mut sess_val) = serde_json::from_str::<serde_json::Value>(&raw_sess) {
                let same_project = sess_val
                    .get("project_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(project_id);
                if same_project {
                    if let Some(obj) = sess_val.as_object_mut() {
                        obj.insert("revoked".to_owned(), serde_json::Value::Bool(true));
                        obj.insert("snapshot".to_owned(), serde_json::Value::Null);
                    }
                    let updated =
                        serde_json::to_string(&sess_val).map_err(|_| ErrorCode::HashMismatch)?;
                    sqlx::query("UPDATE local_device SET v = ? WHERE LOWER(k) = LOWER(?)")
                        .bind(&updated)
                        .bind(&sess_key)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| ErrorCode::HashMismatch)?;
                }
            }
        }
        sqlx::query(
            "DELETE FROM outbox WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = ?",
        )
        .bind(project_id)
        .bind(&canonical_fp)
        .execute(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;

        let detail = serde_json::json!({
            "project_id": project_id,
            "scope": "local_node_only",
            "local_revocation_only": true,
            "project_wide_ejection": false,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, result, detail_json, created_at)
             VALUES ('user', 'peer.local_revoke', ?, 'ok', ?, ?)",
        )
        .bind(&canonical_fp)
        .bind(&detail)
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(|_| ErrorCode::HashMismatch)?;
        tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
        crate::manual_auth::retire_export_salts_for_peer(node, &canonical_fp).await;
        pubkey_hex
    };
    node.clear_peer_backoff(&canonical_fp).await;
    let _restored = node.restore_persisted_sessions().await?;

    evaluate_pubkey_membership_impl(&node.store, project_id, &pubkey_hex, &canonical_fp, None).await
}

async fn evaluate_pubkey_membership_impl(
    store: &Store,
    project_id: &str,
    subject_pubkey: &str,
    subject_fp: &str,
    now_ms_override: Option<i64>,
) -> Result<MembershipStatusView, ErrorCode> {
    validate_strict_project_id(project_id)?;
    let mut tx = if now_ms_override.is_none() {
        begin_live_membership_tx(store, project_id).await?
    } else {
        store
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
    };
    let status = evaluate_pubkey_membership_in_tx(
        &mut tx,
        project_id,
        subject_pubkey,
        subject_fp,
        now_ms_override,
    )
    .await?;
    if !status.timed_policy_enabled && now_ms_override.is_none() {
        tx.rollback().await.map_err(|_| ErrorCode::HashMismatch)?;
    } else {
        tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    }
    Ok(status)
}

async fn evaluate_pubkey_membership_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    project_id: &str,
    subject_pubkey: &str,
    subject_fp: &str,
    now_ms_override: Option<i64>,
) -> Result<MembershipStatusView, ErrorCode> {
    validate_strict_project_id(project_id)?;
    let subject_pubkey = subject_pubkey.trim().to_ascii_lowercase();
    let _vk = peerpact_crypto::membership::parse_verifying_key_hex(&subject_pubkey)
        .map_err(|e| map_membership_err(&e))?;
    let derived_fp = Fingerprint::parse(subject_fp.trim())
        .map_err(|_| ErrorCode::HashMismatch)?
        .to_hex();

    let local_peer_rows: Vec<(Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT pubkey, trust_state, role FROM peers WHERE project_id = ? AND LOWER(fingerprint) = ?",
    )
    .bind(project_id)
    .bind(&derived_fp)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    let mut local_trust_state: Option<String> = None;
    let mut local_role: Option<String> = None;
    if local_peer_rows.len() > 1 {
        return Err(ErrorCode::HashMismatch);
    }
    if let Some((pk, trust, role)) = local_peer_rows.first() {
        if !hex::encode(pk).eq_ignore_ascii_case(&subject_pubkey) {
            return Ok(MembershipStatusView {
                project_id: project_id.to_owned(),
                timed_policy_enabled: false,
                authority_pubkey: None,
                authority_fp: None,
                subject_pubkey,
                subject_fp: derived_fp,
                state: MembershipState::Invalid,
                role: None,
                generation: None,
                issued_at_ms: None,
                expires_at_ms: None,
                local_trust_state: Some(trust.clone()),
                local_revocation_only: false,
                project_wide_ejection: false,
                self_left: false,
                can_communicate: false,
            });
        }
        local_trust_state = Some(trust.clone());
        local_role = Some(role.clone());
    }

    let Some(pin) = load_project_authority_in_tx(tx, project_id).await? else {
        let locally_revoked = local_trust_state.as_deref() == Some("revoked");
        return Ok(MembershipStatusView {
            project_id: project_id.to_owned(),
            timed_policy_enabled: false,
            authority_pubkey: None,
            authority_fp: None,
            subject_pubkey,
            subject_fp: derived_fp,
            state: MembershipState::LegacyUnconfigured,
            role: local_role,
            generation: None,
            issued_at_ms: None,
            expires_at_ms: None,
            local_trust_state,
            local_revocation_only: locally_revoked,
            project_wide_ejection: false,
            self_left: false,
            can_communicate: !locally_revoked,
        });
    };

    if now_ms_override.is_none() {
        acquire_project_clock_write_lock_in_tx(tx, project_id).await?;
    }
    let now_ms = now_ms_override.unwrap_or_else(peerpact_store::now_ms);
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }

    let proj_floor: Option<i64> = sqlx::query_scalar(
        "SELECT max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(project_id)
    .bind(PROJECT_CLOCK_SENTINEL)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    let subj_wm: Option<(i64, i64)> = sqlx::query_as(
        "SELECT max_observed_at_ms, max_generation FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(project_id)
    .bind(&subject_pubkey)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    let observed_floor = proj_floor
        .unwrap_or(0)
        .max(subj_wm.map_or(0, |(obs, _)| obs));
    if now_ms < observed_floor {
        return Ok(MembershipStatusView {
            project_id: project_id.to_owned(),
            timed_policy_enabled: true,
            authority_pubkey: Some(pin.authority_pubkey),
            authority_fp: Some(pin.authority_fp),
            subject_pubkey,
            subject_fp: derived_fp,
            state: MembershipState::ClockRollback,
            role: local_role,
            generation: None,
            issued_at_ms: None,
            expires_at_ms: None,
            local_trust_state,
            local_revocation_only: false,
            project_wide_ejection: false,
            self_left: false,
            can_communicate: false,
        });
    }

    let collision_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM project_memberships
         WHERE project_id = ? AND LOWER(subject_fp) = ? AND subject_pubkey != ?",
    )
    .bind(project_id)
    .bind(&derived_fp)
    .bind(&subject_pubkey)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if collision_count > 0 {
        return Ok(MembershipStatusView {
            project_id: project_id.to_owned(),
            timed_policy_enabled: true,
            authority_pubkey: Some(pin.authority_pubkey),
            authority_fp: Some(pin.authority_fp),
            subject_pubkey,
            subject_fp: derived_fp,
            state: MembershipState::Invalid,
            role: None,
            generation: None,
            issued_at_ms: None,
            expires_at_ms: None,
            local_trust_state,
            local_revocation_only: false,
            project_wide_ejection: false,
            self_left: false,
            can_communicate: false,
        });
    }

    let row: Option<(i64, String, String, i64, Option<i64>, String)> = sqlx::query_as(
        "SELECT generation, op, role, issued_at_ms, expires_at_ms, record_json
         FROM project_memberships
         WHERE project_id = ? AND subject_pubkey = ?",
    )
    .bind(project_id)
    .bind(&subject_pubkey)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;

    let Some((gen_i64, op_str, role_str, issued_at_ms, expires_at_ms, record_json)) = row else {
        let is_authority = subject_pubkey == pin.authority_pubkey;
        advance_clock_watermark_in_tx(tx, project_id, None, now_ms).await?;
        let locally_revoked = local_trust_state.as_deref() == Some("revoked");
        return Ok(MembershipStatusView {
            project_id: project_id.to_owned(),
            timed_policy_enabled: true,
            authority_pubkey: Some(pin.authority_pubkey),
            authority_fp: Some(pin.authority_fp),
            subject_pubkey,
            subject_fp: derived_fp,
            state: if is_authority {
                MembershipState::Active
            } else {
                MembershipState::MissingGrant
            },
            role: if is_authority {
                Some("owner".to_owned())
            } else {
                local_role
            },
            generation: None,
            issued_at_ms: None,
            expires_at_ms: None,
            local_trust_state,
            local_revocation_only: is_authority && locally_revoked,
            project_wide_ejection: false,
            self_left: false,
            can_communicate: is_authority && !locally_revoked,
        });
    };

    let Ok(generation) = u64::try_from(gen_i64) else {
        return Err(ErrorCode::HashMismatch);
    };
    let max_subj_gen = subj_wm
        .and_then(|(_, g)| u64::try_from(g).ok())
        .unwrap_or(0);
    let record = parse_record_json(&record_json)?;
    if record.subject.signing_key != subject_pubkey
        || record.subject.fingerprint.to_hex() != derived_fp
        || record.generation != generation
        || generation < max_subj_gen
        || record.op.as_str() != op_str
        || record.role.as_str() != role_str
        || record.issued_at_ms != issued_at_ms
        || record.expires_at_ms != expires_at_ms
        || record
            .verify_signature_and_scope(project_id, &pin.authority_pubkey)
            .is_err()
    {
        return Ok(MembershipStatusView {
            project_id: project_id.to_owned(),
            timed_policy_enabled: true,
            authority_pubkey: Some(pin.authority_pubkey),
            authority_fp: Some(pin.authority_fp),
            subject_pubkey,
            subject_fp: derived_fp,
            state: MembershipState::Invalid,
            role: None,
            generation: Some(generation),
            issued_at_ms: Some(issued_at_ms),
            expires_at_ms,
            local_trust_state,
            local_revocation_only: false,
            project_wide_ejection: false,
            self_left: false,
            can_communicate: false,
        });
    }

    advance_clock_watermark_in_tx(tx, project_id, Some(&subject_pubkey), now_ms).await?;

    let locally_revoked = local_trust_state.as_deref() == Some("revoked");
    let (state, local_revocation_only, project_wide_ejection, self_left, can_communicate) =
        match record.op {
            MembershipOp::Revoke => (
                MembershipState::RevokedByAuthority,
                false,
                true,
                false,
                false,
            ),
            MembershipOp::Leave => (MembershipState::LeftBySubject, false, false, true, false),
            MembershipOp::Grant => {
                if record.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                    (MembershipState::Expired, false, false, false, false)
                } else if locally_revoked {
                    (MembershipState::Active, true, false, false, false)
                } else {
                    (MembershipState::Active, false, false, false, true)
                }
            }
        };

    Ok(MembershipStatusView {
        project_id: project_id.to_owned(),
        timed_policy_enabled: true,
        authority_pubkey: Some(pin.authority_pubkey),
        authority_fp: Some(pin.authority_fp),
        subject_pubkey,
        subject_fp: derived_fp,
        state,
        role: Some(record.role.as_str().to_owned()),
        generation: Some(generation),
        issued_at_ms: Some(issued_at_ms),
        expires_at_ms,
        local_trust_state,
        local_revocation_only,
        project_wide_ejection,
        self_left,
        can_communicate,
    })
}

/// Evaluate project-scoped membership for a full [`PublicIdentity`] at `now_ms`.
///
/// # Errors
///
/// Returns [`ErrorCode`] if the identity/project is malformed or storage fails.
pub async fn evaluate_identity_membership_at(
    store: &Store,
    project_id: &str,
    subject: &PublicIdentity,
    now_ms: i64,
) -> Result<MembershipStatusView, ErrorCode> {
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    let vk = peerpact_crypto::membership::validate_public_identity(subject)
        .map_err(|e| map_membership_err(&e))?;
    let pubkey_hex = hex::encode(vk.to_bytes());
    let fp = fingerprint_of(&vk.to_bytes()).to_hex();
    evaluate_pubkey_membership_impl(store, project_id, &pubkey_hex, &fp, Some(now_ms)).await
}

/// Evaluate project-scoped membership for a full [`PublicIdentity`] using a
/// serialized live wall-clock read inside SQLite's writer lock.
///
/// # Errors
///
/// Returns [`ErrorCode`] if the identity/project is malformed or storage fails.
pub async fn evaluate_identity_membership(
    store: &Store,
    project_id: &str,
    subject: &PublicIdentity,
) -> Result<MembershipStatusView, ErrorCode> {
    let vk = peerpact_crypto::membership::validate_public_identity(subject)
        .map_err(|e| map_membership_err(&e))?;
    let pubkey_hex = hex::encode(vk.to_bytes());
    let fp = fingerprint_of(&vk.to_bytes()).to_hex();
    evaluate_pubkey_membership_impl(store, project_id, &pubkey_hex, &fp, None).await
}

fn status_to_result(status: &MembershipStatusView) -> Result<(), ErrorCode> {
    if status.can_communicate {
        return Ok(());
    }
    match status.state {
        MembershipState::RevokedByAuthority | MembershipState::LeftBySubject => {
            Err(ErrorCode::PeerRevoked)
        }
        MembershipState::Active | MembershipState::LegacyUnconfigured
            if status.local_revocation_only =>
        {
            Err(ErrorCode::PeerRevoked)
        }
        MembershipState::Invalid => Err(ErrorCode::HashMismatch),
        MembershipState::Expired
        | MembershipState::MissingGrant
        | MembershipState::ClockRollback
        | MembershipState::Active
        | MembershipState::LegacyUnconfigured => Err(ErrorCode::ConsentRequired),
    }
}

/// Enforce that `subject` is currently permitted to communicate in `project_id`
/// at `now_ms`. Legacy unconfigured projects return `Ok(())`.
///
/// # Errors
///
/// Returns [`ErrorCode::PeerRevoked`] for revocation/leave and
/// [`ErrorCode::ConsentRequired`] for expiry, missing grant, or clock rollback.
pub async fn enforce_identity_membership_at(
    store: &Store,
    project_id: &str,
    subject: &PublicIdentity,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    let status = evaluate_identity_membership_at(store, project_id, subject, now_ms).await?;
    status_to_result(&status)
}

/// Enforce [`enforce_identity_membership_at`] using a serialized live wall-clock
/// read inside SQLite's writer lock.
///
/// # Errors
///
/// Same errors as [`enforce_identity_membership_at`].
pub async fn enforce_identity_membership(
    store: &Store,
    project_id: &str,
    subject: &PublicIdentity,
) -> Result<(), ErrorCode> {
    let status = evaluate_identity_membership(store, project_id, subject).await?;
    status_to_result(&status)
}

/// Enforce that `subject` is permitted to pair or re-admit via V1/V2/roster in
/// `project_id` at `now_ms`.
///
/// For legacy unconfigured projects, returns `Ok(())`. For timed-membership
/// projects, requires an active, non-expired, non-tombstoned authority grant
/// (or pinned authority itself).
///
/// # Errors
///
/// Returns [`ErrorCode::PeerRevoked`] or [`ErrorCode::ConsentRequired`] on refusal.
pub async fn enforce_re_admission_allowed_at(
    store: &Store,
    project_id: &str,
    subject: &PublicIdentity,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    let status = evaluate_identity_membership_at(store, project_id, subject, now_ms).await?;
    check_re_admission_status(&status)
}

/// Enforce [`enforce_re_admission_allowed_at`] using a serialized live wall-clock
/// read inside SQLite's writer lock.
///
/// # Errors
///
/// Same errors as [`enforce_re_admission_allowed_at`].
pub async fn enforce_re_admission_allowed(
    store: &Store,
    project_id: &str,
    subject: &PublicIdentity,
) -> Result<(), ErrorCode> {
    let status = evaluate_identity_membership(store, project_id, subject).await?;
    check_re_admission_status(&status)
}

fn check_re_admission_status(status: &MembershipStatusView) -> Result<(), ErrorCode> {
    if !status.timed_policy_enabled {
        return Ok(());
    }
    if status.project_wide_ejection || status.self_left {
        return Err(ErrorCode::PeerRevoked);
    }
    if status.state != MembershipState::Active || status.local_revocation_only {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(())
}

async fn resolve_subject_pubkey_for_fp_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    project_id: &str,
    fp_canon: &str,
    authority_pin: &ProjectAuthorityPin,
) -> Result<String, ErrorCode> {
    let peer_keys: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT pubkey FROM peers WHERE project_id = ? AND LOWER(fingerprint) = ?",
    )
    .bind(project_id)
    .bind(fp_canon)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if peer_keys.len() > 1 {
        return Err(ErrorCode::ConsentRequired);
    }
    let peer_hex = match peer_keys.first() {
        Some(bytes) => {
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| ErrorCode::HashMismatch)?;
            if fingerprint_of(&arr).to_hex() != fp_canon {
                return Err(ErrorCode::HashMismatch);
            }
            Some(hex::encode(arr))
        }
        None => None,
    };

    let member_keys: Vec<String> = sqlx::query_scalar(
        "SELECT subject_pubkey FROM project_memberships WHERE project_id = ? AND LOWER(subject_fp) = ?",
    )
    .bind(project_id)
    .bind(fp_canon)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    if member_keys.len() > 1 {
        return Err(ErrorCode::ConsentRequired);
    }
    let member_hex = member_keys.first().cloned();

    if let (Some(pk), Some(mk)) = (&peer_hex, &member_hex) {
        if !pk.eq_ignore_ascii_case(mk) {
            return Err(ErrorCode::HashMismatch);
        }
    }
    if let Some(pk) = member_hex.or(peer_hex) {
        return Ok(pk);
    }

    if let Some(raw_sess) =
        sqlx::query_scalar::<_, String>("SELECT v FROM local_device WHERE k = ?")
            .bind(format!("session.{fp_canon}"))
            .fetch_optional(&mut **tx)
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
    {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_sess) {
            if val.get("project_id").and_then(serde_json::Value::as_str) == Some(project_id) {
                if let Some(sk) = val
                    .get("identity")
                    .and_then(|id| id.get("signing_key"))
                    .and_then(serde_json::Value::as_str)
                {
                    let vk = peerpact_crypto::membership::parse_verifying_key_hex(
                        &sk.to_ascii_lowercase(),
                    )
                    .map_err(|_| ErrorCode::HashMismatch)?;
                    if fingerprint_of(&vk.to_bytes()).to_hex() == fp_canon {
                        return Ok(hex::encode(vk.to_bytes()));
                    }
                }
            }
        }
    }

    if fp_canon == authority_pin.authority_fp {
        return Ok(authority_pin.authority_pubkey.clone());
    }

    Err(ErrorCode::ConsentRequired)
}

async fn enforce_peer_fp_membership_impl(
    store: &Store,
    project_id: &str,
    peer_fp: &str,
    now_ms_override: Option<i64>,
) -> Result<(), ErrorCode> {
    validate_strict_project_id(project_id)?;
    let mut tx = if now_ms_override.is_none() {
        begin_live_membership_tx(store, project_id).await?
    } else {
        store
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
    };
    let Some(pin) = load_project_authority_in_tx(&mut tx, project_id).await? else {
        tx.rollback().await.map_err(|_| ErrorCode::HashMismatch)?;
        return Ok(());
    };
    let fp_canon = Fingerprint::parse(peer_fp.trim())
        .map_err(|_| ErrorCode::NotPaired)?
        .to_hex();
    let pubkey_hex =
        resolve_subject_pubkey_for_fp_in_tx(&mut tx, project_id, &fp_canon, &pin).await?;
    let status = evaluate_pubkey_membership_in_tx(
        &mut tx,
        project_id,
        &pubkey_hex,
        &fp_canon,
        now_ms_override,
    )
    .await?;
    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    status_to_result(&status)
}

/// Enforce project-scoped timed membership for a peer fingerprint `peer_fp` at
/// `now_ms`, resolving its full public key and failing closed on ambiguity.
///
/// Legacy unconfigured projects return `Ok(())`.
///
/// # Errors
///
/// Returns [`ErrorCode::PeerRevoked`] or [`ErrorCode::ConsentRequired`] on refusal.
pub async fn enforce_peer_fp_membership_at(
    store: &Store,
    project_id: &str,
    peer_fp: &str,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    enforce_peer_fp_membership_impl(store, project_id, peer_fp, Some(now_ms)).await
}

/// Enforce [`enforce_peer_fp_membership_at`] using a serialized live wall-clock
/// read inside SQLite's writer lock.
///
/// # Errors
///
/// Same errors as [`enforce_peer_fp_membership_at`].
pub async fn enforce_peer_fp_membership(
    store: &Store,
    project_id: &str,
    peer_fp: &str,
) -> Result<(), ErrorCode> {
    enforce_peer_fp_membership_impl(store, project_id, peer_fp, None).await
}

/// Enforce BOTH the local node's own project membership and the remote peer's
/// full-identity membership at `now_ms`.
///
/// # Errors
///
/// Returns [`ErrorCode::PeerRevoked`] or [`ErrorCode::ConsentRequired`] if either side
/// is expired, revoked, self-left, missing a grant, or experiencing clock rollback.
pub async fn enforce_node_boundary_at(
    node: &Node,
    project_id: &str,
    peer: &PublicIdentity,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    enforce_identity_membership_at(&node.store, project_id, &node.public_identity(), now_ms)
        .await?;
    enforce_identity_membership_at(&node.store, project_id, peer, now_ms).await
}

/// Enforce BOTH the local node's own project membership and the remote peer's
/// full-identity membership using a serialized live wall-clock read inside
/// SQLite's writer lock.
///
/// # Errors
///
/// Same errors as [`enforce_node_boundary_at`].
pub async fn enforce_node_boundary(
    node: &Node,
    project_id: &str,
    peer: &PublicIdentity,
) -> Result<(), ErrorCode> {
    let own = node.public_identity();
    let own_vk = peerpact_crypto::membership::validate_public_identity(&own)
        .map_err(|e| map_membership_err(&e))?;
    let peer_vk = peerpact_crypto::membership::validate_public_identity(peer)
        .map_err(|e| map_membership_err(&e))?;
    let own_pk = hex::encode(own_vk.to_bytes());
    let own_fp = fingerprint_of(&own_vk.to_bytes()).to_hex();
    let peer_pk = hex::encode(peer_vk.to_bytes());
    let peer_fp = fingerprint_of(&peer_vk.to_bytes()).to_hex();

    validate_strict_project_id(project_id)?;
    let mut tx = begin_live_membership_tx(&node.store, project_id).await?;
    let own_status =
        evaluate_pubkey_membership_in_tx(&mut tx, project_id, &own_pk, &own_fp, None).await?;
    if !own_status.timed_policy_enabled {
        if let Err(err) = status_to_result(&own_status) {
            tx.rollback().await.map_err(|_| ErrorCode::HashMismatch)?;
            return Err(err);
        }
        let peer_status =
            evaluate_pubkey_membership_in_tx(&mut tx, project_id, &peer_pk, &peer_fp, None).await?;
        tx.rollback().await.map_err(|_| ErrorCode::HashMismatch)?;
        return status_to_result(&peer_status);
    }
    status_to_result(&own_status)?;
    let peer_status =
        evaluate_pubkey_membership_in_tx(&mut tx, project_id, &peer_pk, &peer_fp, None).await?;
    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    status_to_result(&peer_status)
}

/// Enforce BOTH the local node's own project membership and the remote peer's
/// full-identity membership INSIDE an already-open SQLite transaction `tx`
/// (avoiding second-connection `SQLITE_BUSY` self-deadlock).
///
/// # Errors
///
/// Same errors as [`enforce_node_boundary_at`].
pub(crate) async fn enforce_node_boundary_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    node: &Node,
    project_id: &str,
    peer: &PublicIdentity,
) -> Result<(), ErrorCode> {
    let own = node.public_identity();
    let own_vk = peerpact_crypto::membership::validate_public_identity(&own)
        .map_err(|e| map_membership_err(&e))?;
    let peer_vk = peerpact_crypto::membership::validate_public_identity(peer)
        .map_err(|e| map_membership_err(&e))?;
    let own_pk = hex::encode(own_vk.to_bytes());
    let own_fp = fingerprint_of(&own_vk.to_bytes()).to_hex();
    let peer_pk = hex::encode(peer_vk.to_bytes());
    let peer_fp = fingerprint_of(&peer_vk.to_bytes()).to_hex();

    let own_status =
        evaluate_pubkey_membership_in_tx(tx, project_id, &own_pk, &own_fp, None).await?;
    status_to_result(&own_status)?;
    let peer_status =
        evaluate_pubkey_membership_in_tx(tx, project_id, &peer_pk, &peer_fp, None).await?;
    status_to_result(&peer_status)
}

/// Enforce BOTH the local node's own project membership and a peer fingerprint's
/// full-key membership at `now_ms`.
///
/// # Errors
///
/// Same errors as [`enforce_node_boundary_at`].
pub async fn enforce_node_peer_fp_boundary_at(
    node: &Node,
    project_id: &str,
    peer_fp: &str,
    now_ms: i64,
) -> Result<(), ErrorCode> {
    enforce_identity_membership_at(&node.store, project_id, &node.public_identity(), now_ms)
        .await?;
    enforce_peer_fp_membership_at(&node.store, project_id, peer_fp, now_ms).await
}

/// Enforce BOTH the local node's own project membership and a peer fingerprint's
/// full-key membership using a serialized live wall-clock read inside SQLite's
/// writer lock.
///
/// # Errors
///
/// Same errors as [`enforce_node_boundary_at`].
pub async fn enforce_node_peer_fp_boundary(
    node: &Node,
    project_id: &str,
    peer_fp: &str,
) -> Result<(), ErrorCode> {
    validate_strict_project_id(project_id)?;
    let own = node.public_identity();
    let own_vk = peerpact_crypto::membership::validate_public_identity(&own)
        .map_err(|e| map_membership_err(&e))?;
    let own_pk = hex::encode(own_vk.to_bytes());
    let own_fp = fingerprint_of(&own_vk.to_bytes()).to_hex();

    let mut tx = begin_live_membership_tx(&node.store, project_id).await?;
    let Some(pin) = load_project_authority_in_tx(&mut tx, project_id).await? else {
        tx.rollback().await.map_err(|_| ErrorCode::HashMismatch)?;
        return Ok(());
    };
    let fp_canon = Fingerprint::parse(peer_fp.trim())
        .map_err(|_| ErrorCode::NotPaired)?
        .to_hex();
    let own_status =
        evaluate_pubkey_membership_in_tx(&mut tx, project_id, &own_pk, &own_fp, None).await?;
    status_to_result(&own_status)?;
    let peer_pk = resolve_subject_pubkey_for_fp_in_tx(&mut tx, project_id, &fp_canon, &pin).await?;
    let peer_status =
        evaluate_pubkey_membership_in_tx(&mut tx, project_id, &peer_pk, &fp_canon, None).await?;
    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    status_to_result(&peer_status)
}

/// Outbox membership disposition for `flush_outbox_once`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxMembershipCheck {
    /// Active membership or legacy unconfigured project; safe to transmit.
    Allowed,
    /// Definitive non-rollback refusal (`RevokedByAuthority`, `LeftBySubject`,
    /// `Expired`, `MissingGrant`, or local revocation); safe to purge outbox row.
    PurgeTerminal,
    /// Transient storage error or `ClockRollback`; keep sealed outbox row intact
    /// so AEAD `send_counter` is never desynchronized.
    DeferTransient,
}

fn is_terminal_membership_refusal(status: &MembershipStatusView) -> bool {
    if status.can_communicate {
        return false;
    }
    matches!(
        status.state,
        MembershipState::RevokedByAuthority
            | MembershipState::LeftBySubject
            | MembershipState::Expired
            | MembershipState::MissingGrant
    ) || status.local_revocation_only
}

/// Evaluate whether `flush_outbox_once` may transmit a queued frame for
/// `(project_id, peer_fp)`. Uses a serialized live wall-clock read inside SQLite's
/// writer lock and never requests deletion on `ClockRollback` or `SQLITE_BUSY`.
pub(crate) async fn check_outbox_send_allowed(
    node: &Node,
    project_id: &str,
    peer_fp: &str,
) -> OutboxMembershipCheck {
    if validate_strict_project_id(project_id).is_err() {
        return OutboxMembershipCheck::PurgeTerminal;
    }
    let own = node.public_identity();
    let Ok(own_vk) = peerpact_crypto::membership::validate_public_identity(&own) else {
        return OutboxMembershipCheck::DeferTransient;
    };
    let own_pk = hex::encode(own_vk.to_bytes());
    let own_fp = fingerprint_of(&own_vk.to_bytes()).to_hex();

    let Ok(mut tx) = begin_live_membership_tx(&node.store, project_id).await else {
        return OutboxMembershipCheck::DeferTransient;
    };
    let pin = match load_project_authority_in_tx(&mut tx, project_id).await {
        Ok(Some(pin)) => pin,
        Ok(None) => {
            if tx.rollback().await.is_err() {
                return OutboxMembershipCheck::DeferTransient;
            }
            return OutboxMembershipCheck::Allowed;
        }
        Err(_) => return OutboxMembershipCheck::DeferTransient,
    };
    let Ok(fp_canon) = Fingerprint::parse(peer_fp.trim()).map(Fingerprint::to_hex) else {
        if tx.rollback().await.is_err() {
            return OutboxMembershipCheck::DeferTransient;
        }
        return OutboxMembershipCheck::PurgeTerminal;
    };
    let own_status =
        match evaluate_pubkey_membership_in_tx(&mut tx, project_id, &own_pk, &own_fp, None).await {
            Ok(st) => st,
            Err(_) => return OutboxMembershipCheck::DeferTransient,
        };
    if !own_status.can_communicate {
        if tx.commit().await.is_err() {
            return OutboxMembershipCheck::DeferTransient;
        }
        return if is_terminal_membership_refusal(&own_status) {
            OutboxMembershipCheck::PurgeTerminal
        } else {
            OutboxMembershipCheck::DeferTransient
        };
    }
    let peer_pk =
        match resolve_subject_pubkey_for_fp_in_tx(&mut tx, project_id, &fp_canon, &pin).await {
            Ok(pk) => pk,
            Err(ErrorCode::ConsentRequired) => {
                if tx.commit().await.is_err() {
                    return OutboxMembershipCheck::DeferTransient;
                }
                return OutboxMembershipCheck::PurgeTerminal;
            }
            Err(_) => return OutboxMembershipCheck::DeferTransient,
        };
    let peer_status = match evaluate_pubkey_membership_in_tx(
        &mut tx, project_id, &peer_pk, &fp_canon, None,
    )
    .await
    {
        Ok(st) => st,
        Err(_) => return OutboxMembershipCheck::DeferTransient,
    };
    if tx.commit().await.is_err() {
        return OutboxMembershipCheck::DeferTransient;
    }
    if peer_status.can_communicate {
        OutboxMembershipCheck::Allowed
    } else if is_terminal_membership_refusal(&peer_status) {
        OutboxMembershipCheck::PurgeTerminal
    } else {
        OutboxMembershipCheck::DeferTransient
    }
}

/// List all persisted project membership records and their evaluated status at `now_ms`.
///
/// # Errors
///
/// Returns [`ErrorCode`] if `project_id` is invalid or reading storage fails.
pub async fn list_project_memberships_at(
    store: &Store,
    project_id: &str,
    now_ms: i64,
) -> Result<Vec<MembershipStatusView>, ErrorCode> {
    if now_ms <= 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    list_project_memberships_impl(store, project_id, Some(now_ms)).await
}

async fn list_project_memberships_impl(
    store: &Store,
    project_id: &str,
    now_ms_override: Option<i64>,
) -> Result<Vec<MembershipStatusView>, ErrorCode> {
    validate_strict_project_id(project_id)?;
    let mut tx = if now_ms_override.is_none() {
        begin_live_membership_tx(store, project_id).await?
    } else {
        store
            .pool()
            .begin()
            .await
            .map_err(|_| ErrorCode::HashMismatch)?
    };
    if load_project_authority_in_tx(&mut tx, project_id)
        .await?
        .is_none()
    {
        tx.rollback().await.map_err(|_| ErrorCode::HashMismatch)?;
        return Ok(Vec::new());
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT subject_pubkey, subject_fp FROM project_memberships WHERE project_id = ? ORDER BY recorded_at_ms ASC, subject_pubkey ASC",
    )
    .bind(project_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| ErrorCode::HashMismatch)?;
    let mut out = Vec::with_capacity(rows.len());
    for (pubkey, fp) in rows {
        out.push(
            evaluate_pubkey_membership_in_tx(&mut tx, project_id, &pubkey, &fp, now_ms_override)
                .await?,
        );
    }
    tx.commit().await.map_err(|_| ErrorCode::HashMismatch)?;
    Ok(out)
}

/// List all persisted project membership records using a serialized live
/// wall-clock read inside SQLite's writer lock.
///
/// # Errors
///
/// Same errors as [`list_project_memberships_at`].
pub async fn list_project_memberships(
    store: &Store,
    project_id: &str,
) -> Result<Vec<MembershipStatusView>, ErrorCode> {
    list_project_memberships_impl(store, project_id, None).await
}

pub(crate) async fn apply_membership_telemetry(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    detail_json: &str,
) -> Result<crate::peer::sync::InboundOutcome, ErrorCode> {
    let record = parse_record_json(detail_json)?;
    if record.project_id != project_id {
        return Err(ErrorCode::ConsentRequired);
    }
    let author_canon = Fingerprint::parse(author_fp.trim())
        .map_err(|_| ErrorCode::NotPaired)?
        .to_hex();
    let Some(pin) = load_project_authority(&node.store, project_id).await? else {
        return Err(ErrorCode::ConsentRequired);
    };
    match record.op {
        MembershipOp::Grant | MembershipOp::Revoke => {
            if author_canon != pin.authority_fp {
                return Err(ErrorCode::ConsentRequired);
            }
        }
        MembershipOp::Leave => {
            if author_canon != record.subject.fingerprint.to_hex() {
                return Err(ErrorCode::ConsentRequired);
            }
        }
    }
    let outcome = apply_membership_record_impl(&node.store, &record, None).await?;
    let subject_fp = record.subject.fingerprint.to_hex();
    if matches!(record.op, MembershipOp::Revoke | MembershipOp::Leave) {
        // Evict in-memory session synchronously via leaf-mutex helper (no
        // auth_membership_lock / inbound_peer_lock re-entry) before any await.
        let _evicted = node.evict_revoked_peer_session_reentrant(&subject_fp);
        crate::manual_auth::retire_export_salts_for_peer(node, &subject_fp).await;
        let purge_res = sqlx::query(
            "DELETE FROM outbox WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = ?",
        )
        .bind(&record.project_id)
        .bind(&subject_fp)
        .execute(node.store.pool())
        .await;
        node.clear_peer_backoff(&subject_fp).await;
        if let Err(err) = purge_res {
            tracing::error!(
                error = %err,
                project_id = %record.project_id,
                subject_fp = %subject_fp,
                "failed to purge unacked outbox rows after inbound membership revoke/leave"
            );
            return Err(ErrorCode::HashMismatch);
        }
    }
    Ok(crate::peer::sync::InboundOutcome::ignored(match outcome {
        MembershipApplyOutcome::Applied => format!(
            "membership {} applied for {}",
            record.op.as_str(),
            record.subject.fingerprint
        ),
        MembershipApplyOutcome::IdempotentReplay => format!(
            "membership {} idempotent replay for {}",
            record.op.as_str(),
            record.subject.fingerprint
        ),
    }))
}

#[cfg(test)]
mod timed_membership_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use peerpact_crypto::membership::DAY_MS;

    #[tokio::test]
    async fn concurrent_authority_pins_serialize_and_preserve_persisted_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("authority.db");
        let store = Store::open_with_additive_migrations(&path).await.unwrap();
        assert_eq!(store.journal_mode().await.unwrap(), "wal");
        let authority = Identity::generate().public();
        let other = Identity::generate().public();
        let now = 1_700_000_000_000_i64;
        let mut expected = Vec::new();

        // Distinct projects do not conflict logically. They still share
        // SQLite's single writer and must never fail a read-to-write upgrade.
        for idx in 0..24 {
            let a = format!("qa-pin-{idx}-a");
            let b = format!("qa-pin-{idx}-b");
            let (first, second) = tokio::join!(
                pin_project_authority(&store, &a, &authority, now),
                pin_project_authority(&store, &b, &authority, now),
            );
            let first = first.unwrap();
            let second = second.unwrap();
            assert_eq!(first.project_id, a);
            assert_eq!(second.project_id, b);
            assert_eq!(first.authority_pubkey, authority.signing_key);
            assert_eq!(second.authority_pubkey, authority.signing_key);
            expected.extend([first, second]);
        }

        // An exact-authority race is idempotent, including the original
        // pin timestamp; a competing authority must be rejected, not replace it.
        let (first, second) = tokio::join!(
            pin_project_authority(&store, "qa-pin-idempotent", &authority, now),
            pin_project_authority(&store, "qa-pin-idempotent", &authority, now + 1),
        );
        let idempotent = first.unwrap();
        assert_eq!(second.unwrap(), idempotent);
        assert!(idempotent.pinned_at_ms == now || idempotent.pinned_at_ms == now + 1);
        expected.push(idempotent);

        let (first, second) = tokio::join!(
            pin_project_authority(&store, "qa-pin-conflict", &authority, now),
            pin_project_authority(&store, "qa-pin-conflict", &other, now + 1),
        );
        let winner = match first {
            Ok(pin) => {
                assert_eq!(second, Err(ErrorCode::ConsentRequired));
                assert_eq!(pin.authority_pubkey, authority.signing_key);
                pin
            }
            Err(err) => {
                assert_eq!(err, ErrorCode::ConsentRequired);
                let pin = second.unwrap();
                assert_eq!(pin.authority_pubkey, other.signing_key);
                pin
            }
        };
        expected.push(winner);

        store.pool().close().await;
        let reopened = Store::open(&path).await.unwrap();
        for pin in &expected {
            assert_eq!(
                load_project_authority(&reopened, &pin.project_id)
                    .await
                    .unwrap(),
                Some(pin.clone())
            );
            let watermark: (i64, i64, i64) = sqlx::query_as(
                "SELECT max_observed_at_ms, max_generation, updated_at_ms
                 FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
            )
            .bind(&pin.project_id)
            .bind(PROJECT_CLOCK_SENTINEL)
            .fetch_one(reopened.pool())
            .await
            .unwrap();
            assert_eq!(watermark, (pin.pinned_at_ms, 0, pin.pinned_at_ms));
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM membership_watermarks")
            .fetch_one(reopened.pool())
            .await
            .unwrap();
        assert_eq!(count, i64::try_from(expected.len()).unwrap());
        assert_eq!(
            reopened
                .get_local("__peerpact_membership_write_lock__")
                .await
                .unwrap(),
            None
        );
        reopened.pool().close().await;
    }

    #[tokio::test]
    async fn authority_pin_writer_first_preserves_orphan_and_corrupt_rejection() {
        let store = Store::open_in_memory_with_additive_migrations()
            .await
            .unwrap();
        let authority = Identity::generate().public();
        let now = 1_700_000_000_000_i64;
        let orphan = "qa-orphan";
        sqlx::query(
            "INSERT INTO membership_watermarks
                (project_id, subject_pubkey, max_observed_at_ms, max_generation, updated_at_ms)
             VALUES (?, ?, ?, 0, ?)",
        )
        .bind(orphan)
        .bind(PROJECT_CLOCK_SENTINEL)
        .bind(now)
        .bind(now)
        .execute(store.pool())
        .await
        .unwrap();
        assert_eq!(
            pin_project_authority(&store, orphan, &authority, now + 1).await,
            Err(ErrorCode::HashMismatch)
        );
        assert_eq!(
            store
                .get_local(&authority_key(orphan).unwrap())
                .await
                .unwrap(),
            None
        );
        let watermark: (i64, i64, i64) = sqlx::query_as(
            "SELECT max_observed_at_ms, max_generation, updated_at_ms
             FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
        )
        .bind(orphan)
        .bind(PROJECT_CLOCK_SENTINEL)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(watermark, (now, 0, now));

        let corrupt = "qa-corrupt";
        let key = authority_key(corrupt).unwrap();
        store.set_local(&key, "invalid pin JSON").await.unwrap();
        assert_eq!(
            pin_project_authority(&store, corrupt, &authority, now).await,
            Err(ErrorCode::HashMismatch)
        );
        assert_eq!(
            store.get_local(&key).await.unwrap().as_deref(),
            Some("invalid pin JSON")
        );
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM membership_watermarks WHERE project_id = ?")
                .bind(corrupt)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn authority_pin_wal_stale_snapshot_control() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("authority-snapshot.db");
        let store = Store::open_with_additive_migrations(&path).await.unwrap();
        assert_eq!(store.journal_mode().await.unwrap(), "wal");
        let authority = Identity::generate().public();
        let now = 1_700_000_000_000_i64;
        let key = authority_key("qa-stale").unwrap();

        // Deterministic mechanism control, not a rerun of the old public API:
        // take a deferred read snapshot before an independent writer commits.
        let mut stale = store.pool().begin().await.unwrap();
        let existing: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
            .bind(&key)
            .fetch_optional(&mut *stale)
            .await
            .unwrap();
        assert_eq!(existing, None);
        let fresh = pin_project_authority(&store, "qa-fresh", &authority, now)
            .await
            .unwrap();
        let error = sqlx::query("INSERT INTO local_device (k, v) VALUES (?, ?)")
            .bind(&key)
            .bind("test-only stale value")
            .execute(&mut *stale)
            .await
            .unwrap_err();
        assert_eq!(
            error
                .as_database_error()
                .and_then(|err| err.code())
                .as_deref(),
            Some("517")
        );
        stale.rollback().await.unwrap();
        assert_eq!(store.get_local(&key).await.unwrap(), None);
        let corrected = pin_project_authority(&store, "qa-stale", &authority, now)
            .await
            .unwrap();
        assert_eq!(
            load_project_authority(&store, "qa-fresh").await.unwrap(),
            Some(fresh)
        );
        assert_eq!(
            load_project_authority(&store, "qa-stale").await.unwrap(),
            Some(corrected)
        );
        store.pool().close().await;
    }

    #[tokio::test]
    async fn authority_pin_rolls_back_if_watermark_insert_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("authority-rollback.db");
        let store = Store::open_with_additive_migrations(&path).await.unwrap();
        let authority = Identity::generate().public();
        let now = 1_700_000_000_000_i64;
        let unaffected = pin_project_authority(&store, "qa-unaffected", &authority, now)
            .await
            .unwrap();

        // Fail the second write, not the authority INSERT, so this actually
        // exercises rollback of a partially executed pin transaction.
        sqlx::query(
            "CREATE TRIGGER qa_reject_watermark BEFORE INSERT ON membership_watermarks
             WHEN NEW.project_id = 'qa-pin-rollback'
             BEGIN SELECT RAISE(ABORT, 'synthetic watermark failure'); END;",
        )
        .execute(store.pool())
        .await
        .unwrap();
        assert_eq!(
            pin_project_authority(&store, "qa-pin-rollback", &authority, now).await,
            Err(ErrorCode::HashMismatch)
        );

        store.pool().close().await;
        let reopened = Store::open(&path).await.unwrap();
        assert_eq!(
            load_project_authority(&reopened, "qa-pin-rollback")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            load_project_authority(&reopened, "qa-unaffected")
                .await
                .unwrap(),
            Some(unaffected)
        );
        let key = authority_key("qa-pin-rollback").unwrap();
        assert_eq!(reopened.get_local(&key).await.unwrap(), None);
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM membership_watermarks WHERE project_id = ?")
                .bind("qa-pin-rollback")
                .fetch_one(reopened.pool())
                .await
                .unwrap();
        assert_eq!(count, 0);

        // Remove only the injected test failure and explicitly retry. The
        // original failed operation remains a failure, and left no orphan.
        sqlx::query("DROP TRIGGER qa_reject_watermark")
            .execute(reopened.pool())
            .await
            .unwrap();
        let pin = pin_project_authority(&reopened, "qa-pin-rollback", &authority, now + 1)
            .await
            .unwrap();
        assert_eq!(
            load_project_authority(&reopened, "qa-pin-rollback")
                .await
                .unwrap(),
            Some(pin)
        );
        reopened.pool().close().await;
    }

    #[tokio::test]
    async fn timed_15d_30d_365d_custom_and_no_expiry_enforce_at_exact_boundaries() {
        let store = Store::open_in_memory().await.unwrap();
        let authority = Identity::generate();
        let now = 1_700_000_000_000_i64;

        for (idx, project, term, dur_opt) in [
            (1_u64, "team-15d", MembershipTerm::Days15, Some(15 * DAY_MS)),
            (2, "team-30d", MembershipTerm::Days30, Some(30 * DAY_MS)),
            (3, "team-365d", MembershipTerm::Days365, Some(365 * DAY_MS)),
            (
                4,
                "team-custom",
                MembershipTerm::CustomMs(5_000),
                Some(5_000),
            ),
            (5, "team-noexp", MembershipTerm::NoExpiry, None),
        ] {
            pin_project_authority(&store, project, &authority.public(), now)
                .await
                .unwrap();
            let member = Identity::generate();
            let rec = SignedMembershipRecord::create_grant(
                &authority,
                project,
                member.public(),
                idx,
                now,
                term,
                MembershipRole::Collaborator,
            )
            .unwrap();
            assert_eq!(
                apply_membership_record_at(&store, &rec, now).await.unwrap(),
                MembershipApplyOutcome::Applied
            );
            // Exact idempotent replay succeeds.
            assert_eq!(
                apply_membership_record_at(&store, &rec, now).await.unwrap(),
                MembershipApplyOutcome::IdempotentReplay
            );
            enforce_identity_membership_at(&store, project, &member.public(), now)
                .await
                .unwrap();

            if let Some(dur) = dur_opt {
                let exp = now + dur;
                enforce_identity_membership_at(&store, project, &member.public(), exp - 1)
                    .await
                    .unwrap();
                let status =
                    evaluate_identity_membership_at(&store, project, &member.public(), exp)
                        .await
                        .unwrap();
                assert_eq!(status.state, MembershipState::Expired);
                assert!(!status.can_communicate);
                assert_eq!(
                    enforce_identity_membership_at(&store, project, &member.public(), exp).await,
                    Err(ErrorCode::ConsentRequired)
                );
            } else {
                enforce_identity_membership_at(
                    &store,
                    project,
                    &member.public(),
                    now + 2_000 * DAY_MS,
                )
                .await
                .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn clock_rollback_defeated_across_store_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("replica.db");
        let authority = Identity::generate();
        let member = Identity::generate();
        let t0 = 1_700_000_000_000_i64;
        let t_expired = t0 + 15 * DAY_MS;

        {
            let store = Store::open(&db_path).await.unwrap();
            pin_project_authority(&store, "proj-rb", &authority.public(), t0)
                .await
                .unwrap();
            let grant = SignedMembershipRecord::create_grant(
                &authority,
                "proj-rb",
                member.public(),
                1,
                t0,
                MembershipTerm::Days15,
                MembershipRole::Collaborator,
            )
            .unwrap();
            apply_membership_record_at(&store, &grant, t0)
                .await
                .unwrap();
            assert_eq!(
                enforce_identity_membership_at(&store, "proj-rb", &member.public(), t_expired)
                    .await,
                Err(ErrorCode::ConsentRequired)
            );
            store.pool().close().await;
        }

        // Reopen and attempt to roll clock backward before expiry.
        let reopened = Store::open(&db_path).await.unwrap();
        let status =
            evaluate_identity_membership_at(&reopened, "proj-rb", &member.public(), t0 + 1000)
                .await
                .unwrap();
        assert_eq!(status.state, MembershipState::ClockRollback);
        assert!(!status.can_communicate);
        assert_eq!(
            enforce_identity_membership_at(&reopened, "proj-rb", &member.public(), t0 + 1000).await,
            Err(ErrorCode::ConsentRequired)
        );
    }

    #[tokio::test]
    async fn stale_conflicting_non_owner_kick_and_leave_mismatch_fail_closed() {
        let store = Store::open_in_memory().await.unwrap();
        let authority = Identity::generate();
        let member = Identity::generate();
        let outsider = Identity::generate();
        let t0 = 1_700_000_000_000_i64;
        pin_project_authority(&store, "proj-sec", &authority.public(), t0)
            .await
            .unwrap();

        let g1 = SignedMembershipRecord::create_grant(
            &authority,
            "proj-sec",
            member.public(),
            1,
            t0,
            MembershipTerm::Days30,
            MembershipRole::Collaborator,
        )
        .unwrap();
        let g2 = SignedMembershipRecord::create_grant(
            &authority,
            "proj-sec",
            member.public(),
            2,
            t0 + 10,
            MembershipTerm::Days365,
            MembershipRole::Owner,
        )
        .unwrap();
        apply_membership_record_at(&store, &g2, t0 + 10)
            .await
            .unwrap();

        // Out-of-order stale generation rejected.
        assert_eq!(
            apply_membership_record_at(&store, &g1, t0 + 20).await,
            Err(ErrorCode::VersionUnsupported)
        );

        // Conflicting payload at equal generation 2 rejected.
        let g2_conflict = SignedMembershipRecord::create_grant(
            &authority,
            "proj-sec",
            member.public(),
            2,
            t0 + 10,
            MembershipTerm::Days15,
            MembershipRole::Observer,
        )
        .unwrap();
        assert_eq!(
            apply_membership_record_at(&store, &g2_conflict, t0 + 20).await,
            Err(ErrorCode::HashMismatch)
        );

        // Non-owner / general member kick rejected.
        let mut fake_kick = SignedMembershipRecord::create_revoke(
            &outsider,
            "proj-sec",
            member.public(),
            3,
            t0 + 30,
            MembershipRole::Collaborator,
        )
        .unwrap();
        fake_kick.authority_pubkey = authority.public().signing_key;
        assert_eq!(
            apply_membership_record_at(&store, &fake_kick, t0 + 30).await,
            Err(ErrorCode::HashMismatch)
        );

        // Subject mismatch on leave rejected.
        let mut fake_leave = SignedMembershipRecord::create_leave(
            &outsider,
            &authority.public().signing_key,
            "proj-sec",
            3,
            t0 + 30,
            MembershipRole::Collaborator,
        )
        .unwrap();
        fake_leave.subject = member.public();
        assert_eq!(
            apply_membership_record_at(&store, &fake_leave, t0 + 30).await,
            Err(ErrorCode::HashMismatch)
        );

        // Real authority revoke persists tombstone; re-admission blocked until higher-gen grant.
        let real_revoke = SignedMembershipRecord::create_revoke(
            &authority,
            "proj-sec",
            member.public(),
            3,
            t0 + 40,
            MembershipRole::Owner,
        )
        .unwrap();
        apply_membership_record_at(&store, &real_revoke, t0 + 40)
            .await
            .unwrap();
        assert_eq!(
            enforce_re_admission_allowed_at(&store, "proj-sec", &member.public(), t0 + 50).await,
            Err(ErrorCode::PeerRevoked)
        );

        // Explicit reauthorization at generation 4 re-allows.
        let g4 = SignedMembershipRecord::create_grant(
            &authority,
            "proj-sec",
            member.public(),
            4,
            t0 + 60,
            MembershipTerm::Days15,
            MembershipRole::Collaborator,
        )
        .unwrap();
        apply_membership_record_at(&store, &g4, t0 + 60)
            .await
            .unwrap();
        enforce_re_admission_allowed_at(&store, "proj-sec", &member.public(), t0 + 60)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn synthetic_50_member_identities_isolated_in_single_project() {
        let store = Store::open_in_memory().await.unwrap();
        let authority = Identity::generate();
        let t0 = 1_700_000_000_000_i64;
        pin_project_authority(&store, "scale-50", &authority.public(), t0)
            .await
            .unwrap();
        let mut members = Vec::with_capacity(50);
        for i in 0..50_usize {
            let id = Identity::generate();
            let term = if i % 4 == 0 {
                MembershipTerm::Days15
            } else if i % 4 == 1 {
                MembershipTerm::Days30
            } else if i % 4 == 2 {
                MembershipTerm::Days365
            } else {
                MembershipTerm::NoExpiry
            };
            let rec = SignedMembershipRecord::create_grant(
                &authority,
                "scale-50",
                id.public(),
                1,
                t0,
                term,
                MembershipRole::Collaborator,
            )
            .unwrap();
            apply_membership_record_at(&store, &rec, t0).await.unwrap();
            members.push(id);
        }
        // Revoke member 7, self-leave member 8, keep 16d clock to expire 15d members.
        let r7 = SignedMembershipRecord::create_revoke(
            &authority,
            "scale-50",
            members[7].public(),
            2,
            t0 + 100,
            MembershipRole::Collaborator,
        )
        .unwrap();
        apply_membership_record_at(&store, &r7, t0 + 100)
            .await
            .unwrap();
        let l8 = SignedMembershipRecord::create_leave(
            &members[8],
            &authority.public().signing_key,
            "scale-50",
            2,
            t0 + 100,
            MembershipRole::Collaborator,
        )
        .unwrap();
        apply_membership_record_at(&store, &l8, t0 + 100)
            .await
            .unwrap();

        let listed = list_project_memberships_at(&store, "scale-50", t0 + 16 * DAY_MS)
            .await
            .unwrap();
        assert_eq!(listed.len(), 50);
        let active_count = listed.iter().filter(|m| m.can_communicate).count();
        // 13 members had Days15 (indices 0,4,...,48 => 13); 8 is one of them (already left);
        // 7 had NoExpiry (7 % 4 == 3) and was revoked => 50 - 13 - 1 = 36 active.
        assert_eq!(active_count, 36);
    }

    #[tokio::test]
    async fn outbox_check_defers_on_clock_rollback_and_live_checks_serialize() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_with_additive_migrations(&dir.path().join("replica.db"))
            .await
            .unwrap();
        let authority = Identity::generate();
        let local_id = Identity::generate();
        let member_id = Identity::generate();
        let project = "proj-outbox-defer";

        let node = std::sync::Arc::new(
            Node::with_identity(
                store,
                crate::Ports::default(),
                Identity::from_secret_bytes(
                    &local_id.signing_secret_bytes(),
                    &local_id.static_secret_bytes(),
                )
                .unwrap(),
                None,
                dir.path().join("blobs"),
            )
            .unwrap(),
        );
        let t0 = peerpact_store::now_ms();
        pin_project_authority(&node.store, project, &authority.public(), t0)
            .await
            .unwrap();

        let local_grant = SignedMembershipRecord::create_grant(
            &authority,
            project,
            local_id.public(),
            1,
            t0,
            MembershipTerm::Days30,
            MembershipRole::Owner,
        )
        .unwrap();
        let member_grant = SignedMembershipRecord::create_grant(
            &authority,
            project,
            member_id.public(),
            1,
            t0,
            MembershipTerm::Days30,
            MembershipRole::Collaborator,
        )
        .unwrap();
        apply_node_membership_record(&node, &local_grant)
            .await
            .unwrap();
        apply_node_membership_record(&node, &member_grant)
            .await
            .unwrap();

        let member_fp = member_id.public().fingerprint.to_hex();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = Vec::new();
        for idx in 0..16 {
            let n = node.clone();
            let b = barrier.clone();
            let peer_pub = member_id.public();
            let fp = member_fp.clone();
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                if idx % 3 == 0 {
                    enforce_node_boundary(&n, project, &peer_pub).await.unwrap();
                } else if idx % 3 == 1 {
                    enforce_node_peer_fp_boundary(&n, project, &fp)
                        .await
                        .unwrap();
                } else {
                    assert_eq!(
                        check_outbox_send_allowed(&n, project, &fp).await,
                        OutboxMembershipCheck::Allowed
                    );
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        // Advance __project_clock__ ahead of real wall clock and verify check_outbox_send_allowed
        // defers safely without treating ClockRollback as terminal revocation.
        let future = peerpact_store::now_ms() + 60_000;
        let _ = evaluate_identity_membership_at(&node.store, project, &member_id.public(), future)
            .await
            .unwrap();
        assert_eq!(
            check_outbox_send_allowed(&node, project, &member_fp).await,
            OutboxMembershipCheck::DeferTransient
        );

        // Restore clock watermark to wall time, then apply explicit authority revocation -> PurgeTerminal.
        let t_rev = peerpact_store::now_ms().max(t0 + 1);
        sqlx::query("UPDATE membership_watermarks SET max_observed_at_ms = ? WHERE project_id = ?")
            .bind(t_rev)
            .bind(project)
            .execute(node.store.pool())
            .await
            .unwrap();
        let revoke = SignedMembershipRecord::create_revoke(
            &authority,
            project,
            member_id.public(),
            2,
            t_rev,
            MembershipRole::Collaborator,
        )
        .unwrap();
        apply_node_membership_record(&node, &revoke).await.unwrap();
        assert_eq!(
            check_outbox_send_allowed(&node, project, &member_fp).await,
            OutboxMembershipCheck::PurgeTerminal
        );
    }

    #[tokio::test]
    async fn future_skewed_issued_at_does_not_advance_clock_watermark_or_block_revoke() {
        let store = Store::open_in_memory().await.unwrap();
        let authority = Identity::generate();
        let member_a = Identity::generate();
        let member_b = Identity::generate();
        let t0 = 1_700_000_000_000_i64;
        let skew_ts = t0 + peerpact_crypto::membership::FUTURE_SKEW_MS;
        let project = "proj-skew";

        pin_project_authority(&store, project, &authority.public(), t0)
            .await
            .unwrap();
        let grant_a = SignedMembershipRecord::create_grant(
            &authority,
            project,
            member_a.public(),
            1,
            t0,
            MembershipTerm::Days30,
            MembershipRole::Collaborator,
        )
        .unwrap();
        let grant_b = SignedMembershipRecord::create_grant(
            &authority,
            project,
            member_b.public(),
            1,
            t0,
            MembershipTerm::Days30,
            MembershipRole::Collaborator,
        )
        .unwrap();
        apply_membership_record_at(&store, &grant_a, t0)
            .await
            .unwrap();
        apply_membership_record_at(&store, &grant_b, t0)
            .await
            .unwrap();

        // Member A self-leaves with issued_at_ms at +FUTURE_SKEW_MS (30s ahead).
        let skewed_leave = SignedMembershipRecord::create_leave(
            &member_a,
            &authority.public().signing_key,
            project,
            2,
            skew_ts,
            MembershipRole::Collaborator,
        )
        .unwrap();
        assert_eq!(
            apply_membership_record_at(&store, &skewed_leave, t0)
                .await
                .unwrap(),
            MembershipApplyOutcome::Applied
        );
        // Idempotent replay with future issued_at_ms also must not advance watermarks.
        assert_eq!(
            apply_membership_record_at(&store, &skewed_leave, t0)
                .await
                .unwrap(),
            MembershipApplyOutcome::IdempotentReplay
        );

        // Global __project_clock__ and member_a watermark remain at local observed time t0.
        let proj_obs: i64 = sqlx::query_scalar(
            "SELECT max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
        )
        .bind(project)
        .bind(PROJECT_CLOCK_SENTINEL)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(proj_obs, t0);
        let subj_obs: i64 = sqlx::query_scalar(
            "SELECT max_observed_at_ms FROM membership_watermarks WHERE project_id = ? AND subject_pubkey = ?",
        )
        .bind(project)
        .bind(&member_a.public().signing_key)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(subj_obs, t0);

        // Member B remains Active (no 30s ClockRollback DoS) and member A reports LeftBySubject.
        let status_b = evaluate_identity_membership_at(&store, project, &member_b.public(), t0)
            .await
            .unwrap();
        assert_eq!(status_b.state, MembershipState::Active);
        assert!(status_b.can_communicate);
        let status_a = evaluate_identity_membership_at(&store, project, &member_a.public(), t0)
            .await
            .unwrap();
        assert_eq!(status_a.state, MembershipState::LeftBySubject);
        assert!(!status_a.can_communicate);

        // Emergency authority revoke at t0 succeeds immediately instead of being blocked.
        let emergency_revoke = SignedMembershipRecord::create_revoke(
            &authority,
            project,
            member_b.public(),
            2,
            t0,
            MembershipRole::Collaborator,
        )
        .unwrap();
        assert_eq!(
            apply_membership_record_at(&store, &emergency_revoke, t0)
                .await
                .unwrap(),
            MembershipApplyOutcome::Applied
        );
        // True local clock rollback below t0 still fails closed with ClockRollback.
        let rollback_b =
            evaluate_identity_membership_at(&store, project, &member_b.public(), t0 - 1)
                .await
                .unwrap();
        assert_eq!(rollback_b.state, MembershipState::ClockRollback);
        assert!(!rollback_b.can_communicate);
        assert_eq!(
            apply_membership_record_at(&store, &grant_b, t0 + 1).await,
            Err(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn inbound_membership_telemetry_evicts_live_session_without_deadlock() {
        use crate::peer::frame::{seal_frame, PeerFrame};
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};

        async fn make_node(dir: &std::path::Path, id: &Identity) -> Node {
            let store = Store::open_with_additive_migrations(&dir.join("replica.db"))
                .await
                .unwrap();
            let own =
                Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes())
                    .unwrap();
            Node::with_identity(store, crate::Ports::default(), own, None, dir.join("blobs"))
                .unwrap()
        }

        async fn pair_pair(
            left_node: &Node,
            left_id: &Identity,
            right_node: &Node,
            right_id: &Identity,
            project: &str,
        ) -> (Session, Session) {
            let init = InitiatorHandshake::start(left_id, &right_id.fingerprint());
            let resp =
                ResponderHandshake::answer(right_id, &left_id.fingerprint(), init.public_key())
                    .unwrap();
            let left_sess = init.finish(resp.public_key()).unwrap();
            let right_sess = resp.finish().unwrap();
            let now = peerpact_store::now_ms();
            for (node, peer_id, sess) in [
                (
                    left_node,
                    right_id,
                    Session::from_snapshot(&left_sess.snapshot()),
                ),
                (
                    right_node,
                    left_id,
                    Session::from_snapshot(&right_sess.snapshot()),
                ),
            ] {
                let pk = hex::decode(peer_id.public().signing_key).unwrap();
                sqlx::query(
                    "INSERT INTO projects (project_id, name, last_seq, created_at, updated_at)
                     VALUES (?, ?, 0, ?, ?) ON CONFLICT(project_id) DO NOTHING",
                )
                .bind(project)
                .bind(project)
                .bind(now)
                .bind(now)
                .execute(node.store.pool())
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO peers
                        (project_id, fingerprint, display_name, os_arch, role, pubkey,
                         paired_at, last_seen_at, trust_state)
                     VALUES (?, ?, 'peer', 'linux/x86_64', 'collaborator', ?, ?, ?, 'pinned')",
                )
                .bind(project)
                .bind(peer_id.fingerprint().to_hex())
                .bind(&pk)
                .bind(now)
                .bind(now)
                .execute(node.store.pool())
                .await
                .unwrap();
                node.install_persisted_session(&peer_id.public(), project, "collaborator", sess)
                    .await;
                node.save_peer_session(&peer_id.fingerprint().to_hex())
                    .await
                    .unwrap();
            }
            (left_sess, right_sess)
        }

        let dir_recv = tempfile::tempdir().unwrap();
        let dir_auth = tempfile::tempdir().unwrap();
        let dir_mem_a = tempfile::tempdir().unwrap();
        let dir_mem_b = tempfile::tempdir().unwrap();
        let receiver_id = Identity::generate();
        let authority_id = Identity::generate();
        let member_a_id = Identity::generate();
        let member_b_id = Identity::generate();
        let project = "proj-live-evict";

        let receiver = make_node(dir_recv.path(), &receiver_id).await;
        let auth_node = make_node(dir_auth.path(), &authority_id).await;
        let mem_a_node = make_node(dir_mem_a.path(), &member_a_id).await;
        let mem_b_node = make_node(dir_mem_b.path(), &member_b_id).await;

        let t0 = peerpact_store::now_ms();
        pin_project_authority(&receiver.store, project, &authority_id.public(), t0)
            .await
            .unwrap();
        for peer_pub in [
            receiver_id.public(),
            member_a_id.public(),
            member_b_id.public(),
        ] {
            let grant = SignedMembershipRecord::create_grant(
                &authority_id,
                project,
                peer_pub,
                1,
                t0,
                MembershipTerm::Days30,
                MembershipRole::Collaborator,
            )
            .unwrap();
            apply_node_membership_record(&receiver, &grant)
                .await
                .unwrap();
        }

        let (mut auth_send_sess, _) =
            pair_pair(&auth_node, &authority_id, &receiver, &receiver_id, project).await;
        let (mut mem_a_send_sess, _) =
            pair_pair(&mem_a_node, &member_a_id, &receiver, &receiver_id, project).await;
        let (mut mem_b_send_sess, _) =
            pair_pair(&mem_b_node, &member_b_id, &receiver, &receiver_id, project).await;

        let mem_a_fp = member_a_id.fingerprint().to_hex();
        let mem_b_fp = member_b_id.fingerprint().to_hex();
        let recv_fp = receiver_id.fingerprint();

        // Queue an unacked outbox row for member_a so purge is exercised.
        sqlx::query(
            "INSERT INTO outbox (msg_id, project_id, peer_fp, frame_blob, attempts, next_attempt_at, created_at)
             VALUES ('pending-a', ?, ?, X'00', 0, ?, ?)",
        )
        .bind(project)
        .bind(&mem_a_fp)
        .bind(t0)
        .bind(t0)
        .execute(receiver.store.pool())
        .await
        .unwrap();

        // 1) Authority Revoke for member_a (author_fp != subject_fp).
        let t1 = peerpact_store::now_ms().max(t0 + 1);
        let revoke_a = SignedMembershipRecord::create_revoke(
            &authority_id,
            project,
            member_a_id.public(),
            2,
            t1,
            MembershipRole::Collaborator,
        )
        .unwrap();
        let revoke_frame = PeerFrame::Telemetry {
            project_id: project.to_owned(),
            kind: MEMBERSHIP_RECORD_KIND.to_owned(),
            severity: "info".to_owned(),
            detail_json: serde_json::to_string(&revoke_a).unwrap(),
        };
        let sealed_revoke = seal_frame(
            &mut auth_send_sess,
            &authority_id,
            &recv_fp,
            project,
            1,
            t1,
            &revoke_frame,
        )
        .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            receiver.handle_inbound_frame(&sealed_revoke),
        )
        .await
        .expect("inbound authority revoke must not deadlock")
        .unwrap();

        let status_a = receiver.live_peer_session_status(&mem_a_fp).unwrap();
        assert!(status_a.revoked);
        assert!(!status_a.has_session);
        let outbox_left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM outbox WHERE acked_at IS NULL AND project_id = ? AND LOWER(peer_fp) = ?",
        )
        .bind(project)
        .bind(&mem_a_fp)
        .fetch_one(receiver.store.pool())
        .await
        .unwrap();
        assert_eq!(outbox_left, 0);
        let follow_a = seal_frame(
            &mut mem_a_send_sess,
            &member_a_id,
            &recv_fp,
            project,
            1,
            t1,
            &PeerFrame::Board {
                project_id: project.to_owned(),
                channel: "general".to_owned(),
                msg_id: "after-revoke".to_owned(),
                text: "blocked".to_owned(),
                seq: Some(1),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            receiver.handle_inbound_frame(&follow_a).await,
            Err(ErrorCode::PeerRevoked)
        );

        // 2) Self-Leave by member_b (author_fp == subject_fp: re-entrant inbound_peer_lock).
        let t2 = peerpact_store::now_ms().max(t1 + 1);
        let leave_b = SignedMembershipRecord::create_leave(
            &member_b_id,
            &authority_id.public().signing_key,
            project,
            2,
            t2,
            MembershipRole::Collaborator,
        )
        .unwrap();
        let leave_frame = PeerFrame::Telemetry {
            project_id: project.to_owned(),
            kind: MEMBERSHIP_RECORD_KIND.to_owned(),
            severity: "info".to_owned(),
            detail_json: serde_json::to_string(&leave_b).unwrap(),
        };
        let sealed_leave = seal_frame(
            &mut mem_b_send_sess,
            &member_b_id,
            &recv_fp,
            project,
            1,
            t2,
            &leave_frame,
        )
        .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            receiver.handle_inbound_frame(&sealed_leave),
        )
        .await
        .expect("inbound self-leave must not deadlock")
        .unwrap();

        let status_b = receiver.live_peer_session_status(&mem_b_fp).unwrap();
        assert!(status_b.revoked);
        assert!(!status_b.has_session);
        let follow_b = seal_frame(
            &mut mem_b_send_sess,
            &member_b_id,
            &recv_fp,
            project,
            2,
            t2,
            &PeerFrame::Board {
                project_id: project.to_owned(),
                channel: "general".to_owned(),
                msg_id: "after-leave".to_owned(),
                text: "blocked".to_owned(),
                seq: Some(1),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            receiver.handle_inbound_frame(&follow_b).await,
            Err(ErrorCode::PeerRevoked)
        );
    }
}
