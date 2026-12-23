//! Project-scoped, owner-sponsored discovery snapshots. A roster is not a
//! membership grant: it never writes a peer pin, installs a session, dials a
//! route, or executes agent instructions.

use std::collections::HashSet;

use peerpact_crypto::session::Session;
use peerpact_crypto::{Fingerprint, Identity, PublicIdentity};
use peerpact_proto::ErrorCode;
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
