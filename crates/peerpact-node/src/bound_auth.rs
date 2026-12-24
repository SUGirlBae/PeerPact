//! Explicit single-use, recipient-bound pairing for new peers.
//!
//! This is an opt-in library API; the legacy v1 card import/export and signed
//! bytes are unchanged. It never rotates an existing session. Its caller
//! must explicitly authorize the peer and local role.

use peerpact_crypto::session::Session;
use peerpact_crypto::PublicIdentity;
use serde::{Deserialize, Serialize};

use crate::manual_auth::{AuthError, ManualPeerAuthCard};
use crate::Node;
mod repair_journal;

/// Read-only startup gate for the cooperative replica lifecycle lock owner.
/// An absent replica can be created by ordinary startup; an existing unsafe,
/// malformed or unresolved replica is never opened for ordinary mutation.
/// This does not grant access to repair metadata mutation or session keys.
///
/// # Errors
///
/// Returns an error string if the replica path is unsafe or repair metadata
/// blocks ordinary startup.
pub async fn check_normal_replica_start(path: &std::path::Path) -> Result<(), &'static str> {
    use sqlx::{sqlite::SqliteConnectOptions, Connection, SqliteConnection};
    const BLOCKED: &str = "local pinned repair journal blocks ordinary startup or is invalid";
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        _ => return Err(BLOCKED),
    }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false);
    let mut conn = SqliteConnection::connect_with(&opts)
        .await
        .map_err(|_| BLOCKED)?;
    let mut tx = conn.begin().await.map_err(|_| BLOCKED)?;
    repair_journal::check_normal_start(&mut tx)
        .await
        .map_err(|_| BLOCKED)?;
    tx.commit().await.map_err(|_| BLOCKED)?;
    Ok(())
}

const OPEN_VERSION: &str = "peerpact-bound-opening-v2";
const REPLY_VERSION: &str = "peerpact-bound-reply-v2";
const MAX_TTL_MS: i64 = 600_000;
const MAX_OPENINGS: i64 = 64;
const MAX_CARD_BYTES: usize = 32_768;

/// Options for an explicit fresh-peer opening or reply.
#[derive(Debug, Clone)]
pub struct BoundAuthOptions {
    /// Exact project identifier.
    pub project_id: String,
    /// Human-readable local device alias.
    pub display_name: String,
    /// Optional public direct endpoint.
    pub peer_endpoint: Option<String>,
    /// Optional explicit HTTP(S) relay (HTTPS recommended).
    pub relay_url: Option<String>,
    /// Lifetime in seconds, in the range 1–600.
    pub ttl_secs: i64,
}

/// A public signed opening; the outer signature binds the v2 usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundOpening {
    format: String,
    #[serde(deserialize_with = "strict_nested_card")]
    card: ManualPeerAuthCard,
    signature: String,
}

/// The responder's signed reply, bound to the exact original opening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundReply {
    format: String,
    opening: BoundOpening,
    #[serde(deserialize_with = "strict_nested_card")]
    responder: ManualPeerAuthCard,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BoundRecord {
    pub(crate) reply: BoundReply,
    pub(crate) local_role: String,
}

// V1 remains byte/schema compatible. V2 wrappers reject unknown or duplicate
// fields in the nested identity card rather than silently ignoring content.
#[derive(Deserialize)]
#[serde(remote = "ManualPeerAuthCard", deny_unknown_fields)]
struct StrictManualCard {
    schema: u32,
    format_version: String,
    project_id: String,
    fingerprint: String,
    signing_key: String,
    static_key: String,
    display_name: String,
    #[serde(default)]
    github_username: Option<String>,
    os_arch: String,
    #[serde(default)]
    peer_endpoint: Option<String>,
    #[serde(default)]
    relay_url: Option<String>,
    auth_epoch_salt: String,
    #[serde(default)]
    pair_code: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
    signature: String,
}

fn strict_nested_card<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<ManualPeerAuthCard, D::Error> {
    StrictManualCard::deserialize(d)
}

fn parse_bound<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, AuthError> {
    if raw.len() > MAX_CARD_BYTES {
        return Err(invalid("bound pairing card too large"));
    }
    crate::manual_auth::scan_secrets(raw)?;
    serde_json::from_str(raw).map_err(|_| invalid("invalid bound card JSON"))
}

fn invalid(reason: &str) -> AuthError {
    AuthError::InvalidFormat(reason.to_owned())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, AuthError> {
    let bytes = serde_json::to_vec(value).map_err(|_| invalid("invalid pairing encoding"))?;
    if bytes.len() > MAX_CARD_BYTES {
        return Err(invalid("bound pairing card too large"));
    }
    Ok(bytes)
}

fn signed_bytes<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>, AuthError> {
    let mut msg = domain.as_bytes().to_vec();
    msg.push(b':');
    msg.extend(encode(value)?);
    Ok(msg)
}

fn verify_sig(id: &PublicIdentity, msg: &[u8], sig: &str) -> Result<(), AuthError> {
    if sig.len() != 128 {
        return Err(invalid("invalid bound signature length"));
    }
    let bytes = hex::decode(sig).map_err(|_| invalid("invalid bound signature"))?;
    id.verify(msg, &bytes)
        .map_err(|_| invalid("invalid bound signature"))
}

fn verify_nested(card: &ManualPeerAuthCard, now: i64) -> Result<PublicIdentity, AuthError> {
    if card.pair_code.is_some()
        || card
            .expires_at_ms
            .is_none_or(|exp| exp > now.saturating_add(MAX_TTL_MS))
    {
        return Err(invalid(
            "bound pairing requires short expiry and no pair code",
        ));
    }
    card.verify(now)
}

impl BoundOpening {
    /// Parse one bounded, strict JSON opening without interpreting legacy cards.
    ///
    /// # Errors
    ///
    /// Refuses malformed, unknown-field, duplicate-field or secret-bearing input.
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        parse_bound(raw)
    }

    /// Issuer's public identity card, for display only.
    pub fn issuer(&self) -> &ManualPeerAuthCard {
        &self.card
    }

    /// Verify both signatures and the opening scope.
    ///
    /// # Errors
    ///
    /// Rejects malformed, expired, unsupported or unsigned openings.
    pub fn verify(&self, now: i64) -> Result<PublicIdentity, AuthError> {
        encode(self)?;
        if self.format != OPEN_VERSION {
            return Err(invalid("unsupported bound opening format"));
        }
        let id = verify_nested(&self.card, now)?;
        verify_sig(
            &id,
            &signed_bytes(OPEN_VERSION, &self.card)?,
            &self.signature,
        )?;
        Ok(id)
    }

    /// Full digest of the signed original opening.
    ///
    /// # Errors
    ///
    /// Returns an error if the card cannot be encoded.
    pub fn digest(&self) -> Result<String, AuthError> {
        Ok(blake3::hash(&signed_bytes(OPEN_VERSION, self)?)
            .to_hex()
            .to_string())
    }
}

impl BoundReply {
    /// Parse one bounded, strict JSON reply without interpreting legacy cards.
    ///
    /// # Errors
    ///
    /// Refuses malformed, unknown-field, duplicate-field or secret-bearing input.
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        parse_bound(raw)
    }

    /// The original signed opening.
    pub fn opening(&self) -> &BoundOpening {
        &self.opening
    }

    /// Responder's public identity card, for display only.
    pub fn responder(&self) -> &ManualPeerAuthCard {
        &self.responder
    }

    /// Verify the exact original opening and responder signatures.
    ///
    /// # Errors
    ///
    /// Rejects malformed, expired, cross-project, self or unsigned replies.
    pub fn verify(&self, now: i64) -> Result<(PublicIdentity, PublicIdentity), AuthError> {
        encode(self)?;
        if self.format != REPLY_VERSION {
            return Err(invalid("unsupported bound reply format"));
        }
        let opening = self.opening.verify(now)?;
        let responder = verify_nested(&self.responder, now)?;
        if opening.fingerprint == responder.fingerprint
            || self.opening.card.project_id != self.responder.project_id
            || self.responder.expires_at_ms > self.opening.card.expires_at_ms
        {
            return Err(invalid("bound reply scope mismatch"));
        }
        verify_sig(
            &responder,
            &signed_bytes(REPLY_VERSION, &(&self.opening, &self.responder))?,
            &self.signature,
        )?;
        Ok((opening, responder))
    }

    pub(crate) fn session_salt(&self) -> Result<Vec<u8>, AuthError> {
        // A separate domain over the canonical signed transcript binds BOTH full
        // identities, salts, project, opening digest and signatures.
        Ok(
            blake3::hash(&signed_bytes("peerpact-bound-session-v2", self)?)
                .as_bytes()
                .to_vec(),
        )
    }
}

fn fresh_card(
    node: &Node,
    opts: BoundAuthOptions,
    now: i64,
    max_expiry: i64,
) -> Result<ManualPeerAuthCard, AuthError> {
    if !(1..=MAX_TTL_MS / 1000).contains(&opts.ttl_secs) {
        return Err(invalid("bound pairing TTL must be 1–600 seconds"));
    }
    let expiry = now.saturating_add(opts.ttl_secs * 1000).min(max_expiry);
    if expiry <= now {
        return Err(AuthError::Expired(expiry));
    }
    ManualPeerAuthCard::create_signed(
        node.identity(),
        opts.project_id,
        opts.display_name,
        None,
        peerpact_sync::env::host_os_arch(),
        opts.peer_endpoint,
        opts.relay_url,
        hex::encode(crate::manual_auth::generate_epoch_salt()),
        None,
        Some(expiry),
    )
}

pub(crate) fn opening_key(opening: &BoundOpening) -> Result<String, AuthError> {
    Ok(format!("bound_open.v2.{}", opening.digest()?))
}

/// Persist a new single-use opening without creating a peer or starting Hello.
///
/// # Errors
///
/// Invalid inputs, expired or too many pending openings, or durable store errors.
pub async fn open_bound_auth(
    node: &Node,
    opts: BoundAuthOptions,
) -> Result<BoundOpening, AuthError> {
    let now = peerpact_store::now_ms();
    let card = fresh_card(node, opts, now, i64::MAX)?;
    let opening = BoundOpening {
        format: OPEN_VERSION.to_owned(),
        signature: hex::encode(node.identity().sign(&signed_bytes(OPEN_VERSION, &card)?)),
        card,
    };
    let _guard = node.auth_membership_lock.lock().await;
    opening.verify(peerpact_store::now_ms())?;
    let mut tx = node
        .store
        .pool()
        .begin()
        .await
        .map_err(|_| invalid("opening store unavailable"))?;
    // Delete only expired v2 registry records, never session/membership markers.
    sqlx::query("DELETE FROM local_device WHERE substr(k,1,14) = 'bound_open.v2.' AND json_extract(v, '$.card.expires_at_ms') < ?")
        .bind(now).execute(&mut *tx).await.map_err(|_| invalid("opening cleanup failed"))?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM local_device WHERE substr(k,1,14) = 'bound_open.v2.'",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| invalid("opening count failed"))?;
    if count >= MAX_OPENINGS {
        return Err(invalid("too many live bound openings"));
    }
    let value = serde_json::to_string(&opening).map_err(|_| invalid("opening encoding failed"))?;
    sqlx::query("INSERT INTO local_device (k,v) VALUES (?,?)")
        .bind(opening_key(&opening)?)
        .bind(value)
        .execute(&mut *tx)
        .await
        .map_err(|_| invalid("opening persistence failed"))?;
    tx.commit()
        .await
        .map_err(|_| invalid("opening commit failed"))?;
    Ok(opening)
}

/// Explicitly accept a freshly authored opening and publish a recipient-bound reply.
/// No node role or existing peer session is inferred from an incoming card.
///
/// # Errors
///
/// Rejects invalid/expired cards, existing non-v2 membership or session, revoked
/// peers, or durable store failure. Exact retries return the original reply.
pub async fn reply_bound_auth(
    node: &Node,
    opening: &BoundOpening,
    opts: BoundAuthOptions,
    local_role: &str,
) -> Result<BoundReply, AuthError> {
    let now = peerpact_store::now_ms();
    let peer = opening.verify(now)?;
    if opts.project_id != opening.card.project_id
        || peer.fingerprint == node.identity().fingerprint()
    {
        return Err(invalid("opening project or identity mismatch"));
    }
    crate::roster::enforce_re_admission_allowed_at(&node.store, &opts.project_id, &peer, now)
        .await
        .map_err(|_| invalid("membership revoked, expired, or unauthorized for project"))?;
    crate::roster::enforce_re_admission_allowed_at(
        &node.store,
        &opts.project_id,
        &node.public_identity(),
        now,
    )
    .await
    .map_err(|_| invalid("local node membership revoked, expired, or unauthorized for project"))?;
    let responder = fresh_card(
        node,
        opts,
        now,
        opening
            .card
            .expires_at_ms
            .ok_or_else(|| invalid("missing expiry"))?,
    )?;
    let reply = BoundReply {
        format: REPLY_VERSION.to_owned(),
        opening: opening.clone(),
        signature: hex::encode(
            node.identity()
                .sign(&signed_bytes(REPLY_VERSION, &(opening, &responder))?),
        ),
        responder,
    };
    reply.verify(now)?;
    let session = Session::establish_salted_static(node.identity(), &peer, &reply.session_salt()?)
        .map_err(|_| invalid("bound session setup failed"))?;
    node.commit_bound_fresh(&peer, &opening.card, local_role, &reply, session, false)
        .await
}

/// Accept a reply addressed to this node's exact unspent opening.
/// Exact repeated imports are idempotent, never reset a session.
///
/// # Errors
///
/// Invalid/expired or incorrectly addressed replies, consumed opening, changed
/// local role, existing membership/session, revoked peer or store failure.
pub async fn import_bound_reply(
    node: &Node,
    reply: &BoundReply,
    project_id: &str,
    local_role: &str,
) -> Result<(), AuthError> {
    let now = peerpact_store::now_ms();
    let (opener, peer) = reply.verify(now)?;
    if opener != node.public_identity() || project_id != reply.responder.project_id {
        return Err(invalid("reply addressed to another identity or project"));
    }
    crate::roster::enforce_re_admission_allowed_at(&node.store, project_id, &peer, now)
        .await
        .map_err(|_| invalid("membership revoked, expired, or unauthorized for project"))?;
    crate::roster::enforce_re_admission_allowed_at(
        &node.store,
        project_id,
        &node.public_identity(),
        now,
    )
    .await
    .map_err(|_| invalid("local node membership revoked, expired, or unauthorized for project"))?;
    let session = Session::establish_salted_static(node.identity(), &peer, &reply.session_salt()?)
        .map_err(|_| invalid("bound session setup failed"))?;
    node.commit_bound_fresh(&peer, &reply.responder, local_role, reply, session, true)
        .await?;
    crate::route_set::offer_after_bound_import(node, project_id, &peer.fingerprint.to_hex()).await;
    Ok(())
}
