//! Private local projection of authenticated committed direct-wake Board posts.
//! This module never dispatches a model or interprets Board prose as authority.
use peerpact_crypto::PublicIdentity;
use peerpact_store::{NewMessage, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Row, Sqlite, Transaction};

use crate::{bound_auth::BoundRecord, peer::frame::DirectWakeTarget, tools::Node};

const DAY: i64 = 86_400_000;
const SCOPE: &str = "board-read-only";
const SOURCE: &str = "authenticated-committed-board-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FullKey {
    signing_key: String,
    static_key: String,
}

impl From<&PublicIdentity> for FullKey {
    fn from(p: &PublicIdentity) -> Self {
        Self {
            signing_key: p.signing_key.clone(),
            static_key: p.static_key.clone(),
        }
    }
}

fn valid_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn role_allowed(role: &str) -> bool {
    matches!(role, "collaborator" | "owner")
}
fn valid_key(k: &FullKey) -> bool {
    valid_hex(&k.signing_key, 64) && valid_hex(&k.static_key, 64)
}
fn nonce() -> String {
    hex::encode(crate::manual_auth::generate_epoch_salt())
}

/// Only the actual frame-open boundary may construct authentication provenance.
#[derive(Debug)]
pub(crate) struct AuthenticatedBoard {
    pub(crate) identity: PublicIdentity,
    pub(crate) role: String,
    pub(crate) project_id: String,
    pub(crate) frame_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Grant {
    schema: u32,
    enabled: bool,
    grant_id: String,
    project_id: String,
    session_id: String,
    local: FullKey,
    senders: Vec<FullKey>,
    scope: String,
    expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    conversation: Option<ConversationScope>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConversationScope {
    conversation_id: String,
    provider: String,
}

impl Grant {
    fn valid(&self, node: &Node, now: i64) -> bool {
        self.schema == 1
            && self.enabled
            && valid_id(&self.grant_id)
            && valid_id(&self.project_id)
            && valid_id(&self.session_id)
            && self.conversation.as_ref().is_none_or(|c| {
                crate::conversation::valid_id(&c.conversation_id)
                    && crate::conversation::valid_provider(&c.provider)
            })
            && self.scope == SCOPE
            && self.local == FullKey::from(&node.public_identity())
            && valid_key(&self.local)
            && self.expires_at_ms > now
            && self.expires_at_ms <= now.saturating_add(DAY)
            && !self.senders.is_empty()
            && self.senders.len() <= 50
            && self
                .senders
                .iter()
                .all(|s| valid_key(s) && s.signing_key != self.local.signing_key)
            && self.senders.iter().enumerate().all(|(i, s)| {
                self.senders[..i]
                    .iter()
                    .all(|p| p.signing_key != s.signing_key)
            })
    }
    fn conversation_id(&self) -> Option<&str> {
        self.conversation
            .as_ref()
            .map(|c| c.conversation_id.as_str())
    }
    async fn validate_binding(&self, node: &Node) -> WakeResult<()> {
        if let Some(c) = &self.conversation {
            crate::conversation::validate_wake_binding(
                node,
                &self.project_id,
                &c.conversation_id,
                &c.provider,
                &self.session_id,
            )
            .await?;
        }
        Ok(())
    }
    async fn validate_sender(&self, node: &Node, sender: &PublicIdentity) -> WakeResult<()> {
        if let Some(c) = &self.conversation {
            crate::conversation::authorize_member_locked(
                node,
                &self.project_id,
                &c.conversation_id,
                &sender.fingerprint.to_hex(),
            )
            .await?;
        }
        Ok(())
    }
    fn allows(&self, sender: &PublicIdentity) -> bool {
        self.senders.contains(&FullKey::from(sender))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GrantScope {
    grant_id: String,
    session_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectionQuery {
    grant_id: String,
    session_id: String,
    #[serde(default)]
    after: i64,
    #[serde(default)]
    wait_ms: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Claim {
    grant_id: String,
    session_id: String,
    projection_seq: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReservedCheck {
    grant_id: String,
    session_id: String,
    projection_seq: i64,
    claim_nonce: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Settlement {
    grant_id: String,
    session_id: String,
    projection_seq: i64,
    claim_nonce: String,
    status: String,
}

pub(crate) fn enabled(node: &Node) -> bool {
    node.direct_wake_enabled && !node.kill_switch.is_engaged()
}

type WakeResult<T> = Result<T, peerpact_proto::ErrorCode>;
fn blocked() -> peerpact_proto::ErrorCode {
    peerpact_proto::ErrorCode::ConsentRequired
}
fn db_error<T>(_error: T) -> peerpact_proto::ErrorCode {
    peerpact_proto::ErrorCode::HashMismatch
}

/// Explicit owner-bound control request; not exposed as an MCP tool. A grant id
/// is single-use, and replacing a grant revokes its history permanently.
pub(crate) async fn install_grant(node: &Node, grant: Grant) -> WakeResult<()> {
    let now = peerpact_store::now_ms();
    if !enabled(node) || !grant.valid(node, now) {
        return Err(blocked());
    }
    let _guard = node.auth_membership_lock.lock().await;
    grant.validate_binding(node).await?;
    if grant.conversation.is_some() {
        for sender in &grant.senders {
            let key: [u8; 32] = hex::decode(&sender.signing_key)
                .map_err(db_error)?
                .try_into()
                .map_err(db_error)?;
            let fp = peerpact_crypto::fingerprint_of(&key).to_hex();
            let live = node
                .live_peer_session_status(&fp)
                .filter(|s| {
                    !s.revoked
                        && s.has_session
                        && s.project_id == grant.project_id
                        && FullKey::from(&s.identity) == *sender
                })
                .ok_or_else(blocked)?;
            grant.validate_sender(node, &live.identity).await?;
        }
    }
    let mut tx = node.store.pool().begin().await.map_err(db_error)?;
    sqlx::query(
        "UPDATE direct_wake_grants SET revoked_at=? WHERE project_id=? AND conversation_id IS ? AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(&grant.project_id)
    .bind(grant.conversation_id())
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    let raw = serde_json::to_string(&grant).map_err(db_error)?;
    sqlx::query("INSERT INTO direct_wake_grants(grant_id,project_id,session_id,grant_json,expires_at,conversation_id) VALUES(?,?,?,?,?,?)")
        .bind(&grant.grant_id).bind(&grant.project_id).bind(&grant.session_id).bind(raw).bind(grant.expires_at_ms).bind(grant.conversation_id())
        .execute(&mut *tx).await.map_err(db_error)?;
    if !enabled(node) {
        return Err(blocked());
    }
    tx.commit().await.map_err(db_error)?;
    node.direct_wake_notify.notify_waiters();
    Ok(())
}

pub(crate) async fn revoke_grant(node: &Node, scope: GrantScope) -> WakeResult<()> {
    if !valid_id(&scope.grant_id) || !valid_id(&scope.session_id) {
        return Err(blocked());
    }
    let _guard = node.auth_membership_lock.lock().await;
    let changed=sqlx::query("UPDATE direct_wake_grants SET revoked_at=? WHERE grant_id=? AND session_id=? AND revoked_at IS NULL")
        .bind(peerpact_store::now_ms()).bind(scope.grant_id).bind(scope.session_id)
        .execute(node.store.pool()).await.map_err(db_error)?.rows_affected();
    node.direct_wake_notify.notify_waiters();
    if changed == 1 {
        Ok(())
    } else {
        Err(blocked())
    }
}

async fn active_grant(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    project: &str,
    conversation: Option<&str>,
    now: i64,
) -> Result<Option<Grant>, StoreError> {
    let raw: Option<String>=sqlx::query_scalar("SELECT grant_json FROM direct_wake_grants WHERE project_id=? AND conversation_id IS ? AND revoked_at IS NULL AND expires_at>?")
        .bind(project).bind(conversation).bind(now).fetch_optional(&mut **tx).await?;
    Ok(raw
        .and_then(|s| serde_json::from_str::<Grant>(&s).ok())
        .filter(|g| {
            g.project_id == project && g.conversation_id() == conversation && g.valid(node, now)
        }))
}

/// Exact historical signed bound-v2 transcript and current pin/role; expiration
/// was enforced at pairing. Reverify at the final millisecond of the original
/// signed card lifetime solely to check historical signatures (not re-pair).
pub(crate) async fn bound_pin(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    project: &str,
    peer: &PublicIdentity,
    role: &str,
) -> Result<bool, StoreError> {
    if !role_allowed(role) {
        return Ok(false);
    }
    let fp = peer.fingerprint.to_hex();
    let pubkey = match hex::decode(&peer.signing_key) {
        Ok(k) => k,
        Err(_) => return Ok(false),
    };
    let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE project_id=? AND fingerprint=? AND pubkey=? AND trust_state='pinned' AND role=?")
        .bind(project).bind(&fp).bind(pubkey).bind(role).fetch_one(&mut **tx).await?;
    if count != 1 {
        return Ok(false);
    }
    let marker: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
        .bind(format!("bound_pair.v2.{fp}"))
        .fetch_optional(&mut **tx)
        .await?;
    let Some(record) = marker.and_then(|s| serde_json::from_str::<BoundRecord>(&s).ok()) else {
        return Ok(false);
    };
    let Some(exp) = record.reply.responder().expires_at_ms else {
        return Ok(false);
    };
    let Some(at) = exp.checked_sub(1) else {
        return Ok(false);
    };
    let Ok((a, b)) = record.reply.verify(at) else {
        return Ok(false);
    };
    let own = node.public_identity();
    Ok(record.local_role == role
        && record.reply.opening().issuer().project_id == project
        && record.reply.responder().project_id == project
        && ((a == *peer && b == own) || (b == *peer && a == own)))
}

/// Outgoing explicit target argument accepts only exact full public signing key
/// plus a paired unicast identity. Never inferred from text/mentions.
pub(crate) fn target_for(
    node: &Node,
    project: &str,
    to: Option<&str>,
    raw: &str,
) -> WakeResult<DirectWakeTarget> {
    let key = raw
        .strip_prefix('@')
        .filter(|k| valid_hex(k, 64))
        .ok_or_else(blocked)?;
    let fp = to.ok_or_else(blocked)?;
    let s = node
        .live_peer_session_status(fp)
        .filter(|s| !s.revoked && s.has_session && s.project_id == project)
        .ok_or_else(blocked)?;
    if s.identity.signing_key != key {
        return Err(blocked());
    }
    Ok(DirectWakeTarget {
        signing_key: s.identity.signing_key,
        static_key: s.identity.static_key,
        nonce: nonce(),
    })
}

/// Commit the ordinary inbound Board row and an opt-in private projection in
/// the *same* SQLite transaction. Legacy/unqualified posts use the original
/// insertion path. Duplicate messages and duplicate signed nonces do not wake.
pub(crate) async fn insert_board(
    node: &Node,
    message: &NewMessage<'_>,
    target: Option<&DirectWakeTarget>,
    authenticated: Option<&AuthenticatedBoard>,
    original: &crate::peer::frame::PeerFrame,
) -> Result<bool, StoreError> {
    let receipt = crate::board_receipt::persistence::InboundReceipt::for_authenticated_board(
        node,
        original,
        authenticated,
    );
    let (Some(target), Some(auth)) = (target, authenticated) else {
        return crate::graph_observation::insert_inbound(
            node,
            message,
            authenticated,
            receipt.as_ref(),
        )
        .await;
    };
    if !enabled(node)
        || !valid_hex(&target.nonce, 32)
        || !valid_hex(&auth.frame_digest, 64)
        || auth.project_id != message.project_id
        || auth.identity.fingerprint.to_hex() != message.author_fp
        || !valid_id(message.msg_id)
        || target.signing_key != node.public_identity().signing_key
        || target.static_key != node.public_identity().static_key
        || !role_allowed(&auth.role)
    {
        return crate::graph_observation::insert_inbound(
            node,
            message,
            authenticated,
            receipt.as_ref(),
        )
        .await;
    }
    // Older v1-only test replicas remain unaffected. Production daemon opens
    // with additive migrations before enabling this profile.
    if node.store.additive_schema_version().await? < 6 {
        return crate::graph_observation::insert_inbound(
            node,
            message,
            authenticated,
            receipt.as_ref(),
        )
        .await;
    }
    let now = peerpact_store::now_ms();
    let body: Value = serde_json::from_str(message.body_json).unwrap_or(Value::Null);
    let conversation = body
        .get("thread_id")
        .and_then(Value::as_str)
        .filter(|s| crate::conversation::reserved_thread(Some(s)));
    // Managed Board authorization holds membership lock through insert;
    // check exact local mapping before starting SQLite writer transaction.
    let managed_allowed = if let Some(id) = conversation {
        let raw: Option<String> = sqlx::query_scalar("SELECT grant_json FROM direct_wake_grants WHERE project_id=? AND conversation_id=? AND revoked_at IS NULL AND expires_at>?")
            .bind(message.project_id).bind(id).bind(now).fetch_optional(node.store.pool()).await?;
        if let Some(g) = raw.and_then(|s| serde_json::from_str::<Grant>(&s).ok()) {
            g.conversation_id() == Some(id)
                && g.validate_binding(node).await.is_ok()
                && g.validate_sender(node, &auth.identity).await.is_ok()
        } else {
            false
        }
    } else {
        true
    };
    let membership_ok = if enabled(node) && managed_allowed {
        crate::roster::enforce_node_boundary(node, message.project_id, &auth.identity)
            .await
            .is_ok()
    } else {
        false
    };
    let mut tx = node.store.pool().begin().await?;
    // First write acquires the SQLite writer lock before any grant/pin recheck.
    let inserted = crate::graph_observation::insert_row(&mut tx, message).await?;
    let staged = inserted
        && crate::graph_observation::stage_inbound(&mut tx, node, message, authenticated).await?;
    let mut projected = false;
    if inserted && enabled(node) && managed_allowed && membership_ok {
        if let Some(grant) =
            active_grant(&mut tx, node, message.project_id, conversation, now).await?
        {
            if grant.allows(&auth.identity)
                && bound_pin(
                    &mut tx,
                    node,
                    message.project_id,
                    &auth.identity,
                    &auth.role,
                )
                .await?
            {
                // Retain every accepted unique projection until an explicit local
                // operator resolves it. The consumer queue provides backpressure.
                if enabled(node) {
                    projected=sqlx::query("INSERT INTO direct_wake_projections(grant_id,project_id,msg_id,author_fp,author_signing_key,author_static_key,recipient_signing_key,recipient_static_key,role,nonce,frame_digest,received_at,conversation_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING")
                            .bind(&grant.grant_id).bind(message.project_id).bind(message.msg_id).bind(message.author_fp)
                            .bind(&auth.identity.signing_key).bind(&auth.identity.static_key).bind(&target.signing_key)
                            .bind(&target.static_key).bind(&auth.role).bind(&target.nonce).bind(&auth.frame_digest).bind(now).bind(conversation)
                            .execute(&mut *tx).await?.rows_affected()==1;
                }
            }
        }
    }
    if let Some(receipt) = receipt.as_ref() {
        if let Err(err) = receipt.stage(&mut tx, node, message, inserted).await {
            tx.rollback().await?;
            return Err(err);
        }
    }
    tx.commit().await?;
    if staged {
        node.graph_pending
            .store(true, std::sync::atomic::Ordering::Release);
    }
    if projected {
        node.direct_wake_notify.notify_waiters();
    }
    Ok(inserted)
}

async fn read_projections(node: &Node, query: &ProjectionQuery) -> WakeResult<Vec<Value>> {
    if !enabled(node)
        || !valid_id(&query.grant_id)
        || !valid_id(&query.session_id)
        || query.after < 0
    {
        return Err(blocked());
    }
    let _guard = node.auth_membership_lock.lock().await;
    let now = peerpact_store::now_ms();
    let rows=sqlx::query("SELECT p.* FROM direct_wake_projections p JOIN direct_wake_grants g ON g.grant_id=p.grant_id WHERE p.grant_id=? AND g.session_id=? AND p.conversation_id IS g.conversation_id AND g.revoked_at IS NULL AND g.expires_at>? AND p.status='pending' AND p.projection_seq>? ORDER BY p.projection_seq LIMIT 64")
        .bind(&query.grant_id).bind(&query.session_id).bind(now).bind(query.after)
        .fetch_all(node.store.pool()).await.map_err(db_error)?;
    // Do not surface a stale managed candidate after its creator or
    // participant was revoked. The final claim/check repeat this under lock.
    for row in &rows {
        let project: String = row.try_get("project_id").map_err(db_error)?;
        let author_fp: String = row.try_get("author_fp").map_err(db_error)?;
        crate::roster::enforce_identity_membership(&node.store, &project, &node.public_identity())
            .await
            .map_err(|_| blocked())?;
        crate::roster::enforce_peer_fp_membership(&node.store, &project, &author_fp)
            .await
            .map_err(|_| blocked())?;
        let conversation: Option<String> = row.try_get("conversation_id").map_err(db_error)?;
        if conversation.is_some() {
            let seq: i64 = row.try_get("projection_seq").map_err(db_error)?;
            validate_managed_authority(node, &query.grant_id, &query.session_id, seq).await?;
        }
    }
    rows.into_iter()
        .map(|r| -> WakeResult<_> {
            let seq: i64 = r.try_get("projection_seq").map_err(db_error)?;
            let msg_id: String = r.try_get("msg_id").map_err(db_error)?;
            let project: String = r.try_get("project_id").map_err(db_error)?;
            let a: String = r.try_get("author_signing_key").map_err(db_error)?;
            let a_static: String = r.try_get("author_static_key").map_err(db_error)?;
            let b: String = r.try_get("recipient_signing_key").map_err(db_error)?;
            let b_static: String = r.try_get("recipient_static_key").map_err(db_error)?;
            let role: String = r.try_get("role").map_err(db_error)?;
            let received_at: i64 = r.try_get("received_at").map_err(db_error)?;
            let digest: String = r.try_get("frame_digest").map_err(db_error)?;
            let conversation: Option<String> = r.try_get("conversation_id").map_err(db_error)?;
            let mut candidate =
                json!({"schema":1,"source":SOURCE,"projectionSeq":seq,"messageId":msg_id,
            "projectId":project,"kind":"board.post","author":{"signingKey":a,"staticKey":a_static},
            "recipient":{"signingKey":b,"staticKey":b_static},"role":role,
            "directTarget":format!("@{b}"),"receivedAtMs":received_at,"frameDigest":digest});
            if let Some(id) = conversation { candidate["conversationId"] = json!(id); }
            Ok(candidate)
        })
        .collect()
}

/// Durable cursor catch-up plus notification-backed bounded wait. No model
/// polling, no raw Event stream. Grant revocation notifies waiters immediately.
pub(crate) async fn next(node: &Node, query: ProjectionQuery) -> WakeResult<Vec<Value>> {
    let notified = node.direct_wake_notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let first = read_projections(node, &query).await?;
    if !first.is_empty() || query.wait_ms == 0 {
        return Ok(first);
    }
    let mut killed = node.kill_switch.subscribe();
    if !enabled(node) {
        return Err(blocked());
    }
    tokio::select! {
        _ = tokio::time::timeout(std::time::Duration::from_millis(query.wait_ms.min(240_000)),&mut notified)=>{},
        _ = killed.changed()=>{},
    }
    read_projections(node, &query).await
}

/// A single durable reservation is the final local authority check immediately
/// before an already-owned read-only idle host lease calls a provider. A crash
/// after reservation is uncertain; it must never automatically retry.
pub(crate) async fn claim(node: &Node, request: Claim) -> WakeResult<String> {
    if !enabled(node)
        || !valid_id(&request.grant_id)
        || !valid_id(&request.session_id)
        || request.projection_seq <= 0
    {
        return Err(blocked());
    }
    let _guard = node.auth_membership_lock.lock().await;
    validate_managed_authority(
        node,
        &request.grant_id,
        &request.session_id,
        request.projection_seq,
    )
    .await?;
    let now = peerpact_store::now_ms();
    let id = nonce();
    let mut tx = node.store.pool().begin().await.map_err(db_error)?;
    // Reserve only once, inside the writer transaction; rollback below if any
    // current grant, full pin, role, or kill-switch check fails.
    let changed=sqlx::query("UPDATE direct_wake_projections SET status='reserved',claim_nonce=? WHERE projection_seq=? AND grant_id=? AND status='pending' AND EXISTS(SELECT 1 FROM direct_wake_grants g WHERE g.grant_id=direct_wake_projections.grant_id AND g.session_id=? AND g.revoked_at IS NULL AND g.expires_at>?) AND NOT EXISTS(SELECT 1 FROM direct_wake_projections r JOIN direct_wake_grants rg ON rg.grant_id=r.grant_id WHERE r.status='reserved' AND rg.session_id=?)")
        .bind(&id).bind(request.projection_seq).bind(&request.grant_id).bind(&request.session_id).bind(now).bind(&request.session_id)
        .execute(&mut *tx).await.map_err(db_error)?.rows_affected();
    if changed != 1 {
        return Err(blocked());
    }
    validate_reserved(
        &mut tx,
        node,
        &request.grant_id,
        &request.session_id,
        request.projection_seq,
        now,
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    Ok(id)
}

async fn validate_managed_authority(
    node: &Node,
    grant_id: &str,
    session_id: &str,
    seq: i64,
) -> WakeResult<()> {
    let row = sqlx::query("SELECT p.conversation_id,p.author_fp,p.author_signing_key,p.author_static_key,g.grant_json FROM direct_wake_projections p JOIN direct_wake_grants g ON g.grant_id=p.grant_id WHERE p.projection_seq=? AND p.grant_id=? AND g.session_id=? AND g.revoked_at IS NULL AND g.expires_at>?")
        .bind(seq).bind(grant_id).bind(session_id).bind(peerpact_store::now_ms()).fetch_one(node.store.pool()).await.map_err(db_error)?;
    let conversation: Option<String> = row.try_get("conversation_id").map_err(db_error)?;
    let raw: String = row.try_get("grant_json").map_err(db_error)?;
    let grant: Grant = serde_json::from_str(&raw).map_err(db_error)?;
    if grant.conversation_id() != conversation.as_deref()
        || !grant.valid(node, peerpact_store::now_ms())
    {
        return Err(blocked());
    }
    if conversation.is_some() {
        grant.validate_binding(node).await?;
        let fp: String = row.try_get("author_fp").map_err(db_error)?;
        let signing: String = row.try_get("author_signing_key").map_err(db_error)?;
        let static_key: String = row.try_get("author_static_key").map_err(db_error)?;
        let live = node
            .live_peer_session_status(&fp)
            .filter(|s| {
                !s.revoked
                    && s.has_session
                    && s.project_id == grant.project_id
                    && s.identity.signing_key == signing
                    && s.identity.static_key == static_key
            })
            .ok_or_else(blocked)?;
        grant.validate_sender(node, &live.identity).await?;
    }
    Ok(())
}

async fn validate_reserved(
    tx: &mut Transaction<'_, Sqlite>,
    node: &Node,
    grant_id: &str,
    session_id: &str,
    projection_seq: i64,
    now: i64,
) -> WakeResult<()> {
    let r=sqlx::query("SELECT project_id,author_fp,author_signing_key,author_static_key,role,conversation_id FROM direct_wake_projections WHERE projection_seq=?")
        .bind(projection_seq).fetch_one(&mut **tx).await.map_err(db_error)?;
    let project: String = r.try_get("project_id").map_err(db_error)?;
    let fp: String = r.try_get("author_fp").map_err(db_error)?;
    let signing: String = r.try_get("author_signing_key").map_err(db_error)?;
    let static_key: String = r.try_get("author_static_key").map_err(db_error)?;
    let role: String = r.try_get("role").map_err(db_error)?;
    let live = node
        .live_peer_session_status(&fp)
        .filter(|s| {
            !s.revoked
                && s.has_session
                && s.project_id == project
                && s.identity.signing_key == signing
                && s.identity.static_key == static_key
        })
        .ok_or_else(blocked)?;
    let conversation: Option<String> = r.try_get("conversation_id").map_err(db_error)?;
    let grant = active_grant(tx, node, &project, conversation.as_deref(), now)
        .await
        .map_err(db_error)?
        .ok_or_else(blocked)?;
    if grant.grant_id != grant_id
        || grant.session_id != session_id
        || !grant.allows(&live.identity)
        || !bound_pin(tx, node, &project, &live.identity, &role)
            .await
            .map_err(db_error)?
        || crate::roster::enforce_node_boundary_in_tx(tx, node, &project, &live.identity)
            .await
            .is_err()
        || !enabled(node)
    {
        return Err(blocked());
    }
    Ok(())
}

/// Recheck an existing reservation, without creating another launch authority.
/// Host checks immediately before prompt and while its bounded turn is active.
pub(crate) async fn check_reserved(node: &Node, request: ReservedCheck) -> WakeResult<()> {
    if !enabled(node)
        || !valid_id(&request.grant_id)
        || !valid_id(&request.session_id)
        || request.projection_seq <= 0
        || !valid_hex(&request.claim_nonce, 32)
    {
        return Err(blocked());
    }
    let _guard = node.auth_membership_lock.lock().await;
    validate_managed_authority(
        node,
        &request.grant_id,
        &request.session_id,
        request.projection_seq,
    )
    .await?;
    let mut tx = node.store.pool().begin().await.map_err(db_error)?;
    let updated=sqlx::query("UPDATE direct_wake_projections SET status=status WHERE projection_seq=? AND grant_id=? AND status='reserved' AND claim_nonce=?")
        .bind(request.projection_seq).bind(&request.grant_id).bind(&request.claim_nonce).execute(&mut *tx).await.map_err(db_error)?.rows_affected();
    if updated != 1 {
        return Err(blocked());
    }
    validate_reserved(
        &mut tx,
        node,
        &request.grant_id,
        &request.session_id,
        request.projection_seq,
        peerpact_store::now_ms(),
    )
    .await?;
    tx.commit().await.map_err(db_error)?;
    if !enabled(node) {
        return Err(blocked());
    }
    Ok(())
}

/// A separate owner-created capability is scoped to one existing grant/session
/// and only authorizes delivery of one opaque wait notice. Never an MCP arg.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WaitRequest {
    grant_id: String,
    session_id: String,
    capability: String,
    wait_ms: u64,
}
fn wait_key(grant_id: &str) -> String {
    format!("wake_wait.v1.{grant_id}")
}
async fn current_wait_grant(node: &Node, grant_id: &str, session_id: &str) -> WakeResult<Grant> {
    if !enabled(node) || !valid_id(grant_id) || !valid_id(session_id) {
        return Err(blocked());
    }
    let now = peerpact_store::now_ms();
    let raw:Option<String>=sqlx::query_scalar("SELECT grant_json FROM direct_wake_grants WHERE grant_id=? AND session_id=? AND revoked_at IS NULL AND expires_at>?")
        .bind(grant_id).bind(session_id).bind(now).fetch_optional(node.store.pool()).await.map_err(db_error)?;
    let grant: Grant = raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .ok_or_else(blocked)?;
    if grant.grant_id != grant_id || grant.session_id != session_id || !grant.valid(node, now) {
        return Err(blocked());
    }
    grant.validate_binding(node).await?;
    Ok(grant)
}
/// The owner obtains the one-time capability via authenticated loopback control,
/// then provisions a private host-only file. Store only a domain-bound digest.
pub(crate) async fn register_wait(node: &Node, scope: GrantScope) -> WakeResult<String> {
    let _guard = node.auth_membership_lock.lock().await;
    if current_wait_grant(node, &scope.grant_id, &scope.session_id)
        .await?
        .conversation
        .is_some()
    {
        return Err(blocked());
    }
    let token = format!("{}{}", nonce(), nonce());
    let digest = wait_digest(&scope.grant_id, &scope.session_id, &token);
    let count = sqlx::query("INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO NOTHING")
        .bind(wait_key(&scope.grant_id))
        .bind(digest)
        .execute(node.store.pool())
        .await
        .map_err(db_error)?
        .rows_affected();
    if count != 1 || !enabled(node) {
        return Err(blocked());
    }
    Ok(token)
}
fn wait_digest(grant: &str, session: &str, token: &str) -> String {
    blake3::hash(format!("peerpact/authorized-wait/v1\0{grant}\0{session}\0{token}").as_bytes())
        .to_hex()
        .to_string()
}
async fn wait_authority(node: &Node, request: &WaitRequest) -> WakeResult<Grant> {
    use subtle::ConstantTimeEq;
    let grant = current_wait_grant(node, &request.grant_id, &request.session_id).await?;
    if !valid_hex(&request.capability, 64) {
        return Err(blocked());
    }
    let digest = node
        .store
        .get_local(&wait_key(&request.grant_id))
        .await
        .map_err(db_error)?
        .ok_or_else(blocked)?;
    let expected = wait_digest(&request.grant_id, &request.session_id, &request.capability);
    if !bool::from(digest.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(blocked());
    }
    Ok(grant)
}

/// One outstanding bounded wait per exact host session, released on timeout,
/// revocation, cancellation or client disconnect. A durable reservation still
/// prevents duplicates if the process dies after claiming.
struct WaitingSession<'a> {
    node: &'a Node,
    session: String,
}
impl Drop for WaitingSession<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.node.direct_wake_wait_sessions.lock() {
            s.remove(&self.session);
        }
    }
}
fn acquire_wait<'a>(node: &'a Node, session: &str) -> WakeResult<WaitingSession<'a>> {
    let mut sessions = node.direct_wake_wait_sessions.lock().map_err(db_error)?;
    if !sessions.insert(session.to_owned()) {
        return Err(blocked());
    }
    Ok(WaitingSession {
        node,
        session: session.to_owned(),
    })
}

/// Complete only the verified reservation. The receipt records creation of a
/// local wait result, not that the host received it or called a model.
async fn complete_wait(
    node: &Node,
    request: &WaitRequest,
    seq: i64,
    claim_nonce: &str,
) -> WakeResult<()> {
    let _guard = node.auth_membership_lock.lock().await;
    wait_authority(node, request).await?;
    validate_managed_authority(node, &request.grant_id, &request.session_id, seq).await?;
    let mut tx = node.store.pool().begin().await.map_err(db_error)?;
    let now = peerpact_store::now_ms();
    let changed=sqlx::query("UPDATE direct_wake_projections SET status='accepted',settled_at=? WHERE projection_seq=? AND grant_id=? AND claim_nonce=? AND status='reserved'")
        .bind(now).bind(seq).bind(&request.grant_id).bind(claim_nonce).execute(&mut *tx).await.map_err(db_error)?.rows_affected();
    if changed != 1 {
        return Err(blocked());
    }
    validate_reserved(
        &mut tx,
        node,
        &request.grant_id,
        &request.session_id,
        seq,
        now,
    )
    .await?;
    if !enabled(node) {
        return Err(blocked());
    }
    tx.commit().await.map_err(db_error)?;
    if !enabled(node) {
        return Err(blocked());
    }
    Ok(())
}

/// Notification-backed waiting for an already-authorized host turn. Never
/// interprets prose, sends a model request, or creates an infinite task.
pub(crate) async fn wait_once(node: &Node, request: WaitRequest) -> WakeResult<Value> {
    if request.wait_ms > 120_000 {
        return Err(blocked());
    }
    let grant = wait_authority(node, &request).await?;
    if grant.conversation.is_some() {
        return Err(blocked());
    }
    let _lease = acquire_wait(node, &request.session_id)?;
    let remaining = grant.expires_at_ms.saturating_sub(peerpact_store::now_ms());
    if remaining <= 0 {
        return Err(blocked());
    }
    let delay = request.wait_ms.min(remaining as u64);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(delay);
    let mut killed = node.kill_switch.subscribe();
    loop {
        let notified = node.direct_wake_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        wait_authority(node, &request).await?;
        let candidates = read_projections(
            node,
            &ProjectionQuery {
                grant_id: request.grant_id.clone(),
                session_id: request.session_id.clone(),
                after: 0,
                wait_ms: 0,
            },
        )
        .await?;
        if let Some(v) = candidates.first() {
            let seq = v["projectionSeq"].as_i64().ok_or_else(blocked)?;
            let msg = v["messageId"]
                .as_str()
                .filter(|v| valid_id(v))
                .ok_or_else(blocked)?;
            let project = v["projectId"]
                .as_str()
                .filter(|v| valid_id(v))
                .ok_or_else(blocked)?;
            let reservation = claim(
                node,
                Claim {
                    grant_id: request.grant_id.clone(),
                    session_id: request.session_id.clone(),
                    projection_seq: seq,
                },
            )
            .await?;
            if complete_wait(node, &request, seq, &reservation)
                .await
                .is_err()
            {
                let _settled = settle(
                    node,
                    Settlement {
                        grant_id: request.grant_id.clone(),
                        session_id: request.session_id.clone(),
                        projection_seq: seq,
                        claim_nonce: reservation,
                        status: "denied".into(),
                    },
                )
                .await;
                return Err(blocked());
            }
            // No raw prose, auth material, permissions or author key in output.
            return Ok(
                json!({"status":"notice","projectId":project,"messageId":msg,"projectionSeq":seq}),
            );
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(json!({"status":"timeout"}));
        }
        tokio::select! {
            _=tokio::time::sleep_until(deadline)=>{wait_authority(node,&request).await?;return Ok(json!({"status":"timeout"}));},
            _=killed.changed()=>return Err(blocked()),
            _=&mut notified=>{},
        }
    }
}

/// Record only local dispatch receipt. Accepted does not mean task completed.
pub(crate) async fn settle(node: &Node, request: Settlement) -> WakeResult<()> {
    if !valid_id(&request.grant_id)
        || !valid_id(&request.session_id)
        || !valid_hex(&request.claim_nonce, 32)
        || !matches!(request.status.as_str(), "accepted" | "uncertain" | "denied")
    {
        return Err(blocked());
    }
    let changed=sqlx::query("UPDATE direct_wake_projections SET status=?,settled_at=? WHERE projection_seq=? AND grant_id=? AND claim_nonce=? AND status='reserved' AND EXISTS(SELECT 1 FROM direct_wake_grants g WHERE g.grant_id=direct_wake_projections.grant_id AND g.session_id=?)")
        .bind(request.status).bind(peerpact_store::now_ms()).bind(request.projection_seq).bind(request.grant_id)
        .bind(request.claim_nonce).bind(request.session_id).execute(node.store.pool()).await.map_err(db_error)?.rows_affected();
    if changed == 1 {
        Ok(())
    } else {
        Err(blocked())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{
        bound_auth::{import_bound_reply, open_bound_auth, reply_bound_auth, BoundAuthOptions},
        InProcessRelaySink, Ports, SealedFrame,
    };
    use peerpact_crypto::Identity;
    use peerpact_relay::Relay;
    use peerpact_store::Store;
    use std::sync::Arc;
    const PROJECT: &str = "trusted-direct-wake-lab";

    async fn make(dir: &std::path::Path, relay: &Relay, enable: bool) -> Node {
        let mut node = Node::with_identity(
            Store::open_with_additive_migrations(&dir.join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            Identity::generate(),
            None,
            dir.join("blobs"),
        )
        .unwrap();
        node.direct_wake_enabled = enable;
        relay.register_in(PROJECT, &node.device_fp).unwrap();
        node.set_sink(Arc::new(InProcessRelaySink::new(
            relay.clone(),
            node.device_fp.clone(),
        )));
        node
    }
    fn opts() -> BoundAuthOptions {
        BoundAuthOptions {
            project_id: PROJECT.into(),
            display_name: "synthetic".into(),
            peer_endpoint: None,
            relay_url: None,
            ttl_secs: 600,
        }
    }
    fn query() -> ProjectionQuery {
        ProjectionQuery {
            grant_id: "g1".into(),
            session_id: "owned-session".into(),
            after: 0,
            wait_ms: 0,
        }
    }
    fn claim_req(seq: i64) -> Claim {
        Claim {
            grant_id: "g1".into(),
            session_id: "owned-session".into(),
            projection_seq: seq,
        }
    }
    async fn deliver(relay: &Relay, a: &Node, b: &Node, explicit: bool, text: &str) -> SealedFrame {
        let mut args = json!({"project_id":PROJECT,"to":b.device_fp,"text":text});
        if explicit {
            args["wake_target"] = json!(format!("@{}", b.public_identity().signing_key));
        }
        let res = a.call("peerpact_board_post", &args).await;
        assert_eq!(res["ok"], true, "{res}");
        let frames = relay.drain_in(PROJECT, &b.device_fp).unwrap();
        assert_eq!(frames.len(), 1);
        let frame = serde_json::from_slice::<SealedFrame>(&frames[0].ciphertext).unwrap();
        let out = b.handle_inbound_frame(&frame).await.unwrap();
        assert_eq!(out.event.unwrap().body, text);
        relay
            .ack_in(PROJECT, &b.device_fp, frames[0].delivery_seq)
            .unwrap();
        frame
    }
    #[tokio::test]
    async fn managed_wake_only_projects_exact_conversation_and_local_session() {
        use crate::conversation::{execute, Request};
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let a = make(ad.path(), &relay, true).await;
        let b = make(bd.path(), &relay, true).await;
        for (n, d) in [(&a, &ad), (&b, &bd)] {
            assert_eq!(
                n.call(
                    "peerpact_workspace_bind",
                    &json!({"project_id":PROJECT,"abs_root":d.path().to_string_lossy()})
                )
                .await["ok"],
                true
            );
        }
        let opening = open_bound_auth(&a, opts()).await.unwrap();
        let reply = reply_bound_auth(&b, &opening, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&a, &reply, PROJECT, "collaborator")
            .await
            .unwrap();
        let mut ids = Vec::new();
        for (i, local) in ["session-1", "session-2"].iter().enumerate() {
            let created = execute(
                &a,
                Request::Create {
                    project_id: PROJECT.into(),
                    provider: "codex".into(),
                    local_session_id: format!("a-{i}"),
                    title: format!("test-{i}"),
                },
            )
            .await
            .unwrap();
            let conv = created["conversation_id"].as_str().unwrap().to_owned();
            let invite = execute(
                &a,
                Request::Invite {
                    project_id: PROJECT.into(),
                    conversation_id: conv.clone(),
                    recipient_fp: b.device_fp.clone(),
                },
            )
            .await
            .unwrap();
            let joined = execute(
                &b,
                Request::Join {
                    project_id: PROJECT.into(),
                    provider: "codex".into(),
                    local_session_id: (*local).into(),
                    title: format!("test-{i}"),
                    invitation: serde_json::from_value(invite["invitation"].clone()).unwrap(),
                },
            )
            .await
            .unwrap();
            execute(
                &a,
                Request::Import {
                    project_id: PROJECT.into(),
                    card: serde_json::from_value(joined["participant_card"].clone()).unwrap(),
                },
            )
            .await
            .unwrap();
            ids.push(conv);
        }
        let grant = |i: usize, session: &str, name: &str| Grant {
            schema: 1,
            enabled: true,
            grant_id: name.into(),
            project_id: PROJECT.into(),
            session_id: session.into(),
            local: FullKey::from(&b.public_identity()),
            senders: vec![FullKey::from(&a.public_identity())],
            scope: SCOPE.into(),
            expires_at_ms: peerpact_store::now_ms() + 60000,
            conversation: Some(ConversationScope {
                conversation_id: ids[i].clone(),
                provider: "codex".into(),
            }),
        };
        assert!(install_grant(&b, grant(0, "session-2", "wrong"))
            .await
            .is_err());
        let mut wrong_provider = grant(0, "session-1", "wrong-provider");
        wrong_provider.conversation.as_mut().unwrap().provider = "antigravity".into();
        assert!(install_grant(&b, wrong_provider).await.is_err());
        install_grant(&b, grant(0, "session-1", "g1"))
            .await
            .unwrap();
        install_grant(&b, grant(1, "session-2", "g2"))
            .await
            .unwrap();
        let mut legacy = grant(0, "legacy", "legacy");
        legacy.conversation = None;
        install_grant(&b, legacy).await.unwrap();
        let deliver_thread = |i: usize| json!({"project_id":PROJECT,"to":b.device_fp,"thread_id":ids[i],"text":format!("conversation-{i}"),"wake_target":format!("@{}",b.public_identity().signing_key)});
        for (i, expected_id) in ids.iter().enumerate() {
            let result = a.call("peerpact_board_post", &deliver_thread(i)).await;
            assert_eq!(result["ok"], true, "{result}");
            let frames = relay.drain_in(PROJECT, &b.device_fp).unwrap();
            assert_eq!(frames.len(), 1);
            let frame = serde_json::from_slice::<SealedFrame>(&frames[0].ciphertext).unwrap();
            let outcome = b.handle_inbound_frame(&frame).await.unwrap();
            assert_eq!(
                outcome.event.unwrap().thread_id.as_deref(),
                Some(expected_id.as_str())
            );
            relay
                .ack_in(PROJECT, &b.device_fp, frames[0].delivery_seq)
                .unwrap();
        }
        let query = |g: &str, session: &str| ProjectionQuery {
            grant_id: g.into(),
            session_id: session.into(),
            after: 0,
            wait_ms: 0,
        };
        let q1 = next(&b, query("g1", "session-1")).await.unwrap();
        let q2 = next(&b, query("g2", "session-2")).await.unwrap();
        assert_eq!(q1.len(), 1);
        assert_eq!(q2.len(), 1);
        assert_eq!(q1[0]["conversationId"], ids[0]);
        assert_eq!(q2[0]["conversationId"], ids[1]);
        assert!(next(&b, query("g1", "session-2")).await.unwrap().is_empty());
        assert!(next(&b, query("legacy", "legacy"))
            .await
            .unwrap()
            .is_empty());
        let s1 = q1[0]["projectionSeq"].as_i64().unwrap();
        let s2 = q2[0]["projectionSeq"].as_i64().unwrap();
        assert!(claim(
            &b,
            Claim {
                grant_id: "g1".into(),
                session_id: "session-1".into(),
                projection_seq: s2
            }
        )
        .await
        .is_err());
        revoke_grant(
            &b,
            GrantScope {
                grant_id: "g1".into(),
                session_id: "session-1".into(),
            },
        )
        .await
        .unwrap();
        assert!(claim(
            &b,
            Claim {
                grant_id: "g1".into(),
                session_id: "session-1".into(),
                projection_seq: s1
            }
        )
        .await
        .is_err());
        assert!(claim(
            &b,
            Claim {
                grant_id: "g2".into(),
                session_id: "session-2".into(),
                projection_seq: s2
            }
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn actual_two_node_board_commits_one_projection_and_claim() {
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let a = make(ad.path(), &relay, false).await;
        let b = make(bd.path(), &relay, true).await;
        let opening = open_bound_auth(&a, opts()).await.unwrap();
        let reply = reply_bound_auth(&b, &opening, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&a, &reply, PROJECT, "collaborator")
            .await
            .unwrap();
        let grant = Grant {
            schema: 1,
            enabled: true,
            grant_id: "g1".into(),
            project_id: PROJECT.into(),
            session_id: "owned-session".into(),
            local: FullKey::from(&b.public_identity()),
            senders: vec![FullKey::from(&a.public_identity())],
            scope: SCOPE.into(),
            expires_at_ms: peerpact_store::now_ms() + 60000,
            conversation: None,
        };
        install_grant(&b, grant.clone()).await.unwrap();
        // Text containing exact full key, even a direct-looking mention, is not authority.
        deliver(
            &relay,
            &a,
            &b,
            false,
            &format!("@{} pasted prose", b.public_identity().signing_key),
        )
        .await;
        assert!(next(&b, query()).await.unwrap().is_empty());
        let bad=a.call("peerpact_board_post",&json!({"project_id":PROJECT,"text":"no broadcast wake","wake_target":format!("@{}",b.public_identity().signing_key)})).await;
        assert_ne!(bad["ok"], true);
        let frame = deliver(
            &relay,
            &a,
            &b,
            true,
            "private untrusted prose never passed to adapter",
        )
        .await;
        let actual = next(&b, query()).await.unwrap();
        assert_eq!(actual.len(), 1);
        let v = &actual[0];
        assert_eq!(v["author"]["signingKey"], a.public_identity().signing_key);
        assert_eq!(v["recipient"]["staticKey"], b.public_identity().static_key);
        assert_eq!(v["source"], SOURCE);
        assert!(!v.to_string().contains("private untrusted prose"));
        let seq = v["projectionSeq"].as_i64().unwrap();
        let board_count: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE msg_id=?")
            .bind(v["messageId"].as_str().unwrap())
            .fetch_one(b.store.pool())
            .await
            .unwrap();
        assert_eq!(board_count, 1);
        // A transport replay cannot manufacture a second projection.
        let _replay = b.handle_inbound_frame(&frame).await;
        assert_eq!(next(&b, query()).await.unwrap().len(), 1);
        let reservation = claim(&b, claim_req(seq)).await.unwrap();
        assert!(claim(&b, claim_req(seq)).await.is_err());
        let check = || ReservedCheck {
            grant_id: "g1".into(),
            session_id: "owned-session".into(),
            projection_seq: seq,
            claim_nonce: reservation.clone(),
        };
        check_reserved(&b, check()).await.unwrap();
        b.kill_switch.engage();
        assert!(check_reserved(&b, check()).await.is_err());
        b.kill_switch.release();
        // Optional explicit end-to-end mock adapter check, no actual provider.
        if std::env::var_os("PEERPACT_TRUSTED_WAKE_MOCK_TEST").is_some() {
            use std::{
                io::Write,
                process::{Command, Stdio},
            };
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../plugin/scripts/trusted-wake-projection-mock.mjs");
            let mut child = Command::new("node")
                .arg(script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let input = json!({"grant":grant,"candidate":v,"reserved":true});
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.to_string().as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "trusted-board-mock:one-call"
            );
        }
        deliver(&relay, &a, &b, true, "second waits while busy").await;
        let second = next(&b, query()).await.unwrap()[0]["projectionSeq"]
            .as_i64()
            .unwrap();
        assert!(claim(&b, claim_req(second)).await.is_err());
        // Restart exactly the receiving node with its existing local identity and DB.
        // Its prior accepted reservation must not be automatically replayed.
        let sink = b.sink().unwrap();
        let own = Identity::from_secret_bytes(
            &b.identity().signing_secret_bytes(),
            &b.identity().static_secret_bytes(),
        )
        .unwrap();
        drop(b);
        let mut b = Node::with_identity(
            Store::open_with_additive_migrations(&bd.path().join("replica.db"))
                .await
                .unwrap(),
            Ports::default(),
            own,
            None,
            bd.path().join("blobs"),
        )
        .unwrap();
        b.direct_wake_enabled = true;
        b.restore_persisted_sessions().await.unwrap();
        b.set_sink(sink);
        assert_eq!(next(&b, query()).await.unwrap()[0]["projectionSeq"], second);
        assert!(claim(&b, claim_req(seq)).await.is_err());
        assert!(claim(&b, claim_req(second)).await.is_err());
        settle(
            &b,
            Settlement {
                grant_id: "g1".into(),
                session_id: "owned-session".into(),
                projection_seq: seq,
                claim_nonce: reservation,
                status: "accepted".into(),
            },
        )
        .await
        .unwrap();
        b.kill_switch.engage();
        assert!(claim(&b, claim_req(second)).await.is_err());
        b.kill_switch.release();
        revoke_grant(
            &b,
            GrantScope {
                grant_id: "g1".into(),
                session_id: "owned-session".into(),
            },
        )
        .await
        .unwrap();
        assert!(claim(&b, claim_req(second)).await.is_err());
        assert!(next(&b, query()).await.unwrap().is_empty());
        assert!(install_grant(&b, grant).await.is_err());
    }
    #[tokio::test]
    async fn actual_board_via_local_control_to_owned_acp_child() {
        // Explicit opt-in because this test needs Node.js and local sockets.
        if std::env::var_os("PEERPACT_TRUSTED_WAKE_MOCK_TEST").is_none() {
            return;
        }
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let a = make(ad.path(), &relay, false).await;
        let b = Arc::new(make(bd.path(), &relay, true).await);
        let opening = open_bound_auth(&a, opts()).await.unwrap();
        let reply = reply_bound_auth(&b, &opening, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&a, &reply, PROJECT, "collaborator")
            .await
            .unwrap();
        let grant = Grant {
            schema: 1,
            enabled: true,
            grant_id: "child-grant".into(),
            project_id: PROJECT.into(),
            session_id: "owned-test-session".into(),
            local: FullKey::from(&b.public_identity()),
            senders: vec![FullKey::from(&a.public_identity())],
            scope: SCOPE.into(),
            expires_at_ms: peerpact_store::now_ms() + 60000,
            conversation: None,
        };
        install_grant(&b, grant.clone()).await.unwrap();
        deliver(&relay, &a, &b, true, "PRIVATE RAW use secret credentials").await;
        deliver(&relay, &a, &b, true, "second must remain pending").await;
        let q = ProjectionQuery {
            grant_id: grant.grant_id.clone(),
            session_id: grant.session_id.clone(),
            after: 0,
            wait_ms: 0,
        };
        let rows = next(&b, q).await.unwrap();
        assert_eq!(rows.len(), 2);
        let seq = rows[0]["projectionSeq"].as_i64().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let token = nonce();
        let app = crate::server::control_router(crate::server::ApiState::with_control_token(
            b.clone(),
            Some(token.clone()),
        ));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../plugin/scripts/fixtures/owned-acp-single-wake-runner.mjs");
        let input = json!({"grant":grant,"origin":origin,"token":token,"projectionSeq":seq});
        let out = tokio::task::spawn_blocking(move || {
            use std::{
                io::Write,
                process::{Command, Stdio},
            };
            let mut child = Command::new("node")
                .arg(fixture)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.to_string().as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap();
        server.abort();
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "actual-board-owned-acp-child:one-call"
        );
        let states: Vec<(i64, String)> = sqlx::query_as(
            "SELECT projection_seq,status FROM direct_wake_projections ORDER BY projection_seq",
        )
        .fetch_all(b.store.pool())
        .await
        .unwrap();
        assert_eq!(
            states,
            vec![
                (seq, "accepted".to_owned()),
                (
                    rows[1]["projectionSeq"].as_i64().unwrap(),
                    "pending".to_owned()
                )
            ]
        );
    }
    #[tokio::test]
    async fn actual_two_node_authorized_wait_returns_one_opaque_mcp_notice() {
        if std::env::var_os("PEERPACT_TRUSTED_WAKE_MOCK_TEST").is_none() {
            return;
        }
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let a = make(ad.path(), &relay, false).await;
        let b = Arc::new(make(bd.path(), &relay, true).await);
        let opening = open_bound_auth(&a, opts()).await.unwrap();
        let reply = reply_bound_auth(&b, &opening, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&a, &reply, PROJECT, "collaborator")
            .await
            .unwrap();
        let grant = Grant {
            schema: 1,
            enabled: true,
            grant_id: "wait-grant".into(),
            project_id: PROJECT.into(),
            session_id: "waiting-host-session".into(),
            local: FullKey::from(&b.public_identity()),
            senders: vec![FullKey::from(&a.public_identity())],
            scope: SCOPE.into(),
            expires_at_ms: peerpact_store::now_ms() + 60000,
            conversation: None,
        };
        install_grant(&b, grant.clone()).await.unwrap();
        let scope = || GrantScope {
            grant_id: grant.grant_id.clone(),
            session_id: grant.session_id.clone(),
        };
        let capability = register_wait(&b, scope()).await.unwrap();
        assert!(register_wait(&b, scope()).await.is_err());
        let digest = b
            .store
            .get_local(&wait_key(&grant.grant_id))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(digest, capability);
        let req = |ms| WaitRequest {
            grant_id: grant.grant_id.clone(),
            session_id: grant.session_id.clone(),
            capability: capability.clone(),
            wait_ms: ms,
        };
        let mut bad = req(0);
        bad.capability = "0".repeat(64);
        assert!(wait_once(&b, bad).await.is_err());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let token = nonce();
        let app = crate::server::control_router(crate::server::ApiState::with_control_token(
            b.clone(),
            Some(token.clone()),
        ));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let secrets = tempfile::tempdir().unwrap();
        let registration = secrets.path().join("registration.json");
        let control = secrets.path().join("control.token");
        std::fs::write(
            &registration,
            json!({"grantId":grant.grant_id,"sessionId":grant.session_id,"capability":capability})
                .to_string(),
        )
        .unwrap();
        std::fs::write(&control, &token).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&registration, &control] {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../plugin/scripts/fixtures/wake-wait-mcp-runner.mjs");
        let call = tokio::task::spawn_blocking(move || {
            std::process::Command::new("node")
                .arg(fixture)
                .env("PEERPACT_WAKE_WAIT_ENABLED", "1")
                .env("PEERPACT_WAKE_CONTROL_ORIGIN", origin)
                .env("PEERPACT_WAKE_REGISTRATION_FILE", registration)
                .env("PEERPACT_WAKE_CONTROL_TOKEN_FILE", control)
                .output()
                .unwrap()
        });
        // Only the test harness observes the actual outstanding server lease.
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while b.direct_wake_wait_sessions.lock().unwrap().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            wait_once(&b, req(0)).await.is_err(),
            "same session already waiting"
        );
        deliver(&relay, &a, &b, false, "ordinary PRIVATE RAW").await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!call.is_finished(), "ordinary post did not wake");
        deliver(&relay, &a, &b, true, "explicit PRIVATE RAW").await;
        let out = call.await.unwrap();
        server.abort();
        assert!(out.status.success());
        let notice: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(notice["status"], "notice");
        assert!(!notice.to_string().contains("PRIVATE RAW"));
        let row: (String, String) =
            sqlx::query_as("SELECT msg_id,status FROM direct_wake_projections")
                .fetch_one(b.store.pool())
                .await
                .unwrap();
        assert_eq!(notice["messageId"], row.0);
        assert_eq!(row.1, "accepted");
        let pending = tokio::spawn({
            let b = b.clone();
            let r = req(5000);
            async move { wait_once(&b, r).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while b.direct_wake_wait_sessions.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        b.kill_switch.engage();
        assert!(pending.await.unwrap().is_err());
        b.kill_switch.release();
        let pending = tokio::spawn({
            let b = b.clone();
            let r = req(5000);
            async move { wait_once(&b, r).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while b.direct_wake_wait_sessions.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        revoke_grant(&b, scope()).await.unwrap();
        assert!(pending.await.unwrap().is_err());
        assert!(b.direct_wake_wait_sessions.lock().unwrap().is_empty());
        assert!(wait_once(&b, req(0)).await.is_err());
    }

    #[tokio::test]
    async fn timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy() {
        use crate::roster::{
            apply_node_membership_record, pin_project_authority, MembershipRole, MembershipTerm,
            SignedMembershipRecord,
        };
        let relay = Relay::new();
        let ad = tempfile::tempdir().unwrap();
        let bd = tempfile::tempdir().unwrap();
        let cd = tempfile::tempdir().unwrap();
        let auth_id = Identity::generate();
        let a_id = Identity::generate();
        let b_id = Identity::generate();
        let c_id = Identity::generate();

        let make_with = |dir: &std::path::Path, id: &Identity, enable: bool| {
            let own =
                Identity::from_secret_bytes(&id.signing_secret_bytes(), &id.static_secret_bytes())
                    .unwrap();
            let dir_owned = dir.to_path_buf();
            let relay_cloned = relay.clone();
            async move {
                let mut node = Node::with_identity(
                    Store::open_with_additive_migrations(&dir_owned.join("replica.db"))
                        .await
                        .unwrap(),
                    Ports::default(),
                    own,
                    None,
                    dir_owned.join("blobs"),
                )
                .unwrap();
                node.direct_wake_enabled = enable;
                relay_cloned.register_in(PROJECT, &node.device_fp).unwrap();
                node.set_sink(Arc::new(InProcessRelaySink::new(
                    relay_cloned,
                    node.device_fp.clone(),
                )));
                node
            }
        };

        let a = make_with(ad.path(), &a_id, false).await;
        let b = make_with(bd.path(), &b_id, true).await;
        let c = make_with(cd.path(), &c_id, false).await;

        let t0 = peerpact_store::now_ms();
        for node in [&a, &b, &c] {
            pin_project_authority(&node.store, PROJECT, &auth_id.public(), t0)
                .await
                .unwrap();
            for (id_pub, role) in [
                (a.public_identity(), MembershipRole::Collaborator),
                (b.public_identity(), MembershipRole::Collaborator),
                (c.public_identity(), MembershipRole::Collaborator),
            ] {
                let grant = SignedMembershipRecord::create_grant(
                    &auth_id,
                    PROJECT,
                    id_pub,
                    1,
                    t0,
                    MembershipTerm::Days30,
                    role,
                )
                .unwrap();
                apply_node_membership_record(node, &grant).await.unwrap();
            }
        }

        // Pair V2 bound_auth initially as "collaborator" for both a<->b and c<->b.
        let opening = open_bound_auth(&a, opts()).await.unwrap();
        let reply = reply_bound_auth(&b, &opening, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&a, &reply, PROJECT, "collaborator")
            .await
            .unwrap();
        let opening_c = open_bound_auth(&c, opts()).await.unwrap();
        let reply_c = reply_bound_auth(&b, &opening_c, opts(), "collaborator")
            .await
            .unwrap();
        import_bound_reply(&c, &reply_c, PROJECT, "collaborator")
            .await
            .unwrap();

        let policy: crate::graph_observation::Policy = serde_json::from_value(json!({
            "project_id": PROJECT,
            "share_board_edges": true,
            "share_with": [c.public_identity()],
            "accept_from": []
        }))
        .unwrap();
        crate::graph_observation::install_policy(&b, policy)
            .await
            .unwrap();

        // Upgrade both peers from "collaborator" -> "owner" via authority-signed gen-2 grants.
        let t1 = peerpact_store::now_ms().max(t0 + 1);
        let upgrade_a = SignedMembershipRecord::create_grant(
            &auth_id,
            PROJECT,
            a.public_identity(),
            2,
            t1,
            MembershipTerm::Days30,
            MembershipRole::Owner,
        )
        .unwrap();
        let upgrade_b = SignedMembershipRecord::create_grant(
            &auth_id,
            PROJECT,
            b.public_identity(),
            2,
            t1,
            MembershipTerm::Days30,
            MembershipRole::Owner,
        )
        .unwrap();
        apply_node_membership_record(&b, &upgrade_a).await.unwrap();
        apply_node_membership_record(&a, &upgrade_b).await.unwrap();

        // bound_pin and graph_observation::stage_inbound must both recognize the upgraded "owner" role.
        b.ensure_project_and_channel(PROJECT, "general")
            .await
            .unwrap();
        {
            let mut tx = b.store.pool().begin().await.unwrap();
            assert!(
                bound_pin(&mut tx, &b, PROJECT, &a.public_identity(), "owner")
                    .await
                    .unwrap()
            );
            let channel = format!("{PROJECT}:general");
            let msg_id = "upgrade-stage-msg-1";
            let body_json = json!({
                "text": "observe",
                "markers": [{"kind": crate::graph_observation::MARKER}]
            })
            .to_string();
            let digest = hex::encode(blake3::hash(body_json.as_bytes()).as_bytes());
            let new_msg = peerpact_store::NewMessage {
                msg_id,
                project_id: PROJECT,
                channel_id: &channel,
                author_fp: &a.device_fp,
                seq: Some(1),
                kind: "board",
                ref_seq: None,
                created_at: t1,
                body_json: &body_json,
            };
            assert!(crate::graph_observation::insert_row(&mut tx, &new_msg)
                .await
                .unwrap());
            let auth_board = AuthenticatedBoard {
                identity: a.public_identity(),
                role: "owner".to_owned(),
                project_id: PROJECT.to_owned(),
                frame_digest: digest,
            };
            assert!(crate::graph_observation::stage_inbound(
                &mut tx,
                &b,
                &new_msg,
                Some(&auth_board)
            )
            .await
            .unwrap());
            tx.commit().await.unwrap();
        }

        // Install a direct_wake grant on b and deliver a real wake-targeted Board frame under
        // active timed membership (Defect 3: insert_board + validate_reserved must not SQLITE_BUSY).
        let grant = Grant {
            schema: 1,
            enabled: true,
            grant_id: "g1".into(),
            project_id: PROJECT.into(),
            session_id: "owned-session".into(),
            local: FullKey::from(&b.public_identity()),
            senders: vec![FullKey::from(&a.public_identity())],
            scope: SCOPE.into(),
            expires_at_ms: peerpact_store::now_ms() + 60_000,
            conversation: None,
        };
        install_grant(&b, grant).await.unwrap();

        deliver(
            &relay,
            &a,
            &b,
            true,
            "role upgraded wake under pinned timed membership",
        )
        .await;

        let projections = next(&b, query()).await.unwrap();
        assert_eq!(projections.len(), 1);
        let seq = projections[0]["projectionSeq"].as_i64().unwrap();
        let reservation = claim(&b, claim_req(seq)).await.unwrap();
        check_reserved(
            &b,
            ReservedCheck {
                grant_id: "g1".into(),
                session_id: "owned-session".into(),
                projection_seq: seq,
                claim_nonce: reservation,
            },
        )
        .await
        .unwrap();
    }
}
