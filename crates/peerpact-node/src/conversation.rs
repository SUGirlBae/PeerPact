//! Explicit, local-authorized shared conversation invitations and participant
//! bindings. No provider launch, transcript replication, or implicit peer trust.
use peerpact_crypto::{Identity, PublicIdentity};
use peerpact_proto::ErrorCode;
use peerpact_store::event_store::{
    DataClassification, EventDurability, EventProvenance, NewLocalDomainEvent,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tools::Node;

const TTL_MS: i64 = 10 * 60 * 1000;
const MAX_CARD_BYTES: usize = 16 * 1024;
const LOCAL_PREFIX: &str = "conversation.v1.local.";
const REMOTE_PREFIX: &str = "conversation.v1.participant.";

fn deny() -> ErrorCode {
    ErrorCode::ConsentRequired
}
fn storage() -> ErrorCode {
    ErrorCode::HashMismatch
}
fn digest(v: &Value) -> String {
    blake3::hash(v.to_string().as_bytes()).to_hex().to_string()
}
fn valid_project(p: &str) -> bool {
    !p.is_empty() && p.len() <= 128 && p.trim() == p && !p.chars().any(char::is_control)
}
pub(crate) fn valid_id(s: &str) -> bool {
    s.strip_prefix("conv-v1-").is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn valid_handle(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn valid_provider(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 32
        && p.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
fn signed_bytes<T: Serialize>(domain: &[u8], body: &T) -> Result<Vec<u8>, ErrorCode> {
    let mut bytes = domain.to_vec();
    bytes.extend(serde_json::to_vec(body).map_err(|_| storage())?);
    Ok(bytes)
}
fn verify<T: Serialize>(
    identity: &PublicIdentity,
    domain: &[u8],
    body: &T,
    signature: &str,
) -> Result<(), ErrorCode> {
    let sig = hex::decode(signature).map_err(|_| storage())?;
    identity
        .verify(&signed_bytes(domain, body)?, &sig)
        .map_err(|_| storage())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvitationBody {
    project_id: String,
    conversation_id: String,
    creator: PublicIdentity,
    recipient: PublicIdentity,
    issued_at_ms: i64,
    expires_at_ms: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invitation {
    body: InvitationBody,
    signature: String,
}
impl Invitation {
    fn issue(
        id: &Identity,
        project: &str,
        conversation: &str,
        target: PublicIdentity,
        now: i64,
    ) -> Result<Self, ErrorCode> {
        let body = InvitationBody {
            project_id: project.into(),
            conversation_id: conversation.into(),
            creator: id.public(),
            recipient: target,
            issued_at_ms: now,
            expires_at_ms: now.saturating_add(TTL_MS),
        };
        let signature =
            hex::encode(id.sign(&signed_bytes(b"peerpact-conversation-invite-v1:", &body)?));
        Ok(Self { body, signature })
    }
    fn verify(&self, project: &str, now: i64, fresh: bool) -> Result<(), ErrorCode> {
        let b = &self.body;
        if b.project_id != project
            || !valid_project(project)
            || !valid_id(&b.conversation_id)
            || b.issued_at_ms < 0
            || b.issued_at_ms > now.saturating_add(30_000)
            || b.expires_at_ms <= b.issued_at_ms
            || b.expires_at_ms > b.issued_at_ms.saturating_add(TTL_MS)
            || (fresh && b.expires_at_ms <= now)
        {
            return Err(deny());
        }
        verify(
            &b.creator,
            b"peerpact-conversation-invite-v1:",
            b,
            &self.signature,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ParticipantBody {
    invitation: Invitation,
    participant: PublicIdentity,
    provider: String,
    opaque_handle: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ParticipantCard {
    body: ParticipantBody,
    signature: String,
}
impl ParticipantCard {
    fn create(
        id: &Identity,
        invitation: Invitation,
        provider: &str,
        handle: &str,
    ) -> Result<Self, ErrorCode> {
        let body = ParticipantBody {
            invitation,
            participant: id.public(),
            provider: provider.into(),
            opaque_handle: handle.into(),
        };
        let signature = hex::encode(id.sign(&signed_bytes(
            b"peerpact-conversation-participant-v1:",
            &body,
        )?));
        Ok(Self { body, signature })
    }
    fn verify(&self, project: &str, now: i64, fresh: bool) -> Result<(), ErrorCode> {
        self.body.invitation.verify(project, now, fresh)?;
        if self.body.participant != self.body.invitation.body.recipient
            || !valid_provider(&self.body.provider)
            || !valid_handle(&self.body.opaque_handle)
        {
            return Err(deny());
        }
        verify(
            &self.body.participant,
            b"peerpact-conversation-participant-v1:",
            &self.body,
            &self.signature,
        )
    }
    fn scope(&self) -> &InvitationBody {
        &self.body.invitation.body
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalBinding {
    thread_id: String,
    card: ParticipantCard,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Create {
        project_id: String,
        provider: String,
        local_session_id: String,
        title: String,
    },
    Invite {
        project_id: String,
        conversation_id: String,
        recipient_fp: String,
    },
    Join {
        project_id: String,
        provider: String,
        local_session_id: String,
        title: String,
        invitation: Invitation,
    },
    Import {
        project_id: String,
        card: ParticipantCard,
    },
}

async fn project_bound(node: &Node, project: &str) -> Result<(), ErrorCode> {
    if !valid_project(project) {
        return Err(deny());
    }
    let roots: Vec<String> = sqlx::query_scalar("SELECT abs_root FROM workspace_bindings WHERE project_id=? AND device_fp=? AND is_default=1 LIMIT 2")
        .bind(project).bind(&node.device_fp).fetch_all(node.store.pool()).await.map_err(|_|storage())?;
    if roots.len() != 1 || !std::path::Path::new(&roots[0]).is_dir() {
        return Err(deny());
    }
    Ok(())
}
async fn member(node: &Node, project: &str, id: &PublicIdentity) -> Result<(), ErrorCode> {
    if id == &node.public_identity() {
        return Ok(());
    }
    let fp = id.fingerprint.to_hex();
    let pinned = crate::roster::pinned_member(node, project, &fp, false).await?;
    if &pinned != id {
        return Err(deny());
    }
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM peers WHERE project_id=? AND fingerprint=? AND trust_state='pinned'",
    )
    .bind(project)
    .bind(&fp)
    .fetch_optional(node.store.pool())
    .await
    .map_err(|_| storage())?;
    if !matches!(role.as_deref(), Some("owner" | "collaborator")) {
        return Err(deny());
    }
    Ok(())
}
// Raw provider-native ID remains ephemeral local input. The signed handle is
// stable for this machine/project/provider but is not a reusable plaintext ID.
fn handle(node: &Node, project: &str, provider: &str, local: &str) -> Result<String, ErrorCode> {
    if !valid_provider(provider)
        || local.is_empty()
        || local.len() > 512
        || local.chars().any(char::is_control)
    {
        return Err(deny());
    }
    let bytes = signed_bytes(
        b"peerpact-conversation-local-handle-v1:",
        &json!([project, provider, local]),
    )?;
    Ok(blake3::hash(&node.identity().sign(&bytes))
        .to_hex()
        .to_string())
}
fn binding_key(project: &str, provider: &str, handle: &str) -> String {
    format!(
        "{LOCAL_PREFIX}{}",
        digest(&json!([project, provider, handle]))
    )
}
async fn existing(node: &Node, key: &str) -> Result<Option<LocalBinding>, ErrorCode> {
    node.store
        .get_local(key)
        .await
        .map_err(|_| storage())?
        .map(|v| serde_json::from_str(&v).map_err(|_| storage()))
        .transpose()
}
async fn local_conversation_rows(
    node: &Node,
    project: &str,
    id: &str,
) -> Result<Vec<LocalBinding>, ErrorCode> {
    if !valid_id(id) {
        return Err(deny());
    }
    let raws=sqlx::query_scalar::<_,String>("SELECT v FROM local_device WHERE k LIKE 'conversation.v1.local.%' AND json_valid(v) AND json_extract(v,'$.card.body.invitation.body.project_id')=? AND json_extract(v,'$.card.body.invitation.body.conversation_id')=? ORDER BY k LIMIT 65")
        .bind(project).bind(id).fetch_all(node.store.pool()).await.map_err(|_|storage())?;
    if raws.len() > 64 {
        return Err(deny());
    }
    let mut out: Vec<LocalBinding> = Vec::with_capacity(raws.len());
    for raw in raws {
        let binding: LocalBinding = serde_json::from_str(&raw).map_err(|_| storage())?;
        binding
            .card
            .verify(project, peerpact_store::now_ms(), false)?;
        if binding.card.body.participant != node.public_identity()
            || out
                .first()
                .is_some_and(|first| first.card.scope().creator != binding.card.scope().creator)
        {
            return Err(deny());
        }
        out.push(binding);
    }
    Ok(out)
}
async fn local_conversation(
    node: &Node,
    project: &str,
    id: &str,
) -> Result<LocalBinding, ErrorCode> {
    local_conversation_rows(node, project, id)
        .await?
        .into_iter()
        .next()
        .ok_or_else(deny)
}

async fn bind(
    node: &Node,
    key: &str,
    card: ParticipantCard,
    title: &str,
) -> Result<Value, ErrorCode> {
    if title.trim().is_empty() || title.len() > 256 || title.chars().any(char::is_control) {
        return Err(deny());
    }
    crate::manual_auth::scan_secrets(title).map_err(|_| deny())?;
    let project = &card.scope().project_id;
    let conversation = &card.scope().conversation_id;
    let thread_id = format!(
        "conversation-thread-{}",
        digest(&json!([project, conversation, card.body.opaque_handle]))
    );
    let binding = LocalBinding {
        thread_id: thread_id.clone(),
        card,
    };
    let encoded = serde_json::to_string(&binding).map_err(|_| storage())?;
    let ev = NewLocalDomainEvent {
        event_id: format!("evt.{thread_id}"),
        schema_version: 1,
        event_type: "thread.opened".into(),
        occurred_at: peerpact_store::now_ms(),
        origin_device_fp: node.device_fp.clone(),
        actor_fp: node.device_fp.clone(),
        team_session_id: String::new(),
        stream_kind: "thread".into(),
        stream_id: thread_id.clone(),
        expected_stream_version: 0,
        causation_id: String::new(),
        correlation_id: String::new(),
        idempotency_key: format!("conversation.bind.{thread_id}"),
        policy_epoch: 0,
        lifecycle_generation: 0,
        data_classification: DataClassification::PublicLocal,
        provenance: EventProvenance::Derived,
        durability: EventDurability::Durable,
        payload: json!({"thread_id":thread_id,"project_id":binding.card.scope().project_id,"title":title}),
        metadata: json!({}),
        raw_hash: None,
    };
    node.store
        .append_conversation_binding_and_project(&ev, key, &encoded)
        .await
        .map_err(|_| storage())?;
    Ok(
        json!({"thread_id":binding.thread_id,"conversation_id":binding.card.scope().conversation_id,"participant_card":binding.card,"local_only":true}),
    )
}
fn binding_response(b: LocalBinding) -> Value {
    json!({"thread_id":b.thread_id,"conversation_id":b.card.scope().conversation_id,"participant_card":b.card,"local_only":true})
}

pub(crate) async fn execute(node: &Node, req: Request) -> Result<Value, ErrorCode> {
    node.kill_switch.guard()?;
    let _guard = node.auth_membership_lock.lock().await;
    let now = peerpact_store::now_ms();
    match req {
        Request::Create {
            project_id,
            provider,
            local_session_id,
            title,
        } => {
            project_bound(node, &project_id).await?;
            let h = handle(node, &project_id, &provider, &local_session_id)?;
            let key = binding_key(&project_id, &provider, &h);
            if let Some(old) = existing(node, &key).await? {
                old.card.verify(&project_id, now, false)?;
                if old.card.scope().creator != node.public_identity()
                    || old.card.body.participant != node.public_identity()
                {
                    return Err(deny());
                }
                return Ok(binding_response(old));
            }
            let id = format!("conv-v1-{}", hex::encode(rand::random::<[u8; 16]>()));
            let invite = Invitation::issue(
                node.identity(),
                &project_id,
                &id,
                node.public_identity(),
                now,
            )?;
            let card = ParticipantCard::create(node.identity(), invite, &provider, &h)?;
            bind(node, &key, card, &title).await
        }
        Request::Invite {
            project_id,
            conversation_id,
            recipient_fp,
        } => {
            project_bound(node, &project_id).await?;
            let local = local_conversation(node, &project_id, &conversation_id).await?;
            if local.card.scope().creator != node.public_identity() {
                return Err(deny());
            }
            let target =
                crate::roster::pinned_member(node, &project_id, &recipient_fp, false).await?;
            member(node, &project_id, &target).await?;
            let invite =
                Invitation::issue(node.identity(), &project_id, &conversation_id, target, now)?;
            Ok(json!({"conversation_id":conversation_id,"invitation":invite,"local_only":true}))
        }
        Request::Join {
            project_id,
            provider,
            local_session_id,
            title,
            invitation,
        } => {
            project_bound(node, &project_id).await?;
            invitation.verify(&project_id, now, true)?;
            if invitation.body.recipient != node.public_identity() {
                return Err(deny());
            }
            member(node, &project_id, &invitation.body.creator).await?;
            let h = handle(node, &project_id, &provider, &local_session_id)?;
            let key = binding_key(&project_id, &provider, &h);
            if let Some(old) = existing(node, &key).await? {
                old.card.verify(&project_id, now, false)?;
                if old.card.scope().conversation_id != invitation.body.conversation_id
                    || old.card.scope().creator != invitation.body.creator
                    || old.card.body.participant != node.public_identity()
                {
                    return Err(deny());
                }
                if old.card.body.invitation == invitation {
                    return Ok(binding_response(old));
                }
                // Fresh creator-signed invitation for the same immutable binding.
                // Keep the original accepted record; return freshly signed proof only.
                let renewed = ParticipantCard::create(node.identity(), invitation, &provider, &h)?;
                return Ok(
                    json!({"thread_id":old.thread_id,"conversation_id":renewed.scope().conversation_id,"participant_card":renewed,"local_only":true}),
                );
            }
            let existing =
                local_conversation_rows(node, &project_id, &invitation.body.conversation_id)
                    .await?;
            if existing.len() >= 64
                || existing
                    .first()
                    .is_some_and(|row| row.card.scope().creator != invitation.body.creator)
            {
                return Err(deny());
            }
            let card = ParticipantCard::create(node.identity(), invitation, &provider, &h)?;
            bind(node, &key, card, &title).await
        }
        Request::Import { project_id, card } => {
            project_bound(node, &project_id).await?;
            card.verify(&project_id, now, true)?;
            member(node, &project_id, &card.scope().creator).await?;
            member(node, &project_id, &card.body.participant).await?;
            let local =
                local_conversation(node, &project_id, &card.scope().conversation_id).await?;
            if local.card.scope().creator != card.scope().creator {
                return Err(deny());
            }
            if card.body.participant == node.public_identity() {
                return Err(deny());
            }
            let key = format!(
                "{REMOTE_PREFIX}{}",
                digest(&json!([
                    project_id,
                    card.body.participant,
                    card.body.provider,
                    card.body.opaque_handle
                ]))
            );
            if let Some(raw) = node.store.get_local(&key).await.map_err(|_| storage())? {
                let old: ParticipantCard = serde_json::from_str(&raw).map_err(|_| storage())?;
                old.verify(&project_id, now, false)?;
                if old.scope().conversation_id != card.scope().conversation_id
                    || old.scope().creator != card.scope().creator
                    || old.body.participant != card.body.participant
                    || old.body.provider != card.body.provider
                    || old.body.opaque_handle != card.body.opaque_handle
                {
                    return Err(deny());
                }
                return Ok(
                    json!({"conversation_id":card.scope().conversation_id,"participant_fp":card.body.participant.fingerprint.to_hex(),"local_only":true}),
                );
            }
            let count:i64=sqlx::query_scalar("SELECT count(*) FROM local_device WHERE k LIKE 'conversation.v1.participant.%' AND json_valid(v) AND json_extract(v,'$.body.invitation.body.project_id')=? AND json_extract(v,'$.body.invitation.body.conversation_id')=?")
                .bind(&project_id).bind(&card.scope().conversation_id).fetch_one(node.store.pool()).await.map_err(|_|storage())?;
            if count >= 64 {
                return Err(deny());
            }
            let encoded = serde_json::to_string(&card).map_err(|_| storage())?;
            if encoded.len() > MAX_CARD_BYTES {
                return Err(deny());
            }
            sqlx::query("INSERT INTO local_device (k,v) VALUES (?,?) ON CONFLICT(k) DO NOTHING")
                .bind(&key)
                .bind(&encoded)
                .execute(node.store.pool())
                .await
                .map_err(|_| storage())?;
            let stored = node
                .store
                .get_local(&key)
                .await
                .map_err(|_| storage())?
                .ok_or_else(storage)?;
            if stored != encoded {
                return Err(deny());
            }
            Ok(
                json!({"conversation_id":card.scope().conversation_id,"participant_fp":card.body.participant.fingerprint.to_hex(),"local_only":true}),
            )
        }
    }
}

/// Read one local thread's explicit signed conversation association (no native
/// provider ID or capability token in the result).
pub(crate) async fn catalog_conversation(
    node: &Node,
    project: &str,
    thread: &str,
) -> Result<Option<Value>, ErrorCode> {
    let rows=sqlx::query_scalar::<_,String>("SELECT v FROM local_device WHERE k LIKE 'conversation.v1.local.%' AND json_valid(v) AND json_extract(v,'$.card.body.invitation.body.project_id')=? AND json_extract(v,'$.thread_id')=? LIMIT 2")
        .bind(project).bind(thread).fetch_all(node.store.pool()).await.map_err(|_|storage())?;
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1 {
        return Err(storage());
    }
    let local: LocalBinding = serde_json::from_str(&rows[0]).map_err(|_| storage())?;
    local
        .card
        .verify(project, peerpact_store::now_ms(), false)?;
    if local.card.body.participant != node.public_identity() {
        return Err(deny());
    }
    let conversation_id = &local.card.scope().conversation_id;
    let _guard = node.auth_membership_lock.lock().await;
    let creator_available = member(node, project, &local.card.scope().creator)
        .await
        .is_ok();
    let mut participants = vec![
        json!({"fingerprint":node.device_fp,"local":true,"provider":local.card.body.provider}),
    ];
    if creator_available && local.card.scope().creator != node.public_identity() {
        participants.push(json!({"fingerprint":local.card.scope().creator.fingerprint.to_hex(),"creator":true,"local":false}));
    }
    let remote=sqlx::query_scalar::<_,String>("SELECT v FROM local_device WHERE k LIKE 'conversation.v1.participant.%' AND json_valid(v) AND json_extract(v,'$.body.invitation.body.project_id')=? AND json_extract(v,'$.body.invitation.body.conversation_id')=? ORDER BY k LIMIT 64")
        .bind(project).bind(conversation_id).fetch_all(node.store.pool()).await.map_err(|_|storage())?;
    if creator_available {
        for raw in remote {
            let card: ParticipantCard = serde_json::from_str(&raw).map_err(|_| storage())?;
            if card
                .verify(project, peerpact_store::now_ms(), false)
                .is_ok()
                && card.scope().creator == local.card.scope().creator
                && member(node, project, &card.body.participant).await.is_ok()
            {
                participants.push(json!({"fingerprint":card.body.participant.fingerprint.to_hex(),"provider":card.body.provider,"local":false}));
            }
        }
    }
    Ok(Some(
        json!({"conversation_id":conversation_id,"provider":local.card.body.provider,
        "opaque_handle":local.card.body.opaque_handle,"creator_available":creator_available,"participants":participants}),
    ))
}

pub(crate) fn reserved_thread(id: Option<&str>) -> bool {
    id.is_some_and(|value| value.starts_with("conv-v1-"))
}

// An explicitly joined conversation and verified peer membership are required
// before a managed conversation Board message is accepted. Legacy project
// threads are untouched. Creator is inherently a participant of their signed
// invitation; other participants must have been imported explicitly.
pub(crate) async fn authorize_board_peer<'a>(
    node: &'a Node,
    project: &str,
    conversation: &str,
    peer: &str,
) -> Result<tokio::sync::MutexGuard<'a, ()>, ErrorCode> {
    // Receive paths already hold the peer's inbound lock. Authentication
    // mutations take membership then inbound lock; waiting here would invert
    // that order. Defer instead, preserving the existing retry semantics.
    let guard = node
        .auth_membership_lock
        .try_lock()
        .map_err(|_| ErrorCode::RateLimited)?;
    authorize_member_locked(node, project, conversation, peer).await?;
    Ok(guard)
}

/// Caller must hold auth_membership_lock through its authorized mutation.
pub(crate) async fn authorize_member_locked(
    node: &Node,
    project: &str,
    conversation: &str,
    peer: &str,
) -> Result<(), ErrorCode> {
    let local = local_conversation(node, project, conversation).await?;
    member(node, project, &local.card.scope().creator).await?;
    let pinned = crate::roster::pinned_member(node, project, peer, false).await?;
    member(node, project, &pinned).await?;
    if pinned == local.card.scope().creator {
        return Ok(());
    }
    let rows=sqlx::query_scalar::<_,String>("SELECT v FROM local_device WHERE k LIKE 'conversation.v1.participant.%' AND json_valid(v) AND json_extract(v,'$.body.invitation.body.project_id')=? AND json_extract(v,'$.body.invitation.body.conversation_id')=? AND json_extract(v,'$.body.participant.signing_key')=? LIMIT 64")
        .bind(project).bind(conversation).bind(&pinned.signing_key).fetch_all(node.store.pool()).await.map_err(|_|storage())?;
    for raw in rows {
        let card: ParticipantCard = serde_json::from_str(&raw).map_err(|_| storage())?;
        card.verify(project, peerpact_store::now_ms(), false)?;
        if card.body.participant == pinned && card.scope().creator == local.card.scope().creator {
            return Ok(());
        }
    }
    Err(deny())
}

/// An owner-local native provider session must match its exact previously
/// created or joined signed binding. No search by a bare local ID or name.
pub(crate) async fn validate_wake_binding(
    node: &Node,
    project: &str,
    conversation: &str,
    provider: &str,
    session: &str,
) -> Result<(), ErrorCode> {
    let opaque = handle(node, project, provider, session)?;
    let local = existing(node, &binding_key(project, provider, &opaque))
        .await?
        .ok_or_else(deny)?;
    local
        .card
        .verify(project, peerpact_store::now_ms(), false)?;
    if local.card.scope().conversation_id != conversation
        || local.card.body.participant != node.public_identity()
        || local.card.body.provider != provider
        || local.card.body.opaque_handle != opaque
    {
        return Err(deny());
    }
    member(node, project, &local.card.scope().creator).await
}

pub(crate) async fn read_board(
    node: &Node,
    project: &str,
    conversation: &str,
    since: i64,
    limit: u32,
) -> Result<Value, ErrorCode> {
    if !valid_project(project) || !valid_id(conversation) || since < 0 || limit == 0 || limit > 100
    {
        return Err(deny());
    }
    let _local = local_conversation(node, project, conversation).await?;
    Ok(node.call("peerpact_board_read",&json!({"project_id":project,"channel":"general","thread_id":conversation,"since_seq":since,"limit":limit})).await)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn busy_membership_gate_defers_without_waiting_for_inbound_lock() {
        let dir = tempfile::tempdir().unwrap();
        let node = Node::with_identity(
            peerpact_store::Store::open_in_memory_with_additive_migrations()
                .await
                .unwrap(),
            crate::Ports::default(),
            Identity::generate(),
            None,
            dir.path().join("blobs"),
        )
        .unwrap();
        let _guard = node.auth_membership_lock.lock().await;
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            authorize_board_peer(
                &node,
                "project",
                "conv-v1-00000000000000000000000000000000",
                "01234567",
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(ErrorCode::RateLimited)));
    }
    #[test]
    fn fifty_synthetic_signed_participants_share_id_without_handle_collision() {
        let creator = Identity::generate();
        let id = "conv-v1-1234567890abcdef1234567890abcdef";
        let now = peerpact_store::now_ms();
        let mut identities = std::collections::HashSet::new();
        for ordinal in 0..50 {
            let peer = Identity::generate();
            let invite = Invitation::issue(&creator, "p", id, peer.public(), now).unwrap();
            let h = format!("{ordinal:064x}");
            let card = ParticipantCard::create(&peer, invite, "codex", &h).unwrap();
            card.verify("p", now, true).unwrap();
            assert_eq!(card.scope().conversation_id, id);
            assert!(identities.insert((card.body.participant.signing_key, card.body.opaque_handle)));
        }
        assert_eq!(identities.len(), 50);
    }
    #[test]
    fn invitation_and_participant_expiry_scope_and_signatures() {
        let a = Identity::generate();
        let b = Identity::generate();
        let id = "conv-v1-0123456789abcdef0123456789abcdef";
        let now = peerpact_store::now_ms();
        let expired = Invitation::issue(&a, "lab", id, b.public(), now - TTL_MS - 1).unwrap();
        assert!(expired.verify("lab", now, true).is_err());
        assert!(expired.verify("lab", now, false).is_ok()); // retained history, not admission
        let fresh = Invitation::issue(&a, "lab", id, b.public(), now).unwrap();
        assert!(fresh.verify("another-project", now, true).is_err());
        let mut forged = fresh.clone();
        forged.body.recipient = Identity::generate().public();
        assert!(forged.verify("lab", now, true).is_err());
        let participant = ParticipantCard::create(&b, fresh, "codex", &"1".repeat(64)).unwrap();
        assert!(participant.verify("lab", now, true).is_ok());
        let mut forged = participant;
        forged.body.opaque_handle = "2".repeat(64);
        assert!(forged.verify("lab", now, true).is_err());
    }
}
