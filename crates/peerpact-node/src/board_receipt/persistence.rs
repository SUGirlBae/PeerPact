//! Private receiver evidence staging. Actual inbound integration remains test-only.
//! No negotiated production capability or receipt transport is exposed.
//! Caller must hold existing authentication/membership/conversation fence,
//! verify kill/revocation/capability, and pass the original opened typed Board
//! plus its locally validated normalized NewMessage. Never expose proof before
//! atomic commit or outside the authorized private route.
//! This transaction covers the Board row, optional graph/wake projections and
//! proof; existing pre-insert channel/sequence/attachment handling is unchanged.
//! Proof does not attest attachment availability or eliminate sequence gaps.
#![allow(dead_code)]
use super::{
    allowed_role, BoardReceiptScope, ReceiptRejected, SignedBoardReceipt, MAX_RECEIPT_BYTES,
};
use crate::{
    bound_auth::BoundRecord, direct_wake::AuthenticatedBoard, peer::frame::PeerFrame, tools::Node,
};
use peerpact_crypto::{Identity, PublicIdentity};
use peerpact_store::{NewMessage, Store, StoreError};
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};

const MAX_RECORD: usize = MAX_RECEIPT_BYTES + 1024;
const MAX_ROW_BODY: usize = 2 * peerpact_proto::MAX_CONTROL_FRAME_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LedgerError {
    #[error("Board recipient evidence rejected")]
    Rejected,
    #[error("Board recipient evidence storage unavailable")]
    Storage,
    #[error("Board recipient evidence storage busy")]
    Busy,
}
impl From<sqlx::Error> for LedgerError {
    fn from(err: sqlx::Error) -> Self {
        if peerpact_store::is_sqlite_busy(&err) {
            Self::Busy
        } else {
            Self::Storage
        }
    }
}
impl From<StoreError> for LedgerError {
    fn from(err: StoreError) -> Self {
        if err.is_busy() {
            Self::Busy
        } else {
            Self::Storage
        }
    }
}
impl From<ReceiptRejected> for LedgerError {
    fn from(_: ReceiptRejected) -> Self {
        Self::Rejected
    }
}
type Result<T> = std::result::Result<T, LedgerError>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    receipt: SignedBoardReceipt,
    row_commitment: [u8; 32],
    row_seal: String,
}

fn ledger_key(msg_id: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"peerpact-board-recipient-ledger-v1\0");
    h.update(msg_id.as_bytes());
    format!("board_recipient.v1.{}", h.finalize().to_hex())
}

async fn exact_setting(
    tx: &mut Transaction<'_, Sqlite>,
    key: &str,
    max: usize,
) -> Result<Option<String>> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT k, CASE WHEN length(CAST(v AS BLOB)) <= ? THEN v ELSE NULL END FROM local_device WHERE lower(k)=? LIMIT 2",
    )
    .bind(i64::try_from(max).map_err(|_| LedgerError::Rejected)?)
    .bind(key).fetch_all(&mut **tx).await?;
    match rows.as_slice() {
        [] => Ok(None),
        [(k, Some(v))] if k == key => Ok(Some(v.clone())),
        _ => Err(LedgerError::Rejected),
    }
}

async fn checked_scope(
    tx: &mut Transaction<'_, Sqlite>,
    frame: &PeerFrame,
    author: &PublicIdentity,
    recipient: &PublicIdentity,
    role: &str,
) -> Result<BoardReceiptScope> {
    let PeerFrame::Board {
        project_id,
        channel,
        ..
    } = frame
    else {
        return Err(LedgerError::Rejected);
    };
    if !allowed_role(role) {
        return Err(LedgerError::Rejected);
    }
    let fp = author.fingerprint.to_hex();
    let pubkey = hex::decode(&author.signing_key).map_err(|_| LedgerError::Rejected)?;
    let pins: Vec<(String, String, String, Vec<u8>, String)> = sqlx::query_as(
        "SELECT project_id,fingerprint,role,pubkey,trust_state FROM peers WHERE lower(fingerprint)=? LIMIT 2",
    ).bind(&fp).fetch_all(&mut **tx).await?;
    match pins.as_slice() {
        [(p, f, r, k, t)]
            if p == project_id && f == &fp && r == role && k == &pubkey && t == "pinned" => {}
        _ => return Err(LedgerError::Rejected),
    }
    let channel_id = format!("{project_id}:{channel}");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM channels WHERE channel_id=? AND project_id=? AND name=?",
    )
    .bind(&channel_id)
    .bind(project_id)
    .bind(channel)
    .fetch_one(&mut **tx)
    .await?;
    if n != 1 {
        return Err(LedgerError::Rejected);
    }
    let raw = exact_setting(tx, &format!("bound_pair.v2.{fp}"), 32_768)
        .await?
        .ok_or(LedgerError::Rejected)?;
    let record: BoundRecord = serde_json::from_str(&raw).map_err(|_| LedgerError::Rejected)?;
    if record.local_role != role {
        return Err(LedgerError::Rejected);
    }
    Ok(BoardReceiptScope::from_committed_bound(
        frame,
        author,
        recipient,
        &record.reply,
    )?)
}

fn check_new_message(
    frame: &PeerFrame,
    author: &PublicIdentity,
    msg: &NewMessage<'_>,
) -> Result<()> {
    let PeerFrame::Board {
        project_id,
        channel,
        msg_id,
        text,
        seq,
        tags,
        ..
    } = frame
    else {
        return Err(LedgerError::Rejected);
    };
    if msg.msg_id != msg_id.as_str()
        || msg.project_id != project_id.as_str()
        || msg.channel_id != format!("{project_id}:{channel}")
        || msg.author_fp != author.fingerprint.to_hex()
        || msg.kind != "board"
        || msg.seq.is_none()
        || msg.body_json.len() > MAX_ROW_BODY
    {
        return Err(LedgerError::Rejected);
    }
    let row: serde_json::Value =
        serde_json::from_str(msg.body_json).map_err(|_| LedgerError::Rejected)?;
    if row.get("type").and_then(serde_json::Value::as_str) != Some("board")
        || row.get("text").and_then(serde_json::Value::as_str) != Some(text.as_str())
        || row.get("peer").and_then(serde_json::Value::as_bool) != Some(true)
        || row.get("board_seq").and_then(serde_json::Value::as_i64) != msg.seq
        || row.get("author_seq") != Some(&serde_json::json!(seq))
        || row
            .get("tags")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]))
            != serde_json::json!(tags)
    {
        return Err(LedgerError::Rejected);
    }
    // Other normalized fields remain controlled by the existing Board
    // application validation; never infer the wire commitment from these.
    Ok(())
}

type Row = (
    String,
    String,
    String,
    Option<i64>,
    String,
    String,
    String,
    Option<i64>,
    i64,
    i64,
);
async fn board_row(tx: &mut Transaction<'_, Sqlite>, scope: &BoardReceiptScope) -> Result<Row> {
    let row: Row = sqlx::query_as(
        "SELECT msg_id,project_id,channel_id,seq,author_fp,kind,CASE WHEN length(CAST(body_json AS BLOB)) <= ? THEN body_json ELSE NULL END,ref_seq,created_at,received_at FROM messages WHERE msg_id=?",
    ).bind(i64::try_from(MAX_ROW_BODY).map_err(|_| LedgerError::Rejected)?)
    .bind(&scope.msg_id).fetch_optional(&mut **tx).await?.ok_or(LedgerError::Rejected)?;
    if row.0 != scope.msg_id
        || row.1 != scope.project_id
        || row.2 != format!("{}:{}", scope.project_id, scope.channel)
        || row.4 != scope.author.public().fingerprint.to_hex()
        || row.5 != "board"
    {
        return Err(LedgerError::Rejected);
    }
    Ok(row)
}
fn row_digest(row: &Row) -> Result<[u8; 32]> {
    let bytes = serde_json::to_vec(row).map_err(|_| LedgerError::Rejected)?;
    let mut h = blake3::Hasher::new();
    h.update(b"peerpact-board-recipient-local-row-v1\0");
    h.update(&bytes);
    Ok(*h.finalize().as_bytes())
}
fn seal_bytes(r: &Record) -> Result<Vec<u8>> {
    let mut out = b"peerpact-board-recipient-local-integrity-v1\0".to_vec();
    out.push(r.version);
    out.extend_from_slice(&r.row_commitment);
    out.extend_from_slice(&r.receipt.signing_bytes()?);
    out.extend_from_slice(r.receipt.signature.as_bytes());
    Ok(out)
}
async fn read_record(
    tx: &mut Transaction<'_, Sqlite>,
    scope: &BoardReceiptScope,
    author: &PublicIdentity,
) -> Result<Option<SignedBoardReceipt>> {
    let Some(raw) = exact_setting(tx, &ledger_key(scope.msg_id()), MAX_RECORD).await? else {
        return Ok(None);
    };
    let record: Record = serde_json::from_str(&raw).map_err(|_| LedgerError::Rejected)?;
    if record.version != 1 || record.row_commitment != row_digest(&board_row(tx, scope).await?)? {
        return Err(LedgerError::Rejected);
    }
    record.receipt.verify_exact_scope_signature(scope, author)?;
    let mut seal = [0u8; 64];
    if record.row_seal.len() != 128
        || !record
            .row_seal
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LedgerError::Rejected);
    }
    hex::decode_to_slice(&record.row_seal, &mut seal).map_err(|_| LedgerError::Rejected)?;
    scope
        .recipient
        .verifying_key()?
        .verify_strict(
            &seal_bytes(&record)?,
            &ed25519_dalek::Signature::from_bytes(&seal),
        )
        .map_err(|_| LedgerError::Rejected)?;
    Ok(Some(record.receipt))
}

fn check_auth(frame: &PeerFrame, auth: &AuthenticatedBoard) -> Result<()> {
    if auth.project_id != frame.project_id()
        || !allowed_role(&auth.role)
        || auth.frame_digest.len() != 64
        || !auth
            .frame_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(LedgerError::Rejected);
    }
    Ok(())
}
async fn stage(
    tx: &mut Transaction<'_, Sqlite>,
    recipient: &Identity,
    auth: &AuthenticatedBoard,
    frame: &PeerFrame,
    msg: &NewMessage<'_>,
) -> Result<bool> {
    check_auth(frame, auth)?;
    check_new_message(frame, &auth.identity, msg)?;
    let inserted = crate::graph_observation::insert_row(tx, msg).await?;
    stage_after_insert(tx, recipient, auth, frame, msg, inserted).await?;
    Ok(inserted)
}

/// Called only inside the transaction that has just attempted the exact Board
/// row insert. A duplicate is verified against the existing durable proof;
/// the supplied freshly normalized local sequence is never used to re-attest.
async fn stage_after_insert(
    tx: &mut Transaction<'_, Sqlite>,
    recipient: &Identity,
    auth: &AuthenticatedBoard,
    frame: &PeerFrame,
    msg: &NewMessage<'_>,
    inserted: bool,
) -> Result<()> {
    check_auth(frame, auth)?;
    check_new_message(frame, &auth.identity, msg)?;
    let scope = checked_scope(tx, frame, &auth.identity, &recipient.public(), &auth.role).await?;
    if !inserted {
        // Legacy row without proof: unknown, not a negative or positive receipt.
        if read_record(tx, &scope, &auth.identity).await?.is_none() {
            return Err(LedgerError::Rejected);
        }
        return Ok(());
    }
    if exact_setting(tx, &ledger_key(scope.msg_id()), MAX_RECORD)
        .await?
        .is_some()
    {
        return Err(LedgerError::Rejected);
    }
    let row = board_row(tx, &scope).await?;
    if row.3 != msg.seq || row.6 != msg.body_json || row.7 != msg.ref_seq || row.8 != msg.created_at
    {
        return Err(LedgerError::Rejected);
    }
    let receipt = SignedBoardReceipt::stage_attestation(recipient, &scope, &auth.role, row.9)?;
    let mut record = Record {
        version: 1,
        receipt,
        row_commitment: row_digest(&row)?,
        row_seal: String::new(),
    };
    record.row_seal = hex::encode(recipient.sign(&seal_bytes(&record)?));
    let raw = serde_json::to_string(&record).map_err(|_| LedgerError::Rejected)?;
    if raw.len() > MAX_RECORD {
        return Err(LedgerError::Rejected);
    }
    sqlx::query("INSERT INTO local_device(k,v) VALUES(?,?)")
        .bind(ledger_key(scope.msg_id()))
        .bind(raw)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// A narrowly scoped synthetic local admission fixture. This type and the
/// per-node field do not exist in release builds. A future authenticated,
/// locally approved, negotiated receipt capability must replace this fixture
/// rather than infer consent from a remote Board field or graph/wake marker.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestInboundCapability {
    pub(crate) project_id: String,
    pub(crate) channel: String,
    pub(crate) thread_id: Option<String>,
    pub(crate) author: PublicIdentity,
    pub(crate) recipient: PublicIdentity,
    pub(crate) author_role: String,
}

#[cfg(test)]
impl std::fmt::Debug for TestInboundCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestInboundCapability(<redacted>)")
    }
}

/// Borrowed original authenticated Board provenance carried through the real
/// local persistence transaction. No body or receipt is returned across the
/// transaction/transport boundary. Default disabled in production.
pub(crate) struct InboundReceipt<'a> {
    original: &'a PeerFrame,
    auth: &'a AuthenticatedBoard,
}

impl std::fmt::Debug for InboundReceipt<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboundReceipt(<redacted>)")
    }
}

impl<'a> InboundReceipt<'a> {
    /// The test-only local capability must match the exact original project,
    /// channel, thread and full endpoints. Receipt issuance is independent of
    /// any graph sharing policy or wake target.
    pub(crate) fn for_authenticated_board(
        node: &Node,
        original: &'a PeerFrame,
        auth: Option<&'a AuthenticatedBoard>,
    ) -> Option<Self> {
        #[cfg(test)]
        {
            let auth = auth?;
            let cap = node.test_inbound_receipt_capability.as_ref()?;
            let PeerFrame::Board {
                project_id,
                channel,
                thread_id,
                ..
            } = original
            else {
                return None;
            };
            if project_id == &cap.project_id
                && channel == &cap.channel
                && thread_id == &cap.thread_id
                && auth.project_id == cap.project_id
                && auth.identity == cap.author
                && node.public_identity() == cap.recipient
                && auth.role == cap.author_role
                && allowed_role(&auth.role)
            {
                return Some(Self { original, auth });
            }
        }
        #[cfg(not(test))]
        let _ = (node, original, auth);
        None
    }

    /// Stage only after the actual Board insert and graph/wake stages complete.
    /// Errors must propagate and roll back the containing writer transaction.
    pub(crate) async fn stage(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        node: &Node,
        msg: &NewMessage<'_>,
        inserted: bool,
    ) -> std::result::Result<(), StoreError> {
        use peerpact_proto::ErrorCode;
        if node.kill_switch.is_engaged() {
            return Err(StoreError::Protocol(ErrorCode::Killed.into()));
        }
        // In-memory pin and role must still agree with frame-open provenance;
        // checked_scope also independently rechecks durable pin/role/marker.
        let (identity, role, project) = node
            .pinned_peer_identity(&self.auth.identity.fingerprint.to_hex())
            .map_err(|code| StoreError::Protocol(code.into()))?;
        if identity != self.auth.identity
            || role != self.auth.role
            || project != self.auth.project_id
        {
            return Err(StoreError::Protocol(ErrorCode::ConsentRequired.into()));
        }
        stage_after_insert(
            tx,
            node.identity_ref(),
            self.auth,
            self.original,
            msg,
            inserted,
        )
        .await
        .map_err(|e| {
            StoreError::Protocol(
                match e {
                    LedgerError::Rejected => ErrorCode::ConsentRequired,
                    LedgerError::Storage => ErrorCode::HashMismatch,
                    LedgerError::Busy => ErrorCode::RateLimited,
                }
                .into(),
            )
        })?;
        if node.kill_switch.is_engaged() {
            return Err(StoreError::Protocol(ErrorCode::Killed.into()));
        }
        Ok(())
    }
}

/// Private standalone atomic persistence seam; no receipt leaves this transaction.
pub(crate) async fn persist_board(
    store: &Store,
    recipient: &Identity,
    auth: &AuthenticatedBoard,
    frame: &PeerFrame,
    msg: &NewMessage<'_>,
) -> Result<bool> {
    let mut tx = store.pool().begin().await?;
    match stage(&mut tx, recipient, auth, frame, msg).await {
        Ok(inserted) => {
            tx.commit().await?;
            Ok(inserted)
        }
        Err(err) => {
            tx.rollback().await?;
            Err(err)
        }
    }
}

/// Read an exact committed receipt. None means unknown, never absence of data.
/// Caller must still recheck conversation and kill authorization before egress.
pub(crate) async fn read_committed(
    store: &Store,
    recipient: &Identity,
    auth: &AuthenticatedBoard,
    frame: &PeerFrame,
) -> Result<Option<SignedBoardReceipt>> {
    check_auth(frame, auth)?;
    let mut tx = store.pool().begin().await?;
    let scope = checked_scope(
        &mut tx,
        frame,
        &auth.identity,
        &recipient.public(),
        &auth.role,
    )
    .await?;
    let result = read_record(&mut tx, &scope, &auth.identity).await?;
    tx.commit().await?;
    Ok(result)
}

#[cfg(test)]
mod tests;
