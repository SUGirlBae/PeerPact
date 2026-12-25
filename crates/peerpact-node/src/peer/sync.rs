//! Applying a peer's frame to the local replica, and producing one from a tool.
//!
//! Two directions, one shape. Outbound, a tool handler builds a [`PeerFrame`] and
//! hands it to the node, which seals it and enqueues it. Inbound, an opened frame
//! becomes rows in `messages`, `tasks`, `boost_sessions`, `telemetry_events` or
//! `artifact_blobs`, and then an [`Event`] on the queue so a waiting
//! `peerpact_wait` returns immediately instead of after its timeout. Node-only
//! probes and their acknowledgments go to the ops log, never the event queue.
//!
//! The ordering matters and is not incidental: the row is written *before* the
//! event is pushed. A host that wakes on the event and reads the board must find
//! the message there, or `peerpact_wait` returns an event whose `seq` cannot be
//! read. Pushing first would make the zero-polling path racy under load.
//!
//! Everything here takes `&Node`, so a test can drive a full inbound frame against
//! a real SQLite replica with no socket and no process.

use std::future::Future;
use std::pin::Pin;

use peerpact_proto::ErrorCode;
use peerpact_store::{AuditResult, NewMessage};

use crate::events::Event;
use crate::manual_auth::relay_url_invalid;
use crate::ops_log::{NewOpsLogEntry, OpsLogLevel, OpsSubsystem};
use crate::peer::frame::{BoardAttachment, BoardMarker, PeerFrame};
use crate::tools::Node;

/// What applying an inbound frame did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundOutcome {
    /// The rows the frame created or updated.
    pub written: usize,
    /// The event pushed to the queue, if any.
    pub event: Option<Event>,
    /// A short description for `peerpact_diagnostics`.
    pub summary: String,
}

impl InboundOutcome {
    /// An outcome that wrote nothing and pushed nothing.
    #[must_use]
    pub fn ignored(summary: impl Into<String>) -> Self {
        Self {
            written: 0,
            event: None,
            summary: summary.into(),
        }
    }
}

/// The payload a tool produced and the node must seal and send.
///
/// Carries the project so the node can pick the right content key, and the
/// application body so it can be sealed once per peer without re-deriving it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPayload {
    /// The project the frame belongs to.
    pub project_id: String,
    /// The application body.
    pub body: PeerFrame,
}

impl SyncPayload {
    /// Wrap a body for a project.
    #[must_use]
    pub fn new(project_id: impl Into<String>, body: PeerFrame) -> Self {
        Self {
            project_id: project_id.into(),
            body,
        }
    }

    /// The body, ready to encode.
    #[must_use]
    pub fn body(&self) -> &PeerFrame {
        &self.body
    }
}

/// Apply an already-verified inbound frame to the replica and wake the host.
///
/// The frame must have been opened by [`crate::peer::frame::open_frame`] first:
/// this function trusts its input completely, which is why it is not public
/// outside the crate's own call graph and is only ever reached through
/// [`Node::handle_inbound_frame`](crate::tools::Node::handle_inbound_frame).
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when a blob's relative path leaves the
/// workspace, [`ErrorCode::HashMismatch`] when a blob's bytes do not match its
/// digest, and [`ErrorCode::NotPaired`] when the project is not bound on this
/// node.
pub async fn apply(
    node: &Node,
    author_fp: &str,
    body: &PeerFrame,
) -> Result<InboundOutcome, ErrorCode> {
    apply_with_prev_hello(node, author_fp, body, None).await
}

pub(crate) async fn apply_with_prev_hello(
    node: &Node,
    author_fp: &str,
    body: &PeerFrame,
    opened_via_prev_id: Option<u64>,
) -> Result<InboundOutcome, ErrorCode> {
    apply_with_prev_hello_locked(node, author_fp, body, opened_via_prev_id, None, None, None).await
}

async fn log_inbound_probe(node: &Node, level: OpsLogLevel, message: String) {
    let message = crate::tools::sanitize_probe_log_field(&message, 1024);
    let result = match node.ops_logger().await {
        Ok(logger) => {
            logger
                .log(NewOpsLogEntry {
                    subsystem: OpsSubsystem::Probe,
                    level,
                    message,
                    latency_ms: None,
                })
                .await
        }
        Err(err) => Err(err),
    };
    if let Err(err) = result {
        tracing::warn!(error = %err, "failed to log inbound probe traffic");
    }
}

pub(crate) async fn apply_with_prev_hello_locked(
    node: &Node,
    author_fp: &str,
    body: &PeerFrame,
    opened_via_prev_id: Option<u64>,
    enqueue_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
    wake_auth: Option<&crate::direct_wake::AuthenticatedBoard>,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    if let PeerFrame::Telemetry {
        project_id,
        kind,
        detail_json,
        ..
    } = body
    {
        if kind == crate::roster::MEMBERSHIP_RECORD_KIND {
            return crate::roster::apply_membership_telemetry(
                node,
                author_fp,
                project_id,
                detail_json,
            )
            .await;
        }
    }
    crate::roster::enforce_node_peer_fp_boundary(node, body.project_id(), author_fp).await?;
    match body {
        PeerFrame::Probe {
            project_id,
            probe_id,
            reply_requested,
            route_set,
            ..
        } => {
            let received_at_ms = peerpact_store::now_ms();
            log_inbound_probe(
                node,
                OpsLogLevel::Info,
                format!("probe received from {author_fp} probe_id={probe_id}"),
            )
            .await;
            let accepted_route = if let Some(route) = route_set {
                crate::route_set::accept_from_bound_peer(node, project_id, author_fp, route).await
            } else {
                false
            };
            if *reply_requested {
                let ack = PeerFrame::ProbeAck {
                    project_id: project_id.clone(),
                    probe_id: probe_id.clone(),
                    status: 200,
                    detail: "received".into(),
                    received_at_ms,
                    route_set: if accepted_route {
                        crate::route_set::local_bound_declaration(node, project_id, author_fp).await
                    } else {
                        None
                    },
                };
                // TCP and relay handlers flush after apply. Flushing inline could
                // re-enter the outbox flush lock during simultaneous probes.
                if let Some(guard) = enqueue_guard {
                    node.enqueue_frame_to_locked(guard, project_id, author_fp, &ack)
                        .await?;
                } else {
                    node.enqueue_frame_to(project_id, author_fp, &ack).await?;
                }
            }
            Ok(InboundOutcome::ignored("probe received"))
        }
        PeerFrame::ProbeAck {
            project_id,
            probe_id,
            status,
            detail,
            route_set,
            ..
        } => {
            if let Some(route) = route_set {
                crate::route_set::accept_from_bound_peer(node, project_id, author_fp, route).await;
            }
            // The requester logs a matched ack with its measured latency.
            if !node.complete_probe(project_id, author_fp, probe_id, *status, detail) {
                let level = match status {
                    200..=299 => OpsLogLevel::Info,
                    500..=599 => OpsLogLevel::Error,
                    _ => OpsLogLevel::Warn,
                };
                log_inbound_probe(
                    node,
                    level,
                    format!("probe ack from {author_fp} probe_id={probe_id} status={status} detail={detail}"),
                )
                .await;
            }
            Ok(InboundOutcome::ignored("probe ack received"))
        }
        PeerFrame::Board {
            project_id,
            channel,
            msg_id,
            text,
            seq,
            mentions,
            tags,
            markers,
            ref_seq,
            ref_msg_id,
            thread_id,
            wake_target,
            attachments,
        } => {
            apply_board(
                node,
                author_fp,
                project_id,
                channel,
                msg_id,
                text,
                *seq,
                mentions,
                tags,
                markers,
                *ref_seq,
                ref_msg_id.as_deref(),
                thread_id.as_deref(),
                attachments,
                wake_target.as_ref(),
                wake_auth,
                body,
                storage_rollback,
            )
            .await
        }
        PeerFrame::Task {
            project_id,
            task_id,
            title,
            state,
            contract_json,
        } => {
            apply_task(
                node,
                author_fp,
                project_id,
                task_id,
                title,
                state,
                contract_json,
                storage_rollback,
            )
            .await
        }
        PeerFrame::Boost {
            project_id,
            boost_id,
            text,
            state,
            round_index,
            max_rounds,
            turn_budget,
            turns_used,
            conclusion,
        } => {
            apply_boost(
                node,
                author_fp,
                project_id,
                boost_id,
                text,
                state,
                *round_index,
                *max_rounds,
                *turn_budget,
                *turns_used,
                conclusion.as_deref(),
                storage_rollback,
            )
            .await
        }
        PeerFrame::Telemetry {
            project_id,
            kind,
            severity,
            detail_json,
        } => {
            if kind == crate::graph_observation::KIND {
                crate::graph_observation::apply(node, project_id, severity, detail_json, wake_auth)
                    .await
            } else if kind == crate::graph_observation::PENDING {
                Err(ErrorCode::ConsentRequired)
            } else if kind == crate::task_status::KIND {
                crate::task_status::apply(node, project_id, severity, detail_json, wake_auth).await
            } else {
                apply_telemetry(
                    node,
                    author_fp,
                    project_id,
                    kind,
                    severity,
                    detail_json,
                    storage_rollback,
                )
                .await
            }
        }
        PeerFrame::Artifact { project_id, packet } => {
            crate::artifact_transfer::inbound(node, project_id, packet, wake_auth, enqueue_guard)
                .await
        }
        PeerFrame::Blob {
            project_id,
            hash,
            rel_path,
            size_bytes,
            bytes_hex,
        } => {
            apply_blob(
                node,
                project_id,
                hash,
                rel_path,
                *size_bytes,
                bytes_hex,
                author_fp,
                storage_rollback,
            )
            .await
        }
        PeerFrame::Hello {
            project_id,
            ephemeral_key,
            signature,
        } => {
            apply_hello(
                node,
                author_fp,
                project_id,
                ephemeral_key,
                signature,
                opened_via_prev_id,
                enqueue_guard,
            )
            .await
        }
        PeerFrame::Goal {
            project_id,
            title,
            state,
            goal_id,
            ..
        } => apply_goal(node, author_fp, body, project_id, goal_id, title, state).await,
        PeerFrame::GitSync {
            project_id,
            repo_name,
            branch,
            head_commit,
            base_commit,
            bundle_hash,
            patch_summary,
            inline_patch,
        } => {
            apply_git_sync(
                node,
                author_fp,
                project_id,
                repo_name,
                branch,
                head_commit,
                base_commit.as_deref(),
                bundle_hash,
                patch_summary,
                inline_patch.as_deref(),
                storage_rollback,
            )
            .await
        }
        PeerFrame::MemberTags {
            project_id,
            fingerprint,
            tags,
            updated_at_ms,
        } => {
            apply_member_tags(
                node,
                author_fp,
                project_id,
                fingerprint,
                tags,
                *updated_at_ms,
                storage_rollback,
            )
            .await
        }
        PeerFrame::NodeProfile {
            project_id,
            fingerprint,
            ai_model,
            ai_provider,
            adapter,
            updated_at_ms,
            proto_caps,
            role_callsign,
            mesh_vouchers,
            session_capsule,
        } => {
            apply_node_profile(
                node,
                author_fp,
                project_id,
                fingerprint,
                ai_model,
                ai_provider.as_deref(),
                adapter.as_deref(),
                *updated_at_ms,
                proto_caps,
                role_callsign.as_deref(),
                mesh_vouchers,
                session_capsule.as_ref(),
                storage_rollback,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_board(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    channel: &str,
    msg_id: &str,
    text: &str,
    seq: Option<i64>,
    mentions: &[String],
    tags: &[String],
    markers: &[BoardMarker],
    ref_seq: Option<i64>,
    ref_msg_id: Option<&str>,
    thread_id: Option<&str>,
    attachments: &[BoardAttachment],
    wake_target: Option<&crate::peer::frame::DirectWakeTarget>,
    wake_auth: Option<&crate::direct_wake::AuthenticatedBoard>,
    original: &PeerFrame,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    if text.is_empty() {
        return Ok(InboundOutcome::ignored("empty board body"));
    }
    crate::tools::validate_tags(tags).map_err(|err| err.code)?;
    if markers.iter().any(|m| m.kind.trim().is_empty()) {
        return Err(ErrorCode::ConsentRequired);
    }

    let channel_id = format!("{project_id}:{channel}");
    // A known id is authoritative. An absent parent (e.g. another unicast)
    // must not resolve to an unrelated local message with the same sequence.
    let resolved_ref_seq = if let Some(parent) = ref_msg_id {
        sqlx::query_scalar::<_, i64>(
            "SELECT seq FROM messages WHERE msg_id = ? AND project_id = ?
             AND channel_id = ? AND kind = 'board' AND seq IS NOT NULL",
        )
        .bind(parent)
        .bind(project_id)
        .bind(&channel_id)
        .fetch_optional(node.store.pool())
        .await
        .map_err(|err| sc(peerpact_store::StoreError::from(err)))?
    } else {
        resolve_inbound_ref_seq(node, project_id, &channel_id, author_fp, ref_seq, thread_id).await
    };
    let incoming_thread_id = thread_id.map(str::trim).filter(|s| !s.is_empty());
    let resolved_thread_id =
        if (ref_seq.is_some() || ref_msg_id.is_some()) && resolved_ref_seq.is_none() {
            None
        } else if let Some(r) = resolved_ref_seq {
            node.resolve_thread_id_for_ref_seq(project_id, &channel_id, r)
                .await
                .or_else(|| incoming_thread_id.map(str::to_owned))
        } else {
            incoming_thread_id.map(str::to_owned)
        };

    let managed = crate::conversation::reserved_thread(incoming_thread_id)
        || crate::conversation::reserved_thread(resolved_thread_id.as_deref());
    let conversation_guard = if managed {
        if incoming_thread_id != resolved_thread_id.as_deref() {
            return Err(ErrorCode::ConsentRequired);
        }
        let id = incoming_thread_id.ok_or(ErrorCode::ConsentRequired)?;
        Some(crate::conversation::authorize_board_peer(node, project_id, id, author_fp).await?)
    } else {
        None
    };

    // An authenticated participant cannot turn a private managed conversation
    // into third-party graph metadata with a caller-controlled marker. Strip
    // it before persistence and any receipt staging, including inherited replies.
    let filtered_markers = managed.then(|| {
        markers
            .iter()
            .filter(|m| m.kind != crate::graph_observation::MARKER)
            .cloned()
            .collect::<Vec<_>>()
    });
    let markers = filtered_markers.as_deref().unwrap_or(markers);

    // Two-phase attachment verification: validate every hash, size cap, and
    // relative path before mutating the blob store or SQLite.
    let limit_u64 = u64::try_from(crate::tools::INLINE_BLOB_LIMIT).unwrap_or(65_536);
    let mut total_inline_bytes: u64 = 0;
    struct ValidatedInboundAttachment {
        hash: String,
        size_bytes: u64,
        mime: Option<String>,
        rel_path: Option<String>,
        bytes: Option<Vec<u8>>,
    }
    if attachments.len() > crate::tools::MAX_BOARD_ATTACHMENTS {
        return Err(ErrorCode::VersionUnsupported);
    }
    let mut validated_attachments = Vec::with_capacity(attachments.len());
    for att in attachments {
        if att.size_bytes > limit_u64 {
            return Err(ErrorCode::VersionUnsupported);
        }
        total_inline_bytes = total_inline_bytes.saturating_add(att.size_bytes);
        if total_inline_bytes > limit_u64 {
            return Err(ErrorCode::VersionUnsupported);
        }
        if !crate::tools::is_valid_blake3_hex(&att.hash) {
            return Err(ErrorCode::HashMismatch);
        }
        let hash_lower = att.hash.to_ascii_lowercase();
        let canon_rel = match att
            .rel_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(rp) => Some(peerpact_proto::canonical_lease_key(rp).map_err(|err| err.code)?),
            None => None,
        };
        let clean_mime = att
            .mime
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let decoded_bytes = match att.bytes_hex.as_deref().filter(|s| !s.is_empty()) {
            Some(hex_str) => {
                // Reject oversized encodings before hex decoding allocates a buffer.
                if hex_str.len() > crate::tools::INLINE_BLOB_LIMIT.saturating_mul(2) {
                    return Err(ErrorCode::VersionUnsupported);
                }
                let bytes = hex::decode(hex_str).map_err(|_| ErrorCode::HashMismatch)?;
                if bytes.len() > crate::tools::INLINE_BLOB_LIMIT {
                    return Err(ErrorCode::VersionUnsupported);
                }
                if u64::try_from(bytes.len()).ok() != Some(att.size_bytes) {
                    return Err(ErrorCode::HashMismatch);
                }
                let actual = blake3::hash(&bytes).to_hex().to_string();
                if !actual.eq_ignore_ascii_case(&hash_lower) {
                    return Err(ErrorCode::HashMismatch);
                }
                Some(bytes)
            }
            None => {
                // A local hash reference is complete only after its bytes satisfy
                // the same bounded digest/size contract as an inline attachment.
                use std::io::Read;
                match std::fs::File::open(node.blobs.path_for(&hash_lower)) {
                    Ok(file) => {
                        let mut bytes = Vec::new();
                        file.take(limit_u64.saturating_add(1))
                            .read_to_end(&mut bytes)
                            .map_err(|_| ErrorCode::HashMismatch)?;
                        if bytes.len() > crate::tools::INLINE_BLOB_LIMIT {
                            return Err(ErrorCode::VersionUnsupported);
                        }
                        if u64::try_from(bytes.len()).ok() != Some(att.size_bytes)
                            || !blake3::hash(&bytes)
                                .to_hex()
                                .as_str()
                                .eq_ignore_ascii_case(&hash_lower)
                        {
                            return Err(ErrorCode::HashMismatch);
                        }
                        Some(bytes)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => return Err(ErrorCode::HashMismatch),
                }
            }
        };
        validated_attachments.push(ValidatedInboundAttachment {
            hash: hash_lower,
            size_bytes: att.size_bytes,
            mime: clean_mime,
            rel_path: canon_rel,
            bytes: decoded_bytes,
        });
    }

    let mut attachment_metas = Vec::with_capacity(validated_attachments.len());
    for att in validated_attachments {
        let complete = if let Some(ref bytes) = att.bytes {
            node.blobs.put(bytes).map_err(|err| err.code)?;
            true
        } else {
            // Missing during validation remains incomplete even if a file appears now.
            false
        };
        node.record_artifact_blob(
            &att.hash,
            att.size_bytes,
            att.mime.as_deref(),
            att.rel_path.as_deref(),
            complete,
        )
        .await
        .map_err(sc)?;
        attachment_metas.push(crate::tools::attachment_meta_json(
            &att.hash,
            att.size_bytes,
            att.mime.as_deref(),
            att.rel_path.as_deref(),
        ));
    }

    node.ensure_project_and_channel(project_id, channel)
        .await
        .map_err(sc)?;

    let mut resolved_mentions = node
        .extract_and_resolve_mentions(project_id, text, mentions)
        .await;
    let is_handoff = crate::tools::is_auto_handoff_capsule(markers, tags);
    if is_handoff {
        resolved_mentions.retain(|m| !m.eq_ignore_ascii_case("@all"));
    }
    // The remote author assigned its own sequence number. Record the local one too
    // so `messages_since` orders a mixed-author channel with no gaps: the local
    // sequencer owns this replica's numbering, and the author's number is kept in
    // the body for provenance.
    let local_seq = node
        .store
        .next_seq(project_id, &channel_id)
        .await
        .map_err(sc)?;
    let local_seq = i64::try_from(local_seq).unwrap_or(i64::MAX);

    let mut body_obj = serde_json::Map::new();
    body_obj.insert("type".to_owned(), serde_json::json!("board"));
    body_obj.insert("text".to_owned(), serde_json::json!(text));
    body_obj.insert("author_seq".to_owned(), serde_json::json!(seq));
    body_obj.insert("board_seq".to_owned(), serde_json::json!(local_seq));
    body_obj.insert("peer".to_owned(), serde_json::json!(true));
    body_obj.insert("mentions".to_owned(), serde_json::json!(resolved_mentions));
    if !tags.is_empty() {
        body_obj.insert("tags".to_owned(), serde_json::json!(tags));
    }
    if !markers.is_empty() {
        body_obj.insert("markers".to_owned(), serde_json::json!(markers));
    }
    if let Some(ref tid) = resolved_thread_id {
        body_obj.insert("thread_id".to_owned(), serde_json::json!(tid));
    }
    if !attachment_metas.is_empty() {
        body_obj.insert(
            "attachments".to_owned(),
            serde_json::json!(attachment_metas),
        );
    }
    if is_handoff {
        body_obj.insert("hop_count".to_owned(), serde_json::json!(1));
        body_obj.insert("max_hops".to_owned(), serde_json::json!(1));
    }
    let body_json = serde_json::Value::Object(body_obj).to_string();

    let inserted = crate::direct_wake::insert_board(
        node,
        &NewMessage {
            msg_id,
            project_id,
            channel_id: &channel_id,
            seq: Some(local_seq),
            author_fp,
            kind: "board",
            body_json: &body_json,
            ref_seq: resolved_ref_seq,
            created_at: peerpact_store::now_ms(),
        },
        wake_target,
        wake_auth,
        original,
    )
    .await
    .map_err(sc)?;

    drop(conversation_guard);
    if !inserted {
        return Ok(InboundOutcome::ignored("duplicate board message"));
    }

    let channel_subscribed = node
        .channel_subscription_state(project_id, channel)
        .await
        .map(|s| s == "subscribed");

    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let event_seq = node.events.allocate_seq();
    let event = Event {
        seq: event_seq,
        project_id: project_id.to_owned(),
        channel_id,
        kind: "board.post".to_owned(),
        author_fp: author_fp.to_owned(),
        author_name,
        body: text.to_owned(),
        received_at: peerpact_store::now_ms(),
        mentions: resolved_mentions,
        tags: tags.to_vec(),
        ref_seq: resolved_ref_seq,
        thread_id: resolved_thread_id,
        channel_subscribed,
    };
    // Push after the row is durable: a woken host must find the message.
    node.events.push(event.clone());

    if let Err(err) = node
        .store
        .audit(
            "peer",
            "board.receive",
            Some(msg_id),
            AuditResult::Ok,
            Some(&format!("{{\"author\":\"{author_fp}\"}}")),
        )
        .await
    {
        tracing::warn!(error = %err, msg_id, "failed to record inbound board audit");
    }

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!("board message from {author_fp} at seq {local_seq}"),
    })
}

async fn resolve_inbound_ref_seq(
    node: &Node,
    project_id: &str,
    channel_id: &str,
    author_fp: &str,
    incoming_ref_seq: Option<i64>,
    incoming_thread_id: Option<&str>,
) -> Option<i64> {
    let raw_ref = incoming_ref_seq?;
    if let Ok(Some(local_match)) = sqlx::query_scalar::<_, i64>(
        "SELECT seq FROM messages
         WHERE project_id = ? AND channel_id = ? AND author_fp = ? AND seq IS NOT NULL
           AND CASE WHEN json_valid(body_json) THEN json_extract(body_json, '$.author_seq') END = ?
         ORDER BY rowid DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(channel_id)
    .bind(author_fp)
    .bind(raw_ref)
    .fetch_optional(node.store.pool())
    .await
    {
        return Some(local_match);
    }

    let row: Option<(Option<i64>, String)> = sqlx::query_as(
        "SELECT ref_seq, body_json FROM messages
         WHERE project_id = ? AND channel_id = ? AND seq = ?
         ORDER BY rowid DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(channel_id)
    .bind(raw_ref)
    .fetch_optional(node.store.pool())
    .await
    .ok()
    .flatten();
    let (_parent_ref, body_json) = row?;

    if let Some(tid) = incoming_thread_id.map(str::trim).filter(|s| !s.is_empty()) {
        let derived = node
            .resolve_thread_id_for_ref_seq(project_id, channel_id, raw_ref)
            .await;
        let body_tid = serde_json::from_str::<serde_json::Value>(&body_json)
            .ok()
            .and_then(|v| {
                v.get("thread_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
        if derived.as_deref() != Some(tid)
            && body_tid.as_deref() != Some(tid)
            && raw_ref.to_string() != tid
        {
            return None;
        }
    }
    Some(raw_ref)
}

/// Validate whether a task state transition `from -> to` is permitted by the
/// nine-state task lifecycle (`proposed`, `accepted`, `declined`, `active`,
/// `blocked`, `submitted`, `verified`, `rejected`, `cancelled`).
#[must_use]
pub(crate) fn is_valid_task_transition(from: Option<&str>, to: &str) -> bool {
    match from {
        None => to == "proposed",
        Some("proposed") => matches!(to, "accepted" | "declined" | "cancelled"),
        Some("accepted") => {
            matches!(
                to,
                "active" | "blocked" | "submitted" | "declined" | "cancelled"
            )
        }
        Some("active") => matches!(to, "proposed" | "blocked" | "submitted" | "cancelled"), // reachable only from the M6 reclaim CAS; no MCP tool exposes it
        Some("blocked") => matches!(to, "active" | "submitted" | "cancelled"),
        Some("submitted") => matches!(to, "verified" | "rejected" | "cancelled"),
        Some("rejected") => matches!(to, "proposed" | "accepted" | "active" | "cancelled"),
        Some("declined") => matches!(to, "proposed" | "cancelled"),
        Some("verified" | "cancelled") | Some(_) => false,
    }
}

async fn validate_task_evidence_ref(
    node: &Node,
    project_id: &str,
    seq: i64,
) -> Result<(), ErrorCode> {
    let exists = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM messages WHERE project_id = ? AND seq = ? LIMIT 1",
    )
    .bind(project_id)
    .bind(seq)
    .fetch_optional(node.store.pool())
    .await
    .map_err(|err| store_code(peerpact_store::StoreError::from(err)))?;
    if exists.is_some() {
        Ok(())
    } else {
        Err(ErrorCode::ConsentRequired)
    }
}

const RECOGNIZED_EVIDENCE_KEYS: [&str; 18] = [
    "evidence",
    "proof",
    "command",
    "output",
    "hash",
    "blake3",
    "sha256",
    "path",
    "rel_path",
    "board_seq",
    "ref_seq",
    "summary",
    "artifacts",
    "checks",
    "tests",
    "commit",
    "digest",
    "ref",
];

const DIGEST_KEYS: [&str; 4] = ["hash", "blake3", "sha256", "digest"];
const COMMAND_EXECUTABLES: [&str; 5] = ["cargo", "node", "npm", "git", "pytest"];

fn valid_command(command: &str) -> bool {
    let command = command.trim();
    if command.len() < 8 || command.starts_with("xxxx") {
        return false;
    }
    let Some((executable, arguments)) = command.split_once(char::is_whitespace) else {
        return false;
    };
    COMMAND_EXECUTABLES.contains(&executable)
        && !arguments.trim().is_empty()
        && !arguments.contains('\0')
}

fn valid_test_output(output: &str) -> bool {
    let output = output.trim();
    if output.len() < 8 {
        return false;
    }
    let has_test_result = output.contains("test result:ok")
        || output.contains("test result: ok")
        || output.contains("test result: OK");
    let has_passed = output.split_whitespace().any(|part| part == "passed");
    let has_zero_failed = output.match_indices("0 failed").any(|(i, _)| {
        output[i + 8..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_digit())
            && (i == 0
                || !output[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_digit()))
    });
    let nonzero_failed = output.match_indices(" failed").any(|(i, _)| {
        let prefix = &output[..i];
        let digits: String = prefix
            .chars()
            .rev()
            .take_while(char::is_ascii_digit)
            .collect();
        !digits.is_empty() && digits.chars().any(|c| c != '0')
    });
    let failed_result = output.contains("test result: FAILED");
    let nonzero_exit = output.lines().any(|line| {
        let line = line.trim();
        ["exit ", "exit code ", "exit status ", "exit_code:"]
            .iter()
            .any(|prefix| {
                line.strip_prefix(prefix)
                    .is_some_and(|n| n.trim().parse::<i64>().is_ok_and(|n| n != 0))
            })
    });
    let has_exit_zero = output.lines().any(|line| {
        let line = line.trim();
        line == "exit 0"
            || line == "exit code 0"
            || line == "exit status 0"
            || line == "exit_code:0"
            || line == "exit_code: 0"
    });
    let valid_zero = has_zero_failed && !nonzero_failed && !failed_result && !nonzero_exit;
    (has_test_result && valid_zero)
        || (has_passed && valid_zero)
        || (has_exit_zero && !nonzero_failed && !failed_result && !nonzero_exit)
}

fn command_output_valid(command: &str, output: &str) -> bool {
    valid_command(command) && valid_test_output(output)
}

fn string_evidence_valid(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    if valid_digest(text) {
        return true;
    }
    let Some((digest, description)) = text
        .strip_prefix("blake3:")
        .or_else(|| text.strip_prefix("sha256:"))
        .and_then(|value| value.split_once(char::is_whitespace))
    else {
        return false;
    };
    valid_digest(digest.trim()) && description.trim().len() >= 8
}

fn valid_hex(value: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && valid_hex(value, 64, 64)
}

fn valid_commit(value: &str) -> bool {
    (7..=40).contains(&value.len()) && valid_hex(value, 7, 40)
}

fn valid_relative_path(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return false;
    }
    std::path::Path::new(trimmed)
        .components()
        .all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn object_evidence_valid(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    let has_board_ref = ["board_seq", "ref_seq"].iter().any(|key| {
        object
            .get(*key)
            .is_some_and(|value| value.as_i64().is_some_and(|seq| seq >= 0))
    });
    let has_digest = DIGEST_KEYS.iter().any(|key| {
        object
            .get(*key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| valid_digest(value.trim()))
    });
    let has_commit = object
        .get("commit")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|value| valid_commit(value.trim()));
    let has_command_output = match (object.get("command"), object.get("output")) {
        (Some(serde_json::Value::String(command)), Some(serde_json::Value::String(output))) => {
            command_output_valid(command, output)
        }
        _ => false,
    };
    has_board_ref || has_digest || has_commit || has_command_output
}

fn validate_evidence_value<'a>(
    node: &'a Node,
    project_id: &'a str,
    value: &'a serde_json::Value,
) -> Pin<Box<dyn Future<Output = Result<(), ErrorCode>> + Send + 'a>> {
    Box::pin(async move {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                Err(ErrorCode::ConsentRequired)
            }
            serde_json::Value::String(text) => {
                let text = text.trim();
                if let Some(raw_seq) = text.strip_prefix('#') {
                    if raw_seq.is_empty() || !raw_seq.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ErrorCode::ConsentRequired);
                    }
                    let seq = raw_seq
                        .parse::<i64>()
                        .map_err(|_| ErrorCode::ConsentRequired)?;
                    validate_task_evidence_ref(node, project_id, seq).await
                } else if string_evidence_valid(text) {
                    Ok(())
                } else {
                    Err(ErrorCode::ConsentRequired)
                }
            }
            serde_json::Value::Array(items) => {
                if items.is_empty() {
                    return Err(ErrorCode::ConsentRequired);
                }
                for item in items {
                    validate_evidence_value(node, project_id, item).await?;
                }
                Ok(())
            }
            serde_json::Value::Object(object) => {
                if object.is_empty() || !object_evidence_valid(object) {
                    return Err(ErrorCode::ConsentRequired);
                }
                for key in RECOGNIZED_EVIDENCE_KEYS {
                    let Some(nested) = object.get(key) else {
                        continue;
                    };
                    if matches!(key, "board_seq" | "ref_seq") {
                        let Some(seq) = nested.as_i64() else {
                            return Err(ErrorCode::ConsentRequired);
                        };
                        validate_task_evidence_ref(node, project_id, seq).await?;
                    } else if DIGEST_KEYS.contains(&key) {
                        if !nested
                            .as_str()
                            .is_some_and(|value| valid_digest(value.trim()))
                        {
                            return Err(ErrorCode::ConsentRequired);
                        }
                    } else if key == "commit" {
                        if !nested
                            .as_str()
                            .is_some_and(|value| valid_commit(value.trim()))
                        {
                            return Err(ErrorCode::ConsentRequired);
                        }
                    } else if matches!(key, "path" | "rel_path") {
                        if !nested.as_str().is_some_and(valid_relative_path) {
                            return Err(ErrorCode::ConsentRequired);
                        }
                    } else if key == "evidence" || key == "proof" {
                        validate_evidence_value(node, project_id, nested).await?;
                    } else if key == "command" || key == "output" {
                        if !nested.as_str().is_some_and(|value| value.trim().len() >= 8) {
                            return Err(ErrorCode::ConsentRequired);
                        }
                    } else if !nested.is_string() && !nested.is_array() && !nested.is_object() {
                        return Err(ErrorCode::ConsentRequired);
                    } else if nested.is_array() || nested.is_object() {
                        validate_evidence_value(node, project_id, nested).await?;
                    } else if nested.as_str().is_some_and(|value| value.trim().is_empty()) {
                        return Err(ErrorCode::ConsentRequired);
                    }
                }
                if let (Some(command), Some(output)) = (object.get("command"), object.get("output"))
                {
                    if !command_output_valid(
                        command.as_str().unwrap_or_default(),
                        output.as_str().unwrap_or_default(),
                    ) {
                        return Err(ErrorCode::ConsentRequired);
                    }
                }
                Ok(())
            }
        }
    })
}

/// Validate task evidence and any board references it carries.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] for empty or malformed evidence,
/// unsupported prose, unrecognized proof objects, or references that do not
/// exist in this project.
pub(crate) async fn validate_task_evidence(
    node: &Node,
    project_id: &str,
    ev: &serde_json::Value,
) -> Result<(), ErrorCode> {
    validate_evidence_value(node, project_id, ev).await
}

type ExistingTaskRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    i64,
);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimInfo {
    ts_ms: i64,
    fp: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReclaimInfo {
    pass: i64,
    dead_owner_fp: String,
    reason: String,
}

fn extract_claim(contract_json: &str) -> Option<ClaimInfo> {
    let val: serde_json::Value = serde_json::from_str(contract_json).ok()?;
    let claim = val.get("claim")?.as_object()?;
    let ts_ms = claim.get("ts_ms")?.as_i64()?;
    let fp = claim
        .get("fp")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    Some(ClaimInfo { ts_ms, fp })
}

fn extract_reclaim(contract_json: &str) -> Option<ReclaimInfo> {
    let val: serde_json::Value = serde_json::from_str(contract_json).ok()?;
    let reclaim = val.get("reclaim")?.as_object()?;
    let pass = reclaim.get("pass")?.as_i64()?;
    let dead_owner_fp = reclaim
        .get("dead_owner_fp")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let reason = reclaim
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    Some(ReclaimInfo {
        pass,
        dead_owner_fp,
        reason,
    })
}

const MAX_CLAIM_CLOCK_SKEW_MS: i64 = 60_000;

#[allow(clippy::too_many_arguments)]
async fn apply_task(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    task_id: &str,
    title: &str,
    state: &str,
    contract_json: &str,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    // Only the nine spec states and directed transition edges may enter the
    // table: a peer must not bypass `proposed -> ... -> submitted -> verified`
    // or mutate terminal states.
    let existing_row: Option<ExistingTaskRow> = sqlx::query_as(
        "SELECT project_id, state, contract_json, assignee_fp, verifier_fp, author_fp,
         created_at FROM tasks WHERE task_id = ?",
    )
    .bind(task_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;

    if let Some((ref row_project_id, _, _, _, _, _, _)) = existing_row {
        if row_project_id != project_id {
            return Err(ErrorCode::NotPaired);
        }
    }

    let now = peerpact_store::now_ms();
    let in_reclaim = extract_reclaim(contract_json);
    let in_claim = extract_claim(contract_json);

    // C4 idempotent proposed -> proposed reclaim handling.
    if let Some((_, ref ex_state, ref ex_contract, _, _, _, _)) = existing_row {
        if ex_state == "proposed" && state == "proposed" {
            if let Some(ref in_r) = in_reclaim {
                let ex_pass = extract_reclaim(ex_contract).map_or(0, |r| r.pass);
                if in_r.pass <= ex_pass {
                    return Ok(InboundOutcome {
                        written: 0,
                        event: None,
                        summary: format!("duplicate reclaim for {task_id} ignored"),
                    });
                }
            }
            return Err(ErrorCode::VersionUnsupported);
        }
    }

    // C4 active -> proposed inbound reclaim validation.
    let mut is_lease_expired_reclaim = false;
    let mut is_quota_exhausted_reclaim = false;
    let mut clear_quota_reclaim_assignee = false;
    let mut is_circuit_breaker_cancel = false;
    if let Some((_, ref ex_state, ref ex_contract, ref ex_assignee, _, ref row_author_fp, _)) =
        existing_row
    {
        let existing_reclaim = extract_reclaim(ex_contract);
        // A full ordinary cancellation may carry unchanged historical metadata;
        // only a new reclaim is eligible for the circuit-breaker exception.
        let has_new_reclaim = in_reclaim.is_some() && in_reclaim != existing_reclaim;
        if ex_state == "active"
            && (state == "proposed" || (state == "cancelled" && has_new_reclaim))
        {
            let Some(ref in_r) = in_reclaim else {
                return Err(ErrorCode::ConsentRequired);
            };
            let ex_pass = existing_reclaim.map_or(0, |r| r.pass);
            if ex_pass.checked_add(1) != Some(in_r.pass) {
                return Err(ErrorCode::ConsentRequired);
            }
            if ex_assignee.as_deref() != Some(in_r.dead_owner_fp.as_str()) {
                return Err(ErrorCode::ConsentRequired);
            }
            let has_unexpired_local_lease = if in_r.reason == "lease_expired" {
                sqlx::query_scalar::<_, i64>(
                    "SELECT 1 FROM file_leases
                     WHERE project_id = ? AND holder_fp = ? AND expires_at > ? LIMIT 1",
                )
                .bind(project_id)
                .bind(&in_r.dead_owner_fp)
                .bind(now)
                .fetch_optional(node.store.pool())
                .await
                .map_err(|err| sc(peerpact_store::StoreError::from(err)))?
                .is_some()
            } else {
                false
            };
            let authorized = author_fp == in_r.dead_owner_fp
                || author_fp == row_author_fp
                || (in_r.reason == "lease_expired" && !has_unexpired_local_lease)
                || (in_r.reason == "quota_exhausted"
                    && (author_fp == row_author_fp || author_fp == in_r.dead_owner_fp));
            if !authorized {
                return Err(ErrorCode::ConsentRequired);
            }
            if state == "proposed" {
                is_lease_expired_reclaim = in_r.reason == "lease_expired";
                is_quota_exhausted_reclaim = in_r.reason == "quota_exhausted";
                if is_quota_exhausted_reclaim {
                    let incoming_has_replacement = !contract_json.is_empty()
                        && serde_json::from_str::<serde_json::Value>(contract_json)
                            .ok()
                            .and_then(|v| {
                                v.get("assigned_to")
                                    .and_then(serde_json::Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty() && *s != in_r.dead_owner_fp.as_str())
                                    .map(|_| ())
                            })
                            .is_some();
                    clear_quota_reclaim_assignee = !incoming_has_replacement;
                }
            }
            if state == "cancelled" {
                if in_r.pass < 3 {
                    return Err(ErrorCode::ConsentRequired);
                }
                is_circuit_breaker_cancel = true;
            }
        }
    }
    let row_created_at: Option<i64> = existing_row.as_ref().map(|row| row.6);

    // Reject spoofed senders, nonpositive claims, and implausibly pre-creation
    // timestamps before tie-break / swarm-claim evaluation. This replica's row
    // creation-time permits delayed claims for already-known tasks, but old
    // proposal+claim catch-up beyond 60s is rejected. In-bound timestamps remain
    // self-reported, not consensus time.
    if matches!(state, "accepted" | "active") {
        if let Some(ref claim) = in_claim {
            if claim.fp.as_str() != author_fp {
                return Err(ErrorCode::ConsentRequired);
            }
            if claim.ts_ms <= 0 {
                return Err(ErrorCode::ConsentRequired);
            }
            if let Some(created_at) = row_created_at {
                let min_claim_ts = created_at.saturating_sub(MAX_CLAIM_CLOCK_SKEW_MS).max(1);
                if claim.ts_ms < min_claim_ts {
                    return Err(ErrorCode::ConsentRequired);
                }
            }
        }
    }

    let tie_break = if let Some((_, ref ex_state, ref ex_contract, _, _, _, _)) = existing_row {
        if matches!(ex_state.as_str(), "accepted" | "active")
            && matches!(state, "accepted" | "active")
        {
            match (extract_claim(ex_contract), extract_claim(contract_json)) {
                (Some(ex_claim), Some(in_claim)) => {
                    Some((ex_state.clone(), ex_contract.clone(), ex_claim, in_claim))
                }
                _ => None,
            }
        } else {
            None
        }
    } else {
        None
    };

    let is_valid_swarm_claim = existing_row
        .as_ref()
        .is_some_and(|(_, s, _, _, _, _, _)| s == "proposed")
        && state == "active"
        && extract_claim(contract_json).is_some_and(|c| author_fp.is_empty() || c.fp == author_fp);

    if tie_break.is_none() && !is_valid_swarm_claim {
        let existing_state = existing_row
            .as_ref()
            .map(|(_, s, _, _, _, _, _)| s.as_str());
        if !is_valid_task_transition(existing_state, state) {
            return Err(ErrorCode::VersionUnsupported);
        }
    }

    let incoming_contract = if contract_json.is_empty() {
        serde_json::json!({"task_id": task_id, "title": title, "author_fp": author_fp}).to_string()
    } else {
        contract_json.to_owned()
    };

    let (effective_state, merged_contract, incoming_assignee, is_tie_break, conflict_winner_fp) =
        if let Some((ref ex_state, ref ex_contract, ref ex_claim, ref in_claim)) = tie_break {
            let incoming_wins =
                (in_claim.ts_ms, in_claim.fp.as_str()) < (ex_claim.ts_ms, ex_claim.fp.as_str());
            let (winner_fp, winner_claim) = if incoming_wins {
                (in_claim.fp.clone(), in_claim.clone())
            } else {
                (ex_claim.fp.clone(), ex_claim.clone())
            };
            let eff_state = if ex_state == "active" || state == "active" {
                "active"
            } else {
                state
            };
            let base_merged = if incoming_wins {
                merge_contract_json(ex_contract, contract_json)
            } else {
                ex_contract.clone()
            };
            let mut val = serde_json::from_str::<serde_json::Value>(&base_merged)
                .unwrap_or_else(|_| serde_json::json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "claim".to_owned(),
                    serde_json::json!({
                        "ts_ms": winner_claim.ts_ms,
                        "fp": winner_fp,
                    }),
                );
                obj.insert("assigned_to".to_owned(), serde_json::json!(winner_fp));
            }
            let conflict = if in_claim.fp != ex_claim.fp {
                Some(winner_fp.clone())
            } else {
                None
            };
            (eff_state, val.to_string(), Some(winner_fp), true, conflict)
        } else {
            let mut merged = match existing_row {
                Some((_, _, ref existing_contract, _, _, _, _)) if !contract_json.is_empty() => {
                    merge_contract_json(existing_contract, contract_json)
                }
                Some((_, _, ref existing_contract, _, _, _, _)) => existing_contract.clone(),
                None => incoming_contract,
            };
            let clear_assignee =
                state == "cancelled" || is_lease_expired_reclaim || clear_quota_reclaim_assignee;
            if clear_assignee {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&merged) {
                    if let Some(obj) = val.as_object_mut() {
                        obj.remove("assigned_to");
                    }
                    merged = val.to_string();
                }
            }
            let contract_assigned_to = serde_json::from_str::<serde_json::Value>(&merged)
                .ok()
                .and_then(|v| {
                    v.get("assigned_to")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                });
            let assignee = if clear_assignee {
                None
            } else if matches!(state, "accepted" | "active") && !author_fp.is_empty() {
                Some(author_fp.to_owned())
            } else {
                contract_assigned_to
            };
            (state, merged, assignee, false, None)
        };
    let existing_assignee = existing_row
        .as_ref()
        .and_then(|(_, _, _, assignee, _, _, _)| assignee.as_deref());
    let effective_assignee = if is_tie_break {
        incoming_assignee.as_deref()
    } else {
        existing_assignee.or(incoming_assignee.as_deref())
    };

    // Critical #2 (C2): require actor authorization for inbound terminal/pause transitions
    // (`declined`, `blocked`, `cancelled`) unless it is a valid circuit-breaker reclaim.
    if matches!(effective_state, "declined" | "blocked" | "cancelled") && !is_circuit_breaker_cancel
    {
        let row_author = existing_row
            .as_ref()
            .map(|(_, _, _, _, _, a, _)| a.as_str())
            .unwrap_or("");
        let assigned = existing_assignee.map(str::trim).filter(|s| !s.is_empty());
        let authorized = !author_fp.is_empty()
            && (!row_author.is_empty() && author_fp == row_author
                || assigned == Some(author_fp)
                || (effective_state == "declined" && assigned.is_none()));
        if !authorized {
            return Err(ErrorCode::ConsentRequired);
        }
    }

    if !is_tie_break
        && !is_lease_expired_reclaim
        && !is_quota_exhausted_reclaim
        && matches!(effective_state, "accepted" | "active" | "submitted")
    {
        if let Some(assigned) = existing_assignee.map(str::trim).filter(|s| !s.is_empty()) {
            if !author_fp.is_empty() && assigned != author_fp {
                return Err(ErrorCode::ConsentRequired);
            }
        }
    }

    if matches!(effective_state, "verified" | "rejected") {
        let Some(assignee) = effective_assignee else {
            return Err(ErrorCode::ConsentRequired);
        };
        if author_fp.is_empty() || assignee == author_fp {
            return Err(ErrorCode::ConsentRequired);
        }
    }

    let verifier_fp: Option<&str> = if matches!(effective_state, "verified" | "rejected") {
        Some(author_fp)
    } else {
        incoming_assignee
            .as_deref()
            .filter(|fp| *fp != author_fp)
            .map(|_| author_fp)
    };

    if matches!(effective_state, "submitted" | "verified" | "rejected") {
        let incoming: Option<serde_json::Map<String, serde_json::Value>> =
            if contract_json.trim().is_empty() {
                if matches!(effective_state, "submitted" | "verified") {
                    return Err(ErrorCode::ConsentRequired);
                }
                None
            } else {
                match serde_json::from_str::<serde_json::Value>(contract_json) {
                    Ok(serde_json::Value::Object(object)) => {
                        if object.is_empty() && matches!(effective_state, "submitted" | "verified")
                        {
                            return Err(ErrorCode::ConsentRequired);
                        }
                        Some(object)
                    }
                    Ok(_) | Err(_) => return Err(ErrorCode::ConsentRequired),
                }
            };
        for key in ["evidence", "verifier_evidence"] {
            if let Some(evidence) = incoming.as_ref().and_then(|object| object.get(key)) {
                validate_task_evidence(node, project_id, evidence).await?;
            }
        }
        if matches!(effective_state, "submitted" | "verified") {
            let mut effective = existing_row
                .as_ref()
                .and_then(|(_, _, existing, _, _, _, _)| {
                    serde_json::from_str::<serde_json::Value>(existing).ok()
                })
                .and_then(|value| value.as_object().cloned())
                .unwrap_or_default();
            if let Some(ref incoming) = incoming {
                effective.extend(incoming.clone());
            }
            let mut valid_proof = false;
            for key in ["evidence", "verifier_evidence"] {
                if let Some(evidence) = effective.get(key) {
                    if validate_task_evidence(node, project_id, evidence)
                        .await
                        .is_ok()
                    {
                        valid_proof = true;
                        break;
                    }
                }
            }
            if !valid_proof {
                return Err(ErrorCode::ConsentRequired);
            }
        }
    }

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(sc)?;

    // An upsert, not an insert: a task proposal arrives once and a later state
    // change arrives as the same `task_id` with a new state.
    let result = sqlx::query(
        "INSERT INTO tasks
           (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
            verifier_fp, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(task_id) DO UPDATE SET state = excluded.state,
                                            contract_json = excluded.contract_json,
                                            assignee_fp = CASE
                                                WHEN ? THEN excluded.assignee_fp
                                                WHEN excluded.state IN ('proposed', 'cancelled') THEN excluded.assignee_fp
                                                ELSE COALESCE(tasks.assignee_fp, excluded.assignee_fp)
                                            END,
                                            -- Keep an existing verifier_fp sticky across worker/non-terminal updates;
                                            -- only explicit verified/rejected transitions record the actual verifier.
                                            verifier_fp = CASE
                                                WHEN excluded.state IN ('verified', 'rejected') THEN COALESCE(excluded.verifier_fp, tasks.verifier_fp)
                                                ELSE COALESCE(tasks.verifier_fp, excluded.verifier_fp)
                                            END,
                                            updated_at = excluded.updated_at",
    )
    .bind(task_id)
    .bind(project_id)
    .bind(title)
    .bind(&merged_contract)
    .bind(effective_state)
    .bind(author_fp)
    .bind(incoming_assignee.as_deref())
    .bind(verifier_fp)
    .bind(now)
    .bind(now)
    .bind(is_tie_break)
    .execute(node.store.pool())
    .await
    .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;

    if let Err(err) = node
        .store
        .audit(
            "peer",
            "task.receive",
            Some(task_id),
            AuditResult::Ok,
            Some(&format!("{{\"state\":\"{effective_state}\"}}")),
        )
        .await
    {
        tracing::warn!(error = %err, task_id, "failed to record task audit");
    }

    let actor_for_goal = if is_tie_break
        || state == "cancelled"
        || is_lease_expired_reclaim
        || is_quota_exhausted_reclaim
    {
        incoming_assignee.as_deref()
    } else {
        Some(author_fp)
    };
    let _updated_goals = crate::workflow::handle_task_event_with_flush(
        node,
        project_id,
        task_id,
        effective_state,
        actor_for_goal,
        false,
    )
    .await?;

    if effective_state == "verified" {
        node.emit_ready_dependents(project_id, task_id).await;
    }

    let (kind, body) = if let Some(ref winner_fp) = conflict_winner_fp {
        (
            "task.claim_conflict".to_owned(),
            format!("task {task_id} claim conflict: winner {winner_fp}"),
        )
    } else {
        let kind = match effective_state {
            "proposed" => "task.propose".to_owned(),
            other => format!("task.{other}"),
        };
        let body = if title.is_empty() {
            format!("task {task_id}: {effective_state}")
        } else {
            format!("task {task_id} ({title}): {effective_state}")
        };
        (kind, body)
    };
    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:tasks"),
        kind,
        author_fp: author_fp.to_owned(),
        author_name,
        body,
        received_at: now,
        mentions: Vec::new(),
        tags: Vec::new(),
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    };
    node.events.push(event.clone());

    Ok(InboundOutcome {
        written: usize::try_from(result.rows_affected()).unwrap_or(0),
        event: Some(event),
        summary: format!("task {task_id} is now {effective_state}"),
    })
}

#[allow(clippy::too_many_arguments)]
async fn apply_boost(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    boost_id: &str,
    text: &str,
    state: &str,
    round_index: Option<i64>,
    max_rounds: Option<i64>,
    turn_budget: Option<i64>,
    turns_used: Option<i64>,
    conclusion: Option<&str>,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    let legal = [
        "open",
        "active",
        "concluded",
        "declined",
        "budget_exhausted",
    ];
    if !legal.contains(&state) {
        return Err(ErrorCode::VersionUnsupported);
    }
    let existing_row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT project_id, state, conclusion FROM boost_sessions WHERE boost_id = ?",
    )
    .bind(boost_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;
    if let Some((ref row_project_id, _, _)) = existing_row {
        if row_project_id != project_id {
            return Err(ErrorCode::NotPaired);
        }
    }
    let existing_terminal = existing_row.as_ref().is_some_and(|(_, st, _)| {
        matches!(st.as_str(), "concluded" | "budget_exhausted" | "declined")
    });
    if existing_terminal {
        let (existing_state, existing_conclusion) = existing_row
            .as_ref()
            .map(|(_, st, conclusion)| (st.as_str(), conclusion.as_deref()))
            .unwrap_or_default();
        let clean_conclusion = conclusion
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let allow_conclusion = existing_state == "budget_exhausted"
            && existing_conclusion.is_none()
            && state == "concluded"
            && clean_conclusion.is_some();
        if !allow_conclusion {
            return Ok(InboundOutcome {
                written: 0,
                event: None,
                summary: format!("boost {boost_id} is terminal; ignored late {state} frame"),
            });
        }
        let now = peerpact_store::now_ms();
        sqlx::query(
            "UPDATE boost_sessions SET conclusion = ?, updated_at = ?
             WHERE boost_id = ? AND state = 'budget_exhausted' AND conclusion IS NULL",
        )
        .bind(clean_conclusion.as_deref())
        .bind(now)
        .bind(boost_id)
        .execute(node.store.pool())
        .await
        .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;
        return Ok(InboundOutcome {
            written: 1,
            event: None,
            summary: format!("boost {boost_id} conclusion recorded without state change"),
        });
    }

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(sc)?;

    let clamped_max_rounds = max_rounds.map(|v| v.clamp(1, 8));
    let clamped_turn_budget = turn_budget.map(|v| v.clamp(1, 30));
    let insert_max_rounds = clamped_max_rounds.unwrap_or(4);
    let insert_turn_budget = clamped_turn_budget.unwrap_or(12);
    let normalized_round = round_index.map(|r| r.max(0));
    let insert_rounds_used = normalized_round.unwrap_or(0);
    let clean_conclusion = conclusion
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let insert_conclusion = clean_conclusion.clone().or_else(|| {
        (state == "concluded" && !text.trim().is_empty()).then(|| text.trim().to_owned())
    });

    let now = peerpact_store::now_ms();
    let result = sqlx::query(
        "INSERT INTO boost_sessions
           (boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
            turn_budget, rounds_used, state, conclusion, created_at, updated_at)
         VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(boost_id) DO UPDATE SET
           state = CASE
               WHEN boost_sessions.state IN ('concluded', 'budget_exhausted', 'declined')
               THEN boost_sessions.state
               ELSE excluded.state
           END,
           max_rounds = boost_sessions.max_rounds,
           turn_budget = boost_sessions.turn_budget,
           rounds_used = MIN(boost_sessions.max_rounds,
                               MAX(boost_sessions.rounds_used,
                                   COALESCE(?, boost_sessions.rounds_used))),
           conclusion = COALESCE(boost_sessions.conclusion, excluded.conclusion),
           updated_at = excluded.updated_at",
    )
    .bind(boost_id)
    .bind(project_id)
    .bind(author_fp)
    .bind(text)
    .bind(insert_max_rounds)
    .bind(insert_turn_budget)
    .bind(insert_rounds_used)
    .bind(state)
    .bind(insert_conclusion.as_deref())
    .bind(now)
    .bind(now)
    .bind(normalized_round)
    .execute(node.store.pool())
    .await
    .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;

    if let Some(tu) = turns_used.map(|v| v.max(0)) {
        let turns_key = format!("boost_turns.{boost_id}");
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE
             SET v = CAST(MAX(CAST(local_device.v AS INTEGER), CAST(excluded.v AS INTEGER)) AS TEXT)",
        )
        .bind(&turns_key)
        .bind(tu.to_string())
        .execute(node.store.pool())
        .await
        .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;
    }

    if state == "active" || (round_index.is_some() && state != "open") {
        let round_idx = normalized_round.unwrap_or(0);
        let channel_id = format!("{project_id}:boost");
        node.store
            .ensure_channel(&channel_id, project_id, "boost")
            .await
            .map_err(sc)?;
        let msg_id = format!("boost-{boost_id}-r{round_idx}-{author_fp}");
        let already_exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM messages WHERE msg_id = ? LIMIT 1")
                .bind(&msg_id)
                .fetch_optional(node.store.pool())
                .await
                .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;
        if already_exists.is_none() {
            let seq = node
                .store
                .next_seq(project_id, &channel_id)
                .await
                .map_err(sc)?;
            let seq_i64 = i64::try_from(seq).unwrap_or(i64::MAX);
            let body_json = serde_json::json!({
                "type": "boost.round",
                "boost_id": boost_id,
                "round_index": round_idx,
                "text": text,
                "state": state,
                "conclusion": insert_conclusion,
            })
            .to_string();
            node.store
                .insert_message(&NewMessage {
                    msg_id: &msg_id,
                    project_id,
                    channel_id: &channel_id,
                    seq: Some(seq_i64),
                    author_fp,
                    kind: "boost.round",
                    body_json: &body_json,
                    ref_seq: None,
                    created_at: now,
                })
                .await
                .map_err(sc)?;
        }
    }

    if matches!(state, "concluded" | "budget_exhausted") {
        if let Err(err) = crate::workflow::reconcile_boost_state_change(node, boost_id).await {
            tracing::debug!(error = %err, boost_id, "failed to reconcile workflow on inbound boost");
        }
    }

    let kind = match state {
        "open" => "boost.request",
        "active" => "boost.round",
        "concluded" => "boost.concluded",
        "declined" => "boost.declined",
        "budget_exhausted" => "boost.budget_exhausted",
        _ => "boost.round",
    }
    .to_owned();
    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:boost"),
        kind,
        author_fp: author_fp.to_owned(),
        author_name,
        body: text.to_owned(),
        received_at: now,
        mentions: Vec::new(),
        tags: Vec::new(),
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    };
    node.events.push(event.clone());

    Ok(InboundOutcome {
        written: usize::try_from(result.rows_affected()).unwrap_or(0),
        event: Some(event),
        summary: format!("boost {boost_id} is now {state}"),
    })
}

async fn apply_telemetry(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    kind: &str,
    severity: &str,
    detail_json: &str,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    let known = peerpact_proto::TelemetryKind::ALL
        .iter()
        .any(|candidate| candidate.as_str() == kind);
    if !known {
        return Err(ErrorCode::VersionUnsupported);
    }
    if !["info", "warn", "error", "critical"].contains(&severity) {
        return Err(ErrorCode::VersionUnsupported);
    }
    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(sc)?;

    // For quota_exhausted, parse target task_id BEFORE generating event_id so
    // deduplication is per (author_fp, project_id, task_id, reclaim_pass) and
    // inactive tasks on the author replica never duplicate telemetry or reclaim.
    let target_task_id = if kind == "quota_exhausted" {
        serde_json::from_str::<serde_json::Value>(detail_json)
            .ok()
            .and_then(|v| {
                v.get("task_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
    } else {
        None
    };

    let targeted_rows: Vec<(String, String, String, Option<String>, String)> =
        if let Some(ref tid) = target_task_id {
            sqlx::query_as(
                "SELECT task_id, state, author_fp, assignee_fp, contract_json
                 FROM tasks WHERE project_id = ? AND task_id = ? AND assignee_fp = ?",
            )
            .bind(project_id)
            .bind(tid)
            .bind(author_fp)
            .fetch_all(node.store.pool())
            .await
            .map_err(|err| sc(peerpact_store::StoreError::from(err)))?
        } else {
            Vec::new()
        };

    // On the task author replica, an already-inactive targeted task (e.g., already
    // reclaimed to proposed/cancelled) must not insert duplicate telemetry or re-emit events.
    if let Some((_, t_state, t_author_fp, _, _)) = targeted_rows.first() {
        if t_author_fp == &node.device_fp && t_state != "active" {
            return Ok(InboundOutcome {
                written: 0,
                event: None,
                summary: format!("telemetry {kind} from {author_fp} (duplicate/inactive)"),
            });
        }
    }

    let event_id = if let Some(ref tid) = target_task_id {
        let reclaim_pass = targeted_rows
            .first()
            .and_then(|(_, _, _, _, contract_json)| {
                serde_json::from_str::<serde_json::Value>(contract_json).ok()
            })
            .and_then(|v| v.get("reclaim")?.get("pass")?.as_u64())
            .unwrap_or(0);
        format!("{author_fp}-{project_id}-{tid}-p{reclaim_pass}-quota_exhausted")
    } else {
        format!("{author_fp}-{}-{kind}", peerpact_store::now_ms())
    };

    let detail = if detail_json.is_empty() {
        None
    } else {
        Some(detail_json)
    };
    let result = sqlx::query(
        "INSERT INTO telemetry_events
           (event_id, project_id, kind, severity, peer_fp, detail_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(event_id) DO NOTHING",
    )
    .bind(&event_id)
    .bind(project_id)
    .bind(kind)
    .bind(severity)
    .bind(author_fp)
    .bind(detail)
    .bind(peerpact_store::now_ms())
    .execute(node.store.pool())
    .await
    .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;

    // If deduplication hit (no row inserted), skip duplicate events/reclaimable.
    if result.rows_affected() == 0 {
        return Ok(InboundOutcome {
            written: 0,
            event: None,
            summary: format!("telemetry {kind} from {author_fp} (duplicate)"),
        });
    }

    let mut emitted_event = None;
    if kind == "quota_exhausted" {
        let rows: Vec<(String, String, String, Option<String>)> = if target_task_id.is_some() {
            targeted_rows
                .into_iter()
                .map(|(tid, st, auth, asg, _)| (tid, st, auth, asg))
                .collect()
        } else {
            sqlx::query_as(
                "SELECT task_id, state, author_fp, assignee_fp
                 FROM tasks
                 WHERE project_id = ? AND state = 'active' AND assignee_fp = ?",
            )
            .bind(project_id)
            .bind(author_fp)
            .fetch_all(node.store.pool())
            .await
            .map_err(|err| sc(peerpact_store::StoreError::from(err)))?
        };

        let replacement = node
            .established_peers_for(project_id)
            .into_iter()
            .filter(|fp| fp != author_fp && fp != &node.device_fp)
            .min();

        for (tid, t_state, t_author_fp, t_assignee) in rows {
            if t_assignee.as_deref() != Some(author_fp) {
                continue;
            }
            if t_author_fp == node.device_fp && t_state == "active" {
                if let Ok((_, Some(ev))) = crate::workflow::reclaim_stale_task_with_event(
                    node,
                    project_id,
                    &tid,
                    "quota_exhausted",
                    replacement.as_deref(),
                    false,
                )
                .await
                {
                    emitted_event = Some(ev);
                }
            } else {
                // Non-author replicas emit task.reclaimable locally without mutating tasks
                // or picking divergent replacement assignees.
                let author_name = node.resolve_display_name(project_id, author_fp).await;
                let ev = Event {
                    seq: node.events.allocate_seq(),
                    project_id: project_id.to_owned(),
                    channel_id: format!("{project_id}:tasks"),
                    kind: "task.reclaimable".to_owned(),
                    author_fp: author_fp.to_owned(),
                    author_name,
                    body: serde_json::json!({
                        "task_id": tid,
                        "project_id": project_id,
                        "reason": "quota_exhausted",
                        "dead_owner_fp": author_fp,
                    })
                    .to_string(),
                    received_at: peerpact_store::now_ms(),
                    mentions: Vec::new(),
                    tags: Vec::new(),
                    ref_seq: None,
                    thread_id: None,
                    channel_subscribed: None,
                };
                node.events.push(ev.clone());
                emitted_event = Some(ev);
            }
        }
    }

    Ok(InboundOutcome {
        written: usize::try_from(result.rows_affected()).unwrap_or(0),
        event: emitted_event,
        summary: format!("telemetry {kind} from {author_fp}"),
    })
}

async fn record_denied_blob_audit(
    node: &Node,
    hash: &str,
    author_fp: &str,
    rel_path: &str,
    reason: &str,
) {
    let detail = serde_json::json!({
        "from": author_fp,
        "rel_path": rel_path,
        "reason": reason,
    })
    .to_string();
    if let Err(err) = node
        .store
        .audit(
            "peer",
            "blob.receive",
            Some(hash),
            AuditResult::Denied,
            Some(&detail),
        )
        .await
    {
        tracing::warn!(error = %err, hash, "failed to record denied blob audit");
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_blob(
    node: &Node,
    project_id: &str,
    hash: &str,
    rel_path: &str,
    size_bytes: u64,
    bytes_hex: &str,
    author_fp: &str,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    let workspace_root = node.workspace_root();
    let (target_opt, rel_resolved) = if let Some(ref root) = workspace_root {
        let target = match peerpact_sync::validate_rel_path(root, rel_path) {
            Ok(path) => path,
            Err(err) => {
                record_denied_blob_audit(node, hash, author_fp, rel_path, &err.detail).await;
                return Err(err.code);
            }
        };
        let Ok(stripped) = target.strip_prefix(root) else {
            record_denied_blob_audit(
                node,
                hash,
                author_fp,
                rel_path,
                "path escaped workspace root",
            )
            .await;
            return Err(ErrorCode::PathEscape);
        };
        let rel_buf = stripped.to_path_buf();
        (Some(target), rel_buf)
    } else {
        let rel_buf = match peerpact_sync::normalize_rel_path(rel_path) {
            Ok(path) => path,
            Err(err) => {
                record_denied_blob_audit(node, hash, author_fp, rel_path, &err.detail).await;
                return Err(err.code);
            }
        };
        (None, rel_buf)
    };

    let sync_config = workspace_root
        .as_deref()
        .and_then(|r| peerpact_sync::load_config(r).ok())
        .unwrap_or_default();
    let rel_str = rel_resolved
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(seg) => Some(seg.to_string_lossy()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");

    if peerpact_sync::is_git_internal_path(&rel_resolved)
        || peerpact_sync::is_secret_path(&rel_resolved, &sync_config)
        || sync_config.is_excluded(&rel_str)
    {
        record_denied_blob_audit(node, hash, author_fp, &rel_str, "path blocked by policy").await;
        return Err(ErrorCode::ConsentRequired);
    }

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(sc)?;

    let mut written = 0usize;
    if !bytes_hex.is_empty() {
        let bytes = hex::decode(bytes_hex).map_err(|_| ErrorCode::HashMismatch)?;
        // The digest is the contract: a peer cannot hand over bytes under a hash
        // they do not match, because every later fetch would trust that hash.
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if !actual.eq_ignore_ascii_case(hash) {
            return Err(ErrorCode::HashMismatch);
        }
        if u64::try_from(bytes.len()).ok() != Some(size_bytes) {
            return Err(ErrorCode::HashMismatch);
        }
        node.blobs.put(&bytes).map_err(|err| err.code)?;
        written += 1;
    }

    let complete = i64::from(!bytes_hex.is_empty());
    // The row count is not reported: `written` counts the blob itself and the policy
    // row as one arrival, and an upsert of an existing digest is not a second one.
    let _result = sqlx::query(
        "INSERT INTO artifact_blobs
           (hash, size_bytes, mime, rel_path_hint, complete, created_at)
         VALUES (?, ?, NULL, ?, ?, ?)
         ON CONFLICT(hash) DO UPDATE SET complete = MAX(artifact_blobs.complete, excluded.complete)",
    )
    .bind(hash)
    .bind(i64::try_from(size_bytes).unwrap_or(i64::MAX))
    .bind(&rel_str)
    .bind(complete)
    .bind(peerpact_store::now_ms())
    .execute(node.store.pool())
    .await
    .map_err(|err| sc(peerpact_store::StoreError::from(err)))?;
    written += 1;

    let mut event = None;
    if !bytes_hex.is_empty() {
        if let Some(target) = target_opt {
            let disk_bytes = match node.blobs.get(hash) {
                Ok(bytes) => bytes,
                Err(err) => {
                    record_denied_blob_audit(node, hash, author_fp, &rel_str, &err.detail).await;
                    return Err(err.code);
                }
            };
            if let Some(parent) = target.parent() {
                if let Err(err) = std::fs::create_dir_all(parent) {
                    tracing::warn!(
                        path = %parent.display(),
                        error = %err,
                        "failed to create parent directory for inbound blob"
                    );
                    record_denied_blob_audit(node, hash, author_fp, &rel_str, &err.to_string())
                        .await;
                    return Err(ErrorCode::HashMismatch);
                }
            }
            if let Err(err) = std::fs::write(&target, &disk_bytes) {
                tracing::warn!(
                    path = %target.display(),
                    error = %err,
                    "failed to write inbound blob to workspace"
                );
                record_denied_blob_audit(node, hash, author_fp, &rel_str, &err.to_string()).await;
                return Err(ErrorCode::HashMismatch);
            }
            let now = peerpact_store::now_ms();
            let author_name = node.resolve_display_name(project_id, author_fp).await;
            let file_event = Event {
                seq: node.events.allocate_seq(),
                project_id: project_id.to_owned(),
                channel_id: format!("{project_id}:files"),
                kind: "file.changed".to_owned(),
                author_fp: author_fp.to_owned(),
                author_name,
                body: rel_str.clone(),
                received_at: now,
                mentions: Vec::new(),
                tags: Vec::new(),
                ref_seq: None,
                thread_id: None,
                channel_subscribed: None,
            };
            node.events.push(file_event.clone());
            event = Some(file_event);
        }
    }

    if let Err(err) = node
        .store
        .audit(
            "peer",
            "blob.receive",
            Some(hash),
            AuditResult::Ok,
            Some(&serde_json::json!({"from": author_fp, "rel_path": rel_str}).to_string()),
        )
        .await
    {
        tracing::warn!(error = %err, hash, "failed to record blob audit");
    }

    Ok(InboundOutcome {
        written,
        event,
        summary: format!("blob {hash} ({size_bytes} bytes)"),
    })
}

async fn apply_hello(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    ephemeral_key: &str,
    signature: &str,
    opened_via_prev_id: Option<u64>,
    enqueue_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
) -> Result<InboundOutcome, ErrorCode> {
    let raw = hex::decode(ephemeral_key).map_err(|_| ErrorCode::HashMismatch)?;
    let eph_bytes: [u8; 32] = raw.try_into().map_err(|_| ErrorCode::HashMismatch)?;
    if eph_bytes == [0u8; 32] {
        return Err(ErrorCode::HashMismatch);
    }

    let (peer_pub, _role, stored_project) = node.pinned_peer_identity(author_fp)?;
    if stored_project != project_id {
        return Err(ErrorCode::NotPaired);
    }

    if let Some(rest) = signature.strip_prefix("v2:") {
        let mut parts = rest.splitn(3, ':');
        let flag = parts.next().unwrap_or("");
        let nonce = parts.next().unwrap_or("");
        let sig_hex = parts.next().unwrap_or("");
        if !matches!(flag, "init" | "reply") || nonce.is_empty() || sig_hex.is_empty() {
            return Err(ErrorCode::HashMismatch);
        }
        let sig_bytes = hex::decode(sig_hex).map_err(|_| ErrorCode::HashMismatch)?;
        let msg =
            format!("peerpact-hello-v2:{flag}:{nonce}:{project_id}:{author_fp}:{ephemeral_key}");
        peer_pub
            .verify(msg.as_bytes(), &sig_bytes)
            .map_err(|_| ErrorCode::HashMismatch)?;

        let author_low = author_fp.trim().to_ascii_lowercase();
        if !node.mark_hello_nonce_seen(&format!("{author_low}:{flag}:{nonce}")) {
            return Ok(InboundOutcome::ignored(format!(
                "duplicate hello {flag} ignored from {author_fp}"
            )));
        }

        if flag == "init" {
            if let Some(eg) = enqueue_guard {
                node.handle_hello_v2_init_with_prev_locked(
                    eg,
                    author_fp,
                    project_id,
                    nonce,
                    &eph_bytes,
                    opened_via_prev_id,
                )
                .await?;
            } else {
                node.handle_hello_v2_init_with_prev(
                    author_fp,
                    project_id,
                    nonce,
                    &eph_bytes,
                    opened_via_prev_id,
                )
                .await?;
            }
        } else if let Some(eg) = enqueue_guard {
            node.handle_hello_v2_reply_locked(eg, author_fp, project_id, nonce, &eph_bytes)
                .await?;
        } else {
            node.handle_hello_v2_reply(author_fp, project_id, nonce, &eph_bytes)
                .await?;
        }
    } else {
        let sig_bytes = hex::decode(signature).map_err(|_| ErrorCode::HashMismatch)?;
        let msg = format!("peerpact-hello-v1:{project_id}:{author_fp}:{ephemeral_key}");
        peer_pub
            .verify(msg.as_bytes(), &sig_bytes)
            .map_err(|_| ErrorCode::HashMismatch)?;
        let _synced = if let Some(eg) = enqueue_guard {
            node.enqueue_local_member_tags_to_locked(eg, project_id, author_fp)
                .await
        } else {
            node.enqueue_local_member_tags_to(project_id, author_fp)
                .await
        };
        let _synced_profile = if let Some(eg) = enqueue_guard {
            node.enqueue_local_node_profile_to_locked(eg, project_id, author_fp)
                .await
        } else {
            node.enqueue_local_node_profile_to(project_id, author_fp)
                .await
        };
        node.clear_peer_backoff(author_fp).await;
    }

    if let Err(err) = node
        .store
        .audit(
            "peer",
            "hello.receive",
            Some(author_fp),
            AuditResult::Ok,
            Some(&serde_json::json!({"project_id": project_id}).to_string()),
        )
        .await
    {
        tracing::warn!(error = %err, author_fp, "failed to record inbound hello audit");
    }
    Ok(InboundOutcome::ignored(format!(
        "hello re-key received from {author_fp}"
    )))
}

async fn apply_goal(
    node: &Node,
    author_fp: &str,
    body: &PeerFrame,
    project_id: &str,
    goal_id: &str,
    title: &str,
    state: &str,
) -> Result<InboundOutcome, ErrorCode> {
    let record = crate::workflow::handle_goal_frame(node, author_fp, body).await?;
    let now = peerpact_store::now_ms();

    let kind = if state == "open" {
        "goal.created"
    } else {
        "goal.updated"
    }
    .to_owned();
    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:goals"),
        kind,
        author_fp: author_fp.to_owned(),
        author_name,
        body: format!("goal {goal_id} ({title}): {state}"),
        received_at: now,
        mentions: Vec::new(),
        tags: Vec::new(),
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    };
    node.events.push(event.clone());

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!("goal {goal_id} ({}) is now {state}", record.workflow_mode),
    })
}

#[allow(clippy::too_many_arguments)]
async fn apply_git_sync(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    repo_name: &str,
    branch: &str,
    head_commit: &str,
    base_commit: Option<&str>,
    bundle_hash: &str,
    patch_summary: &str,
    inline_patch: Option<&str>,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(sc)?;

    if let Some(patch) = inline_patch {
        let actual = blake3::hash(patch.as_bytes()).to_hex().to_string();
        if !actual.eq_ignore_ascii_case(bundle_hash) {
            return Err(ErrorCode::HashMismatch);
        }
        node.blobs.put(patch.as_bytes()).map_err(|err| err.code)?;
    }

    let apply_outcome = if node.workspace_root().is_some()
        && (inline_patch.is_some() || node.blobs.get(bundle_hash).is_ok())
    {
        let inbound = crate::git_collab::InboundGitSync {
            project_id: project_id.to_owned(),
            repo_name: repo_name.to_owned(),
            branch: branch.to_owned(),
            head_commit: head_commit.to_owned(),
            base_commit: base_commit.map(str::to_owned),
            bundle_hash: bundle_hash.to_owned(),
            patch_summary: patch_summary.to_owned(),
            inline_patch: inline_patch.map(str::to_owned),
        };
        Some(
            crate::git_collab::apply_inbound_git_sync(node, author_fp, &inbound, false)
                .await
                .map_err(|err| err.code)?,
        )
    } else {
        None
    };

    let now = peerpact_store::now_ms();
    let meta = serde_json::json!({
        "project_id": project_id,
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "bundle_hash": bundle_hash,
        "patch_summary": patch_summary,
        "author_fp": author_fp,
        "received_at": now,
        "applied": apply_outcome.as_ref().map(|o| o.applied),
        "peer_branch": apply_outcome.as_ref().and_then(|o| o.peer_branch.as_deref()),
        "staged_patch_path": apply_outcome.as_ref().and_then(|o| o.staged_patch_path.as_deref()),
    })
    .to_string();
    node.store
        .set_local(&format!("git_sync.{project_id}.{bundle_hash}"), &meta)
        .await
        .map_err(sc)?;

    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:git"),
        kind: "git.sync".to_owned(),
        author_fp: author_fp.to_owned(),
        author_name,
        body: format!("git sync {repo_name}@{branch} ({head_commit}): {patch_summary}"),
        received_at: now,
        mentions: Vec::new(),
        tags: Vec::new(),
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    };
    node.events.push(event.clone());

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!("git sync {repo_name}@{branch} ({head_commit})"),
    })
}

async fn apply_member_tags(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    fingerprint: &str,
    tags: &[String],
    updated_at_ms: i64,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    if !author_fp.eq_ignore_ascii_case(fingerprint.trim()) {
        let detail = serde_json::json!({
            "author_fp": author_fp,
            "claimed_fingerprint": fingerprint,
            "project_id": project_id,
            "reason": "fingerprint_mismatch",
        })
        .to_string();
        if let Err(err) = node
            .store
            .audit(
                "peer",
                "member.tags_receive",
                Some(author_fp),
                AuditResult::Denied,
                Some(&detail),
            )
            .await
        {
            tracing::error!(error = %err, author_fp, "failed to record denied member tags audit");
        }
        return Err(ErrorCode::ConsentRequired);
    }
    if updated_at_ms < 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    let normalized = crate::member_tags::normalize_member_tags(tags).map_err(|e| e.code)?;

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(sc)?;

    let key = crate::member_tags::peer_member_tags_key(project_id, author_fp);
    let mut conn = node
        .store
        .pool()
        .acquire()
        .await
        .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *conn)
        .await
        .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;

    let tx_res: Result<Option<crate::member_tags::PeerMemberTagsRecord>, ErrorCode> = async {
        let existing_raw: Option<String> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                .bind(&key)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;
        let mut record = existing_raw
            .as_deref()
            .map(crate::member_tags::parse_peer_member_tags_json)
            .unwrap_or_default();

        if let Some(prev_ts) = record.self_updated_at_ms {
            if updated_at_ms <= prev_ts {
                return Ok(None);
            }
        }

        record.self_tags = normalized.clone();
        record.self_updated_at_ms = Some(updated_at_ms);
        let encoded = serde_json::to_string(&record).map_err(|_| ErrorCode::HashMismatch)?;

        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(&key)
        .bind(&encoded)
        .execute(&mut *conn)
        .await
        .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;

        Ok(Some(record))
    }
    .await;

    let Some(record) = (match tx_res {
        Ok(Some(rec)) => {
            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
                return Err(sc(peerpact_store::StoreError::Sqlx(err)));
            }
            Some(rec)
        }
        Ok(None) => {
            sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
            None
        }
        Err(code) => {
            sqlx::query("ROLLBACK").execute(&mut *conn).await.ok();
            return Err(code);
        }
    }) else {
        return Ok(InboundOutcome::ignored(format!(
            "stale or duplicate member_tags from {author_fp} ignored"
        )));
    };

    let merged_tags = crate::member_tags::merge_member_tags(&record.self_tags, &record.local_tags);
    let detail = serde_json::json!({
        "project_id": project_id,
        "fingerprint": author_fp,
        "self_tags": normalized,
        "tags": merged_tags,
        "updated_at_ms": updated_at_ms,
    })
    .to_string();
    if let Err(err) = node
        .store
        .audit(
            "peer",
            "member.tags_receive",
            Some(author_fp),
            AuditResult::Ok,
            Some(&detail),
        )
        .await
    {
        tracing::warn!(error = %err, author_fp, "failed to record member tags audit");
    }

    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let now = peerpact_store::now_ms();
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:peers"),
        kind: "member.tags".to_owned(),
        author_fp: author_fp.to_owned(),
        author_name,
        body: serde_json::json!({
            "fingerprint": author_fp,
            "self_tags": normalized,
            "tags": merged_tags,
            "updated_at_ms": updated_at_ms,
        })
        .to_string(),
        received_at: now,
        mentions: Vec::new(),
        tags: merged_tags.clone(),
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    };
    node.events.push(event.clone());

    node.record_flow_event(
        project_id,
        "member_tags",
        author_fp,
        Some(&node.device_fp),
        Some("peers"),
        &format!("member_tags received ({} tags)", merged_tags.len()),
        Some(author_fp),
        node.peer_transport_path(project_id, author_fp),
        merged_tags,
    );

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!("member tags from {author_fp} updated"),
    })
}

#[allow(clippy::too_many_arguments)]
async fn apply_node_profile(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    fingerprint: &str,
    ai_model: &str,
    ai_provider: Option<&str>,
    adapter: Option<&str>,
    updated_at_ms: i64,
    proto_caps: &[String],
    role_callsign: Option<&str>,
    mesh_vouchers: &[crate::mesh::MeshPeerVoucher],
    session_capsule: Option<&crate::mesh::MeshSessionCapsule>,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> Result<InboundOutcome, ErrorCode> {
    let sc = |err| store_code_with_rollback(err, storage_rollback);
    if !author_fp.eq_ignore_ascii_case(fingerprint.trim()) {
        let detail = serde_json::json!({
            "author_fp": author_fp,
            "claimed_fingerprint": fingerprint,
            "project_id": project_id,
            "reason": "fingerprint_mismatch",
        })
        .to_string();
        if let Err(err) = node
            .store
            .audit(
                "peer",
                "node.profile_receive",
                Some(author_fp),
                AuditResult::Denied,
                Some(&detail),
            )
            .await
        {
            tracing::error!(error = %err, author_fp, "failed to record denied node profile audit");
        }
        return Err(ErrorCode::ConsentRequired);
    }
    if updated_at_ms < 0 {
        return Err(ErrorCode::ConsentRequired);
    }
    let (clean_model, clean_provider, clean_adapter) =
        match crate::node_profile::validate_profile_fields(ai_model, ai_provider, adapter) {
            Ok(v) => v,
            Err(err) => {
                let detail = serde_json::json!({
                    "author_fp": author_fp,
                    "project_id": project_id,
                    "reason": err.detail,
                })
                .to_string();
                if let Err(audit_err) = node
                    .store
                    .audit(
                        "peer",
                        "node.profile_receive",
                        Some(author_fp),
                        AuditResult::Denied,
                        Some(&detail),
                    )
                    .await
                {
                    tracing::error!(error = %audit_err, author_fp, "failed to record denied node profile audit");
                }
                return Err(err.code);
            }
        };
    if mesh_vouchers.len() > crate::mesh::MAX_MESH_VOUCHERS {
        return Err(ErrorCode::VersionUnsupported);
    }
    let clean_caps = proto_caps
        .iter()
        .map(|cap| {
            let value = cap.trim();
            if value.is_empty() || value.len() > 64 || value.chars().any(char::is_control) {
                Err(ErrorCode::ConsentRequired)
            } else {
                Ok(value.to_owned())
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let clean_role_callsign = role_callsign
        .map(crate::mesh::RoleCallsign::parse)
        .transpose()?
        .map(|callsign| callsign.to_string());
    let supports_mesh = crate::mesh::supports_v02(&clean_caps);
    let clean_capsule = if supports_mesh {
        session_capsule.cloned()
    } else {
        None
    };
    if let Some(capsule) = clean_capsule.as_ref() {
        capsule.validate()?;
    }
    // Only introductions require a local workspace binding, not the profile itself.
    let clean_mesh_vouchers = if !supports_mesh || mesh_vouchers.is_empty() {
        Vec::new()
    } else if let Some(hint) = node
        .workspace_root()
        .as_deref()
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
    {
        crate::mesh::merge_mesh_gossip(
            &node.device_fp,
            project_id,
            hint,
            &[],
            mesh_vouchers,
            peerpact_store::now_ms(),
        )?
    } else {
        Vec::new()
    };

    let fp_low = author_fp.trim().to_ascii_lowercase();
    let key = crate::node_profile::peer_profile_key(&fp_low);
    let mut conn = node
        .store
        .pool()
        .acquire()
        .await
        .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *conn)
        .await
        .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;

    let tx_res: Result<Option<crate::node_profile::NodeProfile>, ErrorCode> = async {
        let existing_raw: Option<String> =
            sqlx::query_scalar("SELECT v FROM local_device WHERE k = ?")
                .bind(&key)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;
        if let Some(raw) = existing_raw.as_deref() {
            if let Ok(prev) = serde_json::from_str::<crate::node_profile::NodeProfile>(raw) {
                if updated_at_ms <= prev.updated_at_ms {
                    return Ok(None);
                }
            }
        }
        let profile = crate::node_profile::NodeProfile {
            fingerprint: fp_low.clone(),
            ai_model: clean_model.clone(),
            ai_provider: clean_provider.clone(),
            adapter: clean_adapter.clone(),
            updated_at_ms,
            proto_caps: clean_caps.clone(),
            role_callsign: clean_role_callsign.clone(),
            mesh_vouchers: clean_mesh_vouchers.clone(),
            session_capsule: clean_capsule.clone(),
        };
        let encoded = serde_json::to_string(&profile).map_err(|_| ErrorCode::HashMismatch)?;
        sqlx::query(
            "INSERT INTO local_device (k, v) VALUES (?, ?)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        )
        .bind(&key)
        .bind(&encoded)
        .execute(&mut *conn)
        .await
        .map_err(|e| sc(peerpact_store::StoreError::Sqlx(e)))?;
        Ok(Some(profile))
    }
    .await;

    let Some(profile) = (match tx_res {
        Ok(Some(rec)) => {
            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _rb = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(sc(peerpact_store::StoreError::Sqlx(err)));
            }
            Some(rec)
        }
        Ok(None) => {
            let _rb = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            None
        }
        Err(code) => {
            let _rb = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(code);
        }
    }) else {
        drop(conn);
        // Even if the profile metadata timestamp did not advance, still process
        // any strictly newer verified self-voucher carrying a rotated relay URL.
        if apply_verified_self_relay_voucher(node, author_fp, &fp_low, project_id, mesh_vouchers)
            .await
        {
            return Ok(InboundOutcome {
                written: 1,
                event: None,
                summary: format!("peer relay voucher rotated for {author_fp}"),
            });
        }
        return Ok(InboundOutcome::ignored(format!(
            "stale or duplicate node_profile from {author_fp} ignored"
        )));
    };
    drop(conn);

    let _voucher_rotated =
        apply_verified_self_relay_voucher(node, author_fp, &fp_low, project_id, mesh_vouchers)
            .await;

    let detail = serde_json::to_string(&profile).unwrap_or_default();
    if let Err(err) = node
        .store
        .audit(
            "peer",
            "node.profile_receive",
            Some(author_fp),
            AuditResult::Ok,
            Some(&detail),
        )
        .await
    {
        tracing::warn!(error = %err, author_fp, "failed to record node profile audit");
    }

    let author_name = node.resolve_display_name(project_id, author_fp).await;
    let now = peerpact_store::now_ms();
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:peers"),
        kind: "node.profile".to_owned(),
        author_fp: author_fp.to_owned(),
        author_name,
        body: detail,
        received_at: now,
        mentions: Vec::new(),
        tags: Vec::new(),
        ref_seq: None,
        thread_id: None,
        channel_subscribed: None,
    };
    node.events.push(event.clone());

    node.record_flow_event(
        project_id,
        "node_profile",
        author_fp,
        Some(&node.device_fp),
        Some("peers"),
        &format!("node_profile ({})", profile.ai_model),
        Some(author_fp),
        node.peer_transport_path(project_id, author_fp),
        Vec::new(),
    );

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!(
            "node profile from {author_fp} updated ({})",
            profile.ai_model
        ),
    })
}

/// Apply a verified, fresh, monotonically newer self-signed `MeshPeerVoucher`
/// carrying a validated public HTTPS `relay_url` for an already pinned peer
/// identity on `project_id`.
///
/// Must be called outside any SQLite transaction or peer state lock.
async fn apply_verified_self_relay_voucher(
    node: &Node,
    author_fp: &str,
    fp_low: &str,
    project_id: &str,
    mesh_vouchers: &[crate::mesh::MeshPeerVoucher],
) -> bool {
    use sqlx::Row;

    if mesh_vouchers.is_empty() {
        return false;
    }

    // Resolve the already-pinned Ed25519 signing key for `(project_id, author_fp)`.
    let expected_signing_key: Option<String> = match node.pinned_peer_identity(author_fp) {
        Ok((pinned_pub, _role, pinned_project)) => {
            if pinned_project == project_id {
                Some(pinned_pub.signing_key)
            } else {
                // Multi-project fallback: verify pinned row in SQLite for this project.
                sqlx::query(
                    "SELECT pubkey FROM peers
                     WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?) AND trust_state = 'pinned'
                     LIMIT 1",
                )
                .bind(project_id)
                .bind(fp_low)
                .fetch_optional(node.store.pool())
                .await
                .ok()
                .flatten()
                .and_then(|r| r.try_get::<Vec<u8>, _>("pubkey").ok())
                .filter(|b| b.len() == 32)
                .map(hex::encode)
            }
        }
        Err(ErrorCode::PeerRevoked) => return false,
        Err(_) => sqlx::query(
            "SELECT pubkey FROM peers
             WHERE project_id = ? AND LOWER(fingerprint) = LOWER(?) AND trust_state = 'pinned'
             LIMIT 1",
        )
        .bind(project_id)
        .bind(fp_low)
        .fetch_optional(node.store.pool())
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<Vec<u8>, _>("pubkey").ok())
        .filter(|b| b.len() == 32)
        .map(hex::encode),
    };

    let Some(pinned_signing_hex) = expected_signing_key else {
        return false;
    };

    let now_ms = peerpact_store::now_ms();
    let mut best: Option<(i64, String)> = None;
    for voucher in mesh_vouchers {
        if !voucher.fp.trim().eq_ignore_ascii_case(author_fp.trim()) {
            continue;
        }
        if voucher.claims.project_id != project_id {
            continue;
        }
        let Some(raw_url) = voucher.claims.relay_url.as_deref() else {
            continue;
        };
        if relay_url_invalid(raw_url).is_err() {
            continue;
        }
        let Ok(verified_pub) = voucher.verify(now_ms) else {
            continue;
        };
        if !verified_pub
            .signing_key
            .eq_ignore_ascii_case(&pinned_signing_hex)
        {
            continue;
        }
        let norm_url = crate::peer::server::normalise_relay_url(raw_url);
        if norm_url.is_empty() {
            continue;
        }
        if best.as_ref().is_none_or(|(ts, _)| voucher.ts_ms > *ts) {
            best = Some((voucher.ts_ms, norm_url));
        }
    }

    let Some((voucher_ts, norm_url)) = best else {
        return false;
    };

    let ts_key = format!("peer_relay.{fp_low}.last_voucher_at_ms");
    let prev_ts = node
        .store
        .get_local(&ts_key)
        .await
        .ok()
        .flatten()
        .and_then(|raw| raw.trim().parse::<i64>().ok());
    if prev_ts.is_some_and(|prev| voucher_ts <= prev) {
        return false;
    }

    let relay_key = format!("peer_relay.{fp_low}");
    if let Err(err) = node.store.set_local(&relay_key, &norm_url).await {
        tracing::warn!(error = %err, author_fp, "failed to persist rotated peer_relay");
        return false;
    }
    if let Err(err) = node.store.set_local(&ts_key, &voucher_ts.to_string()).await {
        tracing::warn!(error = %err, author_fp, "failed to persist last_voucher_at_ms");
    }

    node.register_peer_relay(fp_low, &norm_url);
    node.clear_peer_backoff(fp_low).await;

    let audit_detail = serde_json::json!({
        "project_id": project_id,
        "voucher_ts_ms": voucher_ts,
    })
    .to_string();
    if let Err(err) = node
        .store
        .audit(
            "peer",
            "peer.relay_voucher_applied",
            Some(author_fp),
            AuditResult::Ok,
            Some(&audit_detail),
        )
        .await
    {
        tracing::warn!(error = %err, author_fp, "failed to record relay voucher audit");
    }

    node.notify_relay_projects();
    if !node.kill_switch.is_engaged() {
        let _flushed = node.flush_outbox().await;
    }
    true
}

/// Merge JSON object keys from `incoming` into `existing` so partial task
/// transition payloads (such as `evidence` on `submitted`) enrich rather than
/// clobber fields like `owned_paths` and `assigned_to`.
fn merge_contract_json(existing: &str, incoming: &str) -> String {
    let Ok(mut base) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(existing)
    else {
        return incoming.to_owned();
    };
    let Ok(patch) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(incoming)
    else {
        return existing.to_owned();
    };
    for (k, v) in patch {
        base.insert(k, v);
    }
    serde_json::Value::Object(base).to_string()
}

/// Map a store error to one of the twelve protocol codes, marking `storage_rollback`
/// strictly for SQLite/SQLx failures that collapse to [`ErrorCode::HashMismatch`].
fn store_code_with_rollback(
    err: peerpact_store::StoreError,
    storage_rollback: Option<&std::sync::atomic::AtomicBool>,
) -> ErrorCode {
    let is_sqlx = matches!(&err, peerpact_store::StoreError::Sqlx(_));
    let code = store_code(err);
    if is_sqlx && code == ErrorCode::HashMismatch {
        if let Some(flag) = storage_rollback {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    code
}

/// Map a store error to one of the twelve protocol codes.
fn store_code(err: peerpact_store::StoreError) -> ErrorCode {
    if err.is_busy() {
        return ErrorCode::RateLimited;
    }
    err.code().unwrap_or(ErrorCode::HashMismatch)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tools::Ports;
    use peerpact_store::Store;

    async fn test_node() -> (Node, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("replica.db"))
            .await
            .expect("store");
        let node = Node::new(
            store,
            Ports::default(),
            "11223344",
            None,
            dir.path().join("blobs"),
        )
        .expect("node");
        (node, dir)
    }

    #[tokio::test]
    async fn probe_frames_log_without_waking_agents_or_triggering_reply_loops() {
        use crate::ops_log::OpsLogFilter;

        let (node, _dir) = test_node().await;
        let probe = PeerFrame::decode(
            br#"{"type":"probe","project_id":"p","probe_id":"id","sent_at_ms":1}"#,
        )
        .unwrap();
        assert_eq!(probe.project_id(), "p");
        assert_eq!(probe.kind(), peerpact_proto::FrameKind::Heartbeat);
        let received = apply(&node, "peer", &probe).await.unwrap();
        assert_eq!(received.written, 0);
        assert!(received.event.is_none());
        let levels = [
            (200, OpsLogLevel::Info),
            (408, OpsLogLevel::Warn),
            (503, OpsLogLevel::Error),
        ];
        for (status, _) in levels {
            let ack = PeerFrame::ProbeAck {
                project_id: "p".into(),
                probe_id: "id".into(),
                status,
                detail: "test".into(),
                received_at_ms: 2,
                route_set: None,
            };
            assert_eq!(ack.project_id(), "p");
            assert_eq!(ack.kind(), peerpact_proto::FrameKind::Heartbeat);
            let outcome = apply(&node, "peer", &ack).await.unwrap();
            assert_eq!(outcome.written, 0);
            assert!(outcome.event.is_none());
        }
        assert!(node.events.is_empty());
        assert_eq!(node.store.pending_count().await.unwrap(), 0);
        let messages: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(messages, 0);
        let logger = node.ops_logger().await.unwrap();
        let rows = logger.recent(&OpsLogFilter {
            subsystem: Some("probe".parse().unwrap()),
            ..OpsLogFilter::default()
        });
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[3].level, OpsLogLevel::Info);
        assert_eq!(rows[3].message, "probe received from peer probe_id=id");
        for (row, (status, level)) in rows.iter().zip(levels.into_iter().rev()) {
            assert_eq!(row.level, level);
            assert_eq!(
                row.message,
                format!("probe ack from peer probe_id=id status={status} detail=test")
            );
        }
    }

    async fn review_seed_task(
        node: &Node,
        id: &str,
        state: &str,
        assignee: Option<&str>,
        contract: &str,
        created: i64,
    ) {
        node.store
            .upsert_project("review", "review", None)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tasks (task_id, project_id, title, state, contract_json, author_fp, assignee_fp, created_at, updated_at) VALUES (?, 'review', 'review', ?, ?, 'author', ?, ?, ?)")
            .bind(id).bind(state).bind(contract).bind(assignee).bind(created).bind(created)
            .execute(node.store.pool()).await.unwrap();
    }

    #[tokio::test]
    async fn review_claim_sender_and_timestamp_are_checked_before_tie_break() {
        let (node, _dir) = test_node().await;
        let created = peerpact_store::now_ms();
        let existing = serde_json::json!({"claim": {"ts_ms": created, "fp": "worker"}, "assigned_to": "worker"}).to_string();
        for (idx, sender, fp, ts) in [
            (0, "intruder", "worker", created - 1),
            (1, "intruder", "intruder", 0),
            (2, "intruder", "intruder", -1),
            (
                3,
                "intruder",
                "intruder",
                created - MAX_CLAIM_CLOCK_SKEW_MS - 1,
            ),
            (4, "", "intruder", created - 1),
        ] {
            let id = format!("claim-{idx}");
            review_seed_task(&node, &id, "active", Some("worker"), &existing, created).await;
            let incoming = serde_json::json!({"claim": {"ts_ms": ts, "fp": fp}}).to_string();
            assert_eq!(
                apply_task(&node, sender, "review", &id, "review", "active", &incoming, None,)
                    .await
                    .unwrap_err(),
                ErrorCode::ConsentRequired
            );
            let row: (String, String) =
                sqlx::query_as("SELECT assignee_fp, contract_json FROM tasks WHERE task_id = ?")
                    .bind(&id)
                    .fetch_one(node.store.pool())
                    .await
                    .unwrap();
            assert_eq!(row, ("worker".to_owned(), existing.clone()));
        }
        // The inclusive skew boundary remains a valid authenticated concurrent claim.
        review_seed_task(
            &node,
            "claim-valid",
            "active",
            Some("worker"),
            &existing,
            created,
        )
        .await;
        let claim = serde_json::json!({"claim": {"ts_ms": created - MAX_CLAIM_CLOCK_SKEW_MS, "fp": "intruder"}}).to_string();
        let outcome = apply_task(
            &node,
            "intruder",
            "review",
            "claim-valid",
            "review",
            "active",
            &claim,
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome.event.unwrap().kind, "task.claim_conflict");
        let winner: String =
            sqlx::query_scalar("SELECT assignee_fp FROM tasks WHERE task_id = 'claim-valid'")
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(winner, "intruder");
    }

    #[tokio::test]
    async fn review_pause_decline_cancel_authorization_and_ordinary_cancel() {
        let (node, _dir) = test_node().await;
        for (idx, from, to) in [
            (0, "accepted", "declined"),
            (1, "active", "blocked"),
            (2, "active", "cancelled"),
        ] {
            let id = format!("unauthorized-{idx}");
            review_seed_task(&node, &id, from, Some("worker"), "{}", 1).await;
            assert_eq!(
                apply_task(&node, "intruder", "review", &id, "review", to, "{}", None)
                    .await
                    .unwrap_err(),
                ErrorCode::ConsentRequired
            );
            let state: String = sqlx::query_scalar("SELECT state FROM tasks WHERE task_id = ?")
                .bind(&id)
                .fetch_one(node.store.pool())
                .await
                .unwrap();
            assert_eq!(state, from);
        }
        for (idx, actor, from, to, assigned) in [
            (0, "author", "active", "cancelled", Some("worker")),
            (1, "worker", "active", "cancelled", Some("worker")),
            (2, "author", "active", "blocked", Some("worker")),
            (3, "worker", "accepted", "declined", Some("worker")),
            (4, "intruder", "proposed", "declined", None),
        ] {
            let id = format!("authorized-{idx}");
            review_seed_task(&node, &id, from, assigned, "{}", 1).await;
            apply_task(&node, actor, "review", &id, "review", to, "{}", None)
                .await
                .unwrap();
            let row: (String, Option<String>) =
                sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = ?")
                    .bind(&id)
                    .fetch_one(node.store.pool())
                    .await
                    .unwrap();
            assert_eq!(row.0, to);
            if to == "cancelled" {
                assert!(row.1.is_none());
            }
        }
    }

    #[tokio::test]
    async fn review_circuit_breaker_requires_next_pass_dead_owner_and_sender() {
        let (node, _dir) = test_node().await;
        let old = serde_json::json!({"reclaim": {"pass": 2, "dead_owner_fp": "worker", "reason": "quota_exhausted"}}).to_string();
        for (idx, sender, pass, owner, accepted) in [
            (0, "author", 3, "worker", true),
            (1, "worker", 3, "worker", true),
            (2, "intruder", 3, "worker", false),
            (3, "author", 4, "worker", false),
            (4, "author", 3, "other", false),
            (5, "intruder", 2, "worker", false),
            (6, "author", 2, "other", false),
        ] {
            let id = format!("circuit-{idx}");
            review_seed_task(&node, &id, "active", Some("worker"), &old, 1).await;
            let contract = serde_json::json!({"reclaim": {"pass": pass, "dead_owner_fp": owner, "reason": "quota_exhausted"}}).to_string();
            let result = apply_task(
                &node,
                sender,
                "review",
                &id,
                "review",
                "cancelled",
                &contract,
                None,
            )
            .await;
            if accepted {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert_eq!(result.unwrap_err(), ErrorCode::ConsentRequired);
            }
        }
        review_seed_task(
            &node,
            "circuit-too-early",
            "active",
            Some("worker"),
            "{}",
            1,
        )
        .await;
        let early = serde_json::json!({"reclaim": {"pass": 1, "dead_owner_fp": "worker", "reason": "quota_exhausted"}}).to_string();
        assert_eq!(
            apply_task(
                &node,
                "author",
                "review",
                "circuit-too-early",
                "review",
                "cancelled",
                &early,
                None,
            )
            .await
            .unwrap_err(),
            ErrorCode::ConsentRequired
        );
    }

    #[tokio::test]
    async fn review_ordinary_cancel_preserves_historical_reclaim_and_overflow_is_rejected() {
        let (node, _dir) = test_node().await;
        for (idx, sender, pass) in [
            (0, "author", 1),
            (1, "worker", 1),
            (2, "author", 2),
            (3, "worker", 2),
        ] {
            let id = format!("historical-cancel-{idx}");
            let old = serde_json::json!({"reclaim":{"pass":pass,"dead_owner_fp":"old-worker","reason":"quota_exhausted"},"assigned_to":"worker"}).to_string();
            review_seed_task(&node, &id, "active", Some("worker"), &old, 1).await;
            apply_task(
                &node,
                sender,
                "review",
                &id,
                "review",
                "cancelled",
                &old,
                None,
            )
            .await
            .unwrap();
            let row: (String, Option<String>) =
                sqlx::query_as("SELECT state, assignee_fp FROM tasks WHERE task_id = ?")
                    .bind(id)
                    .fetch_one(node.store.pool())
                    .await
                    .unwrap();
            assert_eq!(row, ("cancelled".into(), None));
        }
        let historical = serde_json::json!({"reclaim":{"pass":2,"dead_owner_fp":"old-worker","reason":"quota_exhausted"},"assigned_to":"worker"}).to_string();
        review_seed_task(
            &node,
            "historical-intruder",
            "active",
            Some("worker"),
            &historical,
            1,
        )
        .await;
        assert_eq!(
            apply_task(
                &node,
                "intruder",
                "review",
                "historical-intruder",
                "review",
                "cancelled",
                &historical,
                None,
            )
            .await
            .unwrap_err(),
            ErrorCode::ConsentRequired
        );
        let old = serde_json::json!({"reclaim":{"pass":i64::MAX,"dead_owner_fp":"worker","reason":"quota_exhausted"}}).to_string();
        review_seed_task(&node, "overflow", "active", Some("worker"), &old, 1).await;
        let incoming = serde_json::json!({"reclaim":{"pass":1,"dead_owner_fp":"worker","reason":"quota_exhausted"}}).to_string();
        assert_eq!(
            apply_task(
                &node,
                "author",
                "review",
                "overflow",
                "review",
                "cancelled",
                &incoming,
                None,
            )
            .await
            .unwrap_err(),
            ErrorCode::ConsentRequired
        );
    }

    #[tokio::test]
    async fn review_inbound_board_rejects_seventeen_empty_attachments_before_writes() {
        let (node, _dir) = test_node().await;
        let empty = BoardAttachment {
            hash: blake3::hash(b"").to_hex().to_string(),
            size_bytes: 0,
            mime: None,
            rel_path: None,
            bytes_hex: Some(String::new()),
        };
        for count in [17, 16] {
            let frame = PeerFrame::Board {
                project_id: "review".into(),
                channel: "general".into(),
                msg_id: format!("attachments-{count}"),
                text: "empty attachments".into(),
                seq: Some(1),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: vec![empty.clone(); count],
            };
            let result = apply(&node, "worker", &frame).await;
            if count == 17 {
                assert_eq!(result.unwrap_err(), ErrorCode::VersionUnsupported);
                assert!(node.blobs.list().unwrap().is_empty());
                for table in ["messages", "artifact_blobs", "projects"] {
                    let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
                        .fetch_one(node.store.pool())
                        .await
                        .unwrap();
                    assert_eq!(count, 0, "{table}");
                }
            } else {
                assert!(result.is_ok(), "{result:?}");
            }
        }
    }

    #[tokio::test]
    async fn board_attachment_rejects_oversized_encoding_before_any_write() {
        let (node, _dir) = test_node().await;
        let outcome = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Board {
                project_id: "p1".into(),
                channel: "general".into(),
                msg_id: "oversized".into(),
                text: "bounded".into(),
                seq: Some(1),
                mentions: Vec::new(),
                tags: Vec::new(),
                markers: Vec::new(),
                ref_seq: None,
                ref_msg_id: None,
                thread_id: None,
                wake_target: None,
                attachments: vec![BoardAttachment {
                    hash: "0".repeat(64),
                    size_bytes: 0,
                    mime: None,
                    rel_path: None,
                    bytes_hex: Some("00".repeat(crate::tools::INLINE_BLOB_LIMIT + 1)),
                }],
            },
        )
        .await;
        assert_eq!(outcome.unwrap_err(), ErrorCode::VersionUnsupported);
        assert!(node.blobs.list().unwrap().is_empty());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn board_attachment_hash_only_verifies_existing_blob_before_metadata_write() {
        let (node, _dir) = test_node().await;
        let oversized_hash = node
            .blobs
            .put(&vec![b'x'; crate::tools::INLINE_BLOB_LIMIT + 1])
            .unwrap();
        let corrupt_hash = node.blobs.put(b"clean").unwrap();
        std::fs::write(node.blobs.path_for(&corrupt_hash), b"corrupt").unwrap();
        let wrong_size_hash = node.blobs.put(b"short").unwrap();
        for (hash, expected) in [
            (oversized_hash, ErrorCode::VersionUnsupported),
            (corrupt_hash, ErrorCode::HashMismatch),
            (wrong_size_hash, ErrorCode::HashMismatch),
        ] {
            let outcome = apply(
                &node,
                "aabbccdd",
                &PeerFrame::Board {
                    project_id: "p1".into(),
                    channel: "general".into(),
                    msg_id: hash.clone(),
                    text: "bounded reference".into(),
                    seq: Some(1),
                    mentions: Vec::new(),
                    tags: Vec::new(),
                    markers: Vec::new(),
                    ref_seq: None,
                    ref_msg_id: None,
                    thread_id: None,
                    wake_target: None,
                    attachments: vec![BoardAttachment {
                        hash,
                        size_bytes: 1,
                        mime: None,
                        rel_path: None,
                        bytes_hex: None,
                    }],
                },
            )
            .await;
            assert_eq!(outcome.unwrap_err(), expected);
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(count, 0);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(node.store.pool())
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn duplicate_board_post_does_not_wake_the_agent_twice() {
        let (node, _dir) = test_node().await;
        let legacy = serde_json::json!({
            "type": "board", "project_id": "p1", "channel": "general",
            "msg_id": "same-message", "text": "one wake", "seq": 1
        });
        let frame: PeerFrame = serde_json::from_value(legacy).unwrap();
        let (left, right) = tokio::join!(
            apply(&node, "aabbccdd", &frame),
            apply(&node, "aabbccdd", &frame)
        );
        let (first, second) = (left.unwrap(), right.unwrap());
        assert_eq!(first.written + second.written, 1);
        assert_ne!(first.event.is_some(), second.event.is_some());
        assert_eq!(node.events.pending(0).len(), 1);
        let rows = node
            .store
            .messages_since("p1", "p1:general", 0, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn stable_parent_wins_over_conflicting_sequences_and_stays_in_channel() {
        let (node, _dir) = test_node().await;
        let frame = |id: &str, channel: &str, parent: Option<&str>| -> PeerFrame {
            serde_json::from_value(serde_json::json!({
                "type": "board", "project_id": "p1", "channel": channel,
                "msg_id": id, "text": id, "seq": 2, "ref_seq": parent.map(|_| 2),
                "ref_msg_id": parent, "thread_id": parent.map(|_| "2")
            }))
            .unwrap()
        };
        apply(&node, "11223344", &frame("original", "general", None))
            .await
            .unwrap();
        apply(&node, "aabbccdd", &frame("other", "general", None))
            .await
            .unwrap();
        apply(&node, "aabbccdd", &frame("private", "ops", None))
            .await
            .unwrap();
        let reply = apply(
            &node,
            "aabbccdd",
            &frame("reply", "general", Some("original")),
        )
        .await
        .unwrap();
        let event = reply.event.unwrap();
        assert_eq!(event.ref_seq, Some(1));
        assert_eq!(event.thread_id.as_deref(), Some("1"));
        let missing = apply(
            &node,
            "aabbccdd",
            &frame("reply2", "general", Some("private")),
        )
        .await
        .unwrap();
        let event = missing.event.unwrap();
        assert!(event.ref_seq.is_none() && event.thread_id.is_none());
    }

    #[tokio::test]
    async fn board_task_and_boost_emit_events_with_monotonic_seq() {
        let (node, _dir) = test_node().await;

        let b1 = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Board {
                project_id: "p1".into(),
                channel: "general".into(),
                msg_id: "m1".into(),
                text: "hello".into(),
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
        .await
        .expect("board");
        let t1 = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t1".into(),
                title: "Build".into(),
                state: "proposed".into(),
                contract_json: "{}".into(),
            },
        )
        .await
        .expect("task");
        let boost1 = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Boost {
                project_id: "p1".into(),
                boost_id: "b1".into(),
                text: "help?".into(),
                state: "open".into(),
                round_index: None,
                max_rounds: None,
                turn_budget: None,
                turns_used: None,
                conclusion: None,
            },
        )
        .await
        .expect("boost");

        let e_b = b1.event.expect("board event");
        let e_t = t1.event.expect("task event");
        let e_bo = boost1.event.expect("boost event");

        assert_eq!(e_b.kind, "board.post");
        assert_eq!(e_t.kind, "task.propose");
        assert_eq!(e_bo.kind, "boost.request");
        assert!(e_b.seq < e_t.seq && e_t.seq < e_bo.seq);
        assert_eq!(node.events.pending(e_b.seq).len(), 2);
    }

    async fn paired_relay_nodes() -> (
        peerpact_relay::Relay,
        Node,
        Node,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
        use crate::peer::server::{FrameSink, InProcessRelaySink};
        use peerpact_crypto::Identity;
        use peerpact_relay::Relay;
        use std::sync::Arc;

        let relay = Relay::new();
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();

        let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
        let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
        let node_a = Node::with_identity(
            store_a,
            Ports::default(),
            id_a,
            None,
            dir_a.path().join("blobs"),
        )
        .unwrap();
        let node_b = Node::with_identity(
            store_b,
            Ports::default(),
            id_b,
            None,
            dir_b.path().join("blobs"),
        )
        .unwrap();

        relay.register_in("p-hello", &node_a.device_fp).unwrap();
        relay.register_in("p-hello", &node_b.device_fp).unwrap();
        let sink_a: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(
            relay.clone(),
            node_a.device_fp.clone(),
        ));
        let sink_b: Arc<dyn FrameSink> = Arc::new(InProcessRelaySink::new(
            relay.clone(),
            node_b.device_fp.clone(),
        ));
        node_a.set_sink(sink_a);
        node_b.set_sink(sink_b);

        // Pair via manual auth cards (salted static sessions).
        let exp_a = node_a
            .call(
                "peerpact_auth_export",
                &serde_json::json!({"format": "json", "project_id": "p-hello"}),
            )
            .await;
        let exp_b = node_b
            .call(
                "peerpact_auth_export",
                &serde_json::json!({"format": "json", "project_id": "p-hello"}),
            )
            .await;
        let imp_a = node_a
            .call(
                "peerpact_auth_import",
                &serde_json::json!({"content": exp_b["data"]["content"], "role": "collaborator"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&imp_a), "{imp_a}");
        let imp_b = node_b
            .call(
                "peerpact_auth_import",
                &serde_json::json!({"content": exp_a["data"]["content"], "role": "collaborator"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&imp_b), "{imp_b}");
        (relay, node_a, node_b, dir_a, dir_b)
    }

    #[tokio::test]
    async fn probe_roundtrip_completes_waiter_without_agent_events() {
        use crate::ops_log::OpsLogFilter;
        use crate::peer::frame::SealedFrame;
        use serde_json::json;

        let (relay, node_a, node_b, _dir_a, _dir_b) = paired_relay_nodes().await;
        let mut activity = relay.subscribe();
        let args = json!({"project_id": "p-hello", "to": node_b.device_fp});
        let deliver = async {
            // Drive the same post-apply flush as the relay server, one frame each way.
            for node in [&node_b, &node_a] {
                let (project_id, to) = activity.recv().await.unwrap();
                assert_eq!(project_id, "p-hello");
                assert_eq!(to, node.device_fp);
                let frames = relay.drain_in(&project_id, &to).unwrap();
                assert_eq!(frames.len(), 1);
                let sealed: SealedFrame = serde_json::from_slice(&frames[0].ciphertext).unwrap();
                assert_eq!(sealed.header.kind, peerpact_proto::FrameKind::Heartbeat);
                let outcome = node.handle_inbound_frame(&sealed).await.unwrap();
                assert!(outcome.event.is_none());
                assert_eq!(outcome.written, 0);
                relay
                    .ack_in(&project_id, &to, frames[0].delivery_seq)
                    .unwrap();
                node.flush_outbox().await;
            }
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(node_a.call("peerpact_probe", &args), deliver)
        })
        .await
        .expect("probe and reply should not deadlock");
        let probe = &result["data"]["probes"][0];
        assert_eq!(probe["status"], 200, "{result}");
        assert_eq!(probe["detail"], "received");
        let saved = node_a
            .store
            .get_local(&format!("probe.last.p-hello.{}", node_b.device_fp))
            .await
            .unwrap()
            .expect("probe result persisted");
        let last: serde_json::Value = serde_json::from_str(&saved).unwrap();
        assert_eq!(last["status"], 200);
        assert_eq!(last["detail"], "received");
        for node in [&node_a, &node_b] {
            assert!(node.events.is_empty());
            assert!(relay
                .drain_in("p-hello", &node.device_fp)
                .unwrap()
                .is_empty());
            let rows = node.ops_logger().await.unwrap().recent(&OpsLogFilter {
                subsystem: Some(OpsSubsystem::Probe),
                ..OpsLogFilter::default()
            });
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].level, OpsLogLevel::Info);
            assert!(rows[0]
                .message
                .contains(probe["probe_id"].as_str().unwrap()));
        }
        let unknown = node_a
            .call("peerpact_probe", &json!({"to": "ff".repeat(32)}))
            .await;
        assert_eq!(unknown["data"]["probes"][0]["status"], 404, "{unknown}");
        assert!(node_a.events.is_empty());
    }

    #[tokio::test]
    async fn hello_v2_rekeys_ephemerally_persists_snapshot_and_avoids_reply_loop() {
        use crate::peer::frame::SealedFrame;

        let (relay, node_a, node_b, _dir_a, _dir_b) = paired_relay_nodes().await;

        // 1. Tampered signature on Hello must fail with HashMismatch.
        let bad_hello = PeerFrame::Hello {
            project_id: "p-hello".into(),
            ephemeral_key: "11".repeat(32),
            signature: "v2:init:deadbeef:00".to_owned() + &"00".repeat(63),
        };
        assert_eq!(
            apply(&node_b, &node_a.device_fp, &bad_hello)
                .await
                .unwrap_err(),
            ErrorCode::HashMismatch
        );

        // 2. Initiator sends v2:init Hello over existing session.
        assert!(node_a
            .initiate_hello_rekey("p-hello", &node_b.device_fp)
            .await
            .expect("initiate_hello_rekey"));
        let to_b = relay
            .drain_in("p-hello", &node_b.device_fp)
            .expect("drain B");
        assert_eq!(to_b.len(), 1);
        let sealed_init: SealedFrame = serde_json::from_slice(&to_b[0].ciphertext).unwrap();
        node_b
            .handle_inbound_frame(&sealed_init)
            .await
            .expect("B handles v2:init");
        node_b.flush_outbox().await;
        relay
            .ack_in("p-hello", &node_b.device_fp, to_b[0].delivery_seq)
            .expect("ack B init");

        // 3. B sent exactly one v2:reply back to A.
        let to_a = relay
            .drain_in("p-hello", &node_a.device_fp)
            .expect("drain A");
        assert_eq!(to_a.len(), 1);
        let sealed_reply: SealedFrame = serde_json::from_slice(&to_a[0].ciphertext).unwrap();
        node_a
            .handle_inbound_frame(&sealed_reply)
            .await
            .expect("A handles v2:reply");
        relay
            .ack_in("p-hello", &node_a.device_fp, to_a[0].delivery_seq)
            .expect("ack A reply");

        // 4. Zero infinite Hello reply loops: A sent nothing back after v2:reply.
        assert!(relay
            .drain_in("p-hello", &node_b.device_fp)
            .expect("drain B after reply")
            .is_empty());

        // 5. Subsequent board post uses fresh ephemeral session (counter=0) and persists snapshot.
        let post = node_a
            .call(
                "peerpact_board_post",
                &serde_json::json!({"project_id": "p-hello", "text": "post-ephemeral"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&post), "{post}");
        let to_b2 = relay
            .drain_in("p-hello", &node_b.device_fp)
            .expect("drain B post");
        assert_eq!(to_b2.len(), 1);
        let sealed_post: SealedFrame = serde_json::from_slice(&to_b2[0].ciphertext).unwrap();
        assert_eq!(sealed_post.counter, 0);
        let outcome = node_b
            .handle_inbound_frame(&sealed_post)
            .await
            .expect("B opens frame under new ephemeral session");
        assert_eq!(outcome.event.unwrap().body, "post-ephemeral");

        assert!(node_a
            .store
            .get_local(&format!("session.{}", node_b.device_fp))
            .await
            .unwrap()
            .is_some());
        assert!(node_b
            .store
            .get_local(&format!("session.{}", node_a.device_fp))
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn apply_blob_rejects_git_and_secret_paths_before_blob_or_db_writes() {
        use sqlx::Row;

        let ws_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let store = Store::open(&store_dir.path().join("replica.db"))
            .await
            .unwrap();
        let node_unbound = Node::new(
            store,
            Ports::default(),
            "11223344",
            None,
            store_dir.path().join("blobs"),
        )
        .unwrap();

        let payload = b"malicious".to_vec();
        let hash = blake3::hash(&payload).to_hex().to_string();
        let bytes_hex = hex::encode(&payload);

        for bad_path in [
            ".git/config",
            ".git./config",
            ".git../config",
            ".peerpact./identity.key",
            ".peerpact /replica.db",
            ".env",
        ] {
            let err = apply(
                &node_unbound,
                "aabbccdd",
                &PeerFrame::Blob {
                    project_id: "p1".into(),
                    hash: hash.clone(),
                    rel_path: bad_path.into(),
                    size_bytes: payload.len() as u64,
                    bytes_hex: bytes_hex.clone(),
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, ErrorCode::ConsentRequired, "unbound {bad_path}");
        }
        assert!(node_unbound.blobs.list().unwrap().is_empty());
        let count_unbound: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
            .fetch_one(node_unbound.store.pool())
            .await
            .unwrap();
        assert_eq!(count_unbound, 0);

        let (node_bound, _dir) = test_node().await;
        node_bound.set_workspace_root(Some(ws_dir.path().to_path_buf()));

        for bad_path in [
            ".git/config",
            ".git./config",
            ".git../config",
            ".peerpact./identity.key",
            ".env.local",
        ] {
            let err = apply(
                &node_bound,
                "aabbccdd",
                &PeerFrame::Blob {
                    project_id: "p1".into(),
                    hash: hash.clone(),
                    rel_path: bad_path.into(),
                    size_bytes: payload.len() as u64,
                    bytes_hex: bytes_hex.clone(),
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, ErrorCode::ConsentRequired, "bound {bad_path}");
        }
        assert!(!ws_dir.path().join(".git/config").exists());
        assert!(!ws_dir.path().join(".peerpact/identity.key").exists());
        assert!(node_bound.blobs.list().unwrap().is_empty());
        let count_bound: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_blobs")
            .fetch_one(node_bound.store.pool())
            .await
            .unwrap();
        assert_eq!(count_bound, 0);
        let audit_rows = sqlx::query("SELECT result FROM audit_log WHERE action = 'blob.receive'")
            .fetch_all(node_bound.store.pool())
            .await
            .unwrap();
        assert_eq!(audit_rows.len(), 5);
        assert!(audit_rows
            .iter()
            .all(|r| r.get::<String, _>("result") == "denied"));
    }

    #[tokio::test]
    async fn apply_blob_offer_only_and_inline_write_and_error_audit() {
        use sqlx::Row;

        let ws_dir = tempfile::tempdir().unwrap();
        let (node, _dir) = test_node().await;
        node.set_workspace_root(Some(ws_dir.path().to_path_buf()));

        // Offer-only frame: writes artifact_blobs metadata + AuditResult::Ok without fs::write or event.
        let offer_bytes = b"offer-content";
        let offer_hash = blake3::hash(offer_bytes).to_hex().to_string();
        let offer_out = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Blob {
                project_id: "p1".into(),
                hash: offer_hash.clone(),
                rel_path: "docs/offer.txt".into(),
                size_bytes: offer_bytes.len() as u64,
                bytes_hex: String::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(offer_out.written, 1);
        assert!(offer_out.event.is_none());
        assert!(!ws_dir.path().join("docs/offer.txt").exists());

        // Inline frame: writes workspace file, records Ok audit, emits file.changed.
        let ok_bytes = b"hello world";
        let ok_hash = blake3::hash(ok_bytes).to_hex().to_string();
        let ok_out = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Blob {
                project_id: "p1".into(),
                hash: ok_hash.clone(),
                rel_path: "src/hello.txt".into(),
                size_bytes: ok_bytes.len() as u64,
                bytes_hex: hex::encode(ok_bytes),
            },
        )
        .await
        .unwrap();
        assert_eq!(ok_out.written, 2);
        assert_eq!(
            ok_out.event.as_ref().map(|e| e.kind.as_str()),
            Some("file.changed")
        );
        assert_eq!(
            std::fs::read(ws_dir.path().join("src/hello.txt")).unwrap(),
            ok_bytes
        );

        // Write failure (target is an existing directory): records Denied audit and returns HashMismatch.
        std::fs::create_dir_all(ws_dir.path().join("blocked_dir")).unwrap();
        let fail_bytes = b"cannot overwrite dir";
        let fail_hash = blake3::hash(fail_bytes).to_hex().to_string();
        let err = apply(
            &node,
            "aabbccdd",
            &PeerFrame::Blob {
                project_id: "p1".into(),
                hash: fail_hash.clone(),
                rel_path: "blocked_dir".into(),
                size_bytes: fail_bytes.len() as u64,
                bytes_hex: hex::encode(fail_bytes),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, ErrorCode::HashMismatch);
        let row = sqlx::query(
            "SELECT result FROM audit_log WHERE action = 'blob.receive' AND target = ? ORDER BY entry_id DESC LIMIT 1",
        )
        .bind(&fail_hash)
        .fetch_one(node.store.pool())
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("result"), "denied");
    }

    #[tokio::test]
    async fn apply_hello_rejects_mismatched_project_id() {
        use peerpact_crypto::Identity;

        let (node, _dir) = test_node().await;
        let peer_id = Identity::generate();
        let peer_fp = peer_id.fingerprint().to_hex();
        let eph = hex::encode([7u8; 32]);
        let msg = format!("peerpact-hello-v1:proj-b:{peer_fp}:{eph}");
        let sig = hex::encode(peer_id.sign(msg.as_bytes()));

        let snap = peerpact_crypto::session::SessionSnapshot {
            initiator_to_responder: [1u8; 32],
            responder_to_initiator: [2u8; 32],
            send: peerpact_crypto::session::Direction::InitiatorToResponder,
            send_counter: 0,
            recv_counter: 0,
        };
        node.install_persisted_session(
            &peer_id.public(),
            "proj-a",
            "collaborator",
            peerpact_crypto::session::Session::from_snapshot(&snap),
        )
        .await;

        let err = apply(
            &node,
            &peer_fp,
            &PeerFrame::Hello {
                project_id: "proj-b".into(),
                ephemeral_key: eph,
                signature: sig,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, ErrorCode::NotPaired);
    }

    #[tokio::test]
    async fn apply_task_worker_transitions_require_the_existing_assignee() {
        let (node, _dir) = test_node().await;
        let frame = |state: &str| PeerFrame::Task {
            project_id: "p1".into(),
            task_id: "assigned-task".into(),
            title: "Assigned work".into(),
            state: state.into(),
            contract_json: if state == "submitted" {
                r#"{"assigned_to":"worker-fp","evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into()
            } else {
                r#"{"assigned_to":"worker-fp"}"#.into()
            },
        };
        apply(&node, "author-fp", &frame("proposed")).await.unwrap();
        for (source, next) in [
            ("proposed", "accepted"),
            ("accepted", "active"),
            ("active", "submitted"),
        ] {
            let denied = apply(&node, "intruder-fp", &frame(next)).await;
            assert_eq!(denied.unwrap_err(), ErrorCode::ConsentRequired, "{next}");
            let row: (String, Option<String>) = sqlx::query_as(
                "SELECT state, assignee_fp FROM tasks WHERE task_id = 'assigned-task'",
            )
            .fetch_one(node.store.pool())
            .await
            .unwrap();
            assert_eq!(row, (source.to_owned(), Some("worker-fp".to_owned())));
            apply(&node, "worker-fp", &frame(next)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn apply_task_enforces_transitions_and_distinct_verifier() {
        use sqlx::Row;

        let (node, _dir) = test_node().await;

        // New task must start in "proposed".
        let err_new_verified = apply(
            &node,
            "author-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-bad-new".into(),
                title: "Bad".into(),
                state: "verified".into(),
                contract_json: "{}".into(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err_new_verified, ErrorCode::VersionUnsupported);

        // Propose task t-ok.
        apply(
            &node,
            "author-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-ok".into(),
                title: "Good".into(),
                state: "proposed".into(),
                contract_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        // Direct proposed -> verified or proposed -> submitted must fail.
        for illegal in ["submitted", "verified", "active"] {
            let err = apply(
                &node,
                "other-fp",
                &PeerFrame::Task {
                    project_id: "p1".into(),
                    task_id: "t-ok".into(),
                    title: String::new(),
                    state: illegal.into(),
                    contract_json: String::new(),
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, ErrorCode::VersionUnsupported, "proposed -> {illegal}");
        }

        // Accept and submit by worker-fp.
        apply(
            &node,
            "worker-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-ok".into(),
                title: String::new(),
                state: "accepted".into(),
                contract_json: String::new(),
            },
        )
        .await
        .unwrap();
        apply(
            &node,
            "worker-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-ok".into(),
                title: String::new(),
                state: "submitted".into(),
                contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
            },
        )
        .await
        .unwrap();

        // Self-verification by worker-fp must fail with ConsentRequired.
        let self_verify = apply(
            &node,
            "worker-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-ok".into(),
                title: String::new(),
                state: "verified".into(),
                contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(self_verify, ErrorCode::ConsentRequired);

        // Distinct verifier author-fp succeeds and sets verifier_fp.
        apply(
            &node,
            "author-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-ok".into(),
                title: String::new(),
                state: "verified".into(),
                contract_json: r#"{"evidence":{"command":"cargo test --workspace","output":"test result: ok. 1 passed; 0 failed"}}"#.into(),
            },
        )
        .await
        .unwrap();

        let row =
            sqlx::query("SELECT state, assignee_fp, verifier_fp FROM tasks WHERE task_id = 't-ok'")
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(row.get::<String, _>("state"), "verified");
        assert_eq!(
            row.get::<Option<String>, _>("assignee_fp").as_deref(),
            Some("worker-fp")
        );
        assert_eq!(
            row.get::<Option<String>, _>("verifier_fp").as_deref(),
            Some("author-fp")
        );

        // Terminal state cannot transition backward.
        let backward = apply(
            &node,
            "author-fp",
            &PeerFrame::Task {
                project_id: "p1".into(),
                task_id: "t-ok".into(),
                title: String::new(),
                state: "active".into(),
                contract_json: String::new(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(backward, ErrorCode::VersionUnsupported);
    }

    #[tokio::test]
    async fn apply_task_and_boost_reject_duplicate_ids_across_projects() {
        use sqlx::Row;

        let (node, _dir) = test_node().await;

        apply(
            &node,
            "author-a",
            &PeerFrame::Task {
                project_id: "proj-a".into(),
                task_id: "shared-task".into(),
                title: "Task A".into(),
                state: "proposed".into(),
                contract_json: "{}".into(),
            },
        )
        .await
        .unwrap();

        for attempted_state in ["proposed", "accepted"] {
            let err = apply(
                &node,
                "author-b",
                &PeerFrame::Task {
                    project_id: "proj-b".into(),
                    task_id: "shared-task".into(),
                    title: "Hijacked".into(),
                    state: attempted_state.into(),
                    contract_json: "{}".into(),
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, ErrorCode::NotPaired);
        }

        let task_row =
            sqlx::query("SELECT project_id, title, state FROM tasks WHERE task_id = 'shared-task'")
                .fetch_one(node.store.pool())
                .await
                .unwrap();
        assert_eq!(task_row.get::<String, _>("project_id"), "proj-a");
        assert_eq!(task_row.get::<String, _>("title"), "Task A");
        assert_eq!(task_row.get::<String, _>("state"), "proposed");

        apply(
            &node,
            "author-a",
            &PeerFrame::Boost {
                project_id: "proj-a".into(),
                boost_id: "shared-boost".into(),
                text: "Boost A".into(),
                state: "open".into(),
                round_index: None,
                max_rounds: None,
                turn_budget: None,
                turns_used: None,
                conclusion: None,
            },
        )
        .await
        .unwrap();

        let boost_err = apply(
            &node,
            "author-b",
            &PeerFrame::Boost {
                project_id: "proj-b".into(),
                boost_id: "shared-boost".into(),
                text: "Hijacked boost".into(),
                state: "active".into(),
                round_index: None,
                max_rounds: None,
                turn_budget: None,
                turns_used: None,
                conclusion: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(boost_err, ErrorCode::NotPaired);

        let boost_row = sqlx::query(
            "SELECT project_id, question, state FROM boost_sessions WHERE boost_id = 'shared-boost'",
        )
        .fetch_one(node.store.pool())
        .await
        .unwrap();
        assert_eq!(boost_row.get::<String, _>("project_id"), "proj-a");
        assert_eq!(boost_row.get::<String, _>("question"), "Boost A");
        assert_eq!(boost_row.get::<String, _>("state"), "open");
    }

    #[test]
    fn store_code_maps_busy_to_rate_limited() {
        assert_eq!(
            store_code(peerpact_store::StoreError::Busy(
                "database is locked".into()
            )),
            ErrorCode::RateLimited
        );
    }

    #[tokio::test]
    async fn apply_member_tags_enforces_sender_bound_validation_and_lww() {
        let (node, _dir) = test_node().await;
        node.store
            .upsert_project("proj-tags", "proj-tags", None)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO peers
               (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
                paired_at, last_seen_at, trust_state)
             VALUES ('proj-tags', 'aabbccdd', 'Alice', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
        )
        .execute(node.store.pool())
        .await
        .unwrap();

        // Pre-seed coordinator local_tags to ensure inbound MemberTags never clobbers them.
        node.store
            .set_local(
                "member_tags.proj-tags.aabbccdd",
                r#"{"self_tags":[],"local_tags":["coord-pin"]}"#,
            )
            .await
            .unwrap();

        // 1. Spoofed fingerprint must be denied before DB write.
        let spoof_err = apply(
            &node,
            "aabbccdd",
            &PeerFrame::MemberTags {
                project_id: "proj-tags".into(),
                fingerprint: "deadbeef".into(),
                tags: vec!["rust".into()],
                updated_at_ms: 10,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(spoof_err, ErrorCode::ConsentRequired);

        // 2. Negative timestamp and invalid tag fail before DB write.
        assert_eq!(
            apply(
                &node,
                "aabbccdd",
                &PeerFrame::MemberTags {
                    project_id: "proj-tags".into(),
                    fingerprint: "aabbccdd".into(),
                    tags: vec!["rust".into()],
                    updated_at_ms: -1,
                },
            )
            .await
            .unwrap_err(),
            ErrorCode::ConsentRequired
        );
        assert_eq!(
            apply(
                &node,
                "aabbccdd",
                &PeerFrame::MemberTags {
                    project_id: "proj-tags".into(),
                    fingerprint: "aabbccdd".into(),
                    tags: vec!["bad.tag".into()],
                    updated_at_ms: 0,
                },
            )
            .await
            .unwrap_err(),
            ErrorCode::ConsentRequired
        );

        // 3. Initial frame with updated_at_ms == 0 is accepted and pushes Event with resolved author_name.
        let out0 = apply(
            &node,
            "aabbccdd",
            &PeerFrame::MemberTags {
                project_id: "proj-tags".into(),
                fingerprint: "AABBCCDD".into(),
                tags: vec!["Rust".into(), "team:core".into()],
                updated_at_ms: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(out0.written, 1);
        let ev0 = out0.event.expect("member.tags event");
        assert_eq!(ev0.kind, "member.tags");
        assert_eq!(ev0.author_name, "Alice");
        assert_eq!(ev0.channel_id, "proj-tags:peers");
        assert_eq!(ev0.tags, vec!["coord-pin", "rust", "team:core"]);

        // 4. Stale / duplicate timestamp <= 0 ignored without clobbering self_tags or local_tags.
        let stale = apply(
            &node,
            "aabbccdd",
            &PeerFrame::MemberTags {
                project_id: "proj-tags".into(),
                fingerprint: "aabbccdd".into(),
                tags: vec!["stale".into()],
                updated_at_ms: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(stale.written, 0);
        assert!(stale.event.is_none());

        // 5. Newer timestamp updates self_tags while preserving local_tags.
        let out1 = apply(
            &node,
            "aabbccdd",
            &PeerFrame::MemberTags {
                project_id: "proj-tags".into(),
                fingerprint: "aabbccdd".into(),
                tags: vec!["qa".into()],
                updated_at_ms: 5,
            },
        )
        .await
        .unwrap();
        assert_eq!(out1.written, 1);
        let stored =
            crate::member_tags::load_peer_member_tags(&node.store, "proj-tags", "aabbccdd")
                .await
                .unwrap();
        assert_eq!(stored.self_tags, vec!["qa"]);
        assert_eq!(stored.local_tags, vec!["coord-pin"]);
        assert_eq!(stored.self_updated_at_ms, Some(5));
    }

    #[tokio::test]
    async fn inbound_events_resolve_author_display_name() {
        let (node, _dir) = test_node().await;
        node.store
            .upsert_project("proj-names", "proj-names", None)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO peers
               (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
                paired_at, last_seen_at, trust_state)
             VALUES ('proj-names', 'peer1111', 'Grace', NULL, 'linux-x86_64', 'collaborator', X'00', 1000, 1000, 'pinned')",
        )
        .execute(node.store.pool())
        .await
        .unwrap();

        let board_out = apply(
            &node,
            "peer1111",
            &PeerFrame::Board {
                project_id: "proj-names".into(),
                channel: "general".into(),
                msg_id: "m-grace-1".into(),
                text: "hello".into(),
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
        .await
        .unwrap();
        assert_eq!(board_out.event.unwrap().author_name, "Grace");

        let boost_out = apply(
            &node,
            "peer1111",
            &PeerFrame::Boost {
                project_id: "proj-names".into(),
                boost_id: "b-grace-1".into(),
                text: "check".into(),
                state: "open".into(),
                round_index: None,
                max_rounds: None,
                turn_budget: None,
                turns_used: None,
                conclusion: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(boost_out.event.unwrap().author_name, "Grace");
    }

    #[tokio::test]
    async fn apply_node_profile_self_voucher_rotates_and_rejects_bad_vouchers() {
        use crate::manual_auth::relay_url_invalid;
        use crate::mesh::{MeshPeerVoucher, MeshVoucherClaims};
        use crate::peer::frame::PeerFrame;
        use peerpact_crypto::session::{InitiatorHandshake, ResponderHandshake};
        use peerpact_crypto::Identity;

        // A valid public relay URL passes relay_url_invalid.
        assert!(relay_url_invalid("https://relay.example.com").is_ok());
        assert!(relay_url_invalid("https://bad slug.trycloudflare.com").is_err());
        assert!(relay_url_invalid("http://insecure.example").is_err());

        let (node, _dir) = test_node().await;
        let project_id = "p1";

        // Pin & establish a real peer session for `peer_id` on `project_id`.
        let peer_id = Identity::generate();
        let peer_pub = peer_id.public();
        let peer_fp = peer_id.fingerprint().to_hex();
        let local_id = Identity::generate();
        let init = InitiatorHandshake::start(&peer_id, &local_id.fingerprint());
        let resp = ResponderHandshake::answer(&local_id, &peer_id.fingerprint(), init.public_key())
            .unwrap();
        let sess_local = resp.finish().unwrap();
        node.install_persisted_session(&peer_pub, project_id, "collaborator", sess_local)
            .await;

        let base_ts = peerpact_store::now_ms();
        let voucher = MeshPeerVoucher::create_signed(
            &peer_id,
            MeshVoucherClaims {
                display_name: "test-node".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://relay.example.com".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            base_ts,
        )
        .unwrap();

        let frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: peer_fp.clone(),
            ai_model: "test-model".into(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: base_ts,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![voucher],
            session_capsule: None,
        };
        let outcome = apply(&node, &peer_fp, &frame).await;
        assert!(outcome.is_ok(), "self-voucher apply should succeed");

        // peer_relay.<fp> and last_voucher_at_ms must be persisted & cached.
        let relay_key = format!("peer_relay.{peer_fp}");
        let persisted = node.store.get_local(&relay_key).await.unwrap();
        assert_eq!(persisted.as_deref(), Some("https://relay.example.com"));
        assert_eq!(
            node.peer_relay_url_cached(&peer_fp).as_deref(),
            Some("https://relay.example.com")
        );
        let ts_key = format!("peer_relay.{peer_fp}.last_voucher_at_ms");
        assert_eq!(
            node.store.get_local(&ts_key).await.unwrap().as_deref(),
            Some(base_ts.to_string().as_str())
        );

        // Reject a spoofed voucher: fp != author_fp (signed by another identity).
        let other_identity = Identity::generate();
        let bad_voucher = MeshPeerVoucher::create_signed(
            &other_identity,
            MeshVoucherClaims {
                display_name: "spoofed".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://attacker.example".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            base_ts + 10,
        )
        .unwrap();
        let bad_frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: peer_fp.clone(),
            ai_model: "test-model".into(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: base_ts + 10,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![bad_voucher],
            session_capsule: None,
        };
        assert!(apply(&node, &peer_fp, &bad_frame).await.is_ok());
        assert_eq!(
            node.store.get_local(&relay_key).await.unwrap().as_deref(),
            Some("https://relay.example.com")
        );

        // Reject a tampered signature voucher even when fp == author_fp.
        let mut tampered = MeshPeerVoucher::create_signed(
            &peer_id,
            MeshVoucherClaims {
                display_name: "test-node".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://good-before-tamper.example".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            base_ts + 20,
        )
        .unwrap();
        tampered.claims.relay_url = Some("https://tampered.example".to_owned());
        let tampered_frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: peer_fp.clone(),
            ai_model: "test-model".into(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: base_ts + 20,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![tampered],
            session_capsule: None,
        };
        assert!(apply(&node, &peer_fp, &tampered_frame).await.is_ok());
        assert_eq!(
            node.store.get_local(&relay_key).await.unwrap().as_deref(),
            Some("https://relay.example.com")
        );

        // Reject a non-monotonic / stale voucher (ts_ms <= prev_ts).
        let stale_mono = MeshPeerVoucher::create_signed(
            &peer_id,
            MeshVoucherClaims {
                display_name: "stale-mono".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://older.example".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            base_ts,
        )
        .unwrap();
        let stale_frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: peer_fp.clone(),
            ai_model: "test-model".into(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: base_ts + 30,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![stale_mono],
            session_capsule: None,
        };
        assert!(apply(&node, &peer_fp, &stale_frame).await.is_ok());
        assert_eq!(
            node.store.get_local(&relay_key).await.unwrap().as_deref(),
            Some("https://relay.example.com")
        );

        // Reject a private-IP voucher: relay_url_invalid rejects it.
        let private_voucher = MeshPeerVoucher::create_signed(
            &peer_id,
            MeshVoucherClaims {
                display_name: "private".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://192.168.1.1".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            base_ts + 40,
        )
        .unwrap();
        let private_frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: peer_fp.clone(),
            ai_model: "test-model".into(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: base_ts + 40,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![private_voucher],
            session_capsule: None,
        };
        assert!(apply(&node, &peer_fp, &private_frame).await.is_ok());
        assert_eq!(
            node.store.get_local(&relay_key).await.unwrap().as_deref(),
            Some("https://relay.example.com")
        );

        // Accept a monotonically newer valid public HTTPS voucher -> rotates peer_relay.<fp>.
        let rotated_ts = base_ts + 50;
        let rotated_voucher = MeshPeerVoucher::create_signed(
            &peer_id,
            MeshVoucherClaims {
                display_name: "test-node".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://amber-tiger-42.trycloudflare.com".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            rotated_ts,
        )
        .unwrap();
        let rotated_frame = PeerFrame::NodeProfile {
            project_id: project_id.to_owned(),
            fingerprint: peer_fp.clone(),
            ai_model: "test-model".into(),
            ai_provider: None,
            adapter: None,
            updated_at_ms: rotated_ts,
            proto_caps: vec!["v0.2".to_owned()],
            role_callsign: None,
            mesh_vouchers: vec![rotated_voucher],
            session_capsule: None,
        };
        assert!(apply(&node, &peer_fp, &rotated_frame).await.is_ok());
        assert_eq!(
            node.store.get_local(&relay_key).await.unwrap().as_deref(),
            Some("https://amber-tiger-42.trycloudflare.com")
        );
        assert_eq!(
            node.peer_relay_url_cached(&peer_fp).as_deref(),
            Some("https://amber-tiger-42.trycloudflare.com")
        );
        assert_eq!(
            node.store.get_local(&ts_key).await.unwrap().as_deref(),
            Some(rotated_ts.to_string().as_str())
        );

        // Reject an expired voucher (beyond MAX_VOUCHER_CLOCK_SKEW_MS).
        let stale_ts = base_ts - 10 * 60 * 1_000 - 1;
        let expired_voucher = MeshPeerVoucher::create_signed(
            &peer_id,
            MeshVoucherClaims {
                display_name: "expired".into(),
                role_callsign: None,
                project_id: project_id.to_owned(),
                workspace_hint: "default".to_owned(),
                endpoint: None,
                relay_url: Some("https://expired.example".to_owned()),
                proto_caps: vec!["v0.2".to_owned()],
            },
            stale_ts,
        )
        .unwrap();
        assert!(expired_voucher.verify(peerpact_store::now_ms()).is_err());
    }
}
