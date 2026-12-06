//! Applying a peer's frame to the local replica, and producing one from a tool.
//!
//! Two directions, one shape. Outbound, a tool handler builds a [`PeerFrame`] and
//! hands it to the node, which seals it and enqueues it. Inbound, an opened frame
//! becomes rows in `messages`, `tasks`, `boost_sessions`, `telemetry_events` or
//! `artifact_blobs`, and then an [`Event`] on the queue so a waiting
//! `ai_comm_wait` returns immediately instead of after its timeout.
//!
//! The ordering matters and is not incidental: the row is written *before* the
//! event is pushed. A host that wakes on the event and reads the board must find
//! the message there, or `ai_comm_wait` returns an event whose `seq` cannot be
//! read. Pushing first would make the zero-polling path racy under load.
//!
//! Everything here takes `&Node`, so a test can drive a full inbound frame against
//! a real SQLite replica with no socket and no process.

use aicomm_proto::ErrorCode;
use aicomm_store::{AuditResult, NewMessage};

use crate::events::Event;
use crate::peer::frame::PeerFrame;
use crate::tools::Node;

/// What applying an inbound frame did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundOutcome {
    /// The rows the frame created or updated.
    pub written: usize,
    /// The event pushed to the queue, if any.
    pub event: Option<Event>,
    /// A short description for `ai_comm_diagnostics`.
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
    match body {
        PeerFrame::Board {
            project_id,
            channel,
            msg_id,
            text,
            seq,
        } => apply_board(node, author_fp, project_id, channel, msg_id, text, *seq).await,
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
            )
            .await
        }
        PeerFrame::Boost {
            project_id,
            boost_id,
            text,
            state,
        } => apply_boost(node, author_fp, project_id, boost_id, text, state).await,
        PeerFrame::Telemetry {
            project_id,
            kind,
            severity,
            detail_json,
        } => apply_telemetry(node, author_fp, project_id, kind, severity, detail_json).await,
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
            )
            .await
        }
        PeerFrame::Hello {
            project_id,
            ephemeral_key,
            signature,
        } => apply_hello(node, author_fp, project_id, ephemeral_key, signature).await,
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
            )
            .await
        }
    }
}

async fn apply_board(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    channel: &str,
    msg_id: &str,
    text: &str,
    seq: Option<i64>,
) -> Result<InboundOutcome, ErrorCode> {
    if text.is_empty() {
        return Ok(InboundOutcome::ignored("empty board body"));
    }
    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(store_code)?;
    let channel_id = format!("{project_id}:{channel}");
    node.store
        .ensure_channel(&channel_id, project_id, channel)
        .await
        .map_err(store_code)?;

    // The remote author assigned its own sequence number. Record the local one too
    // so `messages_since` orders a mixed-author channel with no gaps: the local
    // sequencer owns this replica's numbering, and the author's number is kept in
    // the body for provenance.
    let local_seq = node
        .store
        .next_seq(project_id, &channel_id)
        .await
        .map_err(store_code)?;
    let local_seq = i64::try_from(local_seq).unwrap_or(i64::MAX);

    let body_json = serde_json::json!({
        "type": "board",
        "text": text,
        "author_seq": seq,
        "board_seq": local_seq,
        "peer": true,
    })
    .to_string();

    node.store
        .insert_message(&NewMessage {
            msg_id,
            project_id,
            channel_id: &channel_id,
            seq: Some(local_seq),
            author_fp,
            kind: "board",
            body_json: &body_json,
            ref_seq: None,
            created_at: aicomm_store::now_ms(),
        })
        .await
        .map_err(store_code)?;

    let event_seq = node.events.allocate_seq();
    let event = Event {
        seq: event_seq,
        project_id: project_id.to_owned(),
        channel_id,
        kind: "board.post".to_owned(),
        author_fp: author_fp.to_owned(),
        author_name: author_fp.to_owned(),
        body: text.to_owned(),
        received_at: aicomm_store::now_ms(),
    };
    // Push after the row is durable: a woken host must find the message.
    node.events.push(event.clone());

    let _audit = node
        .store
        .audit(
            "peer",
            "board.receive",
            Some(msg_id),
            AuditResult::Ok,
            Some(&format!("{{\"author\":\"{author_fp}\"}}")),
        )
        .await;

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!("board message from {author_fp} at seq {local_seq}"),
    })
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
        Some("active") => matches!(to, "blocked" | "submitted" | "cancelled"),
        Some("blocked") => matches!(to, "active" | "submitted" | "cancelled"),
        Some("submitted") => matches!(to, "verified" | "rejected" | "cancelled"),
        Some("rejected") => matches!(to, "proposed" | "accepted" | "active" | "cancelled"),
        Some("declined") => matches!(to, "proposed" | "cancelled"),
        Some("verified" | "cancelled") | Some(_) => false,
    }
}

type ExistingTaskRow = (String, String, String, Option<String>, Option<String>);

async fn apply_task(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    task_id: &str,
    title: &str,
    state: &str,
    contract_json: &str,
) -> Result<InboundOutcome, ErrorCode> {
    // Only the nine spec states and directed transition edges may enter the
    // table: a peer must not bypass `proposed -> ... -> submitted -> verified`
    // or mutate terminal states.
    let existing_row: Option<ExistingTaskRow> = sqlx::query_as(
        "SELECT project_id, state, contract_json, assignee_fp, verifier_fp FROM tasks WHERE task_id = ?",
    )
    .bind(task_id)
    .fetch_optional(node.store.pool())
    .await
    .map_err(|err| store_code(aicomm_store::StoreError::from(err)))?;

    if let Some((ref row_project_id, _, _, _, _)) = existing_row {
        if row_project_id != project_id {
            return Err(ErrorCode::NotPaired);
        }
    }

    let existing_state = existing_row.as_ref().map(|(_, s, _, _, _)| s.as_str());
    if !is_valid_task_transition(existing_state, state) {
        return Err(ErrorCode::VersionUnsupported);
    }

    let now = aicomm_store::now_ms();
    let incoming_contract = if contract_json.is_empty() {
        serde_json::json!({"task_id": task_id, "title": title, "author_fp": author_fp}).to_string()
    } else {
        contract_json.to_owned()
    };

    let merged_contract = match existing_row {
        Some((_, _, ref existing_contract, _, _)) if !contract_json.is_empty() => {
            merge_contract_json(existing_contract, contract_json)
        }
        Some((_, _, ref existing_contract, _, _)) => existing_contract.clone(),
        None => incoming_contract,
    };

    let contract_assigned_to = serde_json::from_str::<serde_json::Value>(&merged_contract)
        .ok()
        .and_then(|v| {
            v.get("assigned_to")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    let incoming_assignee = if matches!(state, "accepted" | "active") && !author_fp.is_empty() {
        Some(author_fp.to_owned())
    } else {
        contract_assigned_to
    };
    let existing_assignee = existing_row
        .as_ref()
        .and_then(|(_, _, _, assignee, _)| assignee.as_deref());
    let effective_assignee = existing_assignee.or(incoming_assignee.as_deref());

    if matches!(state, "verified" | "rejected") {
        let Some(assignee) = effective_assignee else {
            return Err(ErrorCode::ConsentRequired);
        };
        if author_fp.is_empty() || assignee == author_fp {
            return Err(ErrorCode::ConsentRequired);
        }
    }

    let verifier_fp: Option<&str> = if matches!(state, "verified" | "rejected") {
        Some(author_fp)
    } else {
        incoming_assignee
            .as_deref()
            .filter(|fp| *fp != author_fp)
            .map(|_| author_fp)
    };

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(store_code)?;

    // An upsert, not an insert: a task proposal arrives once and a later state
    // change arrives as the same `task_id` with a new state.
    let result = sqlx::query(
        "INSERT INTO tasks
           (task_id, project_id, title, contract_json, state, author_fp, assignee_fp,
            verifier_fp, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(task_id) DO UPDATE SET state = excluded.state,
                                            contract_json = excluded.contract_json,
                                            assignee_fp = COALESCE(tasks.assignee_fp, excluded.assignee_fp),
                                            verifier_fp = COALESCE(excluded.verifier_fp, tasks.verifier_fp),
                                            updated_at = excluded.updated_at",
    )
    .bind(task_id)
    .bind(project_id)
    .bind(title)
    .bind(&merged_contract)
    .bind(state)
    .bind(author_fp)
    .bind(incoming_assignee.as_deref())
    .bind(verifier_fp)
    .bind(now)
    .bind(now)
    .execute(node.store.pool())
    .await
    .map_err(|err| store_code(aicomm_store::StoreError::from(err)))?;

    if let Err(err) = node
        .store
        .audit(
            "peer",
            "task.receive",
            Some(task_id),
            AuditResult::Ok,
            Some(&format!("{{\"state\":\"{state}\"}}")),
        )
        .await
    {
        tracing::warn!(error = %err, task_id, "failed to record task audit");
    }

    let _updated_goals =
        crate::workflow::handle_task_event(node, project_id, task_id, state, Some(author_fp))
            .await?;

    let kind = match state {
        "proposed" => "task.propose".to_owned(),
        other => format!("task.{other}"),
    };
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:tasks"),
        kind,
        author_fp: author_fp.to_owned(),
        author_name: author_fp.to_owned(),
        body: if title.is_empty() {
            format!("task {task_id}: {state}")
        } else {
            format!("task {task_id} ({title}): {state}")
        },
        received_at: now,
    };
    node.events.push(event.clone());

    Ok(InboundOutcome {
        written: usize::try_from(result.rows_affected()).unwrap_or(0),
        event: Some(event),
        summary: format!("task {task_id} is now {state}"),
    })
}

async fn apply_boost(
    node: &Node,
    author_fp: &str,
    project_id: &str,
    boost_id: &str,
    text: &str,
    state: &str,
) -> Result<InboundOutcome, ErrorCode> {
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
    let existing_project: Option<String> =
        sqlx::query_scalar("SELECT project_id FROM boost_sessions WHERE boost_id = ?")
            .bind(boost_id)
            .fetch_optional(node.store.pool())
            .await
            .map_err(|err| store_code(aicomm_store::StoreError::from(err)))?;
    if let Some(ref row_project_id) = existing_project {
        if row_project_id != project_id {
            return Err(ErrorCode::NotPaired);
        }
    }

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(store_code)?;

    let now = aicomm_store::now_ms();
    let result = sqlx::query(
        "INSERT INTO boost_sessions
           (boost_id, project_id, requester_fp, responder_fp, question, max_rounds,
            turn_budget, rounds_used, state, conclusion, created_at, updated_at)
         VALUES (?, ?, ?, '', ?, 4, 12, 0, ?, NULL, ?, ?)
         ON CONFLICT(boost_id) DO UPDATE SET state = excluded.state,
                                              question = excluded.question,
                                              updated_at = excluded.updated_at",
    )
    .bind(boost_id)
    .bind(project_id)
    .bind(author_fp)
    .bind(text)
    .bind(state)
    .bind(now)
    .bind(now)
    .execute(node.store.pool())
    .await
    .map_err(|err| store_code(aicomm_store::StoreError::from(err)))?;

    let kind = match state {
        "open" => "boost.request",
        "active" => "boost.round",
        "concluded" => "boost.concluded",
        "declined" => "boost.declined",
        "budget_exhausted" => "boost.budget_exhausted",
        _ => "boost.round",
    }
    .to_owned();
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:boost"),
        kind,
        author_fp: author_fp.to_owned(),
        author_name: author_fp.to_owned(),
        body: text.to_owned(),
        received_at: now,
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
) -> Result<InboundOutcome, ErrorCode> {
    let known = aicomm_proto::TelemetryKind::ALL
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
        .map_err(store_code)?;

    let event_id = format!("{author_fp}-{}-{kind}", aicomm_store::now_ms());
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
    .bind(aicomm_store::now_ms())
    .execute(node.store.pool())
    .await
    .map_err(|err| store_code(aicomm_store::StoreError::from(err)))?;

    Ok(InboundOutcome {
        written: usize::try_from(result.rows_affected()).unwrap_or(0),
        event: None,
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

async fn apply_blob(
    node: &Node,
    project_id: &str,
    hash: &str,
    rel_path: &str,
    size_bytes: u64,
    bytes_hex: &str,
    author_fp: &str,
) -> Result<InboundOutcome, ErrorCode> {
    let workspace_root = node.workspace_root();
    let (target_opt, rel_resolved) = if let Some(ref root) = workspace_root {
        let target = match aicomm_sync::validate_rel_path(root, rel_path) {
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
        let rel_buf = match aicomm_sync::normalize_rel_path(rel_path) {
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
        .and_then(|r| aicomm_sync::load_config(r).ok())
        .unwrap_or_default();
    let rel_str = rel_resolved
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(seg) => Some(seg.to_string_lossy()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");

    if aicomm_sync::is_git_internal_path(&rel_resolved)
        || aicomm_sync::is_secret_path(&rel_resolved, &sync_config)
        || sync_config.is_excluded(&rel_str)
    {
        record_denied_blob_audit(node, hash, author_fp, &rel_str, "path blocked by policy").await;
        return Err(ErrorCode::ConsentRequired);
    }

    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(store_code)?;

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
    .bind(aicomm_store::now_ms())
    .execute(node.store.pool())
    .await
    .map_err(|err| store_code(aicomm_store::StoreError::from(err)))?;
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
            let now = aicomm_store::now_ms();
            let file_event = Event {
                seq: node.events.allocate_seq(),
                project_id: project_id.to_owned(),
                channel_id: format!("{project_id}:files"),
                kind: "file.changed".to_owned(),
                author_fp: author_fp.to_owned(),
                author_name: author_fp.to_owned(),
                body: rel_str.clone(),
                received_at: now,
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
            format!("aicomm-hello-v2:{flag}:{nonce}:{project_id}:{author_fp}:{ephemeral_key}");
        peer_pub
            .verify(msg.as_bytes(), &sig_bytes)
            .map_err(|_| ErrorCode::HashMismatch)?;

        if !node.mark_hello_nonce_seen(&format!("{author_fp}:{flag}:{nonce}")) {
            return Ok(InboundOutcome::ignored(format!(
                "duplicate hello {flag} ignored from {author_fp}"
            )));
        }

        if flag == "init" {
            node.handle_hello_v2_init(author_fp, project_id, nonce, &eph_bytes)
                .await?;
        } else {
            node.handle_hello_v2_reply(author_fp, project_id, nonce, &eph_bytes)
                .await?;
        }
    } else {
        let sig_bytes = hex::decode(signature).map_err(|_| ErrorCode::HashMismatch)?;
        let msg = format!("aicomm-hello-v1:{project_id}:{author_fp}:{ephemeral_key}");
        peer_pub
            .verify(msg.as_bytes(), &sig_bytes)
            .map_err(|_| ErrorCode::HashMismatch)?;
    }

    let _audit = node
        .store
        .audit(
            "peer",
            "hello.receive",
            Some(author_fp),
            AuditResult::Ok,
            Some(&serde_json::json!({"project_id": project_id}).to_string()),
        )
        .await;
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
    let now = aicomm_store::now_ms();

    let kind = if state == "open" {
        "goal.created"
    } else {
        "goal.updated"
    }
    .to_owned();
    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:goals"),
        kind,
        author_fp: author_fp.to_owned(),
        author_name: author_fp.to_owned(),
        body: format!("goal {goal_id} ({title}): {state}"),
        received_at: now,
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
) -> Result<InboundOutcome, ErrorCode> {
    node.store
        .upsert_project(project_id, project_id, None)
        .await
        .map_err(store_code)?;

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

    let now = aicomm_store::now_ms();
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
        .map_err(store_code)?;

    let event = Event {
        seq: node.events.allocate_seq(),
        project_id: project_id.to_owned(),
        channel_id: format!("{project_id}:git"),
        kind: "git.sync".to_owned(),
        author_fp: author_fp.to_owned(),
        author_name: author_fp.to_owned(),
        body: format!("git sync {repo_name}@{branch} ({head_commit}): {patch_summary}"),
        received_at: now,
    };
    node.events.push(event.clone());

    Ok(InboundOutcome {
        written: 1,
        event: Some(event),
        summary: format!("git sync {repo_name}@{branch} ({head_commit})"),
    })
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

/// Map a store error to one of the twelve protocol codes.
fn store_code(err: aicomm_store::StoreError) -> ErrorCode {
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
    use aicomm_store::Store;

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

    #[tokio::test]
    async fn hello_v2_rekeys_ephemerally_persists_snapshot_and_avoids_reply_loop() {
        use crate::peer::frame::SealedFrame;
        use crate::peer::server::{FrameSink, InProcessRelaySink};
        use aicomm_crypto::Identity;
        use aicomm_relay::Relay;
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

        relay.register(&node_a.device_fp).unwrap();
        relay.register(&node_b.device_fp).unwrap();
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
                "ai_comm_auth_export",
                &serde_json::json!({"format": "json", "project_id": "p-hello"}),
            )
            .await;
        let exp_b = node_b
            .call(
                "ai_comm_auth_export",
                &serde_json::json!({"format": "json", "project_id": "p-hello"}),
            )
            .await;
        let imp_a = node_a
            .call(
                "ai_comm_auth_import",
                &serde_json::json!({"content": exp_b["data"]["content"], "role": "collaborator"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&imp_a), "{imp_a}");
        let imp_b = node_b
            .call(
                "ai_comm_auth_import",
                &serde_json::json!({"content": exp_a["data"]["content"], "role": "collaborator"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&imp_b), "{imp_b}");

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
        let to_b = relay.drain(&node_b.device_fp).expect("drain B");
        assert_eq!(to_b.len(), 1);
        let sealed_init: SealedFrame = serde_json::from_slice(&to_b[0].ciphertext).unwrap();
        node_b
            .handle_inbound_frame(&sealed_init)
            .await
            .expect("B handles v2:init");

        // 3. B sent exactly one v2:reply back to A.
        let to_a = relay.drain(&node_a.device_fp).expect("drain A");
        assert_eq!(to_a.len(), 1);
        let sealed_reply: SealedFrame = serde_json::from_slice(&to_a[0].ciphertext).unwrap();
        node_a
            .handle_inbound_frame(&sealed_reply)
            .await
            .expect("A handles v2:reply");

        // 4. Zero infinite Hello reply loops: A sent nothing back after v2:reply.
        assert!(relay
            .drain(&node_b.device_fp)
            .expect("drain B after reply")
            .is_empty());

        // 5. Subsequent board post uses fresh ephemeral session (counter=0) and persists snapshot.
        let post = node_a
            .call(
                "ai_comm_board_post",
                &serde_json::json!({"project_id": "p-hello", "text": "post-ephemeral"}),
            )
            .await;
        assert!(crate::mcp::is_ok(&post), "{post}");
        let to_b2 = relay.drain(&node_b.device_fp).expect("drain B post");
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
            ".aicomm./identity.key",
            ".aicomm /replica.db",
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
            ".aicomm./identity.key",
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
        assert!(!ws_dir.path().join(".aicomm/identity.key").exists());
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
        use aicomm_crypto::Identity;

        let (node, _dir) = test_node().await;
        let peer_id = Identity::generate();
        let peer_fp = peer_id.fingerprint().to_hex();
        let eph = hex::encode([7u8; 32]);
        let msg = format!("aicomm-hello-v1:proj-b:{peer_fp}:{eph}");
        let sig = hex::encode(peer_id.sign(msg.as_bytes()));

        let snap = aicomm_crypto::session::SessionSnapshot {
            initiator_to_responder: [1u8; 32],
            responder_to_initiator: [2u8; 32],
            send: aicomm_crypto::session::Direction::InitiatorToResponder,
            send_counter: 0,
            recv_counter: 0,
        };
        node.install_persisted_session(
            &peer_id.public(),
            "proj-a",
            "collaborator",
            aicomm_crypto::session::Session::from_snapshot(&snap),
        );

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
                contract_json: r#"{"evidence":"ok"}"#.into(),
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
                contract_json: String::new(),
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
                contract_json: String::new(),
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
            store_code(aicomm_store::StoreError::Busy("database is locked".into())),
            ErrorCode::RateLimited
        );
    }
}
