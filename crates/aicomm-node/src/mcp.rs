//! The 39 `ai_comm_*` tools (spec §9.6).
//!
//! The list is the contract: the tool names, their order and their grouping are
//! fixed by the spec, and `tests/mcp_contract.rs` asserts all three. Each spec is
//! a *declaration*; the behaviour lives in [`crate::tools`].
//!
//! Every tool returns either `{"ok": true, "data": …}` or
//! `{"ok": false, "error": {"code": …, "message": …, "hint": …}}`, where `code`
//! is always one of the twelve [`ErrorCode`]s. A tool never invents an error code
//! outside that set, because an agent branches on it.

use serde_json::{json, Value};

use aicomm_proto::ErrorCode;

/// Which part of the spec a tool belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolGroup {
    /// Lifecycle and pairing.
    Lifecycle,
    /// The project board.
    Board,
    /// Waiting and the inbox.
    Wait,
    /// Task delegation.
    Task,
    /// Deep escalation.
    Boost,
    /// Files and content-addressed blobs.
    File,
    /// Workspace binding and sync.
    Workspace,
    /// Environment provisioning.
    Env,
    /// Operations.
    Ops,
}

impl ToolGroup {
    /// The stable name, used by the contract test.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lifecycle => "lifecycle",
            Self::Board => "board",
            Self::Wait => "wait",
            Self::Task => "task",
            Self::Boost => "boost",
            Self::File => "file",
            Self::Workspace => "workspace",
            Self::Env => "env",
            Self::Ops => "ops",
        }
    }
}

/// One declared tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolSpec {
    /// The wire name, always `ai_comm_`-prefixed.
    pub name: &'static str,
    /// The spec group it belongs to.
    pub group: ToolGroup,
    /// One-line purpose, from the spec table.
    pub summary: &'static str,
    /// Argument names that must be present.
    pub required: &'static [&'static str],
}

/// The complete tool surface, in spec §9.6 order: 6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 4.
pub const TOOLS: [ToolSpec; 39] = [
    // Lifecycle and pairing (6).
    ToolSpec {
        name: "ai_comm_status",
        group: ToolGroup::Lifecycle,
        summary: "Node state, active transport, online peers, kill switch",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_pair_create",
        group: ToolGroup::Lifecycle,
        summary: "Mint a six-character pairing code for a project",
        required: &["project_id"],
    },
    ToolSpec {
        name: "ai_comm_pair_join",
        group: ToolGroup::Lifecycle,
        summary: "Enter a code, run SPAKE2 and verify the GitHub identity",
        required: &["code"],
    },
    ToolSpec {
        name: "ai_comm_pair_approve",
        group: ToolGroup::Lifecycle,
        summary: "Owner approves a fingerprint with a role",
        required: &["fingerprint", "role"],
    },
    ToolSpec {
        name: "ai_comm_pair_revoke",
        group: ToolGroup::Lifecycle,
        summary: "Revoke a peer and rotate the project content key",
        required: &["fingerprint"],
    },
    ToolSpec {
        name: "ai_comm_peer_list",
        group: ToolGroup::Lifecycle,
        summary: "List peers with role and state",
        required: &[],
    },
    // Board (5).
    ToolSpec {
        name: "ai_comm_board_post",
        group: ToolGroup::Board,
        summary: "Post a message with text, mentions, markers and attachments",
        required: &["text"],
    },
    ToolSpec {
        name: "ai_comm_board_read",
        group: ToolGroup::Board,
        summary: "Read by since_seq, channel and limit",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_board_search",
        group: ToolGroup::Board,
        summary: "Search by keyword, author or marker",
        required: &["query"],
    },
    ToolSpec {
        name: "ai_comm_channel_list",
        group: ToolGroup::Board,
        summary: "List channels",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_channel_join",
        group: ToolGroup::Board,
        summary: "Subscribe to a channel",
        required: &["channel"],
    },
    // Wait and inbox (2).
    ToolSpec {
        name: "ai_comm_wait",
        group: ToolGroup::Wait,
        summary: "Long-poll since_seq for at most 240 s, then return null",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_inbox",
        group: ToolGroup::Wait,
        summary: "Read unprocessed events without blocking",
        required: &[],
    },
    // Task delegation (6).
    ToolSpec {
        name: "ai_comm_task_propose",
        group: ToolGroup::Task,
        summary: "Propose a TaskContract",
        required: &["title"],
    },
    ToolSpec {
        name: "ai_comm_task_accept",
        group: ToolGroup::Task,
        summary: "Accept an assigned task",
        required: &["task_id"],
    },
    ToolSpec {
        name: "ai_comm_task_decline",
        group: ToolGroup::Task,
        summary: "Decline a task with a reason",
        required: &["task_id", "reason"],
    },
    ToolSpec {
        name: "ai_comm_task_update",
        group: ToolGroup::Task,
        summary: "Update progress, [stall] or blocker",
        required: &["task_id"],
    },
    ToolSpec {
        name: "ai_comm_task_submit",
        group: ToolGroup::Task,
        summary: "Submit with evidence",
        required: &["task_id", "evidence"],
    },
    ToolSpec {
        name: "ai_comm_task_verify",
        group: ToolGroup::Task,
        summary: "Verify and close a task",
        required: &["task_id"],
    },
    // Boost (3).
    ToolSpec {
        name: "ai_comm_boost_request",
        group: ToolGroup::Boost,
        summary: "Open a deep-escalation session",
        required: &["question"],
    },
    ToolSpec {
        name: "ai_comm_boost_round",
        group: ToolGroup::Boost,
        summary: "Send one round",
        required: &["boost_id", "text"],
    },
    ToolSpec {
        name: "ai_comm_boost_conclude",
        group: ToolGroup::Boost,
        summary: "Conclude or decline",
        required: &["boost_id"],
    },
    // Files and blobs (4).
    ToolSpec {
        name: "ai_comm_file_send",
        group: ToolGroup::File,
        summary: "Send a file from the workspace or raw bytes",
        required: &["rel_path"],
    },
    ToolSpec {
        name: "ai_comm_file_fetch",
        group: ToolGroup::File,
        summary: "Fetch a blob by hash into the workspace",
        required: &["hash"],
    },
    ToolSpec {
        name: "ai_comm_blob_list",
        group: ToolGroup::File,
        summary: "List blobs and their state",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_blob_verify",
        group: ToolGroup::File,
        summary: "Check a local hash against the manifest",
        required: &["hash"],
    },
    // Workspace and sync (7).
    ToolSpec {
        name: "ai_comm_workspace_bind",
        group: ToolGroup::Workspace,
        summary: "Bind a local abs_root to a project",
        required: &["abs_root"],
    },
    ToolSpec {
        name: "ai_comm_workspace_status",
        group: ToolGroup::Workspace,
        summary: "Binding, manifest diff and files in flight",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_sync_now",
        group: ToolGroup::Workspace,
        summary: "Trigger a sync immediately",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_lease_acquire",
        group: ToolGroup::Workspace,
        summary: "Hold write ownership of a path",
        required: &["rel_path"],
    },
    ToolSpec {
        name: "ai_comm_lease_release",
        group: ToolGroup::Workspace,
        summary: "Release write ownership",
        required: &["rel_path"],
    },
    ToolSpec {
        name: "ai_comm_conflict_list",
        group: ToolGroup::Workspace,
        summary: "List conflict sidecars",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_conflict_resolve",
        group: ToolGroup::Workspace,
        summary: "Resolve and delete a sidecar",
        required: &["rel_path"],
    },
    // Environment (2).
    ToolSpec {
        name: "ai_comm_env_doctor",
        group: ToolGroup::Env,
        summary: "Report missing or broken tooling plus a plan",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_env_bootstrap",
        group: ToolGroup::Env,
        summary: "Run an approved plan with plan_sha256 and consent_token",
        required: &["plan_sha256", "consent_token"],
    },
    // Operations (4).
    ToolSpec {
        name: "ai_comm_telemetry_report",
        group: ToolGroup::Ops,
        summary: "Send telemetry the agent knows and the core does not",
        required: &["kind"],
    },
    ToolSpec {
        name: "ai_comm_diagnostics",
        group: ToolGroup::Ops,
        summary: "Health, metrics, recent log and transport history",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_audit_tail",
        group: ToolGroup::Ops,
        summary: "Read audit_log, filtered by actor or action",
        required: &[],
    },
    ToolSpec {
        name: "ai_comm_kill_switch",
        group: ToolGroup::Ops,
        summary: "Stop all network activity immediately",
        required: &[],
    },
];

/// Find a tool by wire name.
#[must_use]
pub fn find(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|tool| tool.name == name)
}

/// The JSON Schema for one tool's input.
#[must_use]
pub fn input_schema(spec: &ToolSpec) -> Value {
    let mut properties = serde_json::Map::new();
    for arg in spec.required {
        properties.insert(
            (*arg).to_owned(),
            json!({
                "type": "string",
                "description": format!("{arg} (required)"),
            }),
        );
    }
    // Every tool accepts an optional `args` object for tool-specific extras, so
    // the schema never has to lie about rejected keys.
    properties.insert(
        "args".to_owned(),
        json!({"type": "object", "description": "tool-specific extra arguments"}),
    );
    json!({
        "type": "object",
        "properties": properties,
        "required": spec.required,
        "additionalProperties": true,
    })
}

/// The `tools/list` payload.
#[must_use]
pub fn tool_list() -> Value {
    let tools: Vec<Value> = TOOLS
        .iter()
        .map(|spec| {
            json!({
                "name": spec.name,
                "description": spec.summary,
                "inputSchema": input_schema(spec),
                "annotations": {"group": spec.group.as_str()},
            })
        })
        .collect();
    json!({"tools": tools})
}

/// A successful tool result.
#[must_use]
pub fn ok(data: Value) -> Value {
    json!({"ok": true, "data": data})
}

/// A failed tool result, always carrying one of the twelve codes.
#[must_use]
pub fn err(code: ErrorCode, message: impl Into<String>) -> Value {
    json!({
        "ok": false,
        "error": {
            "code": code.as_str(),
            "message": message.into(),
            "hint": code.hint(),
        }
    })
}

/// A failed tool result with an explicit hint.
#[must_use]
pub fn err_with_hint(
    code: ErrorCode,
    message: impl Into<String>,
    hint: impl Into<String>,
) -> Value {
    json!({
        "ok": false,
        "error": {
            "code": code.as_str(),
            "message": message.into(),
            "hint": hint.into(),
        }
    })
}

/// Whether a result reports success.
#[must_use]
pub fn is_ok(result: &Value) -> bool {
    result.get("ok").and_then(Value::as_bool).unwrap_or(false)
}

/// The error code a failed result carries, if it is one of the twelve.
#[must_use]
pub fn error_code(result: &Value) -> Option<ErrorCode> {
    let text = result
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)?;
    use std::str::FromStr;
    ErrorCode::from_str(text).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn there_are_thirty_nine_tools() {
        assert_eq!(TOOLS.len(), 39);
    }

    #[test]
    fn every_name_has_the_prefix() {
        for spec in &TOOLS {
            assert!(spec.name.starts_with("ai_comm_"), "{}", spec.name);
        }
    }

    #[test]
    fn groups_have_the_spec_counts() {
        let count = |group: ToolGroup| TOOLS.iter().filter(|t| t.group == group).count();
        assert_eq!(count(ToolGroup::Lifecycle), 6);
        assert_eq!(count(ToolGroup::Board), 5);
        assert_eq!(count(ToolGroup::Wait), 2);
        assert_eq!(count(ToolGroup::Task), 6);
        assert_eq!(count(ToolGroup::Boost), 3);
        assert_eq!(count(ToolGroup::File), 4);
        assert_eq!(count(ToolGroup::Workspace), 7);
        assert_eq!(count(ToolGroup::Env), 2);
        assert_eq!(count(ToolGroup::Ops), 4);
    }

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len());
    }

    #[test]
    fn err_uses_only_spec_codes() {
        for code in ErrorCode::ALL {
            let value = err(code, "x");
            assert_eq!(error_code(&value), Some(code));
            assert!(!is_ok(&value));
        }
    }
}
