//! The 52 `peerpact_*` tools (spec §9.6 + M5 §3.2).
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

use peerpact_proto::ErrorCode;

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
    /// Autonomous goal and workflow orchestration.
    Goal,
    /// Local Git collaboration and patch sync.
    Git,
    /// Out-of-band manual peer authentication.
    Auth,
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
            Self::Goal => "goal",
            Self::Git => "git",
            Self::Auth => "auth",
        }
    }
}

/// Typed JSON Schema descriptor for an optional tool argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolArgSpec {
    /// Argument name.
    pub name: &'static str,
    /// JSON Schema primitive/container type (`"string"`, `"integer"`, `"boolean"`, `"array"`, `"object"`).
    pub json_type: &'static str,
    /// Human-readable description.
    pub description: &'static str,
}

/// One declared tool.
#[derive(Debug, Clone, Copy)]
pub struct ToolSpec {
    /// The wire name, always `peerpact_`-prefixed.
    pub name: &'static str,
    /// The spec group it belongs to.
    pub group: ToolGroup,
    /// One-line purpose, from the spec table.
    pub summary: &'static str,
    /// Argument names that must be present.
    pub required: &'static [&'static str],
    /// Typed optional argument specifications emitted into `inputSchema`.
    pub optional: &'static [ToolArgSpec],
}

/// The complete tool surface, in spec §9.6 + M5 §3.2 order:
/// 6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 5 + 4 + 5 + 2 = 51 legacy, plus one additive artifact tool.
pub const TOOLS: [ToolSpec; 52] = [
    // Lifecycle and pairing (6).
    ToolSpec {
        name: "peerpact_status",
        group: ToolGroup::Lifecycle,
        summary: "Node state, active transport, online peers, kill switch, and local member tags",
        required: &[],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Optional project id for local_tags (defaults to \"default\")",
        }],
    },
    ToolSpec {
        name: "peerpact_pair_create",
        group: ToolGroup::Lifecycle,
        summary: "Mint a six-character pairing code for a project",
        required: &["project_id"],
        optional: &[ToolArgSpec {
            name: "role",
            json_type: "string",
            description: "Default role for the joining peer (owner, collaborator, observer)",
        }],
    },
    ToolSpec {
        name: "peerpact_pair_join",
        group: ToolGroup::Lifecycle,
        summary: "Enter a code, run SPAKE2 and verify the GitHub identity",
        required: &["code"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier",
            },
            ToolArgSpec {
                name: "response",
                json_type: "string",
                description: "Serialized PairingResponse JSON for round 2",
            },
            ToolArgSpec {
                name: "github_username",
                json_type: "string",
                description: "Optional GitHub username label",
            },
            ToolArgSpec {
                name: "repo",
                json_type: "string",
                description: "Optional owner/repo slug",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_pair_approve",
        group: ToolGroup::Lifecycle,
        summary: "Owner approves a fingerprint with a role",
        required: &["fingerprint", "role"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project identifier",
        }],
    },
    ToolSpec {
        name: "peerpact_pair_revoke",
        group: ToolGroup::Lifecycle,
        summary: "Revoke a peer and rotate the project content key",
        required: &["fingerprint"],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_peer_list",
        group: ToolGroup::Lifecycle,
        summary: "List peers with role, online status, activity_state, member tags, and metrics",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Optional project id filter",
            },
            ToolArgSpec {
                name: "tag",
                json_type: "string",
                description: "Optional normalized lowercase member tag filter",
            },
            ToolArgSpec {
                name: "include_self",
                json_type: "boolean",
                description: "Include top-level self_node metadata when true",
            },
            ToolArgSpec {
                name: "set_tags",
                json_type: "array",
                description: "Replace member tags for self or target_fp (max 16)",
            },
            ToolArgSpec {
                name: "target_fp",
                json_type: "string",
                description: "Optional peer fingerprint to annotate locally (defaults to self)",
            },
            ToolArgSpec {
                name: "add_tags",
                json_type: "array",
                description: "Add member tags for self or target_fp",
            },
            ToolArgSpec {
                name: "remove_tags",
                json_type: "array",
                description: "Remove member tags for self or target_fp",
            },
        ],
    },
    // Board (5).
    ToolSpec {
        name: "peerpact_board_post",
        group: ToolGroup::Board,
        summary: "Post a message with text, mentions, tags, markers and thread references",
        required: &["text"],
        optional: &[
            ToolArgSpec {
                name: "observe_graph",
                json_type: "boolean",
                description: "Opt into project-approved metadata-only directed Graph observation; false suppresses sharing even when the project default is enabled",
            },
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier (defaults to \"default\")",
            },
            ToolArgSpec {
                name: "channel",
                json_type: "string",
                description: "Board channel name (defaults to \"general\")",
            },
            ToolArgSpec {
                name: "mentions",
                json_type: "array",
                description:
                    "Optional explicit mention tokens (@all, @fp, @alias, @role:<r>, @tag:<tag>, @#<ch>)",
            },
            ToolArgSpec {
                name: "tags",
                json_type: "array",
                description: "Optional lowercase tags (<=16, [a-z0-9_-]{1,32})",
            },
            ToolArgSpec {
                name: "markers",
                json_type: "array",
                description: "Optional structured machine-readable markers",
            },
            ToolArgSpec {
                name: "ref_seq",
                json_type: "integer",
                description: "Optional parent message sequence number for reply threading",
            },
            ToolArgSpec {
                name: "thread_id",
                json_type: "string",
                description: "Optional root thread identifier",
            },
            ToolArgSpec {
                name: "to",
                json_type: "string",
                description: "Optional target peer fingerprint for project-scoped unicast",
            },
            ToolArgSpec {
                name: "wake_target",
                json_type: "string",
                description: "Explicit @full 64-hex recipient signing key; requires matching unicast to. Review notice only, no execution authority",
            },
            ToolArgSpec {
                name: "attachments",
                json_type: "array",
                description: "Optional content-addressed blob attachments (<=64 KiB total inline)",
            },
            ToolArgSpec {
                name: "auto_redact",
                json_type: "boolean",
                description: "Automatically redact detected secrets and PII as [REDACTED:<KIND>] instead of failing closed",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_board_read",
        group: ToolGroup::Board,
        summary: "Read board messages by since_seq, seqs, thread_id, ref_seq, tag, or marker",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier (defaults to \"default\")",
            },
            ToolArgSpec {
                name: "channel",
                json_type: "string",
                description: "Board channel name (defaults to \"general\")",
            },
            ToolArgSpec {
                name: "since_seq",
                json_type: "integer",
                description: "Read messages with seq greater than since_seq",
            },
            ToolArgSpec {
                name: "limit",
                json_type: "integer",
                description: "Maximum messages to return (1..500)",
            },
            ToolArgSpec {
                name: "seqs",
                json_type: "array",
                description: "Optional specific message sequence numbers to read",
            },
            ToolArgSpec {
                name: "thread_id",
                json_type: "string",
                description: "Optional thread root identifier filter",
            },
            ToolArgSpec {
                name: "ref_seq",
                json_type: "integer",
                description: "Optional direct parent sequence number filter",
            },
            ToolArgSpec {
                name: "tag",
                json_type: "string",
                description: "Optional tag filter",
            },
            ToolArgSpec {
                name: "marker",
                json_type: "string",
                description: "Optional marker kind filter",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_board_search",
        group: ToolGroup::Board,
        summary: "Search project-scoped board messages by keyword, author, tag, marker or thread",
        required: &["query"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier (defaults to \"default\")",
            },
            ToolArgSpec {
                name: "channel",
                json_type: "string",
                description: "Optional board channel name",
            },
            ToolArgSpec {
                name: "author_fp",
                json_type: "string",
                description: "Optional author fingerprint filter",
            },
            ToolArgSpec {
                name: "tag",
                json_type: "string",
                description: "Optional tag filter",
            },
            ToolArgSpec {
                name: "marker",
                json_type: "string",
                description: "Optional marker kind filter",
            },
            ToolArgSpec {
                name: "thread_id",
                json_type: "string",
                description: "Optional thread root identifier filter",
            },
            ToolArgSpec {
                name: "limit",
                json_type: "integer",
                description: "Maximum matching messages (1..500)",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_channel_list",
        group: ToolGroup::Board,
        summary: "List channels",
        required: &[],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project identifier (defaults to \"default\")",
        }],
    },
    ToolSpec {
        name: "peerpact_channel_join",
        group: ToolGroup::Board,
        summary: "Subscribe, unsubscribe, or mute a channel",
        required: &["channel"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier (defaults to \"default\")",
            },
            ToolArgSpec {
                name: "action",
                json_type: "string",
                description: "Subscription action: subscribe (default), unsubscribe, or mute",
            },
        ],
    },
    // Wait and inbox (2).
    ToolSpec {
        name: "peerpact_wait",
        group: ToolGroup::Wait,
        summary: "Long-poll since_seq with optional mention, channel, tag, kind and thread filters",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "since_seq",
                json_type: "integer",
                description: "Event sequence cursor",
            },
            ToolArgSpec {
                name: "timeout_s",
                json_type: "integer",
                description: "Maximum wait seconds (0..240)",
            },
            ToolArgSpec {
                name: "mentions_only",
                json_type: "boolean",
                description:
                    "Only wake on priority events or direct/role/subscribed-channel mentions",
            },
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Optional project id filter",
            },
            ToolArgSpec {
                name: "channel",
                json_type: "string",
                description: "Optional bare channel name filter",
            },
            ToolArgSpec {
                name: "thread_id",
                json_type: "string",
                description: "Optional thread identifier filter",
            },
            ToolArgSpec {
                name: "tags",
                json_type: "array",
                description: "Optional tag allowlist filter",
            },
            ToolArgSpec {
                name: "kinds",
                json_type: "array",
                description: "Optional event kind allowlist filter",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_inbox",
        group: ToolGroup::Wait,
        summary: "Read unprocessed events without blocking, with optional filters",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "since_seq",
                json_type: "integer",
                description: "Event sequence cursor",
            },
            ToolArgSpec {
                name: "mentions_only",
                json_type: "boolean",
                description:
                    "Only return priority events or direct/role/subscribed-channel mentions",
            },
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Optional project id filter",
            },
            ToolArgSpec {
                name: "channel",
                json_type: "string",
                description: "Optional bare channel name filter",
            },
            ToolArgSpec {
                name: "thread_id",
                json_type: "string",
                description: "Optional thread identifier filter",
            },
            ToolArgSpec {
                name: "tags",
                json_type: "array",
                description: "Optional tag allowlist filter",
            },
            ToolArgSpec {
                name: "kinds",
                json_type: "array",
                description: "Optional event kind allowlist filter",
            },
        ],
    },
    // Task delegation (6).
    ToolSpec {
        name: "peerpact_task_propose",
        group: ToolGroup::Task,
        summary: "Propose a TaskContract",
        required: &["title"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier",
            },
            ToolArgSpec {
                name: "assigned_to",
                json_type: "string",
                description: "Optional assignee peer fingerprint",
            },
            ToolArgSpec {
                name: "verifier_fp",
                json_type: "string",
                description: "Optional explicit verifier peer fingerprint",
            },
            ToolArgSpec {
                name: "owned_paths",
                json_type: "array",
                description: "Disjoint workspace relative paths owned by task",
            },
            ToolArgSpec {
                name: "acceptance",
                json_type: "array",
                description: "Acceptance checks",
            },
            ToolArgSpec {
                name: "depends_on",
                json_type: "array",
                description: "Optional dependency task IDs that must be verified first",
            },
            ToolArgSpec {
                name: "unicast",
                json_type: "boolean",
                description: "When true, deliver only to assigned_to within project_id",
            },
            ToolArgSpec {
                name: "role",
                json_type: "string",
                description:
                    "Optional worker role (author, verifier, reviewer, researcher, coordinator)",
            },
            ToolArgSpec {
                name: "group",
                json_type: "string",
                description: "Optional sharded pool/group prefix (e.g. worker for worker-1..k)",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_task_accept",
        group: ToolGroup::Task,
        summary: "Accept an assigned task",
        required: &["task_id"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project scope (defaults to 'default' or unique match)",
        }],
    },
    ToolSpec {
        name: "peerpact_task_decline",
        group: ToolGroup::Task,
        summary: "Decline a task with a reason",
        required: &["task_id", "reason"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project scope (defaults to 'default' or unique match)",
            },
            ToolArgSpec {
                name: "findings",
                json_type: "array",
                description: "Optional structured defect or rejection findings",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_task_update",
        group: ToolGroup::Task,
        summary: "Update progress, [stall] or blocker",
        required: &["task_id"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project scope (defaults to 'default' or unique match)",
            },
            ToolArgSpec {
                name: "state",
                json_type: "string",
                description: "Target state ('active' or 'blocked')",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_task_submit",
        group: ToolGroup::Task,
        summary: "Submit with evidence",
        required: &["task_id", "evidence"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project scope (defaults to 'default' or unique match)",
        }],
    },
    ToolSpec {
        name: "peerpact_task_verify",
        group: ToolGroup::Task,
        summary: "Verify and close a task",
        required: &["task_id"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project scope (defaults to 'default' or unique match)",
            },
            ToolArgSpec {
                name: "verdict",
                json_type: "string",
                description:
                    "Gate verdict: \"approve\" (default -> verified) or \"request_changes\" (-> rejected)",
            },
            ToolArgSpec {
                name: "evidence",
                json_type: "string",
                description: "Optional verification evidence summary or #seq reference",
            },
            ToolArgSpec {
                name: "findings",
                json_type: "array",
                description: "Optional structured verification or review findings",
            },
        ],
    },
    // Boost (3).
    ToolSpec {
        name: "peerpact_boost_request",
        group: ToolGroup::Boost,
        summary: "Open a deep-escalation session",
        required: &["question"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier",
            },
            ToolArgSpec {
                name: "responder_fp",
                json_type: "string",
                description: "Optional target peer fingerprint",
            },
            ToolArgSpec {
                name: "max_rounds",
                json_type: "integer",
                description: "Maximum escalation rounds (1..8)",
            },
            ToolArgSpec {
                name: "turn_budget",
                json_type: "integer",
                description: "Maximum turn budget (1..30)",
            },
            ToolArgSpec {
                name: "unicast",
                json_type: "boolean",
                description: "When true, deliver only to responder_fp within project_id",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_boost_round",
        group: ToolGroup::Boost,
        summary: "Send one round",
        required: &["boost_id", "text"],
        optional: &[
            ToolArgSpec {
                name: "turns_delta",
                json_type: "integer",
                description: "Turns consumed by this round (defaults to 1, must be >= 1)",
            },
            ToolArgSpec {
                name: "conclusion",
                json_type: "string",
                description: "Optional conclusion summary to conclude the boost session",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_boost_conclude",
        group: ToolGroup::Boost,
        summary: "Conclude or decline",
        required: &["boost_id"],
        optional: &[
            ToolArgSpec {
                name: "conclusion",
                json_type: "string",
                description: "Final conclusion summary",
            },
            ToolArgSpec {
                name: "residual_risks",
                json_type: "array",
                description: "Optional residual risk summaries on early or budgeted conclusion",
            },
        ],
    },
    // Files and blobs (4 legacy).
    ToolSpec {
        name: "peerpact_file_send",
        group: ToolGroup::File,
        summary: "Send a file from the workspace or raw bytes",
        required: &["rel_path"],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_file_fetch",
        group: ToolGroup::File,
        summary: "Fetch a blob by hash into the workspace",
        required: &["hash"],
        optional: &[ToolArgSpec {
            name: "rel_path",
            json_type: "string",
            description: "Destination relative path inside workspace",
        }],
    },
    ToolSpec {
        name: "peerpact_blob_list",
        group: ToolGroup::File,
        summary: "List blobs and their state",
        required: &[],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_blob_verify",
        group: ToolGroup::File,
        summary: "Check a local hash against the manifest",
        required: &["hash"],
        optional: &[],
    },
    // Workspace and sync (7).
    ToolSpec {
        name: "peerpact_workspace_bind",
        group: ToolGroup::Workspace,
        summary: "Bind a local abs_root to a project",
        required: &["abs_root"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project identifier",
        }],
    },
    ToolSpec {
        name: "peerpact_workspace_status",
        group: ToolGroup::Workspace,
        summary: "Binding, manifest diff and files in flight",
        required: &[],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_sync_now",
        group: ToolGroup::Workspace,
        summary: "Trigger a sync immediately",
        required: &[],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_lease_acquire",
        group: ToolGroup::Workspace,
        summary: "Hold write ownership of a path",
        required: &["rel_path"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier",
            },
            ToolArgSpec {
                name: "ttl_s",
                json_type: "integer",
                description: "Lease duration in seconds",
            },
            ToolArgSpec {
                name: "reason",
                json_type: "string",
                description: "Optional local advisory lease reason",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_lease_release",
        group: ToolGroup::Workspace,
        summary: "Release write ownership",
        required: &["rel_path"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project identifier",
        }],
    },
    ToolSpec {
        name: "peerpact_conflict_list",
        group: ToolGroup::Workspace,
        summary: "List conflict sidecars",
        required: &[],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_conflict_resolve",
        group: ToolGroup::Workspace,
        summary: "Resolve and delete a sidecar",
        required: &["rel_path"],
        optional: &[],
    },
    // Environment (2).
    ToolSpec {
        name: "peerpact_env_doctor",
        group: ToolGroup::Env,
        summary: "Report missing or broken tooling plus a plan",
        required: &[],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project identifier",
        }],
    },
    ToolSpec {
        name: "peerpact_env_bootstrap",
        group: ToolGroup::Env,
        summary: "Run an approved plan with plan_sha256 and consent_token",
        required: &["plan_sha256", "consent_token"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Project identifier",
        }],
    },
    // Operations (5).
    ToolSpec {
        name: "peerpact_telemetry_report",
        group: ToolGroup::Ops,
        summary: "Send telemetry the agent knows and the core does not",
        required: &["kind"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project identifier",
            },
            ToolArgSpec {
                name: "severity",
                json_type: "string",
                description: "info, warn, error, or critical",
            },
            ToolArgSpec {
                name: "detail",
                json_type: "object",
                description: "Structured telemetry payload",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_diagnostics",
        group: ToolGroup::Ops,
        summary: "Health, metrics, recent log and transport history",
        required: &[],
        optional: &[],
    },
    ToolSpec {
        name: "peerpact_audit_tail",
        group: ToolGroup::Ops,
        summary: "Read audit_log, filtered by actor or action",
        required: &[],
        optional: &[ToolArgSpec {
            name: "limit",
            json_type: "integer",
            description: "Maximum audit entries to return",
        }],
    },
    ToolSpec {
        name: "peerpact_kill_switch",
        group: ToolGroup::Ops,
        summary: "Stop all network activity immediately",
        required: &[],
        optional: &[ToolArgSpec {
            name: "engage",
            json_type: "boolean",
            description: "true to engage, false to release",
        }],
    },
    ToolSpec {
        name: "peerpact_probe",
        group: ToolGroup::Ops,
        summary: "Check peer reachability without waking an agent. Returns HTTP-style status codes (200 OK, 404 not paired/unknown peer, 408 timeout, 5xx peer error) and writes an ops-log entry per probe.",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "to",
                json_type: "string",
                description: "Target peer fingerprint (omit for every pinned peer)",
            },
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Limit to this project (omit for all matching projects; fallback: default)",
            },
            ToolArgSpec {
                name: "timeout_ms",
                json_type: "integer",
                description: "Acknowledgement timeout in milliseconds (default 5000, range 1..=60000)",
            },
        ],
    },
    // Autonomous goals and workflows (4).
    ToolSpec {
        name: "peerpact_goal_create",
        group: ToolGroup::Goal,
        summary: "Create a persistent goal and optionally dispatch it to paired peers",
        required: &["title"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Target project id (defaults to \"default\")",
            },
            ToolArgSpec {
                name: "description",
                json_type: "string",
                description: "Detailed goal description",
            },
            ToolArgSpec {
                name: "workflow_mode",
                json_type: "string",
                description: "Workflow mode: teamwork, swarm, or boost",
            },
            ToolArgSpec {
                name: "parent_goal_id",
                json_type: "string",
                description: "Optional parent goal id",
            },
            ToolArgSpec {
                name: "subtasks",
                json_type: "array",
                description: "Optional array of subtask plans",
            },
            ToolArgSpec {
                name: "assigned_to",
                json_type: "string",
                description: "Optional target peer fingerprint, alias, or @tag:<tag>",
            },
            ToolArgSpec {
                name: "dispatch",
                json_type: "boolean",
                description: "Broadcast PeerFrame::Goal to paired peers when true",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_goal_list",
        group: ToolGroup::Goal,
        summary: "List goals and sub-goal progress for a project_id",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Optional project id filter",
            },
            ToolArgSpec {
                name: "state",
                json_type: "string",
                description: "Optional goal state filter",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_workflow_run",
        group: ToolGroup::Goal,
        summary: "Start autonomous teamwork, swarm, or boost workflow across peers",
        required: &["mode", "goal"],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Target project id (defaults to \"default\")",
            },
            ToolArgSpec {
                name: "peers",
                json_type: "array",
                description: "Candidate peer fingerprints, aliases, or @tag:<tag> (defaults to online peers)",
            },
            ToolArgSpec {
                name: "owned_paths",
                json_type: "array",
                description: "Disjoint workspace-relative paths partitioned across subtasks",
            },
            ToolArgSpec {
                name: "subtasks",
                json_type: "array",
                description: "Optional explicit subtask plans",
            },
            ToolArgSpec {
                name: "max_rounds",
                json_type: "integer",
                description: "Maximum boost rounds (1..=8)",
            },
            ToolArgSpec {
                name: "turn_budget",
                json_type: "integer",
                description: "Maximum boost turn budget (1..=30)",
            },
            ToolArgSpec {
                name: "channel",
                json_type: "string",
                description: "Board channel for swarm coordination (defaults to \"general\")",
            },
            ToolArgSpec {
                name: "roles",
                json_type: "array",
                description: "Optional positional subtask roles (nested role takes precedence)",
            },
            ToolArgSpec {
                name: "groups",
                json_type: "array",
                description: "Optional positional subtask groups (nested group takes precedence)",
            },
            ToolArgSpec {
                name: "verify_gate",
                json_type: "boolean",
                description:
                    "Advisory workflow-level verification gate policy in overview/brief (default true)",
            },
            ToolArgSpec {
                name: "coordinator_role",
                json_type: "string",
                description: "Optional coordinator/lead role label recorded in workflow metadata",
            },
            ToolArgSpec {
                name: "sharded_prefix",
                json_type: "string",
                description: "Optional group prefix for sharded worker pools (<prefix>-1..k)",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_workflow_status",
        group: ToolGroup::Goal,
        summary: "Read workflow, goal, subtask, lease, and boost completion state",
        required: &["workflow_id"],
        optional: &[ToolArgSpec {
            name: "project_id",
            json_type: "string",
            description: "Optional project id",
        }],
    },
    // Local Git collaboration (5).
    ToolSpec {
        name: "peerpact_git_status",
        group: ToolGroup::Git,
        summary: "Local Git branch, ahead/behind, staged/unstaged/untracked paths",
        required: &[],
        optional: &[
            ToolArgSpec { name: "task_claim_id", json_type: "string", description: "Exact local task claim ID" },
            ToolArgSpec { name: "task_generation", json_type: "integer", description: "Exact task lease generation" },
            ToolArgSpec { name: "task_capability", json_type: "string", description: "Host-supplied local task capability; never share via Board" },
            ToolArgSpec { name: "project_id", json_type: "string", description: "Exact bound project, required when multiple workspaces are bound" },
        ],
    },
    ToolSpec {
        name: "peerpact_git_diff",
        group: ToolGroup::Git,
        summary: "Bounded local Git unified diff for working tree, staged, or refs",
        required: &[],
        optional: &[
            ToolArgSpec { name: "task_claim_id", json_type: "string", description: "Exact local worktree task claim ID" },
            ToolArgSpec { name: "task_generation", json_type: "integer", description: "Exact local task lease generation" },
            ToolArgSpec { name: "task_capability", json_type: "string", description: "Host-supplied local task capability; never share via Board" },

            ToolArgSpec { name: "project_id", json_type: "string", description: "Exact bound project, required when multiple workspaces are bound" },
            ToolArgSpec {
                name: "staged",
                json_type: "boolean",
                description: "Diff staged index changes instead of working tree",
            },
            ToolArgSpec {
                name: "base_ref",
                json_type: "string",
                description: "Optional base revision expression",
            },
            ToolArgSpec {
                name: "head_ref",
                json_type: "string",
                description: "Optional head revision expression",
            },
            ToolArgSpec {
                name: "paths",
                json_type: "array",
                description: "Optional workspace-relative paths to scope diff",
            },
            ToolArgSpec {
                name: "max_bytes",
                json_type: "integer",
                description: "Maximum diff bytes returned",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_git_branch",
        group: ToolGroup::Git,
        summary: "List, create, switch, or delete local Git branches",
        required: &["action"],
        optional: &[
            ToolArgSpec { name: "project_id", json_type: "string", description: "Exact bound project, required when multiple workspaces are bound" },
            ToolArgSpec {
                name: "name",
                json_type: "string",
                description: "Target branch name",
            },
            ToolArgSpec {
                name: "start_point",
                json_type: "string",
                description: "Optional start revision for branch create",
            },
            ToolArgSpec {
                name: "force",
                json_type: "boolean",
                description: "Allow force-deleting an unmerged branch",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_git_commit",
        group: ToolGroup::Git,
        summary: "Stage validated paths and create a local Git commit",
        required: &["message"],
        optional: &[
            ToolArgSpec { name: "expected_head_sha", json_type: "string", description: "Required exact HEAD for a task-scoped commit" },
            ToolArgSpec { name: "task_claim_id", json_type: "string", description: "Exact local worktree task claim ID" },
            ToolArgSpec { name: "task_generation", json_type: "integer", description: "Exact local task lease generation" },
            ToolArgSpec { name: "task_capability", json_type: "string", description: "Host-supplied local task capability; never share via Board" },

            ToolArgSpec { name: "project_id", json_type: "string", description: "Exact bound project, required when multiple workspaces are bound" },
            ToolArgSpec {
                name: "paths",
                json_type: "array",
                description: "Relative paths to stage (defaults to tracked modified files)",
            },
            ToolArgSpec {
                name: "author_name",
                json_type: "string",
                description: "Optional git user.name override",
            },
            ToolArgSpec {
                name: "author_email",
                json_type: "string",
                description: "Optional git user.email override",
            },
            ToolArgSpec {
                name: "allow_secret_consent",
                json_type: "boolean",
                description: "Explicit consent to stage non-git secret-matched files",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_git_sync",
        group: ToolGroup::Git,
        summary: "Push local Git patch bundle to peers, inspect inbox, or apply to peer branch",
        required: &[],
        optional: &[
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Target project id",
            },
            ToolArgSpec {
                name: "mode",
                json_type: "string",
                description: "Sync mode: push (default), inbox, or apply",
            },
            ToolArgSpec {
                name: "target_branch",
                json_type: "string",
                description: "Target branch for push",
            },
            ToolArgSpec {
                name: "base_ref",
                json_type: "string",
                description: "Base revision for patch range",
            },
            ToolArgSpec {
                name: "to",
                json_type: "string",
                description: "Optional peer fingerprint hint",
            },
            ToolArgSpec {
                name: "apply_patch",
                json_type: "boolean",
                description: "Attempt isolated worktree branch apply (default true)",
            },
            ToolArgSpec {
                name: "bundle_hash",
                json_type: "string",
                description: "Received bundle BLAKE3 hash for apply mode",
            },
        ],
    },
    // Manual peer authentication (2).
    ToolSpec {
        name: "peerpact_auth_export",
        group: ToolGroup::Auth,
        summary: "Export a signed manual peer auth card or recipient-bound discovery roster",
        required: &["format"],
        optional: &[
            ToolArgSpec { name: "bound_mode", json_type: "string", description: "Explicit v2 pairing: open or reply (JSON only; new peers only)" },
            ToolArgSpec { name: "bound_opening", json_type: "string", description: "Exact signed v2 opening JSON, required for bound reply" },
            ToolArgSpec { name: "role", json_type: "string", description: "Explicit local role granted to opening issuer on bound reply" },
            ToolArgSpec {
                name: "roster_recipient",
                json_type: "string",
                description: "Already-pinned project peer to receive a signed discovery roster",
            },
            ToolArgSpec {
                name: "roster_cards_content",
                json_type: "string",
                description: "Signed JSON card array of currently pinned members for roster export",
            },
            ToolArgSpec {
                name: "roster_cards_path",
                json_type: "string",
                description: "Bounded file containing signed project membership cards for roster export",
            },

            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Project id to bind in the card",
            },
            ToolArgSpec {
                name: "path",
                json_type: "string",
                description: "Optional file path to write the exported card",
            },
            ToolArgSpec {
                name: "display_name",
                json_type: "string",
                description: "Optional human-readable display name",
            },
            ToolArgSpec {
                name: "endpoint",
                json_type: "string",
                description: "Optional explicit peer host:port endpoint",
            },
            ToolArgSpec {
                name: "relay_url",
                json_type: "string",
                description: "Optional explicit relay URL",
            },
            ToolArgSpec {
                name: "github_username",
                json_type: "string",
                description: "Optional GitHub handle",
            },
            ToolArgSpec {
                name: "include_pair_code",
                json_type: "boolean",
                description: "Include a one-time six-character pairing code",
            },
            ToolArgSpec {
                name: "ttl_secs",
                json_type: "integer",
                description: "Optional card lifetime in seconds",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_auth_import",
        group: ToolGroup::Auth,
        summary: "Verify/import auth cards, or discover from an explicit owner-sponsored roster without pinning",
        required: &[],
        optional: &[
            ToolArgSpec { name: "bound_mode", json_type: "string", description: "Explicit v2 pairing: reply (single JSON reply for exact locally issued opening; no Hello)" },
            ToolArgSpec {
                name: "roster_sponsor",
                json_type: "string",
                description: "Explicit locally pinned project owner sponsor; roster import is discovery only",
            },
            ToolArgSpec {
                name: "roster_list",
                json_type: "boolean",
                description: "Revalidate and list cached roster from the selected sponsor without granting trust",
            },

            ToolArgSpec {
                name: "content",
                json_type: "string",
                description: "Inline manual peer auth card text",
            },
            ToolArgSpec {
                name: "cards",
                json_type: "array",
                description: "JSON array of 1 to 64 signed auth card objects (requires project_id)",
            },
            ToolArgSpec {
                name: "path",
                json_type: "string",
                description: "File path to manual peer auth card",
            },
            ToolArgSpec {
                name: "format",
                json_type: "string",
                description: "Optional format override: md, txt, or json",
            },
            ToolArgSpec {
                name: "project_id",
                json_type: "string",
                description: "Required project for a JSON array (up to 64 auth cards)",
            },
            ToolArgSpec {
                name: "role",
                json_type: "string",
                description: "Role to assign: owner, collaborator, or observer",
            },
            ToolArgSpec {
                name: "accept_pair",
                json_type: "boolean",
                description: "Queue a live PeerFrame::Hello after pinning when true",
            },
        ],
    },
    ToolSpec {
        name: "peerpact_artifact_transfer",
        group: ToolGroup::File,
        summary: "Explicit scoped artifact offer, accept, pull, pause, resume, status, list, cancel, materialize or reoffer",
        required: &["action", "project_id"],
        optional: &[
          ToolArgSpec { name: "peer_fp", json_type: "string", description: "Recipient fingerprint for offer" },
          ToolArgSpec { name: "id", json_type: "string", description: "Transfer ID" },
          ToolArgSpec { name: "auto", json_type: "boolean", description: "Explicit auto-pull permission on accept" },
          ToolArgSpec { name: "rel_path", json_type: "string", description: "Explicit local workspace path" },
        ],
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
    for opt in spec.optional {
        let mut schema = json!({
            "type": opt.json_type,
            "description": opt.description,
        });
        if opt.json_type == "array" {
            schema["items"] = match opt.name {
                "seqs" => json!({"type": "integer"}),
                "markers" | "residual_risks" => json!({"type": ["string", "object"]}),
                "attachments" | "findings" | "subtasks" | "cards" => json!({"type": "object"}),
                _ => json!({"type": "string"}),
            };
        }
        if spec.name == "peerpact_auth_import" && opt.name == "cards" {
            schema["minItems"] = json!(1);
            schema["maxItems"] = json!(64);
        }
        if spec.name == "peerpact_probe" && opt.name == "timeout_ms" {
            schema["minimum"] = json!(1);
            schema["maximum"] = json!(60_000);
        }
        properties.insert(opt.name.to_owned(), schema);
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
    fn there_are_fifty_one_tools() {
        assert_eq!(TOOLS.len(), 52);
    }

    #[test]
    fn every_name_has_the_prefix() {
        for spec in &TOOLS {
            assert!(spec.name.starts_with("peerpact_"), "{}", spec.name);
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
        assert_eq!(count(ToolGroup::File), 5);
        assert_eq!(count(ToolGroup::Workspace), 7);
        assert_eq!(count(ToolGroup::Env), 2);
        assert_eq!(count(ToolGroup::Ops), 5);
        assert_eq!(count(ToolGroup::Goal), 4);
        assert_eq!(count(ToolGroup::Git), 5);
        assert_eq!(count(ToolGroup::Auth), 2);
    }

    #[test]
    fn typed_optional_schema_emits_real_json_types() {
        let probe = input_schema(find("peerpact_probe").expect("probe tool"));
        assert_eq!(probe["required"], json!([]));
        assert_eq!(probe["properties"]["to"]["type"], "string");
        assert_eq!(probe["properties"]["project_id"]["type"], "string");
        assert_eq!(probe["properties"]["timeout_ms"]["type"], "integer");
        assert_eq!(probe["properties"]["timeout_ms"]["minimum"], 1);
        assert_eq!(probe["properties"]["timeout_ms"]["maximum"], 60_000);

        let git_status = input_schema(find("peerpact_git_status").expect("git status tool"));
        assert_eq!(git_status["properties"]["project_id"]["type"], "string");

        let wf = find("peerpact_workflow_run").expect("peerpact_workflow_run");
        let schema = input_schema(wf);
        assert_eq!(schema["properties"]["mode"]["type"], "string");
        assert_eq!(schema["properties"]["peers"]["type"], "array");
        assert_eq!(schema["properties"]["peers"]["items"]["type"], "string");
        assert_eq!(schema["properties"]["max_rounds"]["type"], "integer");

        let goal = find("peerpact_goal_create").expect("peerpact_goal_create");
        let goal_schema = input_schema(goal);
        assert_eq!(goal_schema["properties"]["dispatch"]["type"], "boolean");
        assert_eq!(goal_schema["properties"]["subtasks"]["type"], "array");
        assert_eq!(
            goal_schema["properties"]["subtasks"]["items"]["type"],
            "object"
        );

        let board_read = input_schema(find("peerpact_board_read").expect("board read tool"));
        assert_eq!(board_read["properties"]["seqs"]["items"]["type"], "integer");

        let board_post = input_schema(find("peerpact_board_post").expect("board post tool"));
        assert_eq!(
            board_post["properties"]["markers"]["items"]["type"],
            json!(["string", "object"])
        );
        let boost = input_schema(find("peerpact_boost_conclude").expect("boost conclude tool"));
        assert_eq!(
            boost["properties"]["residual_risks"]["items"]["type"],
            json!(["string", "object"])
        );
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
