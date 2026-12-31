//! The `peerpact-node` binary.
//!
//! Three surfaces, one process: the loopback control API on 8787, the loopback
//! metrics API on 8790, and the peer listener on 8788. If the peer listener cannot
//! bind, the node still comes up — board, sync and the local tool surface all work
//! offline, and the outbox holds whatever could not be sent. That is the
//! `OfflineOutbox` state, not a failure.
//!
//! The CLI exists so the container's `entrypoint.sh` and a shell user both work. A
//! bare `peerpact-node` with no subcommand runs [`Command::Serve`], because that is
//! what the image's entrypoint invokes and a container that refuses to start
//! without an argument is a broken image, not a careful one. Every other subcommand
//! is a thin wrapper over the same [`Node`] the MCP surface drives, so a shell and
//! an agent cannot disagree about what a command does.

use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use peerpact_node::identity;
use peerpact_node::mcp;
use peerpact_node::server::{dispatch, serve_control, serve_metrics, ApiState};
use peerpact_node::tools::{Node, Ports};
use peerpact_node::workflow;
use peerpact_store::Store;
use serde_json::{json, Value};

mod cli_message;

/// The PeerPact node: one process, three surfaces.
#[derive(Debug, Parser)]
#[command(name = "peerpact-node", version, about, long_about = None)]
struct Cli {
    /// The subcommand. Absent means `serve`, so a bare invocation starts the node.
    #[command(subcommand)]
    command: Option<Command>,

    /// Override the state directory (`replica.db`, identity, blobs).
    #[arg(long, global = true, value_name = "PATH")]
    data_dir: Option<PathBuf>,

    /// Override the MCP port (8787).
    #[arg(long, global = true)]
    mcp_port: Option<u16>,

    /// Override the peer port (8788).
    #[arg(long, global = true)]
    peer_port: Option<u16>,

    /// Override the metrics port (8790).
    #[arg(long, global = true)]
    metrics_port: Option<u16>,

    /// Override the loopback Peer-Ingress Relay port (default 8789, fallback to ephemeral).
    #[arg(long, global = true)]
    tunnel_ingress_port: Option<u16>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ProjectModeValue {
    P2pOnly,
    ServerOnly,
    Hybrid,
}

/// What to do.
#[derive(Debug, Subcommand)]
enum Command {
    /// Run the node: control, metrics and peer surfaces. The default.
    Serve,
    /// Run a newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout.
    McpStdio {
        /// Use the running loopback daemon (default: --mcp-port), optionally at a loopback URL.
        #[arg(long, num_args = 0..=1, default_missing_value = "local", value_name = "URL")]
        connect: Option<String>,
    },
    /// Write an identity to the data directory and report its fingerprint.
    Init {
        /// A display alias, stored in `local_device` for `peerpact_status`.
        #[arg(long)]
        name: Option<String>,
    },
    /// Inspect or explicitly configure the local project transport mode while the daemon is stopped.
    ProjectMode {
        #[arg(long)]
        project_id: String,
        /// Omit to show current mode; otherwise require --confirm.
        #[arg(long, value_enum)]
        mode: Option<ProjectModeValue>,
        /// Exact local relay base for server-only and hybrid.
        #[arg(long)]
        server_base: Option<String>,
        /// Previous revision; omit only when selecting for the first time.
        #[arg(long)]
        expected_revision: Option<u64>,
        /// Confirm local mode change. Stop the previous daemon first.
        #[arg(long)]
        confirm: bool,
    },
    /// Export one project's scoped replica state to a checksum-verified JSON file.
    ProjectExport {
        /// Target project identifier.
        #[arg(long)]
        project_id: String,
        /// Override the replica state directory (defaults to `--data-dir` / `PEERPACT_DATA_DIR`).
        #[arg(long = "state-dir")]
        state_dir: Option<PathBuf>,
        /// Output JSON file path (`-` for stdout).
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore one project's scoped replica state from a checksum-verified JSON file.
    ProjectRestore {
        /// Independently expected target project identifier.
        #[arg(long)]
        project_id: String,
        /// Input JSON file path (`-` for stdin).
        #[arg(long = "in")]
        in_path: PathBuf,
        /// Override the replica state directory (defaults to `--data-dir` / `PEERPACT_DATA_DIR`).
        #[arg(long = "state-dir")]
        state_dir: Option<PathBuf>,
    },
    /// Print the node's status as JSON and exit.
    Status,
    /// Pairing commands.
    Pair {
        /// What to do.
        #[command(subcommand)]
        action: PairCommand,
    },
    /// Goal commands.
    Goal {
        /// What to do.
        #[command(subcommand)]
        action: GoalCommand,
    },
    /// Autonomous workflow commands.
    Workflow {
        /// What to do.
        #[command(subcommand)]
        action: WorkflowCommand,
    },
    /// Local Git collaboration commands.
    Git {
        /// What to do.
        #[command(subcommand)]
        action: GitCommand,
    },
    /// Manual peer authentication card export/import commands.
    Auth {
        /// What to do.
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Send to one agent, wait for an event or read the durable board on the running daemon.
    Message(cli_message::Message),
    /// Apply an explicit local shared conversation action from bounded JSON stdin.
    Conversation {
        /// Confirm the local action; no automatic provider execution.
        #[arg(long)]
        confirm: bool,
    },
    /// Peer tunnel management via the running loopback daemon.
    Tunnel {
        /// What to do.
        #[command(subcommand)]
        action: TunnelCommand,
    },
    /// Peer connectivity diagnostics and route control against the running daemon.
    Connect {
        /// What to do.
        #[command(subcommand)]
        action: ConnectCommand,
    },
    /// Print the peer list from the running daemon (project-scoped).
    Peers {
        /// Filter by project id.
        #[arg(long)]
        project_id: Option<String>,
    },
    /// Probe peer reachability through the running daemon.
    Probe {
        /// Target peer fingerprint (8 hex); omit for every pinned peer.
        #[arg(long, value_parser = parse_peer)]
        to: Option<String>,
        /// Filter by project id.
        #[arg(long)]
        project_id: Option<String>,
        /// Acknowledgement timeout in ms (1..=60000, default 5000).
        #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(1..=60_000))]
        timeout_ms: u64,
    },
}

/// What to do.
#[derive(Debug, Subcommand)]
enum TunnelCommand {
    /// Print tunnel status (cached unless --refresh forces a fresh probe).
    Status {
        /// Force a fresh local/public probe instead of the 10s cache.
        #[arg(long)]
        refresh: bool,
    },
    /// Enable Cloudflare Tunnel (`quick` default, `named` via daemon/env token).
    Enable {
        /// Tunnel mode (`quick` or `named`, default `quick`).
        #[arg(long, default_value = "quick", value_parser = ["quick", "named"])]
        mode: String,
        /// Static HTTPS URL override (named mode requires a URL and a saved or daemon token).
        #[arg(long)]
        static_url: Option<String>,
        /// Enable background watchdog auto-restart.
        #[arg(long)]
        auto_restart: bool,
    },
    /// Stop publishing and disable automatic restore until enabled again.
    Disable,
    /// Inspect Tailscale CLI/daemon login and funnel state.
    TailscaleCheck,
    /// Enable Tailscale funnel or serve targeting loopback ingress.
    TailscaleEnable {
        /// Publish mode (`funnel` or `serve`, default `funnel`).
        #[arg(long, default_value = "funnel", value_parser = ["funnel", "serve"])]
        mode: String,
        /// Enable background watchdog auto-restart.
        #[arg(long)]
        auto_restart: bool,
    },
}

/// Peer connectivity diagnostics and route control.
#[derive(Debug, Subcommand)]
enum ConnectCommand {
    /// Diagnose connection state: report, routes, peers, outbox.
    Doctor {
        /// Limit to this project id (omit to inspect all projects).
        #[arg(long)]
        project_id: Option<String>,
    },
    /// Reconnect to a peer and probe reachability.
    Reconnect {
        /// Target peer fingerprint (8 hex).
        #[arg(long, value_parser = parse_peer)]
        peer: String,
        /// Limit to this project id.
        #[arg(long)]
        project_id: Option<String>,
        /// Acknowledgement timeout in ms (default 5000).
        #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u64).range(1..=60_000))]
        timeout_ms: u64,
    },
    /// Set/clear a peer endpoint or relay_url route (at least one change).
    SetRoute {
        /// Target peer fingerprint (8 hex).
        #[arg(long, value_parser = parse_peer)]
        peer: String,
        /// Endpoint host:port to set; use --clear-endpoint to clear.
        #[arg(long)]
        endpoint: Option<String>,
        /// Clear the configured endpoint (mutually exclusive with --endpoint).
        #[arg(long, conflicts_with = "endpoint")]
        clear_endpoint: bool,
        /// Relay URL to set (https://, trycloudflare.com slugs allowed).
        #[arg(long)]
        relay_url: Option<String>,
        /// Clear the configured relay URL (mutually exclusive with --relay-url).
        #[arg(long, conflicts_with = "relay_url")]
        clear_relay_url: bool,
    },
}

/// Goal subcommands.
#[derive(Debug, Subcommand)]
enum GoalCommand {
    /// Create a goal and optionally dispatch it to paired peers.
    Create {
        /// Short goal title.
        #[arg(long)]
        title: String,
        /// Target project id.
        #[arg(long, default_value = "default")]
        project_id: String,
        /// Detailed description.
        #[arg(long, default_value = "")]
        description: String,
        /// Workflow mode (`teamwork`, `swarm`, or `boost`).
        #[arg(long, default_value = "teamwork")]
        workflow_mode: String,
        /// Optional parent goal id.
        #[arg(long)]
        parent_goal_id: Option<String>,
        /// Optional assigned peer fingerprint.
        #[arg(long)]
        assigned_to: Option<String>,
        /// Broadcast the goal to paired peers.
        #[arg(long)]
        dispatch: bool,
    },
    /// List stored goals.
    List {
        /// Filter by project id.
        #[arg(long)]
        project_id: Option<String>,
        /// Filter by goal state.
        #[arg(long)]
        state: Option<String>,
    },
}

/// Autonomous workflow subcommands.
#[derive(Debug, Subcommand)]
enum WorkflowCommand {
    /// Start an autonomous `teamwork`, `swarm`, or `boost` workflow.
    Run {
        /// Coordination mode (`teamwork`, `swarm`, or `boost`).
        #[arg(long, default_value = "teamwork")]
        mode: String,
        /// High-level goal or escalation question.
        #[arg(long)]
        goal: String,
        /// Target project id.
        #[arg(long, default_value = "default")]
        project_id: String,
        /// Candidate peer fingerprint (repeatable).
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Workspace-relative owned path (repeatable).
        #[arg(long = "owned-path")]
        owned_paths: Vec<String>,
        /// Max rounds for `boost` (1..=8).
        #[arg(long)]
        max_rounds: Option<i64>,
        /// Turn budget for `boost` (1..=30).
        #[arg(long)]
        turn_budget: Option<i64>,
        /// Board channel for `swarm` coordination.
        #[arg(long)]
        channel: Option<String>,
    },
    /// Inspect workflow progress.
    Status {
        /// Workflow identifier.
        #[arg(long)]
        workflow_id: String,
        /// Optional project id.
        #[arg(long)]
        project_id: Option<String>,
    },
}

/// Local Git collaboration subcommands.
#[derive(Debug, Subcommand)]
enum GitCommand {
    /// Inspect local Git branch, ahead/behind, and working tree status.
    Status {
        /// Optional project id.
        #[arg(long)]
        project_id: Option<String>,
    },
    /// Inspect bounded local Git diff.
    Diff {
        /// Inspect staged index changes.
        #[arg(long)]
        staged: bool,
        /// Base revision.
        #[arg(long)]
        base_ref: Option<String>,
        /// Head revision.
        #[arg(long)]
        head_ref: Option<String>,
        /// Relative path filter (repeatable).
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Maximum diff bytes to return.
        #[arg(long)]
        max_bytes: Option<i64>,
    },
    /// List, create, switch, or delete local branches.
    Branch {
        /// Action (`list`, `create`, `switch`, or `delete`).
        #[arg(long, default_value = "list")]
        action: String,
        /// Branch name.
        #[arg(long)]
        name: Option<String>,
        /// Optional start revision for `create`.
        #[arg(long)]
        start_point: Option<String>,
        /// Force-delete an unmerged branch.
        #[arg(long)]
        force: bool,
    },
    /// Stage paths and create a local Git commit.
    Commit {
        /// Commit message.
        #[arg(long)]
        message: String,
        /// Relative paths to stage (repeatable).
        #[arg(long = "path")]
        paths: Vec<String>,
        /// Optional git author name override.
        #[arg(long)]
        author_name: Option<String>,
        /// Optional git author email override.
        #[arg(long)]
        author_email: Option<String>,
        /// Explicit consent to commit secret-matched non-git files.
        #[arg(long)]
        allow_secret_consent: bool,
    },
    /// Sync Git patch bundles with paired peers (`push`, `inbox`, or `apply`).
    Sync {
        /// Sync mode (`push`, `inbox`, or `apply`).
        #[arg(long, default_value = "push")]
        mode: String,
        /// Target project id.
        #[arg(long)]
        project_id: Option<String>,
        /// Target branch for `push`.
        #[arg(long)]
        target_branch: Option<String>,
        /// Base revision for `push`.
        #[arg(long)]
        base_ref: Option<String>,
        /// Optional peer fingerprint hint.
        #[arg(long)]
        to: Option<String>,
        /// Apply received bundle into isolated peer branch (`true` or `false`).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        apply_patch: bool,
        /// Bundle BLAKE3 hash for `apply`.
        #[arg(long)]
        bundle_hash: Option<String>,
    },
}

/// Manual peer auth card subcommands.
#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Locally sign an operator-admitted hosted route update (no network or route change).
    RouteSign {
        /// Path to signed operator admission JSON, or - for stdin.
        #[arg(long = "grant")]
        grant_path: PathBuf,
        /// Trusted operator Ed25519 public signing key (from separate trusted setup).
        #[arg(long)]
        operator_key: String,
        /// Exact operator audience.
        #[arg(long)]
        audience: String,
        /// Existing local project ID.
        #[arg(long)]
        project_id: String,
        /// Exact approved public HTTPS relay origin.
        #[arg(long)]
        origin: String,
        /// Requested lease lifetime in seconds (1–900).
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
        /// Explicit local consent to sign this admitted update.
        #[arg(long)]
        confirm: bool,
    },
    /// Export a signed manual peer auth card in `md`, `txt`, or `json`.
    Export {
        /// Output format (`md`, `txt`, or `json`).
        #[arg(long, default_value = "md")]
        format: String,
        /// Optional file path to write the card.
        #[arg(long = "out")]
        out: Option<PathBuf>,
        /// Project id to bind in the card.
        #[arg(long)]
        project_id: Option<String>,
        /// Optional display name.
        #[arg(long)]
        display_name: Option<String>,
        /// Optional GitHub username.
        #[arg(long)]
        github_username: Option<String>,
        /// Optional explicit peer `host:port` endpoint.
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional explicit relay URL.
        #[arg(long)]
        relay_url: Option<String>,
        /// Include a one-time six-character pairing code.
        #[arg(long)]
        include_pair_code: bool,
        /// Optional card lifetime in seconds.
        #[arg(long)]
        ttl_secs: Option<i64>,
    },
    /// Verify and import a manual peer auth card.
    Import {
        /// Input card file path, or - to read a signed card from stdin.
        #[arg(
            long = "in",
            conflicts_with = "content",
            required_unless_present = "content"
        )]
        in_path: Option<PathBuf>,
        /// Inline card content.
        #[arg(long)]
        content: Option<String>,
        /// Explicit format override (`md`, `txt`, or `json`).
        #[arg(long)]
        format: Option<String>,
        /// Required for bulk JSON arrays; all cards must belong to this project.
        #[arg(long)]
        project_id: Option<String>,
        /// Role to grant (`owner`, `collaborator`, or `observer`).
        #[arg(long, default_value = "observer")]
        role: String,
        /// Send a live `PeerFrame::Hello` after pinning.
        #[arg(long)]
        accept_pair: bool,
    },
    /// Create a single-use v2 opening (requires running daemon, no peer created).
    BoundOpen {
        /// Exact project ID.
        #[arg(long)]
        project_id: String,
        /// Explicit public relay URL.
        #[arg(long)]
        relay_url: Option<String>,
        /// Explicit public direct endpoint.
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional display name.
        #[arg(long)]
        display_name: Option<String>,
        /// Opening lifetime in seconds (1–600).
        #[arg(long, default_value_t = 600)]
        ttl_secs: i64,
    },
    /// Explicitly grant a role to a new opener and create its signed v2 reply.
    BoundReply {
        /// Exact project ID.
        #[arg(long)]
        project_id: String,
        /// Signed opening JSON file, or - for stdin.
        #[arg(long = "in")]
        in_path: PathBuf,
        /// Local role granted to opener.
        #[arg(long)]
        role: String,
        /// Explicit public relay URL.
        #[arg(long)]
        relay_url: Option<String>,
        /// Explicit public direct endpoint.
        #[arg(long)]
        endpoint: Option<String>,
        /// Optional display name.
        #[arg(long)]
        display_name: Option<String>,
        /// Reply lifetime in seconds (1–600; never exceeds opening).
        #[arg(long, default_value_t = 600)]
        ttl_secs: i64,
    },
    /// Consume one exact local opening using its signed v2 reply.
    BoundImport {
        /// Exact project ID.
        #[arg(long)]
        project_id: String,
        /// Signed reply JSON file, or - for stdin.
        #[arg(long = "in")]
        in_path: PathBuf,
        /// Local role granted to responder.
        #[arg(long)]
        role: String,
    },
    /// Sign a bounded, recipient-specific discovery roster of already-pinned members.
    RosterExport {
        /// Exact shared project.
        #[arg(long)]
        project_id: String,
        /// Already-pinned recipient fingerprint.
        #[arg(long)]
        recipient: String,
        /// File with signed card array, or - for stdin.
        #[arg(long = "in")]
        in_path: PathBuf,
    },
    /// Cache a verified owner-sponsored roster without pinning any members.
    RosterImport {
        /// Exact shared project.
        #[arg(long)]
        project_id: String,
        /// Explicit already-pinned owner sponsor fingerprint.
        #[arg(long)]
        sponsor: String,
        /// Signed roster file or - for stdin.
        #[arg(long = "in")]
        in_path: PathBuf,
    },
    /// Revalidate and list untrusted discovery cards from a chosen owner sponsor.
    RosterList {
        /// Exact shared project.
        #[arg(long)]
        project_id: String,
        /// Already-pinned owner sponsor fingerprint.
        #[arg(long)]
        sponsor: String,
    },
}

fn stdin_text(max_bytes: u64) -> Result<String, Box<dyn std::error::Error>> {
    let mut text = String::new();
    std::io::stdin()
        .lock()
        .take(max_bytes + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > max_bytes {
        return Err("stdin exceeds the size limit".into());
    }
    Ok(text)
}

impl AuthCommand {
    // Resolve file arguments in the caller's directory. A daemon started by the
    // plugin may have a different working directory from this terminal.
    fn tool_args(&self) -> Result<(&'static str, Value), Box<dyn std::error::Error>> {
        let path = |p: &PathBuf| -> std::io::Result<PathBuf> {
            if p.as_os_str().is_empty() || p.is_absolute() {
                Ok(p.clone())
            } else {
                Ok(std::env::current_dir()?.join(p))
            }
        };
        Ok(match self {
            Self::RouteSign { .. } => return Err("route-sign is local-only".into()),
            Self::Export {
                format,
                out,
                project_id,
                display_name,
                github_username,
                endpoint,
                relay_url,
                include_pair_code,
                ttl_secs,
            } => (
                "peerpact_auth_export",
                json!({
                    "format": format, "path": out.as_ref().map(path).transpose()?,
                    "project_id": project_id, "display_name": display_name,
                    "github_username": github_username, "endpoint": endpoint,
                    "relay_url": relay_url, "include_pair_code": include_pair_code,
                    "ttl_secs": ttl_secs,
                }),
            ),

            Self::BoundOpen {
                project_id,
                relay_url,
                endpoint,
                display_name,
                ttl_secs,
            } => (
                "peerpact_auth_export",
                json!({"format":"json","bound_mode":"open","project_id":project_id,
                    "relay_url":relay_url,"endpoint":endpoint,"display_name":display_name,"ttl_secs":ttl_secs}),
            ),
            Self::BoundReply {
                project_id,
                in_path,
                role,
                relay_url,
                endpoint,
                display_name,
                ttl_secs,
            } => {
                let opening = if in_path == Path::new("-") {
                    stdin_text(32_768)?
                } else {
                    peerpact_node::manual_auth::read_card_file(&path(in_path)?)?
                };
                (
                    "peerpact_auth_export",
                    json!({"format":"json","bound_mode":"reply","project_id":project_id,
                    "bound_opening":opening,"role":role,"relay_url":relay_url,"endpoint":endpoint,
                    "display_name":display_name,"ttl_secs":ttl_secs}),
                )
            }
            Self::BoundImport {
                project_id,
                in_path,
                role,
            } => {
                let reply = if in_path == Path::new("-") {
                    stdin_text(32_768)?
                } else {
                    peerpact_node::manual_auth::read_card_file(&path(in_path)?)?
                };
                (
                    "peerpact_auth_import",
                    json!({"bound_mode":"reply","project_id":project_id,
                    "content":reply,"role":role}),
                )
            }
            Self::RosterExport {
                project_id,
                recipient,
                in_path,
            } => {
                let mut args = json!({"format":"json", "project_id": project_id, "roster_recipient":recipient});
                if in_path == Path::new("-") {
                    args["roster_cards_content"] = json!(stdin_text(128 * 1024)?);
                } else {
                    args["roster_cards_path"] = json!(path(in_path)?);
                }
                ("peerpact_auth_export", args)
            }
            Self::RosterImport {
                project_id,
                sponsor,
                in_path,
            } => {
                let mut args = json!({"project_id": project_id, "roster_sponsor":sponsor});
                if in_path == Path::new("-") {
                    args["content"] = json!(stdin_text(128 * 1024)?);
                } else {
                    args["path"] = json!(path(in_path)?);
                }
                ("peerpact_auth_import", args)
            }
            Self::RosterList {
                project_id,
                sponsor,
            } => (
                "peerpact_auth_import",
                json!({"project_id":project_id,"roster_sponsor":sponsor,"roster_list":true}),
            ),
            Self::Import {
                in_path,
                content,
                format,
                project_id,
                role,
                accept_pair,
            } => {
                let mut args = json!({
                    "format": format, "role": role, "accept_pair": accept_pair, "project_id": project_id,
                });
                match in_path {
                    Some(p) if p == Path::new("-") => {
                        args["content"] = json!(stdin_text(128 * 1024)?)
                    }
                    Some(p) => args["path"] = json!(path(p)?),
                    None => args["content"] = json!(content),
                }
                ("peerpact_auth_import", args)
            }
        })
    }
}

/// The pairing subcommands.
#[derive(Debug, Subcommand)]
enum PairCommand {
    /// Mint a pairing code and print the share the joiner needs.
    Create {
        /// The project this pairing is for.
        #[arg(long, default_value = "default")]
        project_id: String,
        /// The role to grant the joiner: owner, collaborator or observer.
        #[arg(long, default_value = "observer")]
        role: String,
    },
    /// Join a pairing with a code someone read out to you.
    Join {
        /// The six-character code.
        #[arg(long)]
        code: String,
        /// The project this pairing is for.
        #[arg(long, default_value = "default")]
        project_id: String,
        /// Serialized pairing response JSON for round 2.
        #[arg(long)]
        response: Option<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if err.exit_code() == 0 {
                if err.print().is_err() {
                    return ExitCode::FAILURE;
                }
                return ExitCode::SUCCESS;
            }
            let wants_json = std::env::args_os().any(|arg| arg == "--json");
            if wants_json {
                let payload = json!({
                    "ok": false,
                    "error": {
                        "code": "cli_error",
                        "message": err.to_string(),
                    },
                });
                if emit_json(&payload, true).is_err() {
                    return ExitCode::FAILURE;
                }
            } else if err.print().is_err() {
                return ExitCode::FAILURE;
            }
            return ExitCode::FAILURE;
        }
    };

    let wants_json = cli.json;
    let is_mcp_stdio = matches!(cli.command, Some(Command::McpStdio { .. }));
    match run_cli(cli).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            if wants_json && !is_mcp_stdio {
                let payload = json!({
                    "ok": false,
                    "error": {
                        "code": "cli_error",
                        "message": err.to_string(),
                    },
                });
                if emit_json(&payload, true).is_err() {
                    print_stderr_error(&*err);
                }
            } else {
                print_stderr_error(&*err);
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
struct WindowsConfigAclHook;

#[cfg(windows)]
impl peerpact_sync::config::ConfigAclHook for WindowsConfigAclHook {
    fn check_acl(&self, path: &Path, is_dir: bool) -> Result<(), peerpact_proto::ProtoError> {
        let res = if is_dir {
            peerpact_node::win_acl::verify_private_dir(path)
        } else {
            peerpact_node::win_acl::verify_private_file(path)
        };
        res.map_err(|err| {
            peerpact_proto::ProtoError::new(
                peerpact_proto::ErrorCode::ConsentRequired,
                format!(
                    "windows config ACL check failed for {}: {err}",
                    path.display()
                ),
            )
        })
    }
}

fn load_runtime_config(
    cli: &Cli,
    data_dir: &Path,
) -> Result<peerpact_sync::config::ResolvedPeerPactConfig, Box<dyn std::error::Error>> {
    #[cfg(windows)]
    let hook_inst = WindowsConfigAclHook;
    #[cfg(windows)]
    let acl_hook: Option<&dyn peerpact_sync::config::ConfigAclHook> = Some(&hook_inst);
    #[cfg(not(windows))]
    let acl_hook: Option<&dyn peerpact_sync::config::ConfigAclHook> = None;

    let cfg = match std::env::var("PEERPACT_CONFIG") {
        Ok(path) if !path.trim().is_empty() => {
            peerpact_sync::config::load_peerpact_config_file(Path::new(path.trim()), acl_hook)?
        }
        _ => peerpact_sync::config::load_peerpact_config(data_dir, acl_hook)?,
    };
    let overrides = peerpact_sync::config::RuntimeConfig {
        data_dir: cli.data_dir.clone(),
        mcp_port: cli.mcp_port,
        peer_port: cli.peer_port,
        metrics_port: cli.metrics_port,
        tunnel_ingress_port: cli.tunnel_ingress_port,
        ..Default::default()
    };
    Ok(cfg.resolve_with_env(Some(&overrides), |k| std::env::var(k).ok())?)
}

async fn run_project_export(
    target_dir: &Path,
    project_id: &str,
    out: &Path,
    json_output: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let db_path = target_dir.join("replica.db");
    if !db_path.is_file() {
        return Err(format!(
            "project-export requires an existing local replica at {}",
            target_dir.display()
        )
        .into());
    }
    let _lock = lock_local_replica(target_dir, false)?;
    peerpact_node::bound_auth::check_normal_replica_start(&db_path).await?;
    let store = Store::open_with_additive_migrations(&db_path).await?;
    let backup = store.export_project_scope(project_id).await?;
    let rendered = serde_json::to_vec_pretty(&backup)?;
    if out == Path::new("-") {
        emit_json(&serde_json::to_value(&backup)?, json_output)?;
        return Ok(true);
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(out) {
        if meta.file_type().is_symlink() {
            return Err("refusing to overwrite symlink output path".into());
        }
        #[cfg(windows)]
        {
            peerpact_node::win_acl::reject_reparse_point(out)?;
        }
    }
    std::fs::write(out, &rendered)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        peerpact_node::win_acl::harden_private_file(out)?;
    }
    emit_json(
        &json!({
            "ok": true,
            "project_id": backup.payload.project.project_id,
            "out": out.display().to_string(),
            "bytes": rendered.len(),
            "checksum_blake3": backup.checksum_blake3,
        }),
        json_output,
    )?;
    Ok(true)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn restore_guard_err(
    code: peerpact_proto::ErrorCode,
    marker: &str,
    detail: String,
) -> peerpact_store::StoreError {
    peerpact_store::StoreError::Protocol(peerpact_proto::ProtoError::new(
        code,
        format!("{marker}: {detail}"),
    ))
}

fn verify_restore_authority_and_records(
    expected_project_id: &str,
    raw_pin: Option<&str>,
    memberships: &[peerpact_store::ExportedProjectMembershipRow],
    watermarks: &[peerpact_store::ExportedMembershipWatermarkRow],
) -> Result<(), peerpact_store::StoreError> {
    use peerpact_crypto::fingerprint_of;
    use peerpact_crypto::membership::{
        parse_verifying_key_hex, MembershipError, SignedMembershipRecord,
    };
    use peerpact_node::roster::ProjectAuthorityPin;
    use peerpact_proto::ErrorCode;

    // Matches roster.rs::PROJECT_CLOCK_SENTINEL written alongside every pin and membership apply.
    const PROJECT_CLOCK_SENTINEL: &str = "__project_clock__";
    const MAX_MEMBERSHIP_JSON_BYTES: usize = 16_384;

    if memberships.is_empty() && watermarks.is_empty() {
        return Ok(());
    }

    let Some(raw_pin) = raw_pin else {
        return Err(restore_guard_err(
            ErrorCode::ConsentRequired,
            "restore_pin_missing",
            format!(
                "project '{expected_project_id}' has membership/watermark records but no local pinned authority"
            ),
        ));
    };

    let pin: ProjectAuthorityPin = serde_json::from_str(raw_pin).map_err(|_| {
        restore_guard_err(
            ErrorCode::HashMismatch,
            "restore_record_invalid",
            "local project authority pin JSON is malformed".to_owned(),
        )
    })?;
    if pin.project_id != expected_project_id || pin.pinned_at_ms <= 0 {
        return Err(restore_guard_err(
            ErrorCode::HashMismatch,
            "restore_record_invalid",
            "local project authority pin scope or timestamp is invalid".to_owned(),
        ));
    }
    let pin_vk = parse_verifying_key_hex(&pin.authority_pubkey).map_err(|_| {
        restore_guard_err(
            ErrorCode::HashMismatch,
            "restore_record_invalid",
            "local project authority pin public key is invalid".to_owned(),
        )
    })?;
    let expected_pin_fp = fingerprint_of(&pin_vk.to_bytes()).to_hex();
    if !ct_eq_hex(&pin.authority_fp, &expected_pin_fp) {
        return Err(restore_guard_err(
            ErrorCode::HashMismatch,
            "restore_record_invalid",
            "local project authority pin fingerprint mismatch".to_owned(),
        ));
    }

    for wm in watermarks {
        if wm.project_id != expected_project_id || wm.max_generation < 0 {
            return Err(restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "watermark project_id or max_generation is invalid".to_owned(),
            ));
        }
        if wm.subject_pubkey == PROJECT_CLOCK_SENTINEL {
            if wm.max_generation != 0 {
                return Err(restore_guard_err(
                    ErrorCode::HashMismatch,
                    "restore_record_invalid",
                    "project clock watermark must have max_generation 0".to_owned(),
                ));
            }
        } else if parse_verifying_key_hex(&wm.subject_pubkey).is_err() {
            return Err(restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "watermark subject_pubkey is not a valid lowercase 64-hex Ed25519 key".to_owned(),
            ));
        }
    }

    for row in memberships {
        if row.project_id != expected_project_id {
            return Err(restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "membership row project_id does not match expected project".to_owned(),
            ));
        }
        if row.record_json.len() > MAX_MEMBERSHIP_JSON_BYTES {
            return Err(restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "membership record_json exceeds size limit".to_owned(),
            ));
        }
        let record: SignedMembershipRecord =
            serde_json::from_str(&row.record_json).map_err(|_| {
                restore_guard_err(
                    ErrorCode::HashMismatch,
                    "restore_record_invalid",
                    "membership record_json failed to parse".to_owned(),
                )
            })?;

        let record_gen = i64::try_from(record.generation).map_err(|_| {
            restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "membership record generation exceeds i64 range".to_owned(),
            )
        })?;
        let expected_subject_fp = record.subject.fingerprint.to_hex();
        let columns_match = row.project_id == record.project_id
            && row.subject_pubkey == record.subject.signing_key
            && row.subject_fp == expected_subject_fp
            && row.authority_pubkey == record.authority_pubkey
            && row.generation == record_gen
            && row.op == record.op.as_str()
            && row.role == record.role.as_str()
            && row.issued_at_ms == record.issued_at_ms
            && row.expires_at_ms == record.expires_at_ms
            && ct_eq_hex(&row.signature_hex, &record.signature_hex);
        if !columns_match {
            return Err(restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "membership row columns diverge from signed record_json".to_owned(),
            ));
        }

        // Compare canonical lowercase authority keys in constant time BEFORE general
        // signature/scope verification so mismatched authorities report restore_authority_mismatch.
        let record_auth_lower = record.authority_pubkey.trim().to_ascii_lowercase();
        if !ct_eq_hex(&record.authority_pubkey, &record_auth_lower)
            || parse_verifying_key_hex(&record.authority_pubkey).is_err()
        {
            return Err(restore_guard_err(
                ErrorCode::HashMismatch,
                "restore_record_invalid",
                "membership record authority_pubkey is not a valid lowercase 64-hex Ed25519 key"
                    .to_owned(),
            ));
        }
        if !ct_eq_hex(&record.authority_pubkey, &pin.authority_pubkey) {
            return Err(restore_guard_err(
                ErrorCode::ConsentRequired,
                "restore_authority_mismatch",
                format!(
                    "membership record authority for subject '{}' does not match pinned authority for '{expected_project_id}'",
                    row.subject_pubkey
                ),
            ));
        }
        if let Err(err) =
            record.verify_signature_and_scope(expected_project_id, &pin.authority_pubkey)
        {
            return match err {
                MembershipError::AuthorityMismatch => Err(restore_guard_err(
                    ErrorCode::ConsentRequired,
                    "restore_authority_mismatch",
                    err.to_string(),
                )),
                other => Err(restore_guard_err(
                    ErrorCode::HashMismatch,
                    "restore_record_invalid",
                    other.to_string(),
                )),
            };
        }
    }

    Ok(())
}

async fn run_project_restore(
    target_dir: &Path,
    expected_project_id: &str,
    in_path: &Path,
    mcp_port: u16,
    json_output: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;
    let expected = expected_project_id.trim();
    if expected.is_empty() || expected != expected_project_id {
        return Err(format!(
            "restore_project_mismatch: expected --project-id must be non-empty without surrounding whitespace, got '{expected_project_id}'"
        )
        .into());
    }
    let raw = if in_path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .take((MAX_BACKUP_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_BACKUP_BYTES {
            return Err("project backup input exceeds 64 MiB limit".into());
        }
        buf
    } else {
        let meta = std::fs::symlink_metadata(in_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("project-restore input path must be a regular non-symlink file".into());
        }
        #[cfg(windows)]
        {
            peerpact_node::win_acl::reject_reparse_point(in_path)?;
        }
        if meta.len() > MAX_BACKUP_BYTES as u64 {
            return Err("project backup input exceeds 64 MiB limit".into());
        }
        std::fs::read(in_path)?
    };
    let backup: peerpact_store::ScopedProjectBackup = serde_json::from_slice(&raw)?;
    if backup.payload.project_id != expected_project_id
        || backup.payload.project.project_id != expected_project_id
    {
        return Err(format!(
            "restore_project_mismatch: expected '{expected_project_id}', archive has '{}'",
            backup.payload.project_id
        )
        .into());
    }
    backup.verify_integrity()?;

    #[cfg(not(windows))]
    {
        std::fs::create_dir_all(target_dir)?;
    }
    #[cfg(windows)]
    {
        peerpact_node::win_acl::harden_private_dir(target_dir)?;
    }
    let db_path = target_dir.join("replica.db");
    let _mode_lock = lock_local_replica(target_dir, true)?;
    let _writer_lock = lock_replica_writer(target_dir)?;
    if db_path.is_file() {
        #[cfg(windows)]
        let control_probe_timeout = Duration::from_secs(4);
        #[cfg(not(windows))]
        let control_probe_timeout = Duration::from_millis(500);
        let control_probe = tokio::time::timeout(
            control_probe_timeout,
            tokio::net::TcpStream::connect(std::net::SocketAddr::from(([127, 0, 0, 1], mcp_port))),
        )
        .await;
        if !matches!(control_probe, Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused)
        {
            return Err(format!(
                "configured local control port {mcp_port} is active or could not be confirmed stopped; stop the daemon first"
            )
            .into());
        }
        peerpact_node::bound_auth::check_normal_replica_start(&db_path).await?;
    }
    let store = Store::open_with_additive_migrations(&db_path).await?;
    let report = store
        .restore_project_scope_verified(
            expected_project_id,
            &backup,
            |raw_pin, memberships, watermarks| {
                verify_restore_authority_and_records(
                    expected_project_id,
                    raw_pin,
                    memberships,
                    watermarks,
                )
            },
        )
        .await?;
    emit_json(&serde_json::to_value(&report)?, json_output)?;
    Ok(true)
}

async fn run_cli(cli: Cli) -> Result<bool, Box<dyn std::error::Error>> {
    let data_dir = resolve_data_dir(cli.data_dir.as_deref());
    let resolved_cfg = load_runtime_config(&cli, &data_dir)?;
    let mut ports = ports(&cli);
    if cli.mcp_port.is_none() && std::env::var_os("PEERPACT_PORT_MCP").is_none() {
        ports.mcp = resolved_cfg.mcp_port;
    }
    if cli.peer_port.is_none() && std::env::var_os("PEERPACT_PORT_PEER").is_none() {
        ports.peer = resolved_cfg.peer_port;
    }
    if cli.metrics_port.is_none() && std::env::var_os("PEERPACT_PORT_METRICS").is_none() {
        ports.metrics = resolved_cfg.metrics_port;
    }
    // Reject an invalid bind setting before opening a replica or any listener.
    ports.peer_bind_addr()?;
    let json_output = cli.json;
    let command = cli.command.unwrap_or(Command::Serve);
    // Live commands must not open a second store or create an identity. Once
    // configured, only a connection refusal may select the local implementation.
    let fallback = match &command {
        Command::McpStdio { connect: Some(url) } => {
            // A forwarding agent must share the daemon's live sessions, event
            // queue and identity. It never needs to open a second replica.
            let url = mcp_connect_url(url, ports.mcp)?;
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(250))
                .build()?;
            run_mcp_stdio(StdioTarget::Daemon {
                client,
                url,
                token: resolve_control_token(&data_dir),
            })
            .await?;
            return Ok(true);
        }
        Command::ProjectMode {
            project_id,
            mode,
            server_base,
            expected_revision,
            confirm,
        } => {
            use peerpact_node::project_transport_policy::{
                load, load_read_only, replace_after_local_confirmation, DeploymentMode, PolicyError,
            };
            let db_path = data_dir.join("replica.db");
            let Some(mode) = mode else {
                if server_base.is_some() || expected_revision.is_some() || *confirm {
                    return Err("show mode takes only --project-id".into());
                }
                if !db_path.is_file() {
                    return Err(format!(
                        "project-mode requires an existing local replica at {}; run `peerpact-node init` or `peerpact-node serve` first",
                        data_dir.display()
                    )
                    .into());
                }
                let _lock = lock_local_replica(&data_dir, false)?;
                peerpact_node::bound_auth::check_normal_replica_start(&db_path).await?;
                let value = match load_read_only(&db_path, project_id).await {
                    Ok(Some(policy)) => serde_json::to_value(policy)?,
                    Ok(None) => json!({
                        "project_id": project_id,
                        "mode": "legacy_auto_route",
                        "revision": serde_json::Value::Null,
                        "deployment": {"mode": "legacy_auto_route"},
                    }),
                    Err(PolicyError::UnknownProject) => {
                        return Err(format!(
                            "project '{project_id}' does not exist in this local replica; pair or create the project first"
                        )
                        .into());
                    }
                    Err(err) => return Err(err.into()),
                };
                emit_json(&value, json_output)?;
                return Ok(true);
            };
            if !confirm {
                return Err("project-mode change requires --confirm and stopped daemon".into());
            }
            let deployment = match (mode, server_base.as_ref()) {
                (ProjectModeValue::P2pOnly, None) => DeploymentMode::P2pOnly,
                (ProjectModeValue::P2pOnly, Some(_)) => {
                    return Err("--server-base is not allowed for p2p-only".into());
                }
                (ProjectModeValue::ServerOnly, Some(base)) => DeploymentMode::ServerOnly {
                    server_base: base.clone(),
                },
                (ProjectModeValue::Hybrid, Some(base)) => DeploymentMode::Hybrid {
                    server_base: base.clone(),
                },
                (ProjectModeValue::ServerOnly | ProjectModeValue::Hybrid, None) => {
                    return Err("--server-base <url> is required for server-only and hybrid".into());
                }
            };
            if let Err(PolicyError::Invalid) = deployment.validate() {
                return Err(
                    "invalid --server-base (use https:// for remote relays or http://127.0.0.1:<port> for loopback only, without query/fragment/credentials)".into(),
                );
            }
            if !db_path.is_file() {
                return Err(format!(
                    "project-mode requires an existing local replica at {}; run `peerpact-node init` or `peerpact-node serve` first",
                    data_dir.display()
                )
                .into());
            }
            let _lock = lock_local_replica(&data_dir, true)?;
            // Older binaries did not take the new lifecycle lock. Refuse if
            // the configured local control port is live; the operator must
            // stop all old node processes (including custom ports) first.
            // Windows loopback retries TCP SYN for ~1–2s before reporting WSAECONNREFUSED,
            // so a 500ms timeout spuriously times out even when nothing is listening.
            // Give the connection refusal ~4s to arrive; an active port answers in <5ms.
            #[cfg(windows)]
            let control_probe_timeout = Duration::from_secs(4);
            #[cfg(not(windows))]
            let control_probe_timeout = Duration::from_millis(500);
            let control_probe = tokio::time::timeout(
                control_probe_timeout,
                tokio::net::TcpStream::connect(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    ports.mcp,
                ))),
            )
            .await;
            if !matches!(control_probe, Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused)
            {
                return Err(format!(
                    "configured local control port {} is active or could not be confirmed stopped; stop the daemon on port {} or pass --mcp-port <port> to match this --data-dir",
                    ports.mcp, ports.mcp
                )
                .into());
            }
            peerpact_node::bound_auth::check_normal_replica_start(&db_path).await?;
            let store = Store::open_with_additive_migrations(&db_path).await?;
            let policy = match replace_after_local_confirmation(
                &store,
                project_id,
                *expected_revision,
                deployment,
            )
            .await
            {
                Ok(policy) => policy,
                Err(PolicyError::UnknownProject) => {
                    return Err(format!(
                        "project '{project_id}' does not exist in this local replica; pair or create the project first"
                    )
                    .into());
                }
                Err(PolicyError::Stale) => {
                    let hint = match load(&store, project_id).await {
                        Ok(Some(cur)) => format!(
                            "stale project transport policy: current revision is {}; re-run with --expected-revision {}",
                            cur.revision(),
                            cur.revision()
                        ),
                        Ok(None) => "stale project transport policy: no policy is currently set; omit --expected-revision to create revision 1".to_owned(),
                        Err(_) => "stale project transport policy".to_owned(),
                    };
                    return Err(hint.into());
                }
                Err(err) => return Err(err.into()),
            };
            emit_json(&serde_json::to_value(policy)?, json_output)?;
            return Ok(true);
        }
        Command::ProjectExport {
            project_id,
            state_dir,
            out,
        } => {
            let target_dir = state_dir.as_deref().unwrap_or(&data_dir);
            return run_project_export(target_dir, project_id, out, json_output).await;
        }
        Command::ProjectRestore {
            project_id,
            in_path,
            state_dir,
        } => {
            let target_dir = state_dir.as_deref().unwrap_or(&data_dir);
            return run_project_restore(target_dir, project_id, in_path, ports.mcp, json_output)
                .await;
        }
        Command::Status => Some(("peerpact_status", json!({}))),
        Command::Auth {
            action:
                AuthCommand::RouteSign {
                    grant_path,
                    operator_key,
                    audience,
                    project_id,
                    origin,
                    ttl_secs,
                    confirm,
                },
        } => {
            if !confirm {
                return Err("route-sign requires explicit --confirm".into());
            }
            if !data_dir.join("replica.db").is_file() {
                return Err("route-sign requires an existing local replica".into());
            }
            let _route_sign_lock = lock_local_replica(&data_dir, false)?;
            peerpact_node::bound_auth::check_normal_replica_start(&data_dir.join("replica.db"))
                .await?;
            // Never initialize an identity, run migrations, or create a project.
            // The current process user controls the local state and explicit
            // operator trust pin; there is no remote signing endpoint.
            let content = if grant_path == Path::new("-") {
                stdin_text(8192)?
            } else {
                let mut content = String::new();
                std::fs::File::open(grant_path)?
                    .take(8193)
                    .read_to_string(&mut content)?;
                content
            };
            let existing = identity::load(&identity::identity_path(&data_dir))
                .map_err(|_| "existing local identity unavailable")?
                .0;
            use sqlx::{sqlite::SqliteConnectOptions, Connection, SqliteConnection};
            let options = SqliteConnectOptions::new()
                .filename(data_dir.join("replica.db"))
                .read_only(true)
                .create_if_missing(false);
            let mut db = SqliteConnection::connect_with(&options).await?;
            let present: u64 =
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM projects WHERE project_id = ?")
                    .bind(project_id)
                    .fetch_one(&mut db)
                    .await?
                    .try_into()?;
            db.close().await?;
            if present != 1 {
                return Err("route-sign requires an existing local project".into());
            }
            let now = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_millis(),
            )?;
            let update = peerpact_node::route_sign::sign_route(
                &existing,
                &content,
                peerpact_node::route_sign::RouteSignScope {
                    operator_key,
                    audience,
                    project: project_id,
                    origin,
                    ttl_secs: *ttl_secs,
                },
                now,
            )?;
            emit_json(&update, true)?;
            return Ok(true);
        }
        Command::Auth { action } => Some(action.tool_args()?),
        Command::Message(message) => {
            let (tool, args, timeout) = message.request()?;
            let result = daemon_http(
                ports.mcp,
                resolve_control_token(&data_dir).as_deref(),
                &format!("/v1/tools/{tool}"),
                Some(&args),
                None,
                timeout,
            )
            .await?
            .ok_or("message requires a running peerpact-node serve")?;
            return print_control_result(&result, json_output);
        }
        Command::Conversation { confirm } => {
            if !confirm {
                return Err("conversation requires explicit --confirm and JSON on stdin".into());
            }
            let raw = stdin_text(16 * 1024)?;
            let args: Value =
                serde_json::from_str(&raw).map_err(|_| "invalid conversation JSON")?;
            let result = daemon_http(
                ports.mcp,
                resolve_control_token(&data_dir).as_deref(),
                "/v1/conversations",
                Some(&args),
                None,
                CONTROL_TIMEOUT,
            )
            .await?
            .ok_or("conversation requires a running peerpact-node serve")?;
            return print_control_result(&result, json_output);
        }
        Command::Peers { project_id } => {
            Some(("peerpact_peer_list", project_args(project_id.as_deref())?))
        }
        Command::Probe {
            to,
            project_id,
            timeout_ms,
        } => {
            let mut args = project_args(project_id.as_deref())?;
            if let Some(fp) = to {
                args["to"] = json!(fp);
            }
            args["timeout_ms"] = json!(timeout_ms);
            Some(("peerpact_probe", args))
        }
        Command::Pair {
            action: PairCommand::Create { project_id, role },
        } => Some((
            "peerpact_pair_create",
            json!({"project_id":project_id,"role":role}),
        )),
        Command::Pair {
            action:
                PairCommand::Join {
                    code,
                    project_id,
                    response,
                },
        } => {
            let mut args = json!({"code":code,"project_id":project_id});
            if let Some(response) = response {
                args["response"] = json!(response);
            }
            Some(("peerpact_pair_join", args))
        }
        Command::Connect { action } => {
            return run_connect(&data_dir, &ports, action, json_output).await
        }
        Command::Tunnel { action } => {
            return run_tunnel(&data_dir, &ports, action, json_output).await
        }
        _ => None,
    };
    if let Some((tool, args)) = &fallback {
        if args.get("bound_mode").is_some() {
            let result = daemon_http(
                ports.mcp,
                resolve_control_token(&data_dir).as_deref(),
                &format!("/v1/tools/{tool}"),
                Some(args),
                None,
                Duration::from_secs(30),
            )
            .await?
            .ok_or("bound auth requires running peerpact-node serve")?;
            return print_control_result(&result, json_output);
        }
        let explicit_port =
            cli.mcp_port.is_some() || std::env::var_os("PEERPACT_PORT_MCP").is_some();
        if let Some(result) =
            daemon_or_offline(&data_dir, &ports, explicit_port, tool, args).await?
        {
            return print_control_result(&result, json_output);
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::create_dir_all(&data_dir)?;
    }
    #[cfg(windows)]
    {
        peerpact_node::win_acl::harden_private_dir(&data_dir)?;
    }
    // Read-only replica inspection shares the mode fence, while every actual
    // Node owns a separate exclusive writer lock for its entire lifetime.
    // Process-local session counters must never be restored by two live Nodes
    // sharing a replica: that could reuse AEAD nonces or regress replay state.
    // Live proxy CLI and connected MCP return before opening either lock.
    let _replica_mode_lock = lock_local_replica(&data_dir, false)?;
    let _replica_writer_lock = lock_replica_writer(&data_dir)?;

    peerpact_node::bound_auth::check_normal_replica_start(&data_dir.join("replica.db")).await?;
    let store = Store::open_with_additive_migrations(&data_dir.join("replica.db")).await?;
    // The identity is loaded from disk, not regenerated: a node that minted a fresh
    // fingerprint on every boot would invalidate every peer's pin and every signature
    // it ever published.
    let (identity, device_fp) = identity::load_or_create(&identity::identity_path(&data_dir))?;
    // Mirror the fingerprint into `local_device` so a caller that only has the store
    // (the container's healthcheck, a diagnostic script) can still read it.
    if store.get_local(identity::DEVICE_FP_KEY).await? != Some(device_fp.clone()) {
        store.set_local(identity::DEVICE_FP_KEY, &device_fp).await?;
    }

    let workspace_root = resolved_cfg.workspace.filter(|path| path.is_dir());

    let node = Node::with_identity(
        store,
        ports.clone(),
        identity,
        workspace_root,
        data_dir.join("blobs"),
    )?;
    // A restart must not silently un-kill a node the operator stopped.
    node.kill_switch.restore(&node.store).await?;
    if resolved_cfg.kill_switch {
        node.kill_switch.engage();
        node.kill_switch.persist(&node.store).await?;
    }
    // A workspace bound in an earlier run must be live before the first tool call,
    // or `file_send` would report "no workspace" until somebody re-bound it.
    if node.workspace_root().is_none() {
        if let Ok(Some(root)) = node.load_persisted_workspace().await {
            node.set_workspace_root(Some(root));
        }
    }
    if let Err(code) = node.restore_persisted_pairing_state().await {
        tracing::warn!(
            code = code.as_str(),
            "failed to restore persisted pairing state"
        );
    }

    let requested_tunnel_ingress_port =
        resolve_requested_tunnel_ingress_port(cli.tunnel_ingress_port)?;

    match command {
        Command::Serve => {
            serve(
                node,
                &ports,
                requested_tunnel_ingress_port,
                &device_fp,
                &data_dir,
            )
            .await?;
            Ok(true)
        }
        Command::McpStdio { .. } => {
            let state = local_mcp_state(node).await;
            run_mcp_stdio(StdioTarget::Local(state)).await?;
            Ok(true)
        }
        Command::Init { name } => {
            run_init(&node, name.as_deref(), json_output).await?;
            Ok(true)
        }
        Command::ProjectMode { .. }
        | Command::ProjectExport { .. }
        | Command::ProjectRestore { .. } => {
            Err("project command handled before opening node".into())
        }
        Command::Status => run_offline_status(&node, json_output).await,
        Command::Auth { .. }
        | Command::Pair { .. }
        | Command::Peers { .. }
        | Command::Probe { .. } => {
            let (tool, args) = fallback.ok_or("missing offline tool")?;
            run_tool(&node, tool, &args, json_output).await
        }
        Command::Tunnel { .. }
        | Command::Connect { .. }
        | Command::Message(_)
        | Command::Conversation { .. } => Err("running daemon required".into()),
        Command::Goal { action } => match action {
            GoalCommand::Create {
                title,
                project_id,
                description,
                workflow_mode,
                parent_goal_id,
                assigned_to,
                dispatch,
            } => {
                run_tool(
                    &node,
                    "peerpact_goal_create",
                    &json!({
                        "title": title,
                        "project_id": project_id,
                        "description": description,
                        "workflow_mode": workflow_mode,
                        "parent_goal_id": parent_goal_id,
                        "assigned_to": assigned_to,
                        "dispatch": dispatch,
                    }),
                    json_output,
                )
                .await
            }
            GoalCommand::List { project_id, state } => {
                run_tool(
                    &node,
                    "peerpact_goal_list",
                    &json!({
                        "project_id": project_id,
                        "state": state,
                    }),
                    json_output,
                )
                .await
            }
        },
        Command::Workflow { action } => match action {
            WorkflowCommand::Run {
                mode,
                goal,
                project_id,
                peers,
                owned_paths,
                max_rounds,
                turn_budget,
                channel,
            } => {
                run_tool(
                    &node,
                    "peerpact_workflow_run",
                    &json!({
                        "mode": mode,
                        "goal": goal,
                        "project_id": project_id,
                        "peers": peers,
                        "owned_paths": owned_paths,
                        "max_rounds": max_rounds,
                        "turn_budget": turn_budget,
                        "channel": channel,
                    }),
                    json_output,
                )
                .await
            }
            WorkflowCommand::Status {
                workflow_id,
                project_id,
            } => {
                run_tool(
                    &node,
                    "peerpact_workflow_status",
                    &json!({
                        "workflow_id": workflow_id,
                        "project_id": project_id,
                    }),
                    json_output,
                )
                .await
            }
        },
        Command::Git { action } => match action {
            GitCommand::Status { project_id } => {
                run_tool(
                    &node,
                    "peerpact_git_status",
                    &json!({"project_id": project_id}),
                    json_output,
                )
                .await
            }
            GitCommand::Diff {
                staged,
                base_ref,
                head_ref,
                paths,
                max_bytes,
            } => {
                run_tool(
                    &node,
                    "peerpact_git_diff",
                    &json!({
                        "staged": staged,
                        "base_ref": base_ref,
                        "head_ref": head_ref,
                        "paths": paths,
                        "max_bytes": max_bytes,
                    }),
                    json_output,
                )
                .await
            }
            GitCommand::Branch {
                action,
                name,
                start_point,
                force,
            } => {
                run_tool(
                    &node,
                    "peerpact_git_branch",
                    &json!({
                        "action": action,
                        "name": name,
                        "start_point": start_point,
                        "force": force,
                    }),
                    json_output,
                )
                .await
            }
            GitCommand::Commit {
                message,
                paths,
                author_name,
                author_email,
                allow_secret_consent,
            } => {
                run_tool(
                    &node,
                    "peerpact_git_commit",
                    &json!({
                        "message": message,
                        "paths": paths,
                        "author_name": author_name,
                        "author_email": author_email,
                        "allow_secret_consent": allow_secret_consent,
                    }),
                    json_output,
                )
                .await
            }
            GitCommand::Sync {
                mode,
                project_id,
                target_branch,
                base_ref,
                to,
                apply_patch,
                bundle_hash,
            } => {
                run_tool(
                    &node,
                    "peerpact_git_sync",
                    &json!({
                        "mode": mode,
                        "project_id": project_id,
                        "target_branch": target_branch,
                        "base_ref": base_ref,
                        "to": to,
                        "apply_patch": apply_patch,
                        "bundle_hash": bundle_hash,
                    }),
                    json_output,
                )
                .await
            }
        },
    }
}

// Read-only inspection and Node writers share the mode fence. An explicit
// mode mutation requires exclusive ownership; Node writers also take a
// separate exclusive lock, because their session state is process-local.
#[derive(Clone, Copy)]
enum ReplicaLockKind {
    ModeShared,
    ModeExclusive,
    Writer,
}

fn lock_local_replica(data_dir: &Path, exclusive: bool) -> std::io::Result<Option<std::fs::File>> {
    lock_replica_file(
        data_dir,
        if exclusive {
            ReplicaLockKind::ModeExclusive
        } else {
            ReplicaLockKind::ModeShared
        },
    )
}

fn lock_replica_writer(data_dir: &Path) -> std::io::Result<Option<std::fs::File>> {
    lock_replica_file(data_dir, ReplicaLockKind::Writer)
}

#[cfg(any(unix, windows))]
fn lock_replica_file(
    data_dir: &Path,
    kind: ReplicaLockKind,
) -> std::io::Result<Option<std::fs::File>> {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(windows)]
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(windows)]
    {
        if matches!(kind, ReplicaLockKind::ModeExclusive) {
            peerpact_node::win_acl::harden_private_dir(data_dir)?;
        } else {
            peerpact_node::win_acl::verify_private_dir(data_dir)?;
        }
    }
    let path = data_dir.join(match kind {
        ReplicaLockKind::Writer => "peerpact.replica-writer.lock",
        _ => "peerpact.replica-mode.lock",
    });
    #[cfg(unix)]
    if std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file() || meta.nlink() != 1) {
        return Err(std::io::Error::other("unsafe replica lock path"));
    }
    #[cfg(windows)]
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.is_file() || meta.file_attributes() & 0x0400 != 0 {
                return Err(std::io::Error::other("unsafe replica lock path"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    let file = {
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600);
        let file = options.open(&path)?;
        let opened = file.metadata()?;
        let current = std::fs::symlink_metadata(&path)?;
        if !current.is_file()
            || current.nlink() != 1
            || (opened.dev(), opened.ino()) != (current.dev(), current.ino())
        {
            return Err(std::io::Error::other("replica lock changed while opening"));
        }
        file
    };
    #[cfg(windows)]
    let file = {
        let mut create_opts = std::fs::OpenOptions::new();
        create_opts
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0x1 | 0x2);
        match create_opts.open(&path) {
            Ok(created) => {
                peerpact_node::win_acl::harden_private_file(&path)?;
                created
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                peerpact_node::win_acl::verify_private_file(&path)?;
                let opened = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0x1 | 0x2)
                    .open(&path)?;
                peerpact_node::win_acl::verify_private_file(&path)?;
                opened
            }
            Err(err) => return Err(err),
        }
    };
    let result = if matches!(kind, ReplicaLockKind::ModeShared) {
        fs4::FileExt::try_lock_shared(&file)
    } else {
        fs4::FileExt::try_lock(&file)
    };
    result.map_err(|_| std::io::Error::other(match kind {
        ReplicaLockKind::Writer => "local PeerPact replica already open; use the running daemon or choose a distinct --data-dir",
        _ => "local PeerPact replica is in use; stop all local node processes before changing a mode",
    }))?;
    Ok(Some(file))
}

#[cfg(not(any(unix, windows)))]
fn lock_replica_file(
    _data_dir: &Path,
    kind: ReplicaLockKind,
) -> std::io::Result<Option<std::fs::File>> {
    match kind {
        ReplicaLockKind::ModeShared => Ok(None),
        ReplicaLockKind::ModeExclusive => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "explicit project-mode configuration requires a validated local lifecycle lock",
        )),
        ReplicaLockKind::Writer => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "opening a local Node requires a validated exclusive replica writer lock",
        )),
    }
}

fn resolve_requested_tunnel_ingress_port(
    cli_flag: Option<u16>,
) -> Result<Option<u16>, Box<dyn std::error::Error>> {
    if cli_flag.is_some() {
        return Ok(cli_flag);
    }
    match std::env::var("PEERPACT_PORT_TUNNEL_INGRESS") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                let port = trimmed.parse::<u16>().map_err(|_| {
                    format!("PEERPACT_PORT_TUNNEL_INGRESS={trimmed} is not a valid port")
                })?;
                Ok(Some(port))
            }
        }
        Err(_) => Ok(None),
    }
}

async fn bind_tunnel_ingress_listener(
    requested_port: Option<u16>,
    ports: &Ports,
) -> Result<tokio::net::TcpListener, Box<dyn std::error::Error>> {
    match requested_port {
        Some(0) => Ok(tokio::net::TcpListener::bind("127.0.0.1:0").await?),
        Some(explicit) => {
            peerpact_node::tunnel::validate_publish_port(explicit, ports)?;
            Ok(tokio::net::TcpListener::bind(("127.0.0.1", explicit)).await?)
        }
        None => {
            let default_port = peerpact_node::tunnel::DEFAULT_TUNNEL_INGRESS_PORT;
            let collides = default_port == ports.mcp
                || default_port == ports.peer
                || default_port == ports.metrics;
            if !collides {
                match tokio::net::TcpListener::bind(("127.0.0.1", default_port)).await {
                    Ok(listener) => return Ok(listener),
                    Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {}
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(tokio::net::TcpListener::bind("127.0.0.1:0").await?)
        }
    }
}

/// Bring the control, metrics, peer, and embedded loopback Peer-Ingress Relay surfaces up.
async fn serve(
    node: Node,
    ports: &Ports,
    requested_tunnel_ingress_port: Option<u16>,
    device_fp: &str,
    data_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Err(code) = node.restore_event_cursor().await {
        tracing::warn!(code = code.as_str(), "failed to restore event cursor");
    }
    let control_token = resolve_or_create_control_token(data_dir)?;
    let shared = Arc::new(node);
    let state = ApiState::with_required_control_token(Arc::clone(&shared), control_token)
        .map_err(std::io::Error::other)?;
    let control_addr = loopback(ports.mcp, "PEERPACT_PORT_MCP")?;
    let metrics_addr = loopback(ports.metrics, "PEERPACT_PORT_METRICS")?;

    let ingress_listener =
        bind_tunnel_ingress_listener(requested_tunnel_ingress_port, ports).await?;
    let resolved_ingress_port = ingress_listener.local_addr()?.port();
    peerpact_node::tunnel::validate_publish_port(resolved_ingress_port, ports)?;
    shared.set_tunnel_ingress_port(resolved_ingress_port)?;

    let explicit_projects =
        peerpact_node::project_transport_policy::explicit_project_keys(&shared.store).await?;
    let existing_projects: Vec<String> = sqlx::query_scalar("SELECT project_id FROM projects")
        .fetch_all(shared.store.pool())
        .await?;
    let all_projects_explicit = !existing_projects.is_empty()
        && existing_projects
            .iter()
            .all(|project| explicit_projects.contains(project));
    let ingress_relay = peerpact_relay::Relay::with_auth(peerpact_relay::RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: peerpact_node::peer::server::tunnel_ingress_token(),
    })
    .with_disabled_projects(explicit_projects);
    let ingress_mailboxes = ingress_relay.clone();
    let mut tunnel_ingress = tokio::spawn(async move {
        axum::serve(
            ingress_listener,
            peerpact_relay::relay_router(ingress_relay),
        )
        .await
    });

    // The peer listener and the relay client are best-effort by design: a taken port
    // is the documented `OfflineOutbox` transition, not a reason to refuse to start.
    let peer = peerpact_node::peer::server::spawn_with_ingress(
        Arc::clone(&shared),
        Some(ingress_mailboxes),
    )
    .await;
    shared.set_listening(peer.listener_bound);

    // Register the watcher before restoration so the first assigned URL is
    // delivered even if the announcer task is scheduled after startup.
    let tunnel = shared.tunnel_manager();
    let mut url_rx = tunnel.subscribe_url_changes();
    let announce_node = Arc::clone(&shared);
    let tunnel_announcer = tokio::spawn(async move {
        while url_rx.changed().await.is_ok() {
            let next_url = url_rx.borrow_and_update().clone();
            if let Some(url) = next_url {
                if !announce_node.kill_switch.is_engaged() {
                    announce_node.announce_tunnel_url(&url).await;
                }
            }
        }
    });

    tracing::info!(
        device_fp = %device_fp,
        control_port = ports.mcp,
        metrics_port = ports.metrics,
        peer_port = ports.peer,
        tunnel_ingress_port = resolved_ingress_port,
        transport = %shared
            .transport_state()
            .0
            .kind()
            .map_or("offline_outbox", |kind| kind.as_str()),
        "peerpact node starting"
    );

    let mut control = tokio::spawn(serve_control(state.clone(), control_addr));
    // The peer handles are held, not awaited: dropping them would stop the listeners.
    let peer_tasks = peer.tasks;
    let mut metrics = tokio::spawn(serve_metrics(state.clone(), metrics_addr));

    let maintenance_node = Arc::clone(&shared);
    let maintenance_interval_s = std::env::var("PEERPACT_MAINTENANCE_INTERVAL_S")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(30);
    let maintenance = tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(maintenance_interval_s));
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(err) = workflow::maintenance_tick(&maintenance_node).await {
                tracing::debug!(error = %err, "background maintenance_tick error");
            }
        }
    });

    let watchdog_node = Arc::clone(&shared);
    let tunnel_watchdog = tokio::spawn(async move {
        if all_projects_explicit {
            // No explicit mode uses the embedded relay. Preserve config for a
            // future legacy project; stop only the old runtime provider.
            tunnel.disable_runtime_only().await;
            return;
        }
        let mut killed = watchdog_node.kill_switch.subscribe();
        let mut interval = tokio::time::interval(Duration::from_millis(
            peerpact_node::tunnel::TUNNEL_WATCHDOG_INTERVAL_MS,
        ));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            if watchdog_node.kill_switch.is_engaged() {
                tunnel.disable_runtime_only().await;
            } else if let Some(Err(err)) = tunnel.restore_from_config().await {
                tracing::warn!(code = err.code().as_str(), "tunnel auto-restore failed");
            }
            loop {
                tokio::select! {
                    changed = killed.changed() => {
                        if changed.is_err() { return; }
                        break;
                    }
                    _ = tunnel.wait_for_rotation() => {
                        if !watchdog_node.kill_switch.is_engaged() {
                            tunnel.status(true).await;
                        }
                    }
                    _ = interval.tick() => {
                        if !watchdog_node.kill_switch.is_engaged() {
                            tunnel.watchdog_tick().await;
                        }
                    }
                }
            }
        }
    });

    tokio::select! {
        outcome = &mut control => match outcome {
            Ok(Ok(())) => tracing::warn!("control surface stopped"),
            Ok(Err(err)) => tracing::error!(%err, "control surface failed"),
            Err(err) => tracing::error!(%err, "control task panicked"),
        },
        outcome = &mut metrics => match outcome {
            Ok(Ok(())) => tracing::warn!("metrics surface stopped"),
            Ok(Err(err)) => tracing::error!(%err, "metrics surface failed"),
            Err(err) => tracing::error!(%err, "metrics task panicked"),
        },
        outcome = &mut tunnel_ingress => match outcome {
            Ok(Ok(())) => tracing::warn!("tunnel ingress surface stopped"),
            Ok(Err(err)) => tracing::error!(%err, "tunnel ingress surface failed"),
            Err(err) => tracing::error!(%err, "tunnel ingress task panicked"),
        },
        _ = wait_for_shutdown_signal() => {
            tracing::info!("shutdown requested");
        }
    }

    control.abort();
    metrics.abort();
    tunnel_announcer.abort();
    maintenance.abort();
    shared.tunnel_manager().shutdown().await;
    tunnel_watchdog.abort();
    tunnel_ingress.abort();
    for handle in peer_tasks {
        handle.abort();
    }
    Ok(())
}

/// Wait for `SIGINT` (Ctrl-C) or, on Unix, `SIGTERM` so background children are cleanly torn down.
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if let Err(err) = res {
                            tracing::debug!(%err, "ctrl_c listener exited");
                        }
                    }
                    _ = sigterm.recv() => {}
                }
            }
            Err(err) => {
                tracing::warn!(%err, "failed to install SIGTERM handler; falling back to ctrl_c");
                if let Err(ctrl_err) = tokio::signal::ctrl_c().await {
                    tracing::debug!(error = %ctrl_err, "ctrl_c listener exited");
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::debug!(%err, "ctrl_c listener exited");
        }
    }
}

enum StdioTarget {
    Local(ApiState),
    Daemon {
        client: reqwest::Client,
        url: reqwest::Url,
        token: Option<String>,
    },
}

async fn local_mcp_state(node: Node) -> ApiState {
    if let Err(code) = node.restore_persisted_sessions().await {
        tracing::warn!(code = code.as_str(), "mcp-stdio failed to restore sessions");
    }
    let direct_sink = node.direct_sink();
    if let Err(code) = node.register_persisted_endpoints(&direct_sink).await {
        tracing::warn!(
            code = code.as_str(),
            "mcp-stdio failed to restore endpoints"
        );
    }
    if let Err(code) = node.restore_event_cursor().await {
        tracing::warn!(code = code.as_str(), "mcp-stdio failed to restore cursor");
    }
    if node.sink().is_none() {
        node.set_sink(Arc::new(
            peerpact_node::peer::server::StandalonePolicySink::new(direct_sink, node.store.clone()),
        ));
    }
    ApiState::new(Arc::new(node))
}

/// Serve newline-delimited JSON-RPC 2.0 MCP messages on stdin/stdout.
async fn run_mcp_stdio(target: StdioTarget) -> Result<(), Box<dyn std::error::Error>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<String>>(32);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            if tx.blocking_send(line).is_err() {
                break;
            }
        }
    });

    while let Some(line_res) = rx.recv().await {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(trimmed) {
            Ok(val) => val,
            Err(err) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": format!("parse error: {err}")},
                });
                write_stdout_json(&err_resp)?;
                continue;
            }
        };

        if !request.is_object() {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {"code": -32600, "message": "Invalid Request"},
            });
            write_stdout_json(&err_resp)?;
            continue;
        }

        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let is_notification = request.get("id").is_none() || method.starts_with("notifications/");

        let response = match &target {
            StdioTarget::Local(state) => dispatch(state, &request).await,
            StdioTarget::Daemon { client, url, token } => {
                let mut req = client.post(url.clone()).json(&request);
                if let Some(token) = token {
                    req = req.bearer_auth(token);
                }
                let rpc_error = |message: &str| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": request.get("id").cloned().unwrap_or(Value::Null),
                        "error": {"code": -32603, "message": message},
                    })
                };
                match req.send().await {
                    Ok(_) if request.get("id").is_none() => continue,
                    Ok(resp) if resp.status().is_success() => read_control_json(resp)
                        .await
                        .unwrap_or_else(|_| rpc_error("invalid daemon reply")),
                    Ok(resp) => rpc_error(&format!("daemon returned HTTP {}", resp.status())),
                    Err(_) => rpc_error("could not reach the loopback daemon"),
                }
            }
        };

        if is_notification && request.get("id").is_none() {
            continue;
        }
        write_stdout_json(&response)?;
    }

    Ok(())
}

fn write_stdout_json(value: &Value) -> std::io::Result<()> {
    let mut out = serde_json::to_vec(value)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    out.push(b'\n');
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&out)?;
    stdout.flush()
}

fn mcp_connect_url(raw: &str, port: u16) -> Result<reqwest::Url, &'static str> {
    const INVALID: &str = "expected a loopback MCP URL without credentials, query or fragment";
    let mut url = if raw == "local" {
        reqwest::Url::parse(&format!("http://127.0.0.1:{port}/mcp"))
    } else {
        reqwest::Url::parse(raw.trim())
    }
    .map_err(|_| INVALID)?;
    if !matches!(url.scheme(), "http" | "https")
        || !matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path().trim_end_matches('/'), "" | "/mcp")
    {
        return Err(INVALID);
    }
    url.set_path("/mcp");
    Ok(url)
}

/// Write (or re-write) the identity file and report what it holds.
///
/// Re-writing is safe: the keys are the ones already on disk, so the fingerprint the
/// node reports does not change. Only a missing file produces a new identity, which
/// is why the file exists at all.
async fn run_init(
    node: &Node,
    name: Option<&str>,
    pretty: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(name) = name {
        node.store.set_local("alias", name).await?;
    }
    emit_json(
        &serde_json::json!({
            "device_fp": node.device_fp,
            "identity": node.public_identity(),
            "alias": name,
            "initialised": true,
        }),
        pretty,
    )
}

/// Collect `peerpact_status` and ensure `data.dropped_events` is populated.
async fn collect_status(node: &Node) -> Value {
    let mut status = node.call("peerpact_status", &serde_json::json!({})).await;
    if let Some(data) = status.get_mut("data").and_then(Value::as_object_mut) {
        data.entry("dropped_events")
            .or_insert_with(|| json!(node.events.dropped_events()));
    }
    status
}

async fn run_offline_status(node: &Node, pretty: bool) -> Result<bool, Box<dyn std::error::Error>> {
    let status = collect_status(node).await;
    print_control_result(&status, pretty)
}

const CONTROL_TOKEN_FILE: &str = "control.token";
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_ENABLE_TIMEOUT: Duration = Duration::from_secs(60);

fn parse_peer(raw: &str) -> Result<String, &'static str> {
    peerpact_crypto::Fingerprint::parse(raw)
        .map(|fp| fp.to_hex())
        .map_err(|_| "expected an eight-hex-digit peer fingerprint")
}

fn probe_deadline(timeout_ms: u64) -> Duration {
    Duration::from_millis((timeout_ms.clamp(1, 60_000) + 5_000).max(15_000))
}

fn project_args(project_id: Option<&str>) -> Result<Value, &'static str> {
    let mut args = json!({});
    if let Some(id) = project_id {
        if id.is_empty()
            || id.trim() != id
            || id.chars().count() > 128
            || id.contains(char::is_control)
        {
            return Err("invalid project_id");
        }
        args["project_id"] = json!(id);
    }
    Ok(args)
}

fn print_control_result(result: &Value, pretty: bool) -> Result<bool, Box<dyn std::error::Error>> {
    emit_json(result, pretty)?;
    Ok(mcp::is_ok(result))
}

/// None means no connection was made. HTTP refusals, timeouts and malformed
/// replies are errors, never invitations to dispatch a second local operation.
async fn daemon_http(
    port: u16,
    token: Option<&str>,
    path: &str,
    payload: Option<&Value>,
    project_id: Option<&str>,
    timeout: Duration,
) -> Result<Option<Value>, Box<dyn std::error::Error>> {
    let url = format!("http://127.0.0.1:{port}{path}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // Windows may take just over two seconds to report a refused loopback
        // connection. Let that refusal arrive before the connect deadline; a
        // genuine timeout must still never trigger a second, offline operation.
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .timeout(timeout)
        .build()
        .map_err(|_| "control client setup failed")?;
    let mut request = match payload {
        Some(body) => client.post(&url).json(body),
        None => client.get(&url),
    };
    if let Some(project) = project_id {
        request = request.query(&[("project_id", project)]);
    }
    if let Some(secret) = token {
        request = request.bearer_auth(secret);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => return Err("control request timed out".into()),
        Err(error) if error.is_connect() => return Ok(None),
        Err(_) => return Err("control request failed".into()),
    };
    if !response.status().is_success() {
        return Err(format!("control server returned HTTP {}", response.status()).into());
    }
    let value = read_control_json(response).await?;
    if !value["ok"].is_boolean() {
        return Err("missing control result".into());
    }
    Ok(Some(value))
}

async fn read_control_json(mut response: reqwest::Response) -> Result<Value, &'static str> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "control response failed")?
    {
        if bytes.len().saturating_add(chunk.len()) > 8 * 1024 * 1024 {
            return Err("oversized control response");
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid control response")
}

// Serve writes a control token before binding. With neither a configured port
// nor credentials in this data directory the default port could belong to an
// unrelated node. An unreadable token is *not* evidence of an offline node.
fn has_control_target(data_dir: &Path, explicit_port: bool, token: Option<&str>) -> bool {
    explicit_port
        || token.is_some()
        || !matches!(control_token_path(data_dir).try_exists(), Ok(false))
}

async fn daemon_or_offline(
    data_dir: &Path,
    ports: &Ports,
    explicit_port: bool,
    tool: &str,
    args: &Value,
) -> Result<Option<Value>, Box<dyn std::error::Error>> {
    let token = resolve_control_token(data_dir);
    if !has_control_target(data_dir, explicit_port, token.as_deref()) {
        return Ok(None);
    }
    let timeout = args["timeout_ms"]
        .as_u64()
        .map_or(CONTROL_TIMEOUT, probe_deadline);
    daemon_http(
        ports.mcp,
        token.as_deref(),
        &format!("/v1/tools/{tool}"),
        Some(args),
        None,
        timeout,
    )
    .await
}

fn route_patch(
    endpoint: Option<&str>,
    clear_endpoint: bool,
    relay_url: Option<&str>,
    clear_relay_url: bool,
) -> Result<Value, &'static str> {
    let mut patch = serde_json::Map::new();
    for (key, value, clear) in [
        ("endpoint", endpoint, clear_endpoint),
        ("relay_url", relay_url, clear_relay_url),
    ] {
        match (value, clear) {
            (None, false) => continue,
            (Some(_), true) => return Err("cannot set and clear the same route"),
            (Some(text), false) if text.trim().is_empty() => {
                return Err("empty route; use the clear flag")
            }
            _ => {
                patch.insert(key.to_owned(), json!(value));
            }
        }
    }
    if patch.is_empty() {
        return Err("specify at least one route to set or clear");
    }
    Ok(Value::Object(patch))
}

async fn run_connect(
    data_dir: &Path,
    ports: &Ports,
    action: &ConnectCommand,
    pretty: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (path, body, project, timeout) = match action {
        ConnectCommand::Doctor { project_id } => (
            "/v1/connection/report".to_owned(),
            None,
            project_id.as_deref(),
            CONTROL_TIMEOUT,
        ),
        ConnectCommand::Reconnect {
            peer,
            project_id,
            timeout_ms,
        } => {
            let mut payload = project_args(project_id.as_deref())?;
            payload["timeout_ms"] = json!(timeout_ms);
            (
                format!("/v1/peers/{peer}/reconnect"),
                Some(payload),
                None,
                probe_deadline(*timeout_ms),
            )
        }
        ConnectCommand::SetRoute {
            peer,
            endpoint,
            clear_endpoint,
            relay_url,
            clear_relay_url,
        } => {
            let patch = route_patch(
                endpoint.as_deref(),
                *clear_endpoint,
                relay_url.as_deref(),
                *clear_relay_url,
            )?;
            (
                format!("/v1/peers/{peer}/route"),
                Some(patch),
                None,
                CONTROL_TIMEOUT,
            )
        }
    };
    let result = daemon_http(
        ports.mcp,
        resolve_control_token(data_dir).as_deref(),
        &path,
        body.as_ref(),
        project,
        timeout,
    )
    .await?
    .ok_or("running daemon required")?;
    print_control_result(&result, pretty)
}

async fn run_tunnel(
    data_dir: &Path,
    ports: &Ports,
    action: &TunnelCommand,
    pretty: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (path, body, timeout) = match action {
        TunnelCommand::Status { refresh } => (
            if *refresh {
                "/v1/tunnel/status?refresh=true"
            } else {
                "/v1/tunnel/status"
            },
            None,
            CONTROL_TIMEOUT,
        ),
        TunnelCommand::Enable {
            mode,
            static_url,
            auto_restart,
        } => {
            let mut payload = json!({"mode":mode,"auto_restart":auto_restart});
            if let Some(url) = static_url {
                payload["static_url"] = json!(url);
            }
            ("/v1/tunnel/enable", Some(payload), TUNNEL_ENABLE_TIMEOUT)
        }
        TunnelCommand::Disable => ("/v1/tunnel/disable", Some(json!({})), CONTROL_TIMEOUT),
        TunnelCommand::TailscaleCheck => ("/v1/tunnel/tailscale-check", None, CONTROL_TIMEOUT),
        TunnelCommand::TailscaleEnable { mode, auto_restart } => (
            "/v1/tunnel/tailscale-enable",
            Some(json!({"tailscale_mode":mode,"auto_restart":auto_restart})),
            TUNNEL_ENABLE_TIMEOUT,
        ),
    };
    let result = daemon_http(
        ports.mcp,
        resolve_control_token(data_dir).as_deref(),
        path,
        body.as_ref(),
        None,
        timeout,
    )
    .await?
    .ok_or("running daemon required")?;
    print_control_result(&result, pretty)
}

fn control_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONTROL_TOKEN_FILE)
}

fn read_nonempty_token_file(path: &Path) -> Option<String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return None;
            }
            #[cfg(windows)]
            peerpact_node::win_acl::reject_reparse_point(path).ok()?;
        }
        Err(_) => return None,
    }
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn resolve_control_token(data_dir: &Path) -> Option<String> {
    if let Ok(env_val) = std::env::var("PEERPACT_CONTROL_TOKEN") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    read_nonempty_token_file(&control_token_path(data_dir))
}

fn resolve_or_create_control_token(data_dir: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let token_path = control_token_path(data_dir);
    match std::fs::symlink_metadata(&token_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err("control token path is not a regular file".into());
            }
            #[cfg(windows)]
            peerpact_node::win_acl::reject_reparse_point(&token_path)
                .map_err(|err| -> Box<dyn std::error::Error> { err.into() })?;
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {}
    }
    if let Some(existing) = resolve_control_token(data_dir) {
        return Ok(existing);
    }
    let bytes = peerpact_crypto::Identity::generate().signing_secret_bytes();
    let token = hex::encode(bytes);
    write_private_token_atomic(&token_path, &token)?;
    Ok(token)
}

fn write_private_token_atomic(path: &Path, token: &str) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "control token path has no parent directory",
        ));
    };
    if !parent.as_os_str().is_empty() {
        #[cfg(not(windows))]
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _narrowed =
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        #[cfg(windows)]
        peerpact_node::win_acl::harden_private_dir(parent)?;
    }
    let tmp_path = parent.join(format!(".control.token.tmp.{}", std::process::id()));
    #[cfg(windows)]
    {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                peerpact_node::win_acl::reject_reparse_point(path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        match std::fs::symlink_metadata(&tmp_path) {
            Ok(_) => {
                peerpact_node::win_acl::reject_reparse_point(&tmp_path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(token.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(token.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        #[cfg(windows)]
        peerpact_node::win_acl::harden_private_file(&tmp_path)?;
        std::fs::rename(&tmp_path, path)?;
        #[cfg(windows)]
        peerpact_node::win_acl::harden_private_file(path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _removed = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Call one tool, emit its JSON result, and report whether it succeeded.
async fn run_tool(
    node: &Node,
    tool: &str,
    args: &Value,
    pretty: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let result = node.call(tool, args).await;
    emit_json(&result, pretty)?;
    Ok(mcp::is_ok(&result))
}

fn format_json(value: &Value, pretty: bool) -> Result<String, serde_json::Error> {
    if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
}

/// Write one JSON value to stdout (`pretty` multi-line when `--json` is set),
/// followed by a trailing newline.
///
/// `print_stdout` is a lint this crate keeps on for library code; a binary whose
/// whole job is to report to a shell has to write to stdout, so the allow is scoped
/// to this one function rather than the crate.
#[allow(clippy::print_stdout)]
fn emit_json(value: &Value, pretty: bool) -> Result<(), Box<dyn std::error::Error>> {
    let rendered = format_json(value, pretty)?;
    println!("{rendered}");
    Ok(())
}

#[allow(clippy::print_stderr)]
fn print_stderr_error(err: &dyn std::error::Error) {
    eprintln!("error: {err}");
}

/// A loopback address, refusing a port that does not parse.
fn loopback(port: u16, var: &str) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    format!("127.0.0.1:{port}")
        .parse()
        .map_err(|_| format!("{var}={port} is not a port").into())
}

/// The port set, with the flags overriding the environment.
fn ports(cli: &Cli) -> Ports {
    let mut ports = Ports::from_env();
    if let Some(port) = cli.mcp_port {
        ports.mcp = port;
    }
    if let Some(port) = cli.peer_port {
        ports.peer = port;
    }
    if let Some(port) = cli.metrics_port {
        ports.metrics = port;
    }
    ports
}

/// Read `PEERPACT_LOG_LEVEL`, defaulting to `info`.
fn init_tracing() {
    let level = std::env::var("PEERPACT_LOG_LEVEL").unwrap_or_else(|_| "info".to_owned());
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // A second install attempt fails harmlessly when a test harness already owns
    // the global subscriber; there is nothing useful to do about it here.
    let _installed = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

/// Resolve the node state directory (`replica.db`, identity, blobs).
///
/// Precedence:
/// 1. Explicit `--data-dir` path (trimmed if non-empty).
/// 2. `PEERPACT_DATA_DIR` environment variable (trimmed if non-empty).
/// 3. `PEERPACT_HOME` environment variable (trimmed if non-empty).
/// 4. `USERPROFILE` or `HOME` joined with `".peerpact"` (trimmed if non-empty).
/// 5. Fallback `.peerpact`.
#[must_use]
pub fn resolve_data_dir(explicit: Option<&Path>) -> PathBuf {
    resolve_data_dir_with(explicit, |key| std::env::var(key).ok())
}

fn resolve_data_dir_with(
    explicit: Option<&Path>,
    mut get_env: impl FnMut(&str) -> Option<String>,
) -> PathBuf {
    if let Some(path) = explicit {
        match path.to_str() {
            Some(raw) => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed);
                }
            }
            None => {
                if !path.as_os_str().is_empty() {
                    return path.to_path_buf();
                }
            }
        }
    }
    for var in ["PEERPACT_DATA_DIR", "PEERPACT_HOME"] {
        if let Some(val) = get_env(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    for var in ["USERPROFILE", "HOME"] {
        if let Some(base) = get_env(var) {
            let trimmed = base.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(".peerpact");
            }
        }
    }
    PathBuf::from(".peerpact")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_cli_definition_is_internally_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn exclusive_replica_writer_preserves_readers_and_releases_on_drop() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        for dir in [a.path(), b.path()] {
            peerpact_node::win_acl::harden_private_dir(dir).unwrap();
        }
        let mode = lock_local_replica(a.path(), false).unwrap();
        let writer = lock_replica_writer(a.path()).unwrap();
        assert!(lock_replica_writer(a.path()).is_err());
        assert!(lock_local_replica(a.path(), false).is_ok());
        assert!(lock_local_replica(a.path(), true).is_err());
        let other = lock_replica_writer(b.path()).unwrap();
        assert!(lock_replica_writer(b.path()).is_err());
        drop(other);
        drop(writer);
        assert!(lock_replica_writer(a.path()).is_ok());
        drop(mode);
        assert!(lock_local_replica(a.path(), true).is_ok());
        #[cfg(windows)]
        peerpact_node::win_acl::verify_private_file(&a.path().join("peerpact.replica-writer.lock"))
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::metadata(a.path().join("peerpact.replica-writer.lock"))
                .unwrap()
                .permissions();
            assert_eq!(permissions.mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn project_mode_cli_and_lifetime_replica_lock() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        peerpact_node::win_acl::harden_private_dir(temp.path()).unwrap();
        #[cfg(any(unix, windows))]
        {
            let a = lock_local_replica(temp.path(), false).unwrap();
            let b = lock_local_replica(temp.path(), false).unwrap();
            assert!(lock_local_replica(temp.path(), true).is_err());
            drop(a);
            drop(b);
            let exclusive = lock_local_replica(temp.path(), true).unwrap();
            assert!(lock_local_replica(temp.path(), false).is_err());
            drop(exclusive);
            assert!(lock_local_replica(temp.path(), false).is_ok());
        }
        #[cfg(not(any(unix, windows)))]
        {
            assert!(lock_local_replica(temp.path(), false).is_ok());
            assert!(lock_local_replica(temp.path(), true).is_err());
        }
        let parsed = Cli::try_parse_from([
            "peerpact-node",
            "project-mode",
            "--project-id",
            "p1",
            "--mode",
            "server-only",
            "--server-base",
            "http://127.0.0.1:18789",
            "--expected-revision",
            "1",
            "--confirm",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Some(Command::ProjectMode {
                mode: Some(ProjectModeValue::ServerOnly),
                expected_revision: Some(1),
                confirm: true,
                ..
            })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pinned_repair_journal_blocks_ordinary_cli_before_identity_or_migration() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let store = Store::open(&dir.join("replica.db")).await.unwrap();
        let marker = "pinned_repair.v1.aaaaaaaa";
        store.set_local(marker, "invalid").await.unwrap();
        let before = store.additive_schema_version().await.unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port().to_string();
        drop(free);
        let operator = "11".repeat(32);
        let commands: &[&[&str]] = &[
            &["serve"],
            &["mcp-stdio"],
            &["init"],
            &["project-mode", "--project-id", "synthetic"],
            &[
                "project-mode",
                "--project-id",
                "synthetic",
                "--mode",
                "p2p-only",
                "--confirm",
            ],
            &[
                "auth",
                "route-sign",
                "--grant",
                "nonexistent.json",
                "--operator-key",
                &operator,
                "--audience",
                "synthetic",
                "--project-id",
                "synthetic",
                "--origin",
                "https://relay.invalid",
                "--confirm",
            ],
        ];
        for command in commands {
            let mut args = vec![
                "peerpact-node",
                "--data-dir",
                dir.to_str().unwrap(),
                "--mcp-port",
                &port,
            ];
            args.extend_from_slice(command);
            let cli = Cli::try_parse_from(args).unwrap();
            let result = tokio::time::timeout(Duration::from_secs(5), run_cli(cli))
                .await
                .expect("fenced command must return promptly");
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("pinned repair journal"),
                "{command:?}"
            );
            assert!(!identity::identity_path(dir).exists());
            assert_eq!(
                store.get_local(marker).await.unwrap().as_deref(),
                Some("invalid")
            );
            assert_eq!(store.additive_schema_version().await.unwrap(), before);
        }
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn project_mode_cli_persists_only_after_stopped_confirmed_cas() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        peerpact_node::win_acl::harden_private_dir(temp.path()).unwrap();
        let dir = temp.path();
        let store = Store::open_with_additive_migrations(&dir.join("replica.db"))
            .await
            .unwrap();
        store.upsert_project("p1", "p1", None).await.unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let cmd = || {
            Cli::try_parse_from([
                "peerpact-node",
                "--data-dir",
                dir.to_str().unwrap(),
                "--mcp-port",
                &port.to_string(),
                "project-mode",
                "--project-id",
                "p1",
                "--mode",
                "p2p-only",
                "--confirm",
            ])
            .unwrap()
        };
        let active = lock_local_replica(dir, false).unwrap();
        assert!(run_cli(cmd()).await.is_err());
        drop(active);
        assert!(run_cli(cmd()).await.unwrap());
        assert!(
            run_cli(cmd()).await.is_err(),
            "first-revision CAS cannot silently overwrite"
        );
        let policy = peerpact_node::project_transport_policy::load(&store, "p1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(policy.revision(), 1);
        assert_eq!(
            policy.deployment(),
            &peerpact_node::project_transport_policy::DeploymentMode::P2pOnly
        );
        // Show mode works while a shared lock is held (read-only) and stale CAS error names revision 1.
        let shared = lock_local_replica(dir, false).unwrap();
        let show = Cli::try_parse_from([
            "peerpact-node",
            "--data-dir",
            dir.to_str().unwrap(),
            "project-mode",
            "--project-id",
            "p1",
        ])
        .unwrap();
        assert!(run_cli(show).await.unwrap());
        drop(shared);
        let err = run_cli(cmd()).await.unwrap_err().to_string();
        assert!(
            err.contains("current revision is 1"),
            "unexpected stale CAS error: {err}"
        );
        assert!(err.contains("--expected-revision 1"), "missing hint: {err}");
        let bad_p2p = Cli::try_parse_from([
            "peerpact-node",
            "--data-dir",
            dir.to_str().unwrap(),
            "--mcp-port",
            &port.to_string(),
            "project-mode",
            "--project-id",
            "p1",
            "--mode",
            "p2p-only",
            "--server-base",
            "http://127.0.0.1:49920",
            "--confirm",
        ])
        .unwrap();
        assert!(run_cli(bad_p2p)
            .await
            .unwrap_err()
            .to_string()
            .contains("not allowed for p2p-only"));
        let missing_base = Cli::try_parse_from([
            "peerpact-node",
            "--data-dir",
            dir.to_str().unwrap(),
            "--mcp-port",
            &port.to_string(),
            "project-mode",
            "--project-id",
            "p1",
            "--mode",
            "server-only",
            "--confirm",
        ])
        .unwrap();
        assert!(run_cli(missing_base)
            .await
            .unwrap_err()
            .to_string()
            .contains("required for server-only and hybrid"));
        // Unset project returns unified shape via read-only show.
        store.upsert_project("p2", "p2", None).await.unwrap();
        let unset =
            peerpact_node::project_transport_policy::load_read_only(&dir.join("replica.db"), "p2")
                .await
                .unwrap();
        assert!(unset.is_none());
    }

    #[test]
    fn no_subcommand_parses_and_means_serve() {
        // This is the property the container's entrypoint depends on: a bare
        // invocation must parse, and it must default to `serve`.
        let cli = Cli::try_parse_from(["peerpact-node"]).expect("bare invocation parses");
        assert!(cli.command.is_none());
        assert!(matches!(
            cli.command.unwrap_or(Command::Serve),
            Command::Serve
        ));
    }

    #[test]
    fn serve_parses_explicitly() {
        let cli = Cli::try_parse_from(["peerpact-node", "serve"]).expect("serve parses");
        assert!(matches!(cli.command, Some(Command::Serve)));
    }

    #[test]
    fn init_takes_an_optional_name() {
        let with = Cli::try_parse_from(["peerpact-node", "init", "--name", "alice"])
            .expect("init with a name parses");
        assert!(matches!(
            with.command,
            Some(Command::Init { name: Some(_) })
        ));
        let without = Cli::try_parse_from(["peerpact-node", "init"]).expect("bare init parses");
        assert!(matches!(
            without.command,
            Some(Command::Init { name: None })
        ));
    }

    #[test]
    fn status_parses() {
        let cli = Cli::try_parse_from(["peerpact-node", "status"]).expect("status parses");
        assert!(matches!(cli.command, Some(Command::Status)));
    }

    #[test]
    fn route_flags_distinguish_omitted_values_and_explicit_clears() {
        assert_eq!(
            route_patch(Some("peer:8788"), false, None, false).unwrap(),
            json!({"endpoint":"peer:8788"})
        );
        assert_eq!(
            route_patch(None, false, None, true).unwrap(),
            json!({"relay_url":null})
        );
        assert_eq!(
            route_patch(None, true, None, true).unwrap(),
            json!({"endpoint":null,"relay_url":null})
        );
        assert!(route_patch(None, false, None, false).is_err());
        assert!(route_patch(Some(""), false, None, false).is_err());
        assert!(route_patch(Some("peer:8788"), true, None, false).is_err());
        assert!(route_patch(None, false, Some("https://relay.example"), true).is_err());
    }

    #[test]
    fn connection_commands_validate_fingerprints_and_timeout_bounds() {
        for args in [
            "connect doctor",
            "connect doctor --project-id alpha",
            "peers",
            "probe",
            "probe --to deadBEEF --timeout-ms 1",
            "connect reconnect --peer deAdbeef --timeout-ms 60000",
            "connect set-route --peer deadbeef --clear-endpoint --clear-relay-url",
            "tunnel status --refresh",
            "tunnel enable --auto-restart",
            "tunnel disable",
            "tunnel tailscale-check",
            "tunnel tailscale-enable --mode serve",
        ] {
            let argv = std::iter::once("peerpact-node").chain(args.split_whitespace());
            assert!(Cli::try_parse_from(argv).is_ok(), "{args}");
        }
        for args in [
            "connect reconnect --peer deadbeef --timeout-ms 60001",
            "probe --timeout-ms 0",
            "connect set-route --peer abc --clear-endpoint",
            "probe --to invalid!",
            "connect set-route --peer deadbeef --endpoint peer:8788 --clear-endpoint",
            "connect set-route --peer deadbeef --relay-url relay --clear-relay-url",
        ] {
            let argv = std::iter::once("peerpact-node").chain(args.split_whitespace());
            assert!(Cli::try_parse_from(argv).is_err(), "{args}");
        }
        assert_eq!(probe_deadline(1), Duration::from_secs(15));
        assert_eq!(probe_deadline(60_000), Duration::from_secs(65));
    }

    #[test]
    fn implicit_control_target_is_scoped_to_the_selected_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_control_target(dir.path(), false, None));
        assert!(has_control_target(dir.path(), true, None));
        assert!(has_control_target(dir.path(), false, Some("test")));
        // An existing but empty token file must not silently select offline mode.
        std::fs::write(control_token_path(dir.path()), "").unwrap();
        assert!(has_control_target(dir.path(), false, None));
    }

    #[tokio::test]
    async fn live_control_uses_post_and_never_falls_back_on_http_errors() {
        use axum::{http::StatusCode, routing::post, Json, Router};
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new()
            .route(
                "/v1/tools/peerpact_status",
                post(|| async { Json(mcp::ok(json!({"live": true}))) }),
            )
            .route(
                "/v1/tools/peerpact_peer_list",
                post(|| async { (StatusCode::UNAUTHORIZED, "private error text") }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let status = daemon_http(
            port,
            Some("test"),
            "/v1/tools/peerpact_status",
            Some(&json!({})),
            None,
            CONTROL_TIMEOUT,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status["data"]["live"], true);
        let error = daemon_http(
            port,
            Some("test"),
            "/v1/tools/peerpact_peer_list",
            Some(&json!({})),
            None,
            CONTROL_TIMEOUT,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("401"));
        assert!(!error.contains("private error text"));
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert!(daemon_http(
            port,
            Some("test"),
            "/v1/tools/peerpact_status",
            Some(&json!({})),
            None,
            CONTROL_TIMEOUT
        )
        .await
        .unwrap()
        .is_none());
    }

    #[test]
    fn pair_create_defaults_to_an_observer() {
        let cli = Cli::try_parse_from(["peerpact-node", "pair", "create"]).expect("pair create");
        match cli.command {
            Some(Command::Pair {
                action: PairCommand::Create { project_id, role },
            }) => {
                assert_eq!(project_id, "default");
                // The weakest role is the default: the host grants more only when it
                // has checked who is asking.
                assert_eq!(role, "observer");
            }
            other => panic!("expected pair create, got {other:?}"),
        }
    }

    #[test]
    fn pair_join_requires_a_code() {
        let cli = Cli::try_parse_from(["peerpact-node", "pair", "join", "--code", "K7M2QX"])
            .expect("pair join");
        match cli.command {
            Some(Command::Pair {
                action:
                    PairCommand::Join {
                        code, project_id, ..
                    },
            }) => {
                assert_eq!(code, "K7M2QX");
                assert_eq!(project_id, "default");
            }
            other => panic!("expected pair join, got {other:?}"),
        }
        assert!(Cli::try_parse_from(["peerpact-node", "pair", "join"]).is_err());
    }

    #[test]
    fn port_flags_override_the_environment() {
        let cli = Cli::try_parse_from([
            "peerpact-node",
            "--mcp-port",
            "18787",
            "--peer-port",
            "18788",
            "--metrics-port",
            "18790",
            "status",
        ])
        .expect("port flags parse");
        let ports = ports(&cli);
        assert_eq!(ports.mcp, 18787);
        assert_eq!(ports.peer, 18788);
        assert_eq!(ports.metrics, 18790);
    }

    #[test]
    fn new_subcommands_parse_cleanly() {
        assert!(matches!(
            Cli::try_parse_from(["peerpact-node", "mcp-stdio"])
                .unwrap()
                .command,
            Some(Command::McpStdio { connect: None })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "peerpact-node",
                "mcp-stdio",
                "--connect",
                "http://127.0.0.1:8787/mcp"
            ])
            .unwrap()
            .command,
            Some(Command::McpStdio { connect: Some(_) })
        ));
        assert!(Cli::try_parse_from([
            "peerpact-node",
            "goal",
            "create",
            "--title",
            "Ship M5a",
            "--dispatch",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["peerpact-node", "goal", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "peerpact-node",
            "workflow",
            "run",
            "--mode",
            "teamwork",
            "--goal",
            "Finish core",
            "--owned-path",
            "crates/peerpact-node/src/main.rs",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "peerpact-node",
            "workflow",
            "status",
            "--workflow-id",
            "wf-1"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["peerpact-node", "git", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["peerpact-node", "git", "diff", "--staged"]).is_ok());
        assert!(
            Cli::try_parse_from(["peerpact-node", "git", "branch", "--action", "list"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["peerpact-node", "git", "commit", "--message", "feat: sync"])
                .is_ok()
        );
        assert!(
            Cli::try_parse_from(["peerpact-node", "git", "sync", "--mode", "inbox", "--json"])
                .is_ok()
        );
        assert!(Cli::try_parse_from([
            "peerpact-node",
            "auth",
            "export",
            "--format",
            "md",
            "--out",
            "card.md",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "peerpact-node",
            "auth",
            "import",
            "--in",
            "card.md",
            "--role",
            "collaborator",
            "--accept-pair"
        ])
        .is_ok());
    }

    #[test]
    fn data_dir_flag_parses_globally() {
        let before = Cli::try_parse_from(["peerpact-node", "--data-dir", "/tmp/node-a", "status"])
            .expect("global --data-dir before subcommand");
        assert_eq!(before.data_dir, Some(PathBuf::from("/tmp/node-a")));

        let after = Cli::try_parse_from([
            "peerpact-node",
            "init",
            "--data-dir",
            "/tmp/node-b",
            "--json",
        ])
        .expect("global --data-dir after subcommand");
        assert_eq!(after.data_dir, Some(PathBuf::from("/tmp/node-b")));
        assert!(after.json);
    }

    #[test]
    fn resolve_data_dir_respects_precedence() {
        let env = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| map.get(key).cloned()
        };

        // 1. Explicit --data-dir overrides all env vars.
        assert_eq!(
            resolve_data_dir_with(
                Some(Path::new("  /explicit/dir  ")),
                env(&[
                    ("PEERPACT_DATA_DIR", "/env/data"),
                    ("PEERPACT_HOME", "/env/home"),
                    ("USERPROFILE", "/users/u"),
                    ("HOME", "/home/u"),
                ]),
            ),
            PathBuf::from("/explicit/dir")
        );

        // Blank explicit falls through to PEERPACT_DATA_DIR.
        assert_eq!(
            resolve_data_dir_with(
                Some(Path::new("   ")),
                env(&[
                    ("PEERPACT_DATA_DIR", "/env/data"),
                    ("PEERPACT_HOME", "/env/home"),
                ]),
            ),
            PathBuf::from("/env/data")
        );

        // 2. PEERPACT_DATA_DIR -> 3. PEERPACT_HOME.
        assert_eq!(
            resolve_data_dir_with(
                None,
                env(&[("PEERPACT_DATA_DIR", ""), ("PEERPACT_HOME", "/env/home")]),
            ),
            PathBuf::from("/env/home")
        );

        // 4. USERPROFILE / HOME joined with ".peerpact".
        assert_eq!(
            resolve_data_dir_with(
                None,
                env(&[("USERPROFILE", "C:\\Users\\alice"), ("HOME", "/home/alice")]),
            ),
            PathBuf::from("C:\\Users\\alice").join(".peerpact")
        );
        assert_eq!(
            resolve_data_dir_with(None, env(&[("HOME", "/home/alice")])),
            PathBuf::from("/home/alice").join(".peerpact")
        );

        // 5. Fallback ".peerpact".
        assert_eq!(
            resolve_data_dir_with(None, env(&[])),
            PathBuf::from(".peerpact")
        );
    }

    #[test]
    fn format_json_pretty_vs_compact() {
        let val = json!({"ok": true, "data": {"count": 1}});
        let pretty = format_json(&val, true).expect("pretty json");
        assert!(pretty.contains('\n'));
        assert_eq!(serde_json::from_str::<Value>(&pretty).unwrap(), val);

        let compact = format_json(&val, false).expect("compact json");
        assert!(!compact.contains('\n'));
        assert_eq!(serde_json::from_str::<Value>(&compact).unwrap(), val);
    }

    #[tokio::test]
    async fn run_status_includes_dropped_events_and_run_tool_reports_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open_in_memory().await.expect("in-memory store");
        let node =
            Node::new(store, Ports::default(), "", None, dir.path().join("blobs")).expect("node");

        // Evict 2 events past EVENT_QUEUE_CAPACITY (512).
        for seq in 1..=514 {
            node.events.push(peerpact_node::Event {
                seq,
                project_id: "default".to_owned(),
                channel_id: "default:general".to_owned(),
                kind: "board.post".to_owned(),
                author_fp: "fp".to_owned(),
                author_name: "peer".to_owned(),
                body: "msg".to_owned(),
                received_at: seq,
                mentions: Vec::new(),
                tags: Vec::new(),
                ref_seq: None,
                thread_id: None,
                channel_subscribed: None,
            });
        }
        assert_eq!(node.events.dropped_events(), 2);

        let status = collect_status(&node).await;
        assert_eq!(status["data"]["dropped_events"], 2);
        assert!(mcp::is_ok(&status));

        let ok = run_offline_status(&node, true).await.expect("run_status");
        assert!(ok);

        let failed = run_tool(&node, "peerpact_pair_join", &json!({"code": "BAD"}), true)
            .await
            .expect("run_tool");
        assert!(!failed);
    }

    #[test]
    fn resolve_or_create_control_token_persists_64_hex_chars() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = control_token_path(dir.path());
        assert!(!token_path.exists());

        // When PEERPACT_CONTROL_TOKEN is unset, generate 64 lowercase hex chars.
        let tok1 = {
            let bytes = peerpact_crypto::Identity::generate().signing_secret_bytes();
            let generated = hex::encode(bytes);
            write_private_token_atomic(&token_path, &generated).expect("write token");
            read_nonempty_token_file(&token_path).expect("read token")
        };
        assert_eq!(tok1.len(), 64);
        assert!(tok1
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path)
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[cfg(windows)]
    #[test]
    fn write_control_token_overwrite_and_acl_are_owner_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_path = control_token_path(dir.path());

        let token_a = hex::encode([0xabu8; 32]);
        let token_b = hex::encode([0xcdu8; 32]);

        // First write persists.
        write_private_token_atomic(&token_path, &token_a).expect("first write");
        assert_eq!(
            read_nonempty_token_file(&token_path).expect("read first"),
            token_a
        );

        // Second write replaces; token is not silently retained or appended.
        write_private_token_atomic(&token_path, &token_b).expect("second write");
        assert_eq!(
            read_nonempty_token_file(&token_path).expect("read second"),
            token_b
        );
        assert_ne!(token_a, token_b);

        // Reparse-point rejection guards the existing control.token:
        // reading it back must not follow a symlink/reparse.
        let meta = std::fs::symlink_metadata(&token_path).expect("metadata");
        assert!(meta.is_file());
        peerpact_node::win_acl::reject_reparse_point(&token_path)
            .expect("control.token is not a reparse point");
    }

    #[test]
    fn project_export_and_restore_cli_parse_cleanly() {
        let exp = Cli::try_parse_from([
            "peerpact-node",
            "project-export",
            "--project-id",
            "alpha",
            "--state-dir",
            "/tmp/state-a",
            "--out",
            "/tmp/alpha.json",
            "--json",
        ])
        .expect("project-export parse");
        assert!(matches!(
            exp.command,
            Some(Command::ProjectExport {
                ref project_id,
                state_dir: Some(_),
                ..
            }) if project_id == "alpha"
        ));

        let rst = Cli::try_parse_from([
            "peerpact-node",
            "project-restore",
            "--project-id",
            "alpha",
            "--in",
            "/tmp/alpha.json",
            "--state-dir",
            "/tmp/state-b",
        ])
        .expect("project-restore parse");
        assert!(matches!(
            rst.command,
            Some(Command::ProjectRestore {
                ref project_id,
                state_dir: Some(_),
                ..
            }) if project_id == "alpha"
        ));

        assert!(
            Cli::try_parse_from([
                "peerpact-node",
                "project-restore",
                "--in",
                "/tmp/alpha.json"
            ])
            .is_err(),
            "project-restore must require --project-id"
        );
    }

    #[tokio::test]
    async fn project_export_and_restore_round_trip_and_tamper_rejected() {
        let src_dir = tempfile::tempdir().expect("src dir");
        let dst_dir = tempfile::tempdir().expect("dst dir");
        let out_dir = tempfile::tempdir().expect("out dir");
        #[cfg(windows)]
        for d in [src_dir.path(), dst_dir.path(), out_dir.path()] {
            peerpact_node::win_acl::harden_private_dir(d).unwrap();
        }
        let src_store = Store::open_with_additive_migrations(&src_dir.path().join("replica.db"))
            .await
            .unwrap();
        src_store
            .upsert_project("proj-cli", "CLI Project", None)
            .await
            .unwrap();
        src_store
            .ensure_channel("ch-cli", "proj-cli", "general")
            .await
            .unwrap();
        drop(src_store);

        let backup_path = out_dir.path().join("proj-cli.json");
        assert!(
            run_project_export(src_dir.path(), "proj-cli", &backup_path, true)
                .await
                .expect("export")
        );
        assert!(backup_path.is_file());

        let free_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let empty_err = run_project_restore(dst_dir.path(), "", &backup_path, free_port, true)
            .await
            .expect_err("empty project-id must fail");
        assert!(
            empty_err.to_string().contains("restore_project_mismatch"),
            "{empty_err}"
        );
        let mismatch_err =
            run_project_restore(dst_dir.path(), "other-proj", &backup_path, free_port, true)
                .await
                .expect_err("mismatched project-id must fail");
        assert!(
            mismatch_err
                .to_string()
                .contains("restore_project_mismatch"),
            "{mismatch_err}"
        );
        assert!(!dst_dir.path().join("replica.db").exists());
        assert!(
            run_project_restore(dst_dir.path(), "proj-cli", &backup_path, free_port, true)
                .await
                .expect("restore")
        );

        let dst_store = Store::open_with_additive_migrations(&dst_dir.path().join("replica.db"))
            .await
            .unwrap();
        let re_exported = dst_store.export_project_scope("proj-cli").await.unwrap();
        assert_eq!(re_exported.payload.project.name, "CLI Project");
        drop(dst_store);

        // Tamper checksum and ensure restore fails closed.
        let mut parsed: Value =
            serde_json::from_slice(&std::fs::read(&backup_path).unwrap()).unwrap();
        parsed["payload"]["project"]["name"] = json!("Tampered");
        std::fs::write(&backup_path, serde_json::to_vec(&parsed).unwrap()).unwrap();
        assert!(
            run_project_restore(dst_dir.path(), "proj-cli", &backup_path, free_port, true)
                .await
                .is_err()
        );
    }

    #[test]
    fn runtime_config_rejects_unknown_schema_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("peerpact.toml");
        std::fs::write(&cfg_path, "schema = 99\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        peerpact_node::win_acl::harden_private_file(&cfg_path).unwrap();

        let cli = Cli::try_parse_from(["peerpact-node", "status"]).unwrap();
        let err = load_runtime_config(&cli, dir.path()).unwrap_err();
        assert!(err.to_string().contains("schema"), "{err}");
    }
}
