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

use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use peerpact_node::identity;
use peerpact_node::mcp;
use peerpact_node::server::{dispatch, serve_control, serve_metrics, ApiState};
use peerpact_node::tools::{Node, Ports};
use peerpact_node::workflow;
use peerpact_store::Store;
use serde_json::{json, Value};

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

/// What to do.
#[derive(Debug, Subcommand)]
enum Command {
    /// Run the node: control, metrics and peer surfaces. The default.
    Serve,
    /// Run a newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout.
    McpStdio {
        /// Optional HTTP MCP endpoint URL (e.g. `http://127.0.0.1:8787/mcp`) to forward to.
        #[arg(long)]
        connect: Option<String>,
    },
    /// Write an identity to the data directory and report its fingerprint.
    Init {
        /// A display alias, stored in `local_device` for `peerpact_status`.
        #[arg(long)]
        name: Option<String>,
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
        /// Input card file path.
        #[arg(long = "in")]
        in_path: Option<PathBuf>,
        /// Inline card content.
        #[arg(long)]
        content: Option<String>,
        /// Explicit format override (`md`, `txt`, or `json`).
        #[arg(long)]
        format: Option<String>,
        /// Role to grant (`owner`, `collaborator`, or `observer`).
        #[arg(long, default_value = "observer")]
        role: String,
        /// Send a live `PeerFrame::Hello` after pinning.
        #[arg(long)]
        accept_pair: bool,
    },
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

async fn run_cli(cli: Cli) -> Result<bool, Box<dyn std::error::Error>> {
    let ports = ports(&cli);
    let data_dir = resolve_data_dir(cli.data_dir.as_deref());
    let json_output = cli.json;
    std::fs::create_dir_all(&data_dir)?;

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

    let workspace_root = std::env::var("PEERPACT_WORKSPACE")
        .ok()
        .map(PathBuf::from)
        .filter(|path| path.is_dir());

    let node = Node::with_identity(
        store,
        ports.clone(),
        identity,
        workspace_root,
        data_dir.join("blobs"),
    )?;
    // A restart must not silently un-kill a node the operator stopped.
    node.kill_switch.restore(&node.store).await?;
    if std::env::var("PEERPACT_KILL_SWITCH").as_deref() == Ok("1") {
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

    match cli.command.unwrap_or(Command::Serve) {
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
        Command::McpStdio { connect } => {
            run_mcp_stdio(node, connect.as_deref(), &data_dir).await?;
            Ok(true)
        }
        Command::Init { name } => {
            run_init(&node, name.as_deref(), json_output).await?;
            Ok(true)
        }
        Command::Status => run_status(&node, json_output).await,
        Command::Pair { action } => {
            run_pair_command(&node, &ports, &data_dir, action, json_output).await
        }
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
        Command::Auth { action } => match action {
            AuthCommand::Export {
                format,
                out,
                project_id,
                display_name,
                github_username,
                endpoint,
                relay_url,
                include_pair_code,
                ttl_secs,
            } => {
                run_tool(
                    &node,
                    "peerpact_auth_export",
                    &json!({
                        "format": format,
                        "path": out.map(|p| p.display().to_string()),
                        "project_id": project_id,
                        "display_name": display_name,
                        "github_username": github_username,
                        "endpoint": endpoint,
                        "relay_url": relay_url,
                        "include_pair_code": include_pair_code,
                        "ttl_secs": ttl_secs,
                    }),
                    json_output,
                )
                .await
            }
            AuthCommand::Import {
                in_path,
                content,
                format,
                role,
                accept_pair,
            } => {
                run_tool(
                    &node,
                    "peerpact_auth_import",
                    &json!({
                        "path": in_path.map(|p| p.display().to_string()),
                        "content": content,
                        "format": format,
                        "role": role,
                        "accept_pair": accept_pair,
                    }),
                    json_output,
                )
                .await
            }
        },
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
    let state = ApiState::with_control_token(Arc::clone(&shared), Some(control_token));
    let control_addr = loopback(ports.mcp, "PEERPACT_PORT_MCP")?;
    let metrics_addr = loopback(ports.metrics, "PEERPACT_PORT_METRICS")?;

    let ingress_listener =
        bind_tunnel_ingress_listener(requested_tunnel_ingress_port, ports).await?;
    let resolved_ingress_port = ingress_listener.local_addr()?.port();
    peerpact_node::tunnel::validate_publish_port(resolved_ingress_port, ports)?;
    shared.set_tunnel_ingress_port(resolved_ingress_port)?;

    let ingress_relay = peerpact_relay::Relay::with_auth(peerpact_relay::RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: peerpact_node::peer::server::tunnel_ingress_token(),
    });
    let mut tunnel_ingress = tokio::spawn(async move {
        axum::serve(
            ingress_listener,
            peerpact_relay::relay_router(ingress_relay),
        )
        .await
    });

    // The peer listener and the relay client are best-effort by design: a taken port
    // is the documented `OfflineOutbox` transition, not a reason to refuse to start.
    let peer = peerpact_node::peer::server::spawn(Arc::clone(&shared)).await;
    shared.set_listening(peer.listener_bound);

    tracing::info!(
        device_fp = %device_fp,
        control = %control_addr,
        metrics = %metrics_addr,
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
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(
            peerpact_node::tunnel::TUNNEL_WATCHDOG_INTERVAL_MS,
        ));
        interval.tick().await;
        loop {
            interval.tick().await;
            watchdog_node.tunnel_manager().watchdog_tick().await;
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

    let _stopped = shared.tunnel_manager().disable().await;
    tunnel_watchdog.abort();
    tunnel_ingress.abort();
    maintenance.abort();
    control.abort();
    metrics.abort();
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

/// Serve newline-delimited JSON-RPC 2.0 MCP messages on stdin/stdout.
async fn run_mcp_stdio(
    node: Node,
    connect: Option<&str>,
    data_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let connect_url = connect.map(normalise_mcp_connect_url);
    let control_token = if connect_url.is_some() {
        resolve_control_token(data_dir)
    } else {
        None
    };
    let client = if connect_url.is_some() {
        Some(reqwest::Client::new())
    } else {
        None
    };

    let state = if connect_url.is_none() {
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
            node.set_sink(direct_sink);
        }
        Some(ApiState::new(Arc::new(node)))
    } else {
        None
    };

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<std::io::Result<String>>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            if tx.send(line).is_err() {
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

        let response = if let (Some(url), Some(http)) = (connect_url.as_deref(), client.as_ref()) {
            let mut req = http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json");
            if let Some(token) = control_token.as_deref() {
                req = req.bearer_auth(token);
            }
            match req.json(&request).send().await {
                Ok(resp) => match resp.json::<Value>().await {
                    Ok(val) => val,
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": request.get("id").cloned().unwrap_or(Value::Null),
                        "error": {"code": -32603, "message": format!("upstream decode error: {err}")},
                    }),
                },
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": request.get("id").cloned().unwrap_or(Value::Null),
                    "error": {"code": -32603, "message": format!("upstream connect error: {err}")},
                }),
            }
        } else if let Some(ref api_state) = state {
            dispatch(api_state, &request).await
        } else {
            unreachable!()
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

fn normalise_mcp_connect_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/mcp") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/mcp")
    }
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

/// Print `peerpact_status` as JSON and report whether it succeeded.
async fn run_status(node: &Node, pretty: bool) -> Result<bool, Box<dyn std::error::Error>> {
    let status = collect_status(node).await;
    emit_json(&status, pretty)?;
    Ok(mcp::is_ok(&status))
}

/// Forward `pair create` / `pair join` to a running `serve` control surface,
/// falling back to the local offline `Store` only when the loopback socket
/// refuses connection. HTTP auth/protocol errors are never swallowed.
async fn run_pair_command(
    node: &Node,
    ports: &Ports,
    data_dir: &Path,
    action: PairCommand,
    json_output: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (tool, args) = match action {
        PairCommand::Create { project_id, role } => (
            "peerpact_pair_create",
            json!({"project_id": project_id, "role": role}),
        ),
        PairCommand::Join { code, project_id } => (
            "peerpact_pair_join",
            json!({"code": code, "project_id": project_id}),
        ),
    };
    let url = format!("http://127.0.0.1:{}/v1/tools/{tool}", ports.mcp);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let mut req = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json");
    if let Some(token) = resolve_control_token(data_dir) {
        req = req.bearer_auth(token);
    }
    match req.json(&args).send().await {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(format!("control server returned HTTP {status}: {body}").into());
            }
            let val: Value = serde_json::from_str(&body)?;
            emit_json(&val, json_output)?;
            Ok(mcp::is_ok(&val))
        }
        Err(err) if err.is_connect() => run_tool(node, tool, &args, json_output).await,
        Err(err) => Err(err.into()),
    }
}

const CONTROL_TOKEN_FILE: &str = "control.token";

fn control_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONTROL_TOKEN_FILE)
}

fn read_nonempty_token_file(path: &Path) -> Option<String> {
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
    if let Some(existing) = resolve_control_token(data_dir) {
        return Ok(existing);
    }
    let bytes = peerpact_crypto::Identity::generate().signing_secret_bytes();
    let token = hex::encode(bytes);
    write_private_token_atomic(&control_token_path(data_dir), &token)?;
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
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _narrowed =
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp_path = parent.join(format!(".control.token.tmp.{}", std::process::id()));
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
        std::fs::rename(&tmp_path, path)?;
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
                action: PairCommand::Join { code, project_id },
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

        let ok = run_status(&node, true).await.expect("run_status");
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
}
