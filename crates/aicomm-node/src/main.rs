//! The `aicomm-node` binary.
//!
//! Three surfaces, one process: the loopback control API on 8787, the loopback
//! metrics API on 8790, and the peer listener on 8788. If the peer listener cannot
//! bind, the node still comes up — board, sync and the local tool surface all work
//! offline, and the outbox holds whatever could not be sent. That is the
//! `OfflineOutbox` state, not a failure.
//!
//! The CLI exists so the container's `entrypoint.sh` and a shell user both work. A
//! bare `aicomm-node` with no subcommand runs [`Command::Serve`], because that is
//! what the image's entrypoint invokes and a container that refuses to start
//! without an argument is a broken image, not a careful one. Every other subcommand
//! is a thin wrapper over the same [`Node`] the MCP surface drives, so a shell and
//! an agent cannot disagree about what a command does.

use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use aicomm_node::identity;
use aicomm_node::server::{dispatch, serve_control, serve_metrics, ApiState};
use aicomm_node::tools::{Node, Ports};
use aicomm_node::workflow;
use aicomm_store::Store;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

/// The ai-comm node: one process, three surfaces.
#[derive(Debug, Parser)]
#[command(name = "aicomm-node", version, about, long_about = None)]
struct Cli {
    /// The subcommand. Absent means `serve`, so a bare invocation starts the node.
    #[command(subcommand)]
    command: Option<Command>,

    /// Override the MCP port (8787).
    #[arg(long, global = true)]
    mcp_port: Option<u16>,

    /// Override the peer port (8788).
    #[arg(long, global = true)]
    peer_port: Option<u16>,

    /// Override the metrics port (8790).
    #[arg(long, global = true)]
    metrics_port: Option<u16>,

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
        /// A display alias, stored in `local_device` for `ai_comm_status`.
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
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();
    let cli = Cli::parse();
    let ports = ports(&cli);
    let data_dir = data_dir();
    std::fs::create_dir_all(&data_dir)?;

    let store = Store::open(&data_dir.join("replica.db")).await?;
    // The identity is loaded from disk, not regenerated: a node that minted a fresh
    // fingerprint on every boot would invalidate every peer's pin and every signature
    // it ever published.
    let (identity, device_fp) = identity::load_or_create(&identity::identity_path(&data_dir))?;
    // Mirror the fingerprint into `local_device` so a caller that only has the store
    // (the container's healthcheck, a diagnostic script) can still read it.
    if store.get_local(identity::DEVICE_FP_KEY).await? != Some(device_fp.clone()) {
        store.set_local(identity::DEVICE_FP_KEY, &device_fp).await?;
    }

    let workspace_root = std::env::var("AI_COMM_WORKSPACE")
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
    if std::env::var("AI_COMM_KILL_SWITCH").as_deref() == Ok("1") {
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

    let _ = cli.json;
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve(node, &ports, &device_fp).await,
        Command::McpStdio { connect } => run_mcp_stdio(node, connect.as_deref()).await,
        Command::Init { name } => run_init(&node, name.as_deref()).await,
        Command::Status => run_status(&node).await,
        Command::Pair { action } => match action {
            PairCommand::Create { project_id, role } => {
                run_json(&node, "ai_comm_pair_create", &{
                    serde_json::json!({"project_id": project_id, "role": role})
                })
                .await
            }
            PairCommand::Join { code, project_id } => {
                run_json(&node, "ai_comm_pair_join", &{
                    serde_json::json!({"code": code, "project_id": project_id})
                })
                .await
            }
        },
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
                run_json(
                    &node,
                    "ai_comm_goal_create",
                    &json!({
                        "title": title,
                        "project_id": project_id,
                        "description": description,
                        "workflow_mode": workflow_mode,
                        "parent_goal_id": parent_goal_id,
                        "assigned_to": assigned_to,
                        "dispatch": dispatch,
                    }),
                )
                .await
            }
            GoalCommand::List { project_id, state } => {
                run_json(
                    &node,
                    "ai_comm_goal_list",
                    &json!({
                        "project_id": project_id,
                        "state": state,
                    }),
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
                run_json(
                    &node,
                    "ai_comm_workflow_run",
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
                )
                .await
            }
            WorkflowCommand::Status {
                workflow_id,
                project_id,
            } => {
                run_json(
                    &node,
                    "ai_comm_workflow_status",
                    &json!({
                        "workflow_id": workflow_id,
                        "project_id": project_id,
                    }),
                )
                .await
            }
        },
        Command::Git { action } => match action {
            GitCommand::Status { project_id } => {
                run_json(
                    &node,
                    "ai_comm_git_status",
                    &json!({"project_id": project_id}),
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
                run_json(
                    &node,
                    "ai_comm_git_diff",
                    &json!({
                        "staged": staged,
                        "base_ref": base_ref,
                        "head_ref": head_ref,
                        "paths": paths,
                        "max_bytes": max_bytes,
                    }),
                )
                .await
            }
            GitCommand::Branch {
                action,
                name,
                start_point,
                force,
            } => {
                run_json(
                    &node,
                    "ai_comm_git_branch",
                    &json!({
                        "action": action,
                        "name": name,
                        "start_point": start_point,
                        "force": force,
                    }),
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
                run_json(
                    &node,
                    "ai_comm_git_commit",
                    &json!({
                        "message": message,
                        "paths": paths,
                        "author_name": author_name,
                        "author_email": author_email,
                        "allow_secret_consent": allow_secret_consent,
                    }),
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
                run_json(
                    &node,
                    "ai_comm_git_sync",
                    &json!({
                        "mode": mode,
                        "project_id": project_id,
                        "target_branch": target_branch,
                        "base_ref": base_ref,
                        "to": to,
                        "apply_patch": apply_patch,
                        "bundle_hash": bundle_hash,
                    }),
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
                run_json(
                    &node,
                    "ai_comm_auth_export",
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
                run_json(
                    &node,
                    "ai_comm_auth_import",
                    &json!({
                        "path": in_path.map(|p| p.display().to_string()),
                        "content": content,
                        "format": format,
                        "role": role,
                        "accept_pair": accept_pair,
                    }),
                )
                .await
            }
        },
    }
}

/// Bring the three surfaces up and wait for one to stop or for Ctrl-C.
async fn serve(
    node: Node,
    ports: &Ports,
    device_fp: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Err(code) = node.restore_event_cursor().await {
        tracing::warn!(code = code.as_str(), "failed to restore event cursor");
    }
    let shared = Arc::new(node);
    let state = ApiState::new(Arc::clone(&shared));
    let control_addr = loopback(ports.mcp, "AI_COMM_PORT_MCP")?;
    let metrics_addr = loopback(ports.metrics, "AI_COMM_PORT_METRICS")?;

    // The peer listener and the relay client are best-effort by design: a taken port
    // is the documented `OfflineOutbox` transition, not a reason to refuse to start.
    let peer = aicomm_node::peer::server::spawn(Arc::clone(&shared)).await;
    shared.set_listening(!peer.tasks.is_empty());

    tracing::info!(
        device_fp = %device_fp,
        control = %control_addr,
        metrics = %metrics_addr,
        peer_port = ports.peer,
        transport = %shared
            .transport_state()
            .0
            .kind()
            .map_or("offline_outbox", |kind| kind.as_str()),
        "ai-comm node starting"
    );

    let mut control = tokio::spawn(serve_control(state.clone(), control_addr));
    // The peer handles are held, not awaited: dropping them would stop the listeners.
    let peer_tasks = peer.tasks;
    let mut metrics = tokio::spawn(serve_metrics(state.clone(), metrics_addr));

    let maintenance_node = Arc::clone(&shared);
    let maintenance_interval_s = std::env::var("AI_COMM_MAINTENANCE_INTERVAL_S")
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
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown requested");
        }
    }

    maintenance.abort();
    control.abort();
    metrics.abort();
    for handle in peer_tasks {
        handle.abort();
    }
    Ok(())
}

/// Serve newline-delimited JSON-RPC 2.0 MCP messages on stdin/stdout.
async fn run_mcp_stdio(
    node: Node,
    connect: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let connect_url = connect.map(normalise_mcp_connect_url);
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
            match http.post(url).json(&request).send().await {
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
async fn run_init(node: &Node, name: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(name) = name {
        node.store.set_local("alias", name).await?;
    }
    print_json(&serde_json::json!({
        "device_fp": node.device_fp,
        "identity": node.public_identity(),
        "alias": name,
        "initialised": true,
    }));
    Ok(())
}

/// Print `ai_comm_status` as JSON.
async fn run_status(node: &Node) -> Result<(), Box<dyn std::error::Error>> {
    let status = node.call("ai_comm_status", &serde_json::json!({})).await;
    print_json(&status);
    Ok(())
}

/// Call one tool and print its result.
async fn run_json(node: &Node, tool: &str, args: &Value) -> Result<(), Box<dyn std::error::Error>> {
    let result = node.call(tool, args).await;
    print_json(&result);
    Ok(())
}

/// Write one JSON value to stdout, one line, then a newline.
///
/// `print_stdout` is a lint this crate keeps on for library code; a binary whose
/// whole job is to report to a shell has to write to stdout, so the allow is scoped
/// to this one function rather than the crate.
#[allow(clippy::print_stdout)]
fn print_json(value: &Value) {
    println!("{value}");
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

/// Read `AI_COMM_LOG_LEVEL`, defaulting to `info`.
fn init_tracing() {
    let level = std::env::var("AI_COMM_LOG_LEVEL").unwrap_or_else(|_| "info".to_owned());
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

/// The state directory: `AI_COMM_DATA_DIR`, else `$HOME/.aicomm`.
fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("AI_COMM_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(home) = std::env::var("AI_COMM_HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home);
        }
    }
    let base = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_owned());
    PathBuf::from(base).join(".aicomm")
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
        let cli = Cli::try_parse_from(["aicomm-node"]).expect("bare invocation parses");
        assert!(cli.command.is_none());
        assert!(matches!(
            cli.command.unwrap_or(Command::Serve),
            Command::Serve
        ));
    }

    #[test]
    fn serve_parses_explicitly() {
        let cli = Cli::try_parse_from(["aicomm-node", "serve"]).expect("serve parses");
        assert!(matches!(cli.command, Some(Command::Serve)));
    }

    #[test]
    fn init_takes_an_optional_name() {
        let with = Cli::try_parse_from(["aicomm-node", "init", "--name", "alice"])
            .expect("init with a name parses");
        assert!(matches!(
            with.command,
            Some(Command::Init { name: Some(_) })
        ));
        let without = Cli::try_parse_from(["aicomm-node", "init"]).expect("bare init parses");
        assert!(matches!(
            without.command,
            Some(Command::Init { name: None })
        ));
    }

    #[test]
    fn status_parses() {
        let cli = Cli::try_parse_from(["aicomm-node", "status"]).expect("status parses");
        assert!(matches!(cli.command, Some(Command::Status)));
    }

    #[test]
    fn pair_create_defaults_to_an_observer() {
        let cli = Cli::try_parse_from(["aicomm-node", "pair", "create"]).expect("pair create");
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
        let cli = Cli::try_parse_from(["aicomm-node", "pair", "join", "--code", "K7M2QX"])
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
        assert!(Cli::try_parse_from(["aicomm-node", "pair", "join"]).is_err());
    }

    #[test]
    fn port_flags_override_the_environment() {
        let cli = Cli::try_parse_from([
            "aicomm-node",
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
            Cli::try_parse_from(["aicomm-node", "mcp-stdio"])
                .unwrap()
                .command,
            Some(Command::McpStdio { connect: None })
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "aicomm-node",
                "mcp-stdio",
                "--connect",
                "http://127.0.0.1:8787/mcp"
            ])
            .unwrap()
            .command,
            Some(Command::McpStdio { connect: Some(_) })
        ));
        assert!(Cli::try_parse_from([
            "aicomm-node",
            "goal",
            "create",
            "--title",
            "Ship M5a",
            "--dispatch",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["aicomm-node", "goal", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "aicomm-node",
            "workflow",
            "run",
            "--mode",
            "teamwork",
            "--goal",
            "Finish core",
            "--owned-path",
            "crates/aicomm-node/src/main.rs",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "aicomm-node",
            "workflow",
            "status",
            "--workflow-id",
            "wf-1"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["aicomm-node", "git", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["aicomm-node", "git", "diff", "--staged"]).is_ok());
        assert!(Cli::try_parse_from(["aicomm-node", "git", "branch", "--action", "list"]).is_ok());
        assert!(
            Cli::try_parse_from(["aicomm-node", "git", "commit", "--message", "feat: sync"])
                .is_ok()
        );
        assert!(
            Cli::try_parse_from(["aicomm-node", "git", "sync", "--mode", "inbox", "--json"])
                .is_ok()
        );
        assert!(Cli::try_parse_from([
            "aicomm-node",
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
            "aicomm-node",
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
}
