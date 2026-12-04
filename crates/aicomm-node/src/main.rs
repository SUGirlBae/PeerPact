//! The `aicomm-node` binary.
//!
//! Starts the three surfaces described by the spec: the loopback control API on
//! 8787, the loopback metrics API on 8790, and the peer listener on 8788. If the
//! peer listener cannot bind, the node still comes up: board, sync and the local
//! tool surface all work offline, and the outbox holds whatever could not be
//! sent. That is the `OfflineOutbox` state, not a failure.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use aicomm_node::server::{serve_control, serve_metrics, ApiState};
use aicomm_node::tools::{Node, Ports};
use aicomm_store::Store;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    let ports = Ports::from_env();
    let data_dir = data_dir();
    std::fs::create_dir_all(&data_dir)?;

    let store = Store::open(&data_dir.join("replica.db")).await?;
    let device_fp = device_fingerprint(&store).await?;
    let workspace_root = std::env::var("AI_COMM_WORKSPACE")
        .ok()
        .map(PathBuf::from)
        .filter(|path| path.is_dir());

    let node = Node::new(
        store,
        ports.clone(),
        device_fp.clone(),
        workspace_root,
        data_dir.join("blobs"),
    )?;

    // A restart must not silently un-kill a node the operator stopped.
    node.kill_switch.restore(&node.store).await?;
    if std::env::var("AI_COMM_KILL_SWITCH").as_deref() == Ok("1") {
        node.kill_switch.engage();
        node.kill_switch.persist(&node.store).await?;
    }

    let state = ApiState::new(Arc::new(node));
    let control_addr: SocketAddr = format!("127.0.0.1:{}", ports.mcp)
        .parse()
        .map_err(|_| format!("AI_COMM_PORT_MCP={} is not a port", ports.mcp))?;
    let metrics_addr: SocketAddr = format!("127.0.0.1:{}", ports.metrics)
        .parse()
        .map_err(|_| format!("AI_COMM_PORT_METRICS={} is not a port", ports.metrics))?;

    tracing::info!(
        device_fp = %device_fp,
        control = %control_addr,
        metrics = %metrics_addr,
        peer_port = ports.peer,
        "ai-comm node starting"
    );

    let control = tokio::spawn(serve_control(state.clone(), control_addr));
    let metrics = tokio::spawn(serve_metrics(state.clone(), metrics_addr));

    tokio::select! {
        outcome = control => match outcome {
            Ok(Ok(())) => tracing::warn!("control surface stopped"),
            Ok(Err(err)) => tracing::error!(%err, "control surface failed"),
            Err(err) => tracing::error!(%err, "control task panicked"),
        },
        outcome = metrics => match outcome {
            Ok(Ok(())) => tracing::warn!("metrics surface stopped"),
            Ok(Err(err)) => tracing::error!(%err, "metrics surface failed"),
            Err(err) => tracing::error!(%err, "metrics task panicked"),
        },
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown requested");
        }
    }

    Ok(())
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

/// The device fingerprint, generated once and then read back.
///
/// Stored in `local_device` rather than in a file of its own so the node has one
/// thing to back up, and so `ai_comm_status` can report it after a restart.
async fn device_fingerprint(store: &Store) -> Result<String, aicomm_store::StoreError> {
    const KEY: &str = "device_fp";
    if let Some(existing) = store.get_local(KEY).await? {
        return Ok(existing);
    }
    let identity = aicomm_crypto::Identity::generate();
    let fingerprint = identity.fingerprint().to_hex();
    store.set_local(KEY, &fingerprint).await?;
    Ok(fingerprint)
}
