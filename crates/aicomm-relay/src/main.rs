//! The `aicomm-relay` binary.
//!
//! One surface: `GET /health` on `0.0.0.0:${AI_COMM_PORT_PEER:-8788}`, which the
//! container healthcheck and any operator use to answer "is the relay alive".
//! Everything else the relay does is outbound forwarding, which lives in the
//! library so it can be tested without a socket.
//!
//! The relay binds every interface on purpose: it is the component peers behind
//! NAT must reach. It holds no key and stores no plaintext, so exposing it costs
//! nothing that the ciphertext does not already expose.

use std::net::SocketAddr;

use aicomm_relay::{health_router, DEFAULT_PORT};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();
    let port = std::env::var("AI_COMM_PORT_PEER")
        .ok()
        .and_then(|raw| raw.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .unwrap_or(DEFAULT_PORT);
    let addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, role = "relay", "aicomm-relay listening");

    axum::serve(listener, health_router()).await?;
    Ok(())
}

/// Read `AI_COMM_LOG_LEVEL`, defaulting to `info`.
fn init_tracing() {
    let level = std::env::var("AI_COMM_LOG_LEVEL").unwrap_or_else(|_| "info".to_owned());
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Harmless if a subscriber is already installed.
    let _installed = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}
