//! The `peerpact-relay` binary.
//!
//! Surfaces on `0.0.0.0:${PEERPACT_PORT_PEER:-8788}`:
//!
//! * `GET  /health` — what the container healthcheck and any operator use to
//!   answer "is the relay alive".
//! * `POST /v1/relay/register` — claim a `(project_id, peer)` mailbox (Ed25519 signed).
//! * `POST /v1/relay/submit` — hand over one sealed frame (Ed25519 signed).
//! * `GET  /v1/relay/drain?project_id=<p>&peer=<fp>` — read unacked frames for a mailbox.
//! * `POST /v1/relay/ack` — advance `delivered_watermark` and prune acked frames.
//! * `GET  /v1/relay/ws?project_id=<p>&peer=<fp>` — the same frames, pushed on arrival.
//!
//! The relay binds every interface on purpose: it is the component peers behind
//! NAT must reach. It holds no key and stores no plaintext, so exposing it costs
//! nothing that the ciphertext does not already expose.
//!
//! `serve` is the default subcommand, so `peerpact-relay` with no arguments and
//! `peerpact-relay serve --port 8788` do the same thing and the container
//! entrypoint keeps working unchanged.

use std::net::SocketAddr;

use clap::{Parser, Subcommand};

use peerpact_relay::{relay_router, Relay, RelayAuthConfig, DEFAULT_PORT};

/// The relay binary's arguments.
#[derive(Debug, Parser)]
#[command(
    name = "peerpact-relay",
    version,
    about = "Opaque ciphertext relay for PeerPact",
    subcommand_negates_reqs = true
)]
struct Cli {
    /// What to do; defaults to `serve`.
    #[command(subcommand)]
    command: Option<Command>,

    /// Port to serve on when no subcommand is given.
    #[arg(long, global = true)]
    port: Option<u16>,
}

/// The relay's subcommands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the relay surface. This is the default.
    Serve {
        /// Port to bind on every interface.
        #[arg(long)]
        port: Option<u16>,
    },
    /// Print the port the relay would bind and exit.
    Probe {
        /// Port to report.
        #[arg(long)]
        port: Option<u16>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();
    let cli = Cli::parse();
    let port = match cli.command {
        Some(Command::Serve { port }) => resolve_port(port.or(cli.port)),
        Some(Command::Probe { port }) => {
            let port = resolve_port(port.or(cli.port));
            tracing::info!(port, addr = %format!("0.0.0.0:{port}"), "relay probe");
            return Ok(());
        }
        None => resolve_port(cli.port),
    };

    let auth = RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: resolve_bearer_token(),
    };
    let relay = if let Some(directory) = std::env::var_os("PEERPACT_RELAY_STATE_DIR") {
        if directory.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "PEERPACT_RELAY_STATE_DIR is empty",
            )
            .into());
        }
        Relay::with_persistence(auth, std::path::Path::new(&directory))?
    } else {
        Relay::with_auth(auth)
    };
    let addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, role = "relay", "peerpact-relay listening");

    axum::serve(listener, relay_router(relay)).await?;
    Ok(())
}

fn resolve_bearer_token() -> Option<String> {
    parse_bearer_token(std::env::var("PEERPACT_RELAY_TOKEN").ok().as_deref())
}

fn parse_bearer_token(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
}

/// The explicit flag wins, then `PEERPACT_PORT_PEER`, then the spec default.
fn resolve_port(explicit: Option<u16>) -> u16 {
    explicit
        .filter(|port| *port != 0)
        .or_else(|| {
            std::env::var("PEERPACT_PORT_PEER")
                .ok()
                .and_then(|raw| raw.trim().parse::<u16>().ok())
                .filter(|port| *port != 0)
        })
        .unwrap_or(DEFAULT_PORT)
}

/// Read `PEERPACT_LOG_LEVEL`, defaulting to `info`.
fn init_tracing() {
    let level = std::env::var("PEERPACT_LOG_LEVEL").unwrap_or_else(|_| "info".to_owned());
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Harmless if a subscriber is already installed.
    let _installed = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_arguments_parses_to_no_subcommand() {
        let cli = Cli::try_parse_from(["peerpact-relay"]).expect("parse");
        assert!(cli.command.is_none());
        assert!(cli.port.is_none());
    }

    #[test]
    fn serve_accepts_a_port() {
        let cli =
            Cli::try_parse_from(["peerpact-relay", "serve", "--port", "9999"]).expect("parse");
        match cli.command {
            Some(Command::Serve { port }) => assert_eq!(port, Some(9999)),
            other => panic!("expected serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_without_a_port_is_fine() {
        let cli = Cli::try_parse_from(["peerpact-relay", "serve"]).expect("parse");
        match cli.command {
            Some(Command::Serve { port }) => assert!(port.is_none()),
            other => panic!("expected serve, got {other:?}"),
        }
    }

    #[test]
    fn an_explicit_port_beats_the_default() {
        assert_eq!(resolve_port(Some(4321)), 4321);
    }

    #[test]
    fn port_zero_falls_back_to_the_default() {
        assert_eq!(resolve_port(Some(0)), DEFAULT_PORT);
    }

    #[test]
    fn empty_bearer_token_is_treated_as_none() {
        assert_eq!(parse_bearer_token(None), None);
        assert_eq!(parse_bearer_token(Some("")), None);
        assert_eq!(parse_bearer_token(Some("   ")), None);
        assert_eq!(
            parse_bearer_token(Some("  secret-tok  ")),
            Some("secret-tok".to_owned())
        );
    }
}
