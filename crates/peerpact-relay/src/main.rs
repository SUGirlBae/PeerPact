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
//! The legacy relay binds every interface on purpose: it is the component peers behind
//! NAT must reach. It holds no key and stores no plaintext, so exposing it costs
//! nothing that the ciphertext does not already expose.
//!
//! `serve` is the default subcommand, so `peerpact-relay` with no arguments and
//! `peerpact-relay serve --port 8788` do the same thing and the container
//! entrypoint keeps working unchanged. The explicit `server` profile is
//! different: loopback only, mandatory private durable state and bearer.
//! Use an authenticated SSH forward or external TLS termination.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};

use peerpact_relay::{
    export_local_opaque_transport_archive, relay_router, ArchivePolicy, Relay, RelayAuthConfig,
    DEFAULT_PORT,
};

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
        /// Port to bind on every interface unless --bind is provided.
        #[arg(long)]
        port: Option<u16>,
        /// Numeric address for the legacy relay (defaults to 0.0.0.0).
        #[arg(long)]
        bind: Option<IpAddr>,
    },
    /// Private persistent transport-server profile (loopback + external TLS/SSH).
    /// This is an opaque relay, not a project archive or coordinator.
    Server {
        /// Port on the local listener (defaults to PEERPACT_PORT_PEER / 8788).
        #[arg(long)]
        port: Option<u16>,
        /// Numeric loopback only. Remote access must terminate TLS externally
        /// or use an authenticated SSH forward.
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
        /// Explicit dedicated private durable state directory, absolute path.
        #[arg(long)]
        state_dir: PathBuf,
        #[command(flatten)]
        archive: ArchiveOptions,
    },
    /// Export one opted opaque transport archive from a STOPPED local server.
    /// Requires a private, exact local operator scope/time/destination grant.
    ArchiveExport {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        project_id: String,
        #[arg(long)]
        grant_file: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Print the port the relay would bind and exit.
    Probe {
        /// Port to report.
        #[arg(long)]
        port: Option<u16>,
    },
}

/// Experimental one-project transport retention, explicitly disabled by
/// default. Operator must have obtained the separate project/audience consent.
#[derive(Debug, Args)]
struct ArchiveOptions {
    /// Exact opted-in project. Never archives all projects.
    #[arg(long, requires = "confirm_project_archive")]
    archive_project: Option<String>,
    /// Confirm that this project has consented to opaque transport retention.
    #[arg(long, requires = "archive_project")]
    confirm_project_archive: bool,
    /// Retention days (default 7, max 30).
    #[arg(long, requires = "archive_project")]
    archive_retention_days: Option<u8>,
    /// Retained ciphertext records (default 1024, max 4096).
    #[arg(long, requires = "archive_project")]
    archive_max_frames: Option<usize>,
    /// Raw ciphertext quota (default 2 MiB, max 4 MiB).
    #[arg(long, requires = "archive_project")]
    archive_max_bytes: Option<usize>,
}

impl ArchiveOptions {
    fn policy(self) -> std::io::Result<Option<ArchivePolicy>> {
        match self.archive_project {
            Some(project) if self.confirm_project_archive => ArchivePolicy::new(
                &project,
                self.archive_retention_days.unwrap_or(7),
                self.archive_max_frames.unwrap_or(1024),
                self.archive_max_bytes.unwrap_or(2 * 1024 * 1024),
            )
            .map(Some),
            None if !self.confirm_project_archive
                && self.archive_retention_days.is_none()
                && self.archive_max_frames.is_none()
                && self.archive_max_bytes.is_none() =>
            {
                Ok(None)
            }
            _ => Err(invalid(
                "opaque archive requires explicit project and consent",
            )),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();
    let cli = Cli::parse();
    let (addr, relay, profile, archive_enabled) = match cli.command {
        Some(Command::Server {
            port,
            bind,
            state_dir,
            archive,
        }) => {
            let port = resolve_private_port(port.or(cli.port))?;
            let raw_token = std::env::var("PEERPACT_RELAY_TOKEN").ok();
            let archive_policy = archive.policy()?;
            let archive_enabled = archive_policy.is_some();
            let (addr, relay) =
                open_private_server(bind, port, &state_dir, raw_token.as_deref(), archive_policy)?;
            (addr, relay, "private_durable_server", archive_enabled)
        }
        Some(Command::ArchiveExport {
            state_dir,
            project_id,
            grant_file,
            output,
        }) => {
            if cli.port.is_some() {
                return Err(invalid("archive export has no network port").into());
            }
            let records = export_local_opaque_transport_archive(
                &state_dir,
                &project_id,
                &grant_file,
                &output,
            )?;
            tracing::info!(records, "opaque transport archive exported");
            return Ok(());
        }
        Some(Command::Probe { port }) => {
            let port = resolve_port(port.or(cli.port));
            tracing::info!(port, addr = %format!("0.0.0.0:{port}"), "relay probe");
            return Ok(());
        }
        legacy => {
            let (port, bind) = match legacy {
                Some(Command::Serve { port, bind }) => (
                    resolve_port(port.or(cli.port)),
                    bind.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                ),
                _ => (
                    resolve_port(cli.port),
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                ),
            };
            let auth = RelayAuthConfig {
                require_peer_auth: true,
                bearer_token: resolve_bearer_token(),
            };
            let relay = if let Some(directory) = std::env::var_os("PEERPACT_RELAY_STATE_DIR") {
                if directory.is_empty() {
                    return Err(invalid("PEERPACT_RELAY_STATE_DIR is empty").into());
                }
                Relay::with_persistence(auth, Path::new(&directory))?
            } else {
                Relay::with_auth(auth)
            };
            let addr = SocketAddr::new(bind, port);
            (addr, relay, "legacy_relay", false)
        }
    };
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, role = "relay", profile, archive_enabled, "peerpact-relay listening");
    // Local expiry maintenance only for an expressly opted archive; never a
    // network probe or model invocation. Startup already prunes expired rows.
    let maintenance = if archive_enabled {
        let state = relay.clone();
        Some(tokio::spawn(async move {
            let period = std::time::Duration::from_secs(300);
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                if state.prune_expired_opaque_archive().is_err() {
                    tracing::warn!("opaque transport archive expiry could not be committed");
                }
            }
        }))
    } else {
        None
    };
    let result = axum::serve(listener, relay_router(relay)).await;
    if let Some(task) = maintenance {
        task.abort();
    }
    result?;
    Ok(())
}

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

// This is a transport-admission bearer, not an operator key or a project
// membership grant. It never enables an admin/export surface.
fn private_server_token(raw: Option<&str>) -> std::io::Result<String> {
    let token = raw.ok_or_else(|| invalid("private server requires PEERPACT_RELAY_TOKEN"))?;
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid(
            "private server bearer must contain 32–256 visible ASCII bytes",
        ));
    }
    Ok(token.to_owned())
}

fn resolve_private_port(explicit: Option<u16>) -> std::io::Result<u16> {
    let port = if let Some(port) = explicit {
        port
    } else {
        match std::env::var("PEERPACT_PORT_PEER") {
            Ok(raw) => raw
                .parse::<u16>()
                .map_err(|_| invalid("invalid private server port"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_PORT,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(invalid("invalid private server port"))
            }
        }
    };
    if port == 0 {
        return Err(invalid("private server port must be nonzero"));
    }
    Ok(port)
}

fn open_private_server(
    bind: IpAddr,
    port: u16,
    state_dir: &Path,
    token: Option<&str>,
    archive_policy: Option<ArchivePolicy>,
) -> std::io::Result<(SocketAddr, Relay)> {
    // The existing relay serves plain HTTP. Do not accidentally publish it
    // over a VPS public interface without TLS. An operator can terminate TLS
    // in a reverse proxy to this loopback socket, or use SSH forwarding.
    if !bind.is_loopback() || port == 0 || !state_dir.is_absolute() {
        return Err(invalid(
            "private server requires numeric loopback, a nonzero port and absolute state directory",
        ));
    }
    let bearer = private_server_token(token)?;
    // Refuse an unrelated populated directory before creating relay files.
    // A recognized previous snapshot+lock is validated by DurableStore;
    // no unrelated file contents are read and nothing is deleted.
    match std::fs::symlink_metadata(state_dir) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(invalid("private server state path is not a directory"));
        }
        Ok(_) => {
            let nonempty = std::fs::read_dir(state_dir)?.next().transpose()?.is_some();
            if nonempty
                && !(state_dir.join("state.v1").exists() && state_dir.join("state.lock").exists())
            {
                return Err(invalid(
                    "private server requires a dedicated relay state directory",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let auth = RelayAuthConfig {
        require_peer_auth: true,
        bearer_token: Some(bearer),
    };
    let relay = match archive_policy {
        Some(policy) => Relay::with_persistence_and_opaque_archive(auth, state_dir, policy)?,
        None => Relay::with_persistence(auth, state_dir)?,
    };
    Ok((SocketAddr::new(bind, port), relay))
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
            Some(Command::Serve { port, .. }) => assert_eq!(port, Some(9999)),
            other => panic!("expected serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_without_a_port_is_fine() {
        let cli = Cli::try_parse_from(["peerpact-relay", "serve"]).expect("parse");
        match cli.command {
            Some(Command::Serve { port, .. }) => assert!(port.is_none()),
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

    #[test]
    fn private_server_profile_requires_explicit_directory_and_loopback() {
        let parsed = Cli::try_parse_from([
            "peerpact-relay",
            "server",
            "--state-dir",
            "/private/relay",
            "--port",
            "18888",
        ])
        .unwrap();
        match parsed.command {
            Some(Command::Server {
                bind,
                port,
                state_dir,
                ..
            }) => {
                assert_eq!(bind, "127.0.0.1".parse::<IpAddr>().unwrap());
                assert_eq!(port, Some(18888));
                assert_eq!(state_dir, PathBuf::from("/private/relay"));
            }
            _ => panic!("server profile expected"),
        }
        assert!(Cli::try_parse_from(["peerpact-relay", "server"]).is_err());
        assert!(resolve_private_port(Some(0)).is_err());
        for token in [
            None,
            Some("too-short"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "),
            Some("a\nb"),
        ] {
            assert!(private_server_token(token).is_err());
        }
        assert!(
            private_server_token(Some("synthetic-test-admission-key-not-a-credential")).is_ok()
        );
        assert!(open_private_server(
            "0.0.0.0".parse().unwrap(),
            8788,
            Path::new("/nonexistent-test-state"),
            None,
            None
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn server_profile_does_not_write_to_unknown_state_or_without_token() {
        let temp = tempfile::tempdir().unwrap();
        let fresh = temp.path().join("unused");
        let bind = "127.0.0.1".parse().unwrap();
        assert!(open_private_server(bind, 8788, &fresh, None, None).is_err());
        assert!(!fresh.exists());
        let populated = temp.path().join("unrelated");
        std::fs::create_dir(&populated).unwrap();
        std::fs::write(populated.join("unrelated"), b"keep").unwrap();
        assert!(open_private_server(
            bind,
            8788,
            &populated,
            Some("synthetic-test-admission-key-not-a-credential"),
            None
        )
        .is_err());
        assert_eq!(std::fs::read(populated.join("unrelated")).unwrap(), b"keep");
        assert!(!populated.join("state.v1").exists());
    }

    #[test]
    fn legacy_serve_accepts_loopback_bind() {
        let parsed = Cli::try_parse_from([
            "peerpact-relay",
            "serve",
            "--bind",
            "127.0.0.1",
            "--port",
            "48900",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Some(Command::Serve {
                bind: Some(_),
                port: Some(48900)
            })
        ));
    }
    #[test]
    fn archive_requires_explicit_project_and_confirmation() {
        assert!(Cli::try_parse_from([
            "peerpact-relay",
            "server",
            "--state-dir",
            "/private/relay",
            "--archive-project",
            "project-a"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "peerpact-relay",
            "server",
            "--state-dir",
            "/private/relay",
            "--confirm-project-archive"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "peerpact-relay",
            "server",
            "--state-dir",
            "/private/relay",
            "--archive-max-frames",
            "10"
        ])
        .is_err());
        let args = Cli::try_parse_from([
            "peerpact-relay",
            "server",
            "--state-dir",
            "/private/relay",
            "--archive-project",
            "project-a",
            "--confirm-project-archive",
            "--archive-max-frames",
            "10",
        ])
        .unwrap();
        match args.command {
            Some(Command::Server { archive, .. }) => {
                assert_eq!(archive.policy().unwrap().unwrap().project_id(), "project-a");
            }
            _ => panic!("server command expected"),
        }
    }
}
