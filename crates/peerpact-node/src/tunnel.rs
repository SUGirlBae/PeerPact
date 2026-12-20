//! External tunnel publishing via Cloudflare Tunnel (`cloudflared`) and Tailscale.
//!
//! Only the dedicated loopback Peer-Ingress Relay (`127.0.0.1:<ingress_port>`,
//! default `8789`) may be published externally. Control (`8787`), direct peer
//! TCP (`8788`), and metrics (`8790`) ports are strictly rejected by
//! [`validate_publish_port`].

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::git_collab::no_window_command;
use crate::manual_auth::scan_secrets;
use crate::tools::Ports;

/// Default loopback Peer-Ingress Relay port (`8789`).
pub const DEFAULT_TUNNEL_INGRESS_PORT: u16 = 8789;

/// Cached status TTL (`10_000 ms`).
pub const TUNNEL_STATUS_CACHE_TTL_MS: i64 = 10_000;

/// Background health watchdog interval (`60_000 ms`).
pub const TUNNEL_WATCHDOG_INTERVAL_MS: u64 = 60_000;

/// Minimum cooldown between automatic tunnel restarts (`120_000 ms`).
pub const TUNNEL_RESTART_COOLDOWN_MS: i64 = 120_000;

/// Consecutive unhealthy watchdog ticks required before restarting a still-alive
/// cloudflared child. A child that has already exited may restart immediately
/// (subject to cooldown).
const CONSECUTIVE_UNHEALTHY_TICKS_BEFORE_RESTART: u32 = 3;

const TUNNEL_CONFIG_KEY: &str = "tunnel.config";
const TUNNEL_SUBDIR: &str = "tunnel";
const CF_TOKEN_FILE: &str = "cf_token";
const CF_PID_FILE: &str = "cloudflared.pid";
const MAX_CAPTURED_LINES: usize = 64;
static DOWNLOAD_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_CLOUDFLARED_BYTES: usize = 100 * 1024 * 1024;
const CLOUDFLARED_RELEASE_URL: &str =
    "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";

/// Errors returned by tunnel lifecycle, validation, and subprocess operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    /// Request parameters or `static_url` are invalid or failed secret scanning.
    #[error("{0}")]
    InvalidInput(String),
    /// Resolved publish port is `0` or collides with control, peer, or metrics ports.
    #[error("{0}")]
    PortRejected(String),
    /// Tailscale daemon is installed but not running or logged in.
    #[error("{message}")]
    NeedsLogin {
        /// Optional interactive authentication URL reported by Tailscale.
        auth_url: Option<String>,
        /// Diagnostic message including login instructions.
        message: String,
    },
    /// Network access is unavailable while provisioning Cloudflare Tunnel.
    #[error("{0}")]
    Offline(String),
    /// Required tunnel binary (`cloudflared` or `tailscale`) is missing or unreachable.
    #[error("{0}")]
    Unavailable(String),
    /// Tunnel subprocess failed or exited prematurely.
    #[error("{0}")]
    ProcessFailed(String),
}

impl TunnelError {
    /// Map onto the closed 12-code protocol vocabulary.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput(_) | Self::PortRejected(_) | Self::NeedsLogin { .. } => {
                ErrorCode::ConsentRequired
            }
            Self::Offline(_) | Self::Unavailable(_) | Self::ProcessFailed(_) => {
                ErrorCode::NotPaired
            }
        }
    }
}

/// Public status snapshot for the node's external tunnel publisher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    /// Whether external tunnel publishing is currently enabled.
    pub enabled: bool,
    /// Active provider (`"cloudflare"` or `"tailscale"`), if any.
    pub provider: Option<String>,
    /// Cloudflare mode (`"quick"` or `"named"`), if applicable.
    pub mode: Option<String>,
    /// Tailscale mode (`"funnel"` or `"serve"`), if applicable.
    pub tailscale_mode: Option<String>,
    /// Lifecycle state (`"stopped"`, `"starting"`, `"active"`, `"degraded"`, `"error"`).
    pub status: String,
    /// Whether local ingress (and public URL when probed) passed health checks.
    pub healthy: bool,
    /// Post-bind loopback Peer-Ingress Relay port (`0` when not yet bound).
    pub ingress_port: u16,
    /// Dynamically assigned or Tailscale-derived HTTPS URL.
    pub public_url: Option<String>,
    /// User-configured static HTTPS URL override, if any.
    pub static_url: Option<String>,
    /// Effective external relay URL advertised in `peerpact-auth` cards.
    pub effective_url: Option<String>,
    /// Whether a Cloudflare named-tunnel token is stored or supplied in env (never the token itself).
    pub has_token: bool,
    /// OS process ID of the active `cloudflared` child, if any.
    pub pid: Option<u32>,
    /// Start timestamp (epoch ms), if active.
    pub started_at_ms: Option<i64>,
    /// Last health/status probe timestamp (epoch ms), if checked.
    pub checked_at_ms: Option<i64>,
    /// Whether background watchdog auto-restart is enabled.
    pub auto_restart: bool,
    /// Latest redacted diagnostic error, if any.
    pub last_error: Option<String>,
}

impl TunnelStatus {
    fn stopped(ingress_port: u16, has_token: bool) -> Self {
        Self {
            enabled: false,
            provider: None,
            mode: None,
            tailscale_mode: None,
            status: "stopped".to_owned(),
            healthy: false,
            ingress_port,
            public_url: None,
            static_url: None,
            effective_url: None,
            has_token,
            pid: None,
            started_at_ms: None,
            checked_at_ms: None,
            auto_restart: false,
            last_error: None,
        }
    }
}

/// Result of `GET /v1/tunnel/tailscale-check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleCheckResult {
    /// Whether the `tailscale` CLI binary is executable.
    pub installed: bool,
    /// Whether `BackendState == "Running"`.
    pub running: bool,
    /// Whether the node is authenticated with a non-empty `DNSName`.
    pub logged_in: bool,
    /// Raw `BackendState` reported by `tailscale status --json` (or `"NotInstalled"`).
    pub backend_state: String,
    /// Trimmed Tailscale MagicDNS hostname, if available.
    pub dns_name: Option<String>,
    /// Derived `https://<dns_name>` URL, if available.
    pub public_url: Option<String>,
    /// Interactive Tailscale login URL when authentication is required.
    pub auth_url: Option<String>,
    /// Best-effort check of whether `tailscale funnel` is ready.
    pub funnel_ready: bool,
    /// Check timestamp (epoch ms).
    pub checked_at_ms: i64,
    /// Diagnostic error, if any.
    pub last_error: Option<String>,
}

/// Request body for `POST /v1/tunnel/enable` (Cloudflare Tunnel).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CloudflareEnableRequest {
    /// Tunnel mode (`"quick"` or `"named"`, defaults to `"quick"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Optional Cloudflare Zero Trust tunnel token for `"named"` mode.
    #[serde(default)]
    pub token: Option<String>,
    /// Optional static HTTPS URL (`https://...`) for `"named"` mode or custom proxy override.
    #[serde(default)]
    pub static_url: Option<String>,
    /// Enable background watchdog auto-restart on failure.
    #[serde(default)]
    pub auto_restart: Option<bool>,
}

/// Request body for `POST /v1/tunnel/tailscale-enable`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TailscaleEnableRequest {
    /// Tailscale publish mode (`"funnel"` or `"serve"`, defaults to `"funnel"`).
    #[serde(default)]
    pub tailscale_mode: Option<String>,
    /// Enable background watchdog auto-restart on failure.
    #[serde(default)]
    pub auto_restart: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedTunnelConfig {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    tailscale_mode: Option<String>,
    #[serde(default)]
    static_url: Option<String>,
    #[serde(default)]
    auto_restart: bool,
    #[serde(default)]
    enabled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PidRecord {
    pid: u32,
    exe_hint: String,
}

#[derive(Debug)]
struct ChildGuard {
    child: Option<Box<dyn ManagedChild>>,
    pid: u32,
}

trait ManagedChild: std::fmt::Debug + Send {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>>;
    fn kill(&mut self) -> std::io::Result<()>;
    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus>;
}

impl ManagedChild for Child {
    fn id(&self) -> u32 {
        Child::id(self)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        Child::try_wait(self)
    }

    fn kill(&mut self) -> std::io::Result<()> {
        Child::kill(self)
    }

    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        Child::wait(self)
    }
}

impl ChildGuard {
    fn new<C>(child: C) -> Self
    where
        C: ManagedChild + 'static,
    {
        let pid = child.id();
        Self {
            child: Some(Box::new(child)),
            pid,
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let status = match self.child.as_mut() {
            Some(child) => child.try_wait()?,
            None => return Ok(None),
        };
        if status.is_some() {
            self.child = None;
        }
        Ok(status)
    }

    fn terminate(&mut self) {
        #[cfg(windows)]
        self.terminate_with(terminate_process_tree);
        #[cfg(not(windows))]
        self.terminate_with(|_| Ok(false));
    }

    fn terminate_with<F>(&mut self, terminate_tree: F)
    where
        F: FnOnce(u32) -> std::io::Result<bool>,
    {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let confirmed_running = match child.try_wait() {
            Ok(Some(_status)) => return,
            Ok(None) => true,
            Err(error) => {
                tracing::warn!(pid = self.pid, %error, "failed to recheck child before termination; using handle fallback");
                false
            }
        };

        #[cfg(windows)]
        if confirmed_running {
            // Safe std Rust under forbid(unsafe_code) leaves a residual PID-reuse window between this re-check and taskkill.
            match terminate_tree(self.pid) {
                Ok(true) => {
                    if let Err(error) = child.wait() {
                        tracing::warn!(pid = self.pid, %error, "failed to reap terminated process tree");
                    }
                    return;
                }
                Ok(false) => {
                    tracing::warn!(
                        pid = self.pid,
                        "process-tree terminator exited unsuccessfully; falling back to child kill"
                    );
                }
                Err(error) => {
                    tracing::warn!(pid = self.pid, %error, "failed to launch process-tree terminator; falling back to child kill");
                }
            }
        }
        #[cfg(not(windows))]
        let _ = (confirmed_running, terminate_tree);

        if let Err(error) = child.kill() {
            tracing::warn!(pid = self.pid, %error, "failed to kill child process");
        }
        if let Err(error) = child.wait() {
            tracing::warn!(pid = self.pid, %error, "failed to reap child process");
        }
    }
}

#[cfg(windows)]
fn terminate_process_tree(pid: u32) -> std::io::Result<bool> {
    no_window_command("taskkill")
        .args(["/F", "/T", "/PID"])
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

async fn terminate_child_off_runtime(child: Option<ChildGuard>) {
    let Some(mut child) = child else {
        return;
    };
    if let Err(error) = tokio::task::spawn_blocking(move || child.terminate()).await {
        tracing::warn!(%error, "cloudflared cleanup task failed");
    }
}

#[derive(Debug)]
struct TunnelRuntime {
    status: TunnelStatus,
    child: Option<ChildGuard>,
    captured_lines: Option<Arc<Mutex<VecDeque<String>>>>,
    last_restart_ms: i64,
    active_secret: Option<String>,
    consecutive_unhealthy_ticks: u32,
}

/// Coordinates the embedded loopback ingress port and `cloudflared` / `tailscale` subprocesses.
#[derive(Debug)]
pub struct TunnelManager {
    store: Store,
    ports: Ports,
    data_dir: PathBuf,
    ingress_port: AtomicU16,
    local_ingress_url: std::sync::RwLock<Option<String>>,
    runtime: tokio::sync::Mutex<TunnelRuntime>,
    snapshot: std::sync::RwLock<TunnelStatus>,
}

impl TunnelManager {
    /// Create a [`TunnelManager`] bound to `store`, `ports`, and `data_dir`.
    #[must_use]
    pub fn new(store: Store, ports: Ports, data_dir: PathBuf) -> Self {
        let has_tok = has_persisted_or_env_token(&data_dir);
        let initial = TunnelStatus::stopped(0, has_tok);
        Self {
            store,
            ports,
            data_dir,
            ingress_port: AtomicU16::new(0),
            local_ingress_url: std::sync::RwLock::new(None),
            runtime: tokio::sync::Mutex::new(TunnelRuntime {
                status: initial.clone(),
                child: None,
                captured_lines: None,
                last_restart_ms: 0,
                active_secret: None,
                consecutive_unhealthy_ticks: 0,
            }),
            snapshot: std::sync::RwLock::new(initial),
        }
    }

    /// Record the post-bind loopback Peer-Ingress Relay port and validate it.
    ///
    /// # Errors
    ///
    /// Returns [`TunnelError::PortRejected`] if `port == 0` or collides with
    /// control, peer, or metrics ports.
    pub fn set_ingress_port(&self, port: u16) -> Result<(), TunnelError> {
        validate_publish_port(port, &self.ports)?;
        self.ingress_port.store(port, Ordering::SeqCst);
        if let Ok(mut guard) = self.local_ingress_url.write() {
            *guard = Some(format!("http://127.0.0.1:{port}"));
        }
        if let Ok(mut snap) = self.snapshot.write() {
            snap.ingress_port = port;
        }
        Ok(())
    }

    /// Return the resolved loopback ingress port (`0` if not yet bound).
    #[must_use]
    pub fn ingress_port(&self) -> u16 {
        self.ingress_port.load(Ordering::SeqCst)
    }

    /// Return `Some("http://127.0.0.1:<port>")` when the embedded ingress relay is bound.
    #[must_use]
    pub fn local_ingress_url(&self) -> Option<String> {
        self.local_ingress_url.read().ok().and_then(|g| g.clone())
    }

    /// Non-blocking snapshot of current [`TunnelStatus`] for graph/auth queries.
    #[must_use]
    pub fn cached_status(&self) -> TunnelStatus {
        let port = self.ingress_port();
        let has_tok = has_persisted_or_env_token(&self.data_dir);
        let mut st = self
            .snapshot
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| TunnelStatus::stopped(port, has_tok));
        st.ingress_port = port;
        st.has_token = st.has_token || has_tok;
        st
    }

    /// Return `Some(effective_url)` only when the tunnel is enabled, active, and HTTPS.
    #[must_use]
    pub fn active_effective_url(&self) -> Option<String> {
        let st = self.cached_status();
        if st.enabled && matches!(st.status.as_str(), "active" | "degraded") {
            st.effective_url.filter(|u| u.starts_with("https://"))
        } else {
            None
        }
    }

    fn update_snapshot(&self, status: &TunnelStatus) {
        if let Ok(mut snap) = self.snapshot.write() {
            *snap = status.clone();
        }
    }

    /// Query current tunnel status, using the 10-second cache unless `force_refresh` is `true`.
    pub async fn status(&self, force_refresh: bool) -> TunnelStatus {
        let now = peerpact_store::now_ms();
        let port = self.ingress_port();
        let has_tok = has_persisted_or_env_token(&self.data_dir);

        let probe_target = {
            let mut rt = self.runtime.lock().await;
            rt.status.ingress_port = port;
            rt.status.has_token = rt.status.has_token || has_tok;

            // Check if cloudflared child exited unexpectedly.
            let exited_status = if let Some(ref mut child) = rt.child {
                child.try_wait().ok().flatten()
            } else {
                None
            };
            if let Some(exit_st) = exited_status {
                let tail = rt
                    .captured_lines
                    .as_ref()
                    .and_then(|lines| lines.lock().ok().map(|q| join_tail(&q)))
                    .unwrap_or_default();
                let redacted = redact_opt_secret(&tail, rt.active_secret.as_deref());
                rt.child = None;
                rt.captured_lines = None;
                rt.status.pid = None;
                rt.status.healthy = false;
                rt.status.status = "error".to_owned();
                rt.status.last_error = Some(if redacted.is_empty() {
                    format!("cloudflared exited with status {exit_st}")
                } else {
                    format!("cloudflared exited ({exit_st}): {redacted}")
                });
                rt.status.checked_at_ms = Some(now);
                self.update_snapshot(&rt.status);
                return rt.status.clone();
            }

            if !force_refresh {
                if let Some(checked) = rt.status.checked_at_ms {
                    if now.saturating_sub(checked) < TUNNEL_STATUS_CACHE_TTL_MS {
                        self.update_snapshot(&rt.status);
                        return rt.status.clone();
                    }
                }
            }

            if !rt.status.enabled {
                rt.status.checked_at_ms = Some(now);
                self.update_snapshot(&rt.status);
                return rt.status.clone();
            }

            (rt.status.effective_url.clone(), rt.status.provider.clone())
        };

        let (effective_url, _provider) = probe_target;
        let local_ok = probe_local_health(port).await;
        let public_ok = match effective_url.as_deref() {
            Some(url) if !skip_public_probe() => probe_public_health(url).await,
            Some(_) => true,
            None => false,
        };

        let mut rt = self.runtime.lock().await;
        rt.status.ingress_port = port;
        rt.status.checked_at_ms = Some(peerpact_store::now_ms());
        if rt.status.enabled {
            let healthy = local_ok && public_ok;
            rt.status.healthy = healthy;
            if healthy {
                rt.status.status = "active".to_owned();
                rt.status.last_error = None;
            } else if local_ok {
                rt.status.status = "degraded".to_owned();
                if rt.status.last_error.is_none() {
                    rt.status.last_error = Some("public tunnel health probe failed".to_owned());
                }
            } else {
                rt.status.status = "error".to_owned();
                rt.status.last_error = Some("local ingress health probe failed".to_owned());
            }
        }
        self.update_snapshot(&rt.status);
        rt.status.clone()
    }

    /// Enable Cloudflare Tunnel (`"quick"` or `"named"` mode).
    ///
    /// An explicit absolute quick-mode proxy URL must be an origin: silently
    /// dropping a subpath could point the client at a different service.
    ///
    /// # Errors
    ///
    /// Returns [`TunnelError`] on invalid mode/URL, missing named token, port
    /// validation failure, missing `cloudflared` binary, or premature exit.
    pub async fn enable_cloudflare(
        &self,
        req: CloudflareEnableRequest,
    ) -> Result<TunnelStatus, TunnelError> {
        let port = self.ingress_port();
        validate_publish_port(port, &self.ports)?;

        let req = normalize_cloudflare_fields(
            req,
            has_persisted_or_env_token(&self.data_dir),
            QuickProxyPolicy::RequireOrigin,
        )?;
        let mode = req.mode.as_deref().unwrap_or("quick");
        let static_url = req.static_url.clone();
        let auto_restart = req.auto_restart.unwrap_or(false);

        let token_opt = if mode == "named" {
            Some(resolve_or_persist_cf_token(
                &self.data_dir,
                req.token.as_deref(),
            )?)
        } else {
            None
        };

        // Stop any previously active provider before starting the new one.
        let _stopped = self.disable().await;

        let data_dir_clone = self.data_dir.clone();
        tokio::task::spawn_blocking(move || reap_stale_pid(&data_dir_clone))
            .await
            .map_err(|e| TunnelError::ProcessFailed(format!("pid cleanup failed: {e}")))?;

        let bin = match ensure_cloudflared_bin(&self.data_dir).await {
            Ok(bin) => bin,
            Err(cloudflare_error @ TunnelError::Offline(_)) => {
                let fallback = self
                    .enable_tailscale(TailscaleEnableRequest {
                        tailscale_mode: Some("funnel".to_owned()),
                        auto_restart: Some(auto_restart),
                    })
                    .await;
                return fallback.map_err(|tailscale_error| {
                    TunnelError::Unavailable(format!(
                        "cloudflared is offline ({cloudflare_error}); tailscale fallback failed ({tailscale_error})"
                    ))
                });
            }
            Err(error) => return Err(error),
        };
        let started_at_ms = peerpact_store::now_ms();

        if mode == "quick" {
            let (guard, assigned_url, lines) =
                spawn_cloudflared_quick(bin, port, self.data_dir.clone()).await?;
            let pid = guard.pid();
            let effective_url = static_url.clone().or_else(|| Some(assigned_url.clone()));
            let has_token = has_persisted_or_env_token(&self.data_dir);

            let local_ok = probe_local_health(port).await;
            let public_ok = match effective_url.as_deref() {
                Some(u) if !skip_public_probe() => probe_public_health(u).await,
                _ => true,
            };

            let status = TunnelStatus {
                enabled: true,
                provider: Some("cloudflare".to_owned()),
                mode: Some("quick".to_owned()),
                tailscale_mode: None,
                status: if local_ok && public_ok {
                    "active".to_owned()
                } else {
                    "degraded".to_owned()
                },
                healthy: local_ok && public_ok,
                ingress_port: port,
                public_url: Some(assigned_url),
                static_url: static_url.clone(),
                effective_url,
                has_token,
                pid: Some(pid),
                started_at_ms: Some(started_at_ms),
                checked_at_ms: Some(peerpact_store::now_ms()),
                auto_restart,
                last_error: None,
            };

            let previous_child = {
                let mut rt = self.runtime.lock().await;
                let previous_child = rt.child.replace(guard);
                rt.captured_lines = Some(lines);
                rt.active_secret = None;
                rt.last_restart_ms = started_at_ms;
                rt.status = status.clone();
                previous_child
            };
            terminate_child_off_runtime(previous_child).await;
            self.update_snapshot(&status);
            self.persist_config(&PersistedTunnelConfig {
                provider: Some("cloudflare".to_owned()),
                mode: Some("quick".to_owned()),
                tailscale_mode: None,
                static_url,
                auto_restart,
                enabled: true,
            })
            .await;
            Ok(status)
        } else {
            let token = token_opt.ok_or_else(|| {
                TunnelError::InvalidInput("missing cloudflare named tunnel token".to_owned())
            })?;
            let (guard, lines) =
                spawn_cloudflared_named(bin, token.clone(), self.data_dir.clone()).await?;
            let pid = guard.pid();
            let effective_url = static_url.clone();

            let local_ok = probe_local_health(port).await;
            let public_ok = match effective_url.as_deref() {
                Some(u) if !skip_public_probe() => probe_public_health(u).await,
                _ => true,
            };

            let status = TunnelStatus {
                enabled: true,
                provider: Some("cloudflare".to_owned()),
                mode: Some("named".to_owned()),
                tailscale_mode: None,
                status: if local_ok && public_ok {
                    "active".to_owned()
                } else {
                    "degraded".to_owned()
                },
                healthy: local_ok && public_ok,
                ingress_port: port,
                public_url: static_url.clone(),
                static_url: static_url.clone(),
                effective_url,
                has_token: true,
                pid: Some(pid),
                started_at_ms: Some(started_at_ms),
                checked_at_ms: Some(peerpact_store::now_ms()),
                auto_restart,
                last_error: None,
            };

            let previous_child = {
                let mut rt = self.runtime.lock().await;
                let previous_child = rt.child.replace(guard);
                rt.captured_lines = Some(lines);
                rt.active_secret = Some(token);
                rt.last_restart_ms = started_at_ms;
                rt.status = status.clone();
                previous_child
            };
            terminate_child_off_runtime(previous_child).await;
            self.update_snapshot(&status);
            self.persist_config(&PersistedTunnelConfig {
                provider: Some("cloudflare".to_owned()),
                mode: Some("named".to_owned()),
                tailscale_mode: None,
                static_url,
                auto_restart,
                enabled: true,
            })
            .await;
            Ok(status)
        }
    }

    /// Inspect local Tailscale CLI/daemon state without mutating funnel/serve.
    pub async fn check_tailscale(&self) -> TailscaleCheckResult {
        let bin = resolve_tailscale_bin();
        tokio::task::spawn_blocking(move || run_tailscale_check(&bin))
            .await
            .unwrap_or_else(|e| TailscaleCheckResult {
                installed: false,
                running: false,
                logged_in: false,
                backend_state: "Error".to_owned(),
                dns_name: None,
                public_url: None,
                auth_url: None,
                funnel_ready: false,
                checked_at_ms: peerpact_store::now_ms(),
                last_error: Some(format!("tailscale check task failed: {e}")),
            })
    }

    /// Enable Tailscale Funnel or Serve targeting `127.0.0.1:<ingress_port>`.
    ///
    /// # Errors
    ///
    /// Returns [`TunnelError`] on invalid mode, port validation failure,
    /// missing/logged-out Tailscale daemon, or CLI execution failure.
    pub async fn enable_tailscale(
        &self,
        req: TailscaleEnableRequest,
    ) -> Result<TunnelStatus, TunnelError> {
        let port = self.ingress_port();
        validate_publish_port(port, &self.ports)?;

        let ts_mode = req
            .tailscale_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("funnel")
            .to_ascii_lowercase();
        if !matches!(ts_mode.as_str(), "funnel" | "serve") {
            return Err(TunnelError::InvalidInput(format!(
                "unsupported tailscale_mode '{ts_mode}'; expected 'funnel' or 'serve'"
            )));
        }
        let auto_restart = req.auto_restart.unwrap_or(false);

        let check = self.check_tailscale().await;
        if !check.installed {
            return Err(TunnelError::Unavailable(
                check
                    .last_error
                    .unwrap_or_else(|| "tailscale binary is not installed".to_owned()),
            ));
        }
        if !check.running || !check.logged_in {
            let msg = match check.auth_url.as_deref() {
                Some(url) => format!(
                    "tailscale is {} (needs login); authenticate at {url}",
                    check.backend_state
                ),
                None => format!(
                    "tailscale is not running/authenticated (BackendState={})",
                    check.backend_state
                ),
            };
            return Err(TunnelError::NeedsLogin {
                auth_url: check.auth_url,
                message: msg,
            });
        }
        let Some(public_url) = check.public_url.clone() else {
            return Err(TunnelError::NeedsLogin {
                auth_url: check.auth_url,
                message: "tailscale status missing Self.DNSName".to_owned(),
            });
        };

        let _stopped = self.disable().await;

        let bin = resolve_tailscale_bin();
        let mode_clone = ts_mode.clone();
        tokio::task::spawn_blocking(move || run_tailscale_enable(&bin, &mode_clone, port))
            .await
            .map_err(|e| TunnelError::ProcessFailed(format!("tailscale spawn failed: {e}")))??;

        let local_ok = probe_local_health(port).await;
        let public_ok = if !skip_public_probe() {
            probe_public_health(&public_url).await
        } else {
            true
        };
        let started_at_ms = peerpact_store::now_ms();
        let has_token = has_persisted_or_env_token(&self.data_dir);

        let status = TunnelStatus {
            enabled: true,
            provider: Some("tailscale".to_owned()),
            mode: None,
            tailscale_mode: Some(ts_mode.clone()),
            status: if local_ok && public_ok {
                "active".to_owned()
            } else {
                "degraded".to_owned()
            },
            healthy: local_ok && public_ok,
            ingress_port: port,
            public_url: Some(public_url.clone()),
            static_url: None,
            effective_url: Some(public_url),
            has_token,
            pid: None,
            started_at_ms: Some(started_at_ms),
            checked_at_ms: Some(peerpact_store::now_ms()),
            auto_restart,
            last_error: None,
        };

        let previous_child = {
            let mut rt = self.runtime.lock().await;
            let previous_child = rt.child.take();
            rt.captured_lines = None;
            rt.active_secret = None;
            rt.last_restart_ms = started_at_ms;
            rt.status = status.clone();
            previous_child
        };
        terminate_child_off_runtime(previous_child).await;
        self.update_snapshot(&status);
        self.persist_config(&PersistedTunnelConfig {
            provider: Some("tailscale".to_owned()),
            mode: None,
            tailscale_mode: Some(ts_mode),
            static_url: None,
            auto_restart,
            enabled: true,
        })
        .await;
        Ok(status)
    }

    /// Stop any active `cloudflared` process or Tailscale funnel/serve and clear active state.
    pub async fn disable(&self) -> TunnelStatus {
        let port = self.ingress_port();
        let has_tok = has_persisted_or_env_token(&self.data_dir);

        let (prev_provider, prev_ts_mode, mut old_child) = {
            let mut rt = self.runtime.lock().await;
            let prov = rt.status.provider.clone();
            let ts_mode = rt.status.tailscale_mode.clone();
            let child = rt.child.take();
            rt.captured_lines = None;
            rt.active_secret = None;
            rt.status = TunnelStatus::stopped(port, has_tok);
            rt.status.checked_at_ms = Some(peerpact_store::now_ms());
            self.update_snapshot(&rt.status);
            (prov, ts_mode, child)
        };

        let data_dir_clone = self.data_dir.clone();
        let _killed = tokio::task::spawn_blocking(move || {
            if let Some(ref mut c) = old_child {
                c.terminate();
            }
            remove_pid_file(&data_dir_clone);
        })
        .await;

        if prev_provider.as_deref() == Some("tailscale") {
            let bin = resolve_tailscale_bin();
            let mode = prev_ts_mode.unwrap_or_else(|| "funnel".to_owned());
            let _reset =
                tokio::task::spawn_blocking(move || run_tailscale_disable(&bin, &mode)).await;
        }

        self.persist_config(&PersistedTunnelConfig::default()).await;
        self.cached_status()
    }

    /// Background watchdog tick: probes active tunnel and restarts if `auto_restart`
    /// is enabled and the restart cooldown has elapsed.
    ///
    /// A still-alive child is only restarted after
    /// [`CONSECUTIVE_UNHEALTHY_TICKS_BEFORE_RESTART`] consecutive unhealthy ticks, so
    /// a transient public-probe failure does not destroy a live tunnel URL. A child
    /// that has already exited may restart immediately (subject to cooldown).
    pub async fn watchdog_tick(&self) {
        let st = self.status(true).await;
        if !st.enabled || !st.auto_restart {
            return;
        }
        if st.healthy {
            let mut rt = self.runtime.lock().await;
            rt.consecutive_unhealthy_ticks = 0;
            return;
        }

        let now = peerpact_store::now_ms();
        let mut rt = self.runtime.lock().await;

        // `status(true)` already reaps an exited child (clearing `rt.child`). A live
        // child must survive `CONSECUTIVE_UNHEALTHY_TICKS_BEFORE_RESTART` consecutive
        // unhealthy ticks before we restart it; an exited child (no `rt.child`
        // while a provider is set) restarts immediately.
        let child_alive = rt.child.is_some();

        if child_alive && now.saturating_sub(rt.last_restart_ms) < TUNNEL_RESTART_COOLDOWN_MS {
            return;
        }

        if child_alive {
            rt.consecutive_unhealthy_ticks = rt.consecutive_unhealthy_ticks.saturating_add(1);
            if rt.consecutive_unhealthy_ticks < CONSECUTIVE_UNHEALTHY_TICKS_BEFORE_RESTART {
                return;
            }
        }

        // Restart: exited child (immediate) or live child after enough unhealthy ticks.
        rt.consecutive_unhealthy_ticks = 0;
        drop(rt);

        match st.provider.as_deref() {
            Some("cloudflare") => {
                let req = CloudflareEnableRequest {
                    mode: st.mode.clone(),
                    token: None,
                    static_url: st.static_url.clone(),
                    auto_restart: Some(true),
                };
                if let Err(err) = self.enable_cloudflare(req).await {
                    tracing::warn!(error = %err, "tunnel watchdog restart failed for cloudflare");
                }
            }
            Some("tailscale") => {
                let req = TailscaleEnableRequest {
                    tailscale_mode: st.tailscale_mode.clone(),
                    auto_restart: Some(true),
                };
                if let Err(err) = self.enable_tailscale(req).await {
                    tracing::warn!(error = %err, "tunnel watchdog restart failed for tailscale");
                }
            }
            _ => {}
        }
    }

    async fn persist_config(&self, cfg: &PersistedTunnelConfig) {
        if let Ok(encoded) = serde_json::to_string(cfg) {
            let _saved = self.store.set_local(TUNNEL_CONFIG_KEY, &encoded).await;
        }
    }
}

/// Validate that `resolved_ingress_port` is non-zero and never aliases `control`,
/// `peer`, or `metrics` ports.
///
/// # Errors
///
/// Returns [`TunnelError::PortRejected`] when the port is `0` or matches
/// `ports.mcp`, `ports.peer`, or `ports.metrics`.
pub fn validate_publish_port(resolved_ingress_port: u16, ports: &Ports) -> Result<(), TunnelError> {
    if resolved_ingress_port == 0 {
        return Err(TunnelError::PortRejected(
            "refusing to publish unresolved port 0".to_owned(),
        ));
    }
    if resolved_ingress_port == ports.mcp {
        return Err(TunnelError::PortRejected(format!(
            "refusing to publish MCP/control port {}",
            ports.mcp
        )));
    }
    if resolved_ingress_port == ports.peer {
        return Err(TunnelError::PortRejected(format!(
            "refusing to publish direct peer TCP port {}",
            ports.peer
        )));
    }
    if resolved_ingress_port == ports.metrics {
        return Err(TunnelError::PortRejected(format!(
            "refusing to publish metrics port {}",
            ports.metrics
        )));
    }
    Ok(())
}

/// Extract a `https://<slug>.trycloudflare.com` URL from a `cloudflared` log line.
#[must_use]
pub fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let suffix = ".trycloudflare.com";
    let end_host = lower.find(suffix)? + suffix.len();
    let prefix = "https://";
    let start = lower[..end_host].rfind(prefix)?;
    let slug = &lower[start + prefix.len()..end_host - suffix.len()];
    if slug.is_empty() || !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(lower[start..end_host].to_owned())
}

/// Normalize Cloudflare fields and select safe quick-mode defaults.
///
/// Bare hostnames become HTTPS origins and accidental paths are removed.
/// Unlike [`TunnelManager::enable_cloudflare`], this field-cleanup helper also
/// strips paths from absolute quick-mode URLs. An explicit token implies
/// named-tunnel validation; blank token/URL combinations default to quick mode.
///
/// # Errors
///
/// Returns [`TunnelError::InvalidInput`] for unsupported modes, malformed URLs,
/// or an explicit named token without a static URL.
pub fn normalize_cloudflare_request(
    req: CloudflareEnableRequest,
    has_saved_token: bool,
) -> Result<CloudflareEnableRequest, TunnelError> {
    normalize_cloudflare_fields(req, has_saved_token, QuickProxyPolicy::StripPath)
}

enum QuickProxyPolicy {
    StripPath,
    RequireOrigin,
}

fn normalize_cloudflare_fields(
    mut req: CloudflareEnableRequest,
    has_saved_token: bool,
    proxy_policy: QuickProxyPolicy,
) -> Result<CloudflareEnableRequest, TunnelError> {
    let requested_mode = req
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("quick")
        .to_ascii_lowercase();
    if !matches!(requested_mode.as_str(), "quick" | "named") {
        return Err(TunnelError::InvalidInput(format!(
            "unsupported cloudflare tunnel mode '{requested_mode}'; expected 'quick' or 'named'"
        )));
    }
    req.token = req
        .token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let require_origin = matches!(proxy_policy, QuickProxyPolicy::RequireOrigin)
        && requested_mode == "quick"
        && req.token.is_none();
    req.static_url = resolve_and_validate_static_url(req.static_url.as_deref(), require_origin)?;
    if let Some(token) = req.token.as_deref() {
        if token.chars().any(char::is_control) {
            return Err(TunnelError::InvalidInput(
                "cloudflare tunnel token contains control characters".to_owned(),
            ));
        }
        if req.static_url.is_none() {
            return Err(TunnelError::InvalidInput(
                "an explicit named tunnel token requires a non-empty static_url".to_owned(),
            ));
        }
        req.mode = Some("named".to_owned());
    } else if requested_mode == "named" && has_saved_token && req.static_url.is_some() {
        req.mode = Some("named".to_owned());
    } else if requested_mode == "named" && matches!(proxy_policy, QuickProxyPolicy::RequireOrigin) {
        return Err(TunnelError::InvalidInput(
            "explicit named cloudflare tunnel requires a token and non-empty static_url".to_owned(),
        ));
    } else {
        req.mode = Some("quick".to_owned());
    }
    Ok(req)
}

fn resolve_and_validate_static_url(
    explicit: Option<&str>,
    require_origin: bool,
) -> Result<Option<String>, TunnelError> {
    let candidate = explicit
        .map(str::to_owned)
        .or_else(|| std::env::var("PEERPACT_TUNNEL_STATIC_URL").ok());
    let Some(raw) = candidate
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if raw.chars().any(char::is_control) {
        return Err(TunnelError::InvalidInput(
            "static_url contains control characters".to_owned(),
        ));
    }
    if let Err(err) = scan_secrets(raw) {
        return Err(TunnelError::InvalidInput(format!(
            "static_url rejected by secret scanner: {err}"
        )));
    }
    let absolute = raw.contains("://");
    let normalized = if absolute {
        raw.to_owned()
    } else {
        format!("https://{}", raw.trim_start_matches('/'))
    };
    let mut parsed = reqwest::Url::parse(&normalized)
        .map_err(|e| TunnelError::InvalidInput(format!("invalid static_url: {e}")))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(TunnelError::InvalidInput(
            "static_url must be a valid https:// URL".to_owned(),
        ));
    }
    let authority = normalized
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    if !parsed.username().is_empty() || parsed.password().is_some() || authority.contains('@') {
        return Err(TunnelError::InvalidInput(
            "static_url must not contain userinfo".to_owned(),
        ));
    }
    if parsed.query().is_some() || raw.contains('?') {
        return Err(TunnelError::InvalidInput(
            "static_url must not contain a query string".to_owned(),
        ));
    }
    if parsed.fragment().is_some() || raw.contains('#') {
        return Err(TunnelError::InvalidInput(
            "static_url must not contain a fragment".to_owned(),
        ));
    }
    if !parsed.path().trim_matches('/').is_empty() {
        if require_origin && explicit.is_some() && absolute {
            return Err(TunnelError::InvalidInput(
                "quick-mode proxy overrides must be origins without a path".to_owned(),
            ));
        }
        tracing::warn!("stripping accidental path from tunnel static_url");
    }
    parsed.set_path("");
    Ok(Some(parsed.as_str().trim_end_matches('/').to_owned()))
}

fn tunnel_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(TUNNEL_SUBDIR)
}

fn cf_token_path(data_dir: &Path) -> PathBuf {
    tunnel_dir(data_dir).join(CF_TOKEN_FILE)
}

fn cf_pid_path(data_dir: &Path) -> PathBuf {
    tunnel_dir(data_dir).join(CF_PID_FILE)
}

fn has_persisted_or_env_token(data_dir: &Path) -> bool {
    if std::env::var("PEERPACT_CLOUDFLARED_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    std::fs::read_to_string(cf_token_path(data_dir))
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
}

fn resolve_or_persist_cf_token(
    data_dir: &Path,
    explicit: Option<&str>,
) -> Result<String, TunnelError> {
    if let Some(tok) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if tok.chars().any(char::is_control) {
            return Err(TunnelError::InvalidInput(
                "cloudflare tunnel token contains control characters".to_owned(),
            ));
        }
        write_cf_token_file(data_dir, tok)?;
        return Ok(tok.to_owned());
    }
    if let Ok(tok) = std::fs::read_to_string(cf_token_path(data_dir)) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    if let Ok(env_tok) = std::env::var("PEERPACT_CLOUDFLARED_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    Err(TunnelError::InvalidInput(
        "named cloudflare tunnel requires a token (provide token, cf_token file, or PEERPACT_CLOUDFLARED_TOKEN)".to_owned(),
    ))
}

fn write_cf_token_file(data_dir: &Path, token: &str) -> Result<(), TunnelError> {
    if token.chars().any(char::is_control) {
        return Err(TunnelError::InvalidInput(
            "cloudflare tunnel token contains control characters".to_owned(),
        ));
    }
    let dir = tunnel_dir(data_dir);
    std::fs::create_dir_all(&dir)
        .map_err(|e| TunnelError::ProcessFailed(format!("create tunnel dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _perm = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let final_path = cf_token_path(data_dir);
    let tmp_path = dir.join(format!(".cf_token.tmp.{}", std::process::id()));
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
            file.sync_all()?;
        }
        std::fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _rm = std::fs::remove_file(&tmp_path);
        return Err(TunnelError::ProcessFailed(format!(
            "write cf_token file failed: {err}"
        )));
    }
    Ok(())
}

fn write_pid_file(data_dir: &Path, pid: u32, exe_hint: &str) {
    let dir = tunnel_dir(data_dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let rec = PidRecord {
        pid,
        exe_hint: exe_hint.to_owned(),
    };
    if let Ok(json) = serde_json::to_string(&rec) {
        let _wr = std::fs::write(cf_pid_path(data_dir), json);
    }
}

fn remove_pid_file(data_dir: &Path) {
    let _rm = std::fs::remove_file(cf_pid_path(data_dir));
}

fn reap_stale_pid(data_dir: &Path) {
    let pid_path = cf_pid_path(data_dir);
    let Ok(raw) = std::fs::read_to_string(&pid_path) else {
        return;
    };
    let Ok(rec) = serde_json::from_str::<PidRecord>(&raw) else {
        remove_pid_file(data_dir);
        return;
    };
    if rec.pid == 0 || rec.pid == std::process::id() {
        remove_pid_file(data_dir);
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let proc_dir = PathBuf::from(format!("/proc/{}", rec.pid));
        if proc_dir.exists() {
            let cmdline = std::fs::read(proc_dir.join("cmdline"))
                .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
                .unwrap_or_default();
            let comm = std::fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
            let hint_base = Path::new(&rec.exe_hint)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("cloudflared");
            let matches_hint = cmdline.contains("cloudflared")
                || comm.contains("cloudflared")
                || (!hint_base.is_empty()
                    && (cmdline.contains(hint_base) || comm.contains(hint_base)));
            if matches_hint {
                let pid_str = rec.pid.to_string();
                let _term = no_window_command("kill").args(["-TERM", &pid_str]).status();
                std::thread::sleep(Duration::from_millis(150));
                if proc_dir.exists() {
                    let _kill = no_window_command("kill").args(["-KILL", &pid_str]).status();
                }
            }
        }
    }

    remove_pid_file(data_dir);
}

/// Find a usable managed `cloudflared`, downloading and verifying it when absent.
///
/// # Errors
///
/// Returns [`TunnelError::Offline`] only for connection/time-out/server failures;
/// all checksum, HTTP client, or installation failures remain hard errors.
pub async fn ensure_cloudflared_bin(data_dir: &Path) -> Result<String, TunnelError> {
    let configured = resolve_cloudflared_bin();
    let managed = managed_cloudflared_path(data_dir);
    // Explicit operator-provided executables can be wrappers that implement
    // only the tunnel subcommand. Never replace one with a network download.
    let configured_path = Path::new(&configured);
    if configured_path != managed
        && (configured_path.is_absolute() && configured_path.is_file()
            || command_available(&configured).await)
    {
        return Ok(configured);
    }
    // Only one in-process installer may replace the executable and its
    // checksum. A concurrent request reuses the first verified installation.
    static INSTALL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _install = INSTALL_LOCK.lock().await;
    if managed.is_file() && verify_managed_cloudflared(&managed).await {
        return Ok(managed.to_string_lossy().into_owned());
    }

    let asset = cloudflared_asset_name()?;
    let default_url =
        format!("https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}");
    let download_url = std::env::var("PEERPACT_CLOUDFLARED_DOWNLOAD_URL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default_url.clone());
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(format!(
            "PeerPact/{}",
            crate::version_check::CURRENT_VERSION
        ))
        .build()
        .map_err(|error| TunnelError::Unavailable(format!("HTTP client setup failed: {error}")))?;

    let expected_digest = match std::env::var("PEERPACT_CLOUDFLARED_SHA256") {
        Ok(value) => hex_digest(value.trim()).ok_or_else(|| {
            TunnelError::Unavailable(
                "PEERPACT_CLOUDFLARED_SHA256 must contain a 64-character hex digest".to_owned(),
            )
        })?,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(TunnelError::Unavailable(
                "invalid PEERPACT_CLOUDFLARED_SHA256".to_owned(),
            ))
        }
        Err(_) if download_url == default_url => {
            // GitHub publishes per-asset digests even without a .sha256 file.
            let body = download_bounded(&client, CLOUDFLARED_RELEASE_URL, 1024 * 1024).await?;
            let release: Value = serde_json::from_slice(&body).map_err(|_| {
                TunnelError::Unavailable("invalid cloudflared release metadata".to_owned())
            })?;
            release_digest(&release, asset).ok_or_else(|| {
                TunnelError::Unavailable("missing cloudflared release SHA-256".to_owned())
            })?
        }
        Err(_) => {
            let checksum =
                download_bounded(&client, &format!("{download_url}.sha256"), 64 * 1024).await?;
            let text = String::from_utf8(checksum).map_err(|_| {
                TunnelError::Unavailable("cloudflared checksum was not valid UTF-8".to_owned())
            })?;
            parse_sha256_digest(&text).ok_or_else(|| {
                TunnelError::Unavailable(
                    "cloudflared checksum did not contain a SHA-256 digest".to_owned(),
                )
            })?
        }
    };
    let downloaded = download_bounded(&client, &download_url, MAX_CLOUDFLARED_BYTES).await?;
    let path = managed.clone();
    tokio::task::spawn_blocking(move || {
        install_cloudflared(&path, downloaded, &expected_digest, asset.ends_with(".tgz"))
    })
    .await
    .map_err(|e| TunnelError::Unavailable(format!("cloudflared install worker: {e}")))??;
    Ok(managed.to_string_lossy().into_owned())
}

fn release_digest(release: &Value, asset: &str) -> Option<String> {
    let file = release
        .get("assets")?
        .as_array()?
        .iter()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(asset))?;
    let digest = file.get("digest")?.as_str()?.strip_prefix("sha256:")?;
    hex_digest(digest)
}

fn install_cloudflared(
    managed: &Path,
    downloaded: Vec<u8>,
    expected_digest: &str,
    archive: bool,
) -> Result<(), TunnelError> {
    let actual_digest = sha256_hex(&downloaded);
    if !bool::from(actual_digest.as_bytes().ct_eq(expected_digest.as_bytes())) {
        return Err(TunnelError::Unavailable(format!(
            "cloudflared SHA-256 mismatch: expected {expected_digest}, got {actual_digest}"
        )));
    }
    let bin_dir = managed
        .parent()
        .ok_or_else(|| TunnelError::Unavailable("missing bin directory".to_owned()))?;
    let sequence = DOWNLOAD_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let stage = bin_dir.join(format!(".cloudflared.{}.{sequence}", std::process::id()));
    let failure =
        |error: std::io::Error| TunnelError::Unavailable(format!("install cloudflared: {error}"));
    std::fs::create_dir_all(bin_dir).map_err(failure)?;
    std::fs::create_dir(&stage).map_err(failure)?;
    let result = (|| -> std::io::Result<()> {
        let (executable, digest) = if archive {
            // Authenticate the archive first, then cache the digest of the
            // extracted executable: it is the only file retained for reuse.
            let tgz = stage.join("download.tgz");
            std::fs::write(&tgz, downloaded)?;
            let executable = extract_cloudflared_tgz(&tgz)?;
            let digest = sha256_hex(&executable);
            (executable, digest)
        } else {
            (downloaded, actual_digest)
        };
        let temporary = stage.join(if cfg!(windows) {
            "cloudflared.exe"
        } else {
            "cloudflared"
        });
        let checksum = stage.join("cloudflared.sha256");
        std::fs::write(&temporary, executable)?;
        std::fs::write(&checksum, digest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o700))?;
        }
        if !check_version(&temporary) {
            return Err(std::io::Error::other(
                "downloaded cloudflared could not be executed",
            ));
        }
        std::fs::rename(temporary, managed)?;
        std::fs::rename(checksum, managed.with_file_name("cloudflared.sha256"))
    })();
    if let Err(error) = std::fs::remove_dir_all(stage) {
        tracing::warn!(%error, "could not remove cloudflared staging directory");
    }
    result.map_err(failure)
}

fn extract_cloudflared_tgz(archive: &Path) -> std::io::Result<Vec<u8>> {
    // Read a single member to stdout. Using the archive file as stdin avoids
    // deadlocking on two full pipes when tar starts emitting a large binary.
    let mut child = no_window_command("tar")
        .args(["-xOzf", "-", "cloudflared"])
        .stdin(std::fs::File::open(archive)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing tar stdout"))
        .and_then(|stdout| {
            stdout
                .take(MAX_CLOUDFLARED_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        });
    let status = child.wait()?;
    read?;
    if !status.success() || bytes.is_empty() || bytes.len() > MAX_CLOUDFLARED_BYTES {
        return Err(std::io::Error::other(
            "invalid or oversized cloudflared archive",
        ));
    }
    Ok(bytes)
}

async fn verify_managed_cloudflared(path: &Path) -> bool {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let checksum = path.with_file_name("cloudflared.sha256");
        if !std::fs::symlink_metadata(&checksum).is_ok_and(|m| m.is_file() && m.len() == 64)
            || !std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_CLOUDFLARED_BYTES as u64)
        {
            return false;
        }
        let Ok(recorded) = std::fs::read_to_string(checksum) else {
            return false;
        };
        std::fs::read(&path)
            .is_ok_and(|bytes| bool::from(sha256_hex(&bytes).as_bytes().ct_eq(recorded.as_bytes())))
            && check_version(&path)
    })
    .await
    .unwrap_or(false)
}

async fn command_available(bin: &str) -> bool {
    let bin = bin.to_owned();
    tokio::task::spawn_blocking(move || check_version(Path::new(&bin)))
        .await
        .unwrap_or(false)
}

fn check_version(bin: &Path) -> bool {
    let Ok(child) = no_window_command(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let mut guard = ChildGuard::new(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match guard.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return false,
        }
    }
    false
}

fn managed_cloudflared_path(data_dir: &Path) -> PathBuf {
    data_dir.join("bin").join(if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    })
}

fn cloudflared_asset_name() -> Result<&'static str, TunnelError> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok("cloudflared-windows-amd64.exe"),
        ("windows", "x86") => Ok("cloudflared-windows-386.exe"),
        ("linux", "x86_64") => Ok("cloudflared-linux-amd64"),
        ("linux", "aarch64") => Ok("cloudflared-linux-arm64"),
        ("linux", "arm") => Ok("cloudflared-linux-arm"),
        ("macos", "x86_64") => Ok("cloudflared-darwin-amd64.tgz"),
        ("macos", "aarch64") => Ok("cloudflared-darwin-arm64.tgz"),
        (os, arch) => Err(TunnelError::Unavailable(format!(
            "no official cloudflared binary is configured for {os}/{arch}"
        ))),
    }
}

async fn download_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, TunnelError> {
    let failure = |error: reqwest::Error| {
        let error = error.without_url();
        if error.is_connect() || error.is_timeout() {
            TunnelError::Offline(format!("cloudflared download unavailable: {error}"))
        } else {
            TunnelError::Unavailable(format!("cloudflared download failed: {error}"))
        }
    };
    let mut response = client.get(url).send().await.map_err(failure)?;
    if !response.status().is_success() {
        let status = response.status();
        return if status.is_server_error() || status.as_u16() == 429 {
            Err(TunnelError::Offline(format!(
                "cloudflared download returned HTTP {status}"
            )))
        } else {
            Err(TunnelError::Unavailable(format!(
                "cloudflared download returned HTTP {status}"
            )))
        };
    }
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(TunnelError::Unavailable(
            "cloudflared download exceeded the size limit".to_owned(),
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failure)? {
        if chunk.len() > max_bytes - bytes.len() {
            return Err(TunnelError::Unavailable(
                "cloudflared download exceeded the size limit".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn hex_digest(text: &str) -> Option<String> {
    (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

fn parse_sha256_digest(text: &str) -> Option<String> {
    let line = text.trim();
    if line.contains(['\n', '\r']) {
        return None;
    }
    if let Some(digest) = line.strip_prefix("sha256:") {
        return hex_digest(digest);
    }
    if let Some(bsd) = line.strip_prefix("SHA256 (") {
        return hex_digest(bsd.rsplit_once(") = ")?.1);
    }
    hex_digest(line.split_whitespace().next()?)
}

fn resolve_cloudflared_bin() -> String {
    if let Ok(explicit) = std::env::var("PEERPACT_CLOUDFLARED_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    #[cfg(windows)]
    {
        "cloudflared.exe".to_owned()
    }
    #[cfg(not(windows))]
    {
        "cloudflared".to_owned()
    }
}

fn resolve_tailscale_bin() -> String {
    if let Ok(explicit) = std::env::var("PEERPACT_TAILSCALE_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    #[cfg(windows)]
    {
        "tailscale.exe".to_owned()
    }
    #[cfg(not(windows))]
    {
        "tailscale".to_owned()
    }
}

fn push_bounded_line(lines: &Arc<Mutex<VecDeque<String>>>, line: &str, secret: Option<&str>) {
    let cleaned = redact_opt_secret(line, secret);
    if let Ok(mut guard) = lines.lock() {
        while guard.len() >= MAX_CAPTURED_LINES {
            guard.pop_front();
        }
        guard.push_back(cleaned);
    }
}

fn join_tail(lines: &VecDeque<String>) -> String {
    lines.iter().cloned().collect::<Vec<_>>().join(" | ")
}

fn redact_opt_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(s) if !s.is_empty() => text.replace(s, "[REDACTED]"),
        _ => text.to_owned(),
    }
}

async fn spawn_cloudflared_quick(
    bin: String,
    ingress_port: u16,
    data_dir: PathBuf,
) -> Result<(ChildGuard, String, Arc<Mutex<VecDeque<String>>>), TunnelError> {
    let timeout_ms = std::env::var("PEERPACT_TUNNEL_START_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| *v >= 100)
        .unwrap_or(20_000);

    tokio::task::spawn_blocking(move || {
        let mut cmd = no_window_command(&bin);
        cmd.args([
            "tunnel",
            "--no-autoupdate",
            "--url",
            &format!("http://127.0.0.1:{ingress_port}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TunnelError::Unavailable(format!("cloudflared binary '{bin}' not found: {e}"))
            } else {
                TunnelError::ProcessFailed(format!("failed to spawn '{bin}': {e}"))
            }
        })?;

        write_pid_file(&data_dir, child.id(), &bin);

        let lines = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_CAPTURED_LINES)));
        let found_url: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        if let Some(stdout) = child.stdout.take() {
            let lines_c = Arc::clone(&lines);
            let url_c = Arc::clone(&found_url);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    push_bounded_line(&lines_c, &line, None);
                    if let Some(url) = extract_trycloudflare_url(&line) {
                        if let Ok(mut g) = url_c.lock() {
                            if g.is_none() {
                                *g = Some(url);
                            }
                        }
                    }
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let lines_c = Arc::clone(&lines);
            let url_c = Arc::clone(&found_url);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    push_bounded_line(&lines_c, &line, None);
                    if let Some(url) = extract_trycloudflare_url(&line) {
                        if let Ok(mut g) = url_c.lock() {
                            if g.is_none() {
                                *g = Some(url);
                            }
                        }
                    }
                }
            });
        }

        let mut guard = ChildGuard::new(child);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if let Some(url) = found_url.lock().ok().and_then(|g| g.clone()) {
                return Ok((guard, url, lines));
            }
            match guard.try_wait() {
                Ok(Some(status)) => {
                    // Brief yield so reader threads flush final stderr lines.
                    std::thread::sleep(Duration::from_millis(25));
                    let tail = lines.lock().ok().map(|q| join_tail(&q)).unwrap_or_default();
                    remove_pid_file(&data_dir);
                    return Err(TunnelError::ProcessFailed(if tail.is_empty() {
                        format!("cloudflared exited prematurely with status {status}")
                    } else {
                        format!("cloudflared exited prematurely ({status}): {tail}")
                    }));
                }
                Ok(None) => {}
                Err(err) => {
                    remove_pid_file(&data_dir);
                    return Err(TunnelError::ProcessFailed(format!(
                        "cloudflared wait error: {err}"
                    )));
                }
            }
            if Instant::now() >= deadline {
                guard.terminate();
                remove_pid_file(&data_dir);
                let tail = lines.lock().ok().map(|q| join_tail(&q)).unwrap_or_default();
                return Err(TunnelError::ProcessFailed(if tail.is_empty() {
                    "timed out waiting for trycloudflare.com URL".to_owned()
                } else {
                    format!("timed out waiting for trycloudflare.com URL: {tail}")
                }));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })
    .await
    .map_err(|e| TunnelError::ProcessFailed(format!("cloudflared task panicked: {e}")))?
}

async fn spawn_cloudflared_named(
    bin: String,
    token: String,
    data_dir: PathBuf,
) -> Result<(ChildGuard, Arc<Mutex<VecDeque<String>>>), TunnelError> {
    let settle_ms = std::env::var("PEERPACT_TUNNEL_NAMED_SETTLE_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| *v >= 20)
        .unwrap_or(250);

    tokio::task::spawn_blocking(move || {
        // Never pass the token via CLI argv; pass strictly via TUNNEL_TOKEN env var.
        let mut cmd = no_window_command(&bin);
        cmd.args(["tunnel", "--no-autoupdate", "run"])
            .env("TUNNEL_TOKEN", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TunnelError::Unavailable(format!("cloudflared binary '{bin}' not found: {e}"))
            } else {
                TunnelError::ProcessFailed(format!("failed to spawn '{bin}': {e}"))
            }
        })?;

        write_pid_file(&data_dir, child.id(), &bin);

        let lines = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_CAPTURED_LINES)));
        if let Some(stdout) = child.stdout.take() {
            let lines_c = Arc::clone(&lines);
            let tok_c = token.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    push_bounded_line(&lines_c, &line, Some(&tok_c));
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let lines_c = Arc::clone(&lines);
            let tok_c = token.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    push_bounded_line(&lines_c, &line, Some(&tok_c));
                }
            });
        }

        let mut guard = ChildGuard::new(child);
        let deadline = Instant::now() + Duration::from_millis(settle_ms);
        loop {
            match guard.try_wait() {
                Ok(Some(status)) => {
                    for _ in 0..10 {
                        if !lines.lock().map(|q| q.is_empty()).unwrap_or(false) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    let tail = lines.lock().ok().map(|q| join_tail(&q)).unwrap_or_default();
                    let redacted = redact_opt_secret(&tail, Some(&token));
                    remove_pid_file(&data_dir);
                    return Err(TunnelError::ProcessFailed(if redacted.is_empty() {
                        format!("named cloudflared exited prematurely with status {status}")
                    } else {
                        format!("named cloudflared exited prematurely ({status}): {redacted}")
                    }));
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    remove_pid_file(&data_dir);
                    return Err(TunnelError::ProcessFailed(format!(
                        "cloudflared wait error: {err}"
                    )));
                }
            }
        }
        Ok((guard, lines))
    })
    .await
    .map_err(|e| TunnelError::ProcessFailed(format!("cloudflared task panicked: {e}")))?
}

fn run_tailscale_check(bin: &str) -> TailscaleCheckResult {
    let now = peerpact_store::now_ms();
    let output = match no_window_command(bin)
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => out,
        Err(err) => {
            let installed = err.kind() != std::io::ErrorKind::NotFound;
            return TailscaleCheckResult {
                installed,
                running: false,
                logged_in: false,
                backend_state: if installed {
                    "Error".to_owned()
                } else {
                    "NotInstalled".to_owned()
                },
                dns_name: None,
                public_url: None,
                auth_url: None,
                funnel_ready: false,
                checked_at_ms: now,
                last_error: Some(format!("tailscale status failed: {err}")),
            };
        }
    };

    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let parsed: Value = match serde_json::from_str(&stdout_str) {
        Ok(v) => v,
        Err(err) => {
            return TailscaleCheckResult {
                installed: true,
                running: false,
                logged_in: false,
                backend_state: "Unknown".to_owned(),
                dns_name: None,
                public_url: None,
                auth_url: None,
                funnel_ready: false,
                checked_at_ms: now,
                last_error: Some(if stderr_str.is_empty() {
                    format!("tailscale status JSON error: {err}")
                } else {
                    stderr_str
                }),
            };
        }
    };

    let backend_state = parsed
        .get("BackendState")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_owned();
    let dns_name = parsed
        .get("Self")
        .and_then(|s| s.get("DNSName"))
        .and_then(Value::as_str)
        .and_then(sanitize_tailscale_dns_name);
    let auth_url = parsed
        .get("AuthURL")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let running = backend_state == "Running";
    let logged_in = running && dns_name.is_some();
    let public_url = dns_name.as_ref().map(|d| format!("https://{d}"));

    let funnel_ready = if logged_in {
        no_window_command(bin)
            .args(["funnel", "status", "--json"])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|out| out.status.success())
    } else {
        false
    };

    TailscaleCheckResult {
        installed: true,
        running,
        logged_in,
        backend_state,
        dns_name,
        public_url,
        auth_url,
        funnel_ready,
        checked_at_ms: now,
        last_error: (!output.status.success() && !stderr_str.is_empty()).then_some(stderr_str),
    }
}

fn sanitize_tailscale_dns_name(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let trimmed = raw.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    if trimmed.split('.').any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn run_tailscale_enable(bin: &str, mode: &str, ingress_port: u16) -> Result<(), TunnelError> {
    let port_arg = ingress_port.to_string();
    let out = no_window_command(bin)
        .args([mode, "--bg", &port_arg])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                TunnelError::Unavailable(format!("tailscale binary '{bin}' not found: {e}"))
            } else {
                TunnelError::ProcessFailed(format!("failed to run tailscale {mode}: {e}"))
            }
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(TunnelError::ProcessFailed(format!(
            "tailscale {mode} --bg {port_arg} failed ({}): {detail}",
            out.status
        )));
    }
    Ok(())
}

fn run_tailscale_disable(bin: &str, mode: &str) {
    let off_ok = no_window_command(bin)
        .args([mode, "--bg", "off"])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success());
    if !off_ok {
        let _reset = no_window_command(bin)
            .args([mode, "reset"])
            .stdin(Stdio::null())
            .output();
    }
}

fn skip_public_probe() -> bool {
    std::env::var("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

async fn probe_local_health(ingress_port: u16) -> bool {
    if ingress_port == 0 {
        return false;
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    let url = format!("http://127.0.0.1:{ingress_port}/health");
    client
        .get(url)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

async fn probe_public_health(effective_url: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
    else {
        return false;
    };
    let trimmed = effective_url.trim_end_matches('/');
    let url = format!("{trimmed}/health");
    client
        .get(url)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::process::Command;

    use super::*;

    fn success_exit_status() -> std::process::ExitStatus {
        #[cfg(windows)]
        {
            Command::new("cmd").args(["/C", "exit 0"]).status().unwrap()
        }
        #[cfg(not(windows))]
        {
            Command::new("sh").args(["-c", "exit 0"]).status().unwrap()
        }
    }

    #[derive(Debug, Default)]
    struct FakeChildState {
        calls: Vec<&'static str>,
    }

    #[derive(Debug)]
    struct FakeChild {
        pid: u32,
        exited: bool,
        state: Arc<Mutex<FakeChildState>>,
    }

    impl ManagedChild for FakeChild {
        fn id(&self) -> u32 {
            self.pid
        }

        fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
            self.state.lock().unwrap().calls.push("try_wait");
            if self.exited {
                Ok(Some(success_exit_status()))
            } else {
                Ok(None)
            }
        }

        fn kill(&mut self) -> std::io::Result<()> {
            self.state.lock().unwrap().calls.push("kill");
            Ok(())
        }

        fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
            self.state.lock().unwrap().calls.push("wait");
            Ok(success_exit_status())
        }
    }

    fn fake_guard(exited: bool) -> (ChildGuard, Arc<Mutex<FakeChildState>>) {
        let state = Arc::new(Mutex::new(FakeChildState::default()));
        let child = FakeChild {
            pid: 4242,
            exited,
            state: Arc::clone(&state),
        };
        (ChildGuard::new(child), state)
    }

    #[test]
    fn child_guard_clears_child_after_observed_exit() {
        let (mut guard, state) = fake_guard(true);
        assert!(guard.try_wait().unwrap().is_some());
        assert!(guard.child.is_none());
        assert_eq!(state.lock().unwrap().calls, vec!["try_wait"]);
    }

    #[test]
    fn child_guard_skips_terminator_when_cleanup_observes_exit() {
        let (mut guard, state) = fake_guard(true);
        let mut terminator_calls = 0;
        guard.terminate_with(|pid| {
            terminator_calls += 1;
            assert_eq!(pid, 4242);
            Ok(true)
        });
        assert_eq!(terminator_calls, 0);
        assert!(guard.child.is_none());
        assert_eq!(state.lock().unwrap().calls, vec!["try_wait"]);
    }

    #[cfg(windows)]
    #[test]
    fn child_guard_falls_back_when_taskkill_launch_fails() {
        let (mut guard, state) = fake_guard(false);
        let mut terminator_calls = 0;
        guard.terminate_with(|pid| {
            terminator_calls += 1;
            assert_eq!(pid, 4242);
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "taskkill unavailable",
            ))
        });
        assert_eq!(terminator_calls, 1);
        assert!(guard.child.is_none());
        assert_eq!(
            state.lock().unwrap().calls,
            vec!["try_wait", "kill", "wait"]
        );
    }

    #[cfg(windows)]
    #[test]
    fn child_guard_falls_back_when_taskkill_is_unsuccessful() {
        let (mut guard, state) = fake_guard(false);
        guard.terminate_with(|_| Ok(false));
        assert!(guard.child.is_none());
        assert_eq!(
            state.lock().unwrap().calls,
            vec!["try_wait", "kill", "wait"]
        );
    }

    #[cfg(windows)]
    #[test]
    fn child_guard_reaps_without_fallback_after_tree_termination() {
        let (mut guard, state) = fake_guard(false);
        guard.terminate_with(|_| Ok(true));
        assert!(guard.child.is_none());
        assert_eq!(state.lock().unwrap().calls, vec!["try_wait", "wait"]);
    }

    #[test]
    fn validate_publish_port_rejects_zero_and_protected_ports() {
        let ports = Ports::default();
        assert!(validate_publish_port(0, &ports).is_err());
        assert!(validate_publish_port(8787, &ports).is_err());
        assert!(validate_publish_port(8788, &ports).is_err());
        assert!(validate_publish_port(8790, &ports).is_err());
        assert!(validate_publish_port(8789, &ports).is_ok());
        assert!(validate_publish_port(18789, &ports).is_ok());
    }

    #[test]
    fn extract_trycloudflare_url_parses_cleanly() {
        let line = "2026-12-13T00:00:00Z INF |  https://amber-tiger-42.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(line).as_deref(),
            Some("https://amber-tiger-42.trycloudflare.com")
        );
        assert_eq!(
            extract_trycloudflare_url("https://.trycloudflare.com"),
            None
        );
        assert_eq!(extract_trycloudflare_url("no url here"), None);
    }

    #[test]
    fn cloudflare_rejects_unsafe_origins_and_accepts_blank_fields() {
        let mut request = CloudflareEnableRequest {
            mode: Some("named".to_string()),
            static_url: Some(" ".to_string()),
            token: Some(" ".to_string()),
            auto_restart: None,
        };
        let blank = normalize_cloudflare_request(request.clone(), true).unwrap();
        assert_eq!(blank.mode.as_deref(), Some("quick"));
        assert_eq!(blank.static_url, None);
        for invalid in [
            "http://example.org",
            "ftp://example.org",
            "https://@example.org",
            "https://example.org?",
            "https://example.org#",
        ] {
            request.static_url = Some(invalid.to_string());
            assert!(normalize_cloudflare_request(request.clone(), true).is_err());
        }
        request.static_url = Some("relay.example.org/".to_string());
        assert_eq!(
            normalize_cloudflare_request(request, true)
                .unwrap()
                .mode
                .as_deref(),
            Some("named")
        );
    }

    #[test]
    fn smart_normalization_strips_paths_even_for_explicit_quick_mode() {
        let request = |url: &str| CloudflareEnableRequest {
            mode: Some("quick".to_owned()),
            static_url: Some(url.to_owned()),
            ..Default::default()
        };
        let for_activation =
            |url| normalize_cloudflare_fields(request(url), false, QuickProxyPolicy::RequireOrigin);
        let origin = Some("https://relay.example.org:8443");
        for url in [
            "relay.example.org:8443/path/",
            "https://relay.example.org:8443///",
        ] {
            let normalized = for_activation(url).unwrap();
            assert_eq!(normalized.mode.as_deref(), Some("quick"));
            assert_eq!(normalized.static_url.as_deref(), origin);
        }
        let absolute = " https://relay.example.org:8443/path/ ";
        assert!(matches!(
            for_activation(absolute),
            Err(TunnelError::InvalidInput(_))
        ));
        let cleaned = normalize_cloudflare_request(request(absolute), false).unwrap();
        assert_eq!(cleaned.static_url.as_deref(), origin);
        let insecure = "http://relay.example.org";
        assert!(for_activation(insecure).is_err());
        assert!(normalize_cloudflare_request(request(insecure), false).is_err());
    }

    #[test]
    fn cloudflare_fields_are_normalized_without_weakening_named_validation() {
        let req = CloudflareEnableRequest {
            mode: Some("named".to_owned()),
            token: None,
            static_url: Some("  relay.example.com/some/accidental/path/  ".to_owned()),
            auto_restart: None,
        };
        let normalized = normalize_cloudflare_request(req, false).unwrap();
        assert_eq!(normalized.mode.as_deref(), Some("quick"));
        assert_eq!(
            normalized.static_url.as_deref(),
            Some("https://relay.example.com")
        );

        let named = CloudflareEnableRequest {
            mode: Some("quick".to_owned()),
            token: Some(" explicit-token ".to_owned()),
            static_url: Some("relay.example.com".to_owned()),
            auto_restart: None,
        };
        let normalized = normalize_cloudflare_request(named, false).unwrap();
        assert_eq!(normalized.mode.as_deref(), Some("named"));
        assert_eq!(normalized.token.as_deref(), Some("explicit-token"));

        let missing_url = CloudflareEnableRequest {
            mode: Some("named".to_owned()),
            token: Some("explicit-token".to_owned()),
            static_url: Some("  ".to_owned()),
            auto_restart: None,
        };
        assert!(normalize_cloudflare_request(missing_url, false).is_err());
    }

    #[test]
    fn activation_requires_complete_explicit_named_tunnel_configuration() {
        let missing_token = CloudflareEnableRequest {
            mode: Some("named".to_owned()),
            token: None,
            static_url: Some("relay.example.com".to_owned()),
            auto_restart: None,
        };
        assert!(matches!(
            normalize_cloudflare_fields(missing_token, false, QuickProxyPolicy::RequireOrigin),
            Err(TunnelError::InvalidInput(_))
        ));

        let missing_url = CloudflareEnableRequest {
            mode: Some("named".to_owned()),
            token: None,
            static_url: None,
            auto_restart: None,
        };
        assert!(matches!(
            normalize_cloudflare_fields(missing_url, true, QuickProxyPolicy::RequireOrigin),
            Err(TunnelError::InvalidInput(_))
        ));

        let complete = CloudflareEnableRequest {
            mode: Some("named".to_owned()),
            token: None,
            static_url: Some("relay.example.com/accidental/path".to_owned()),
            auto_restart: None,
        };
        let normalized =
            normalize_cloudflare_fields(complete, true, QuickProxyPolicy::RequireOrigin).unwrap();
        assert_eq!(normalized.mode.as_deref(), Some("named"));
        assert_eq!(
            normalized.static_url.as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn verified_archive_caches_the_executable_digest_not_the_archive_digest() {
        let fixture = tempfile::tempdir().unwrap();
        let script = b"#!/bin/sh\nexit 0\n";
        std::fs::write(fixture.path().join("cloudflared"), script).unwrap();
        let tgz = Command::new("tar")
            .current_dir(fixture.path())
            .args(["-czf", "-", "cloudflared"])
            .output()
            .unwrap();
        assert!(tgz.status.success());
        let path = managed_cloudflared_path(fixture.path());
        let digest = sha256_hex(&tgz.stdout);
        assert!(install_cloudflared(&path, tgz.stdout.clone(), &sha256_hex(script), true).is_err());
        assert!(!path.exists());
        install_cloudflared(&path, tgz.stdout, &digest, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), script);
        assert!(verify_managed_cloudflared(&path).await);
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n# modified").unwrap();
        assert!(!verify_managed_cloudflared(&path).await);
    }

    #[test]
    fn release_checksum_requires_matching_asset() {
        let digest = sha256_hex(b"sample");
        let release = serde_json::json!({"assets": [
            {"name":"other", "digest":format!("sha256:{}", "0".repeat(64))},
            {"name":"wanted", "digest":format!("sha256:{digest}")}
        ]});
        assert_eq!(release_digest(&release, "wanted"), Some(digest));
        assert_eq!(release_digest(&release, "missing"), None);
    }

    #[test]
    fn github_and_override_digests_are_strict() {
        let digest = sha256_hex(b"sample");
        assert_eq!(
            parse_sha256_digest(&format!("sha256:{digest}")),
            Some(digest.clone())
        );
        assert!(parse_sha256_digest(&format!("sha256:{digest}\n{}", "0".repeat(64))).is_none());
        assert!(parse_sha256_digest(&format!("sha512:{digest}")).is_none());
    }

    #[test]
    fn sha256_and_release_digests_are_verified() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let digest = "SHA256 (cloudflared) = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(
            parse_sha256_digest(digest).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[tokio::test]
    async fn watchdog_requires_consecutive_unhealthy_ticks_before_restart() {
        std::env::set_var("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE", "1");
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let manager = TunnelManager::new(store, Ports::default(), dir.path().join("tunnel-data"));

        // No ingress port bound (port 0) -> local health probe fails; public probe
        // is skipped via env var and effective_url is None -> tunnel unhealthy.
        assert_eq!(manager.ingress_port(), 0);

        // Seed the runtime: enabled + auto_restart, unhealthy, child still alive,
        // cooldown long elapsed.
        {
            let mut rt = manager.runtime.lock().await;
            rt.status.enabled = true;
            rt.status.auto_restart = true;
            rt.status.provider = Some("cloudflare".to_owned());
            rt.status.mode = Some("quick".to_owned());
            rt.last_restart_ms = 0;
            let (guard, _state) = fake_guard(false);
            rt.child = Some(guard);
            rt.consecutive_unhealthy_ticks = 0;
        }

        // Tick 1: child alive, consecutive 0 -> 1, no restart.
        manager.watchdog_tick().await;
        assert_eq!(manager.runtime.lock().await.consecutive_unhealthy_ticks, 1);
        assert!(manager.runtime.lock().await.child.is_some());

        // Tick 2: consecutive 1 -> 2, no restart.
        manager.watchdog_tick().await;
        assert_eq!(manager.runtime.lock().await.consecutive_unhealthy_ticks, 2);
        assert!(manager.runtime.lock().await.child.is_some());

        // Tick 3: consecutive 2 -> 3, restart attempted. Fails at port validation
        // (port 0 rejected) so no cloudflared download and no panic. Counter resets.
        manager.watchdog_tick().await;
        assert_eq!(manager.runtime.lock().await.consecutive_unhealthy_ticks, 0);
        assert!(manager.runtime.lock().await.child.is_some());

        // Tick 4: counter starts fresh at 0 -> 1, still no restart.
        manager.watchdog_tick().await;
        assert_eq!(manager.runtime.lock().await.consecutive_unhealthy_ticks, 1);
    }
}
