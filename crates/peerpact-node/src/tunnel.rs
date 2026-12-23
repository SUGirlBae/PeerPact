//! External tunnel publishing via Cloudflare Tunnel (`cloudflared`) and Tailscale.
//!
//! Only the dedicated loopback Peer-Ingress Relay (`127.0.0.1:<ingress_port>`,
//! default `8789`) may be published externally. Control (`8787`), direct peer
//! TCP (`8788`), and metrics (`8790`) ports are strictly rejected by
//! [`validate_publish_port`].

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::sync::{watch, Notify};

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
    /// Latest public `/health` probe HTTP status code, if probed.
    #[serde(default)]
    pub public_probe_status: Option<u16>,
    /// Latest public probe latency in ms, if probed.
    #[serde(default)]
    pub public_probe_latency_ms: Option<u64>,
    /// Latest local ingress health probe result, if probed.
    #[serde(default)]
    pub local_probe_ok: Option<bool>,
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
            public_probe_status: None,
            public_probe_latency_ms: None,
            local_probe_ok: None,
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
    quick_url: Option<Arc<Mutex<Option<String>>>>,
    last_restart_ms: i64,
    tailscale: Option<TailscalePublication>,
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
    // Serialize the entire transition, not just each snapshot write. In
    // particular a watchdog tick may not re-enable after an explicit disable.
    lifecycle: tokio::sync::Mutex<()>,
    closing: AtomicBool,
    rotation: Arc<Notify>,
    runtime: tokio::sync::Mutex<TunnelRuntime>,
    snapshot: std::sync::RwLock<TunnelStatus>,
    /// Broadcasts URL rotations to subscribers (main announce loop, daemon serve).
    url_changes: tokio::sync::watch::Sender<Option<String>>,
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
            lifecycle: tokio::sync::Mutex::new(()),
            closing: AtomicBool::new(false),
            rotation: Arc::new(Notify::new()),
            runtime: tokio::sync::Mutex::new(TunnelRuntime {
                status: initial.clone(),
                child: None,
                quick_url: None,
                last_restart_ms: 0,
                tailscale: None,
                consecutive_unhealthy_ticks: 0,
            }),
            snapshot: std::sync::RwLock::new(initial),
            url_changes: watch::channel(None).0,
        }
    }

    /// Subscribe to active public tunnel URL rotations.
    ///
    /// Returns a [`watch::Receiver<Option<String>>`] whose latest value is the
    /// current effective public URL (`None` when no public tunnel is active).
    #[must_use]
    pub fn subscribe_url_changes(&self) -> watch::Receiver<Option<String>> {
        self.url_changes.subscribe()
    }

    /// Wait for an already running quick tunnel to report a different URL.
    pub async fn wait_for_rotation(&self) {
        self.rotation.notified().await;
    }

    /// Restore only an explicitly enabled configuration. Setting
    /// `PEERPACT_TUNNEL_AUTO_RESTORE=0` leaves the persisted intent untouched.
    ///
    /// # Errors
    ///
    /// Returns `Some(Err(_))` for unreadable, unsafe or unavailable configurations.
    pub async fn restore_from_config(&self) -> Option<Result<TunnelStatus, TunnelError>> {
        self.restore_if_allowed(std::env::var("PEERPACT_TUNNEL_AUTO_RESTORE").as_deref() != Ok("0"))
            .await
    }

    async fn restore_if_allowed(&self, allowed: bool) -> Option<Result<TunnelStatus, TunnelError>> {
        if !allowed {
            return None;
        }
        let _operation = self.lifecycle.lock().await;
        if self.closing.load(Ordering::Acquire) || self.cached_status().enabled {
            return None;
        }
        let raw = match self.store.get_local(TUNNEL_CONFIG_KEY).await {
            Ok(value) => value?,
            Err(_) => {
                return Some(Err(TunnelError::Unavailable(
                    "could not read tunnel configuration".into(),
                )))
            }
        };
        let Ok(cfg) = serde_json::from_str::<PersistedTunnelConfig>(&raw) else {
            return Some(Err(TunnelError::InvalidInput(
                "invalid saved tunnel configuration".into(),
            )));
        };
        if !cfg.enabled {
            return None;
        }
        Some(self.start_locked(&cfg, false).await)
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
        if let Ok(mut snapshot) = self.snapshot.write() {
            *snapshot = status.clone();
        }
        let current = if status.enabled && matches!(status.status.as_str(), "active" | "degraded") {
            status
                .effective_url
                .as_ref()
                .filter(|url| crate::manual_auth::relay_url_invalid(url).is_ok())
        } else {
            None
        };
        // send_if_modified retains the latest value even with no receivers.
        self.url_changes.send_if_modified(|previous| {
            if previous.as_ref() == current {
                return false;
            }
            *previous = current.cloned();
            true
        });
    }

    /// Use the ten-second health cache unless a fresh probe is requested.
    pub async fn status(&self, force_refresh: bool) -> TunnelStatus {
        let _operation = if force_refresh {
            self.lifecycle.lock().await
        } else {
            let Ok(guard) = self.lifecycle.try_lock() else {
                return self.cached_status();
            };
            guard
        };
        self.status_locked(force_refresh).await
    }

    async fn status_locked(&self, force_refresh: bool) -> TunnelStatus {
        let now = peerpact_store::now_ms();
        let port = self.ingress_port();
        let effective_url = {
            let mut rt = self.runtime.lock().await;
            rt.status.ingress_port = port;
            rt.status.has_token = has_persisted_or_env_token(&self.data_dir);
            if let Some(child) = rt.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(exit)) => {
                        rt.child = None;
                        rt.quick_url = None;
                        remove_pid_file(&self.data_dir);
                        rt.status.pid = None;
                        rt.status.started_at_ms = None;
                        rt.status.effective_url = None;
                        rt.status.public_url = None;
                        rt.status.healthy = false;
                        rt.status.public_probe_status = None;
                        rt.status.public_probe_latency_ms = None;
                        rt.status.status = "error".into();
                        rt.status.last_error = Some(format!("cloudflared exited ({exit})"));
                        rt.status.checked_at_ms = Some(now);
                        self.update_snapshot(&rt.status);
                        return rt.status.clone();
                    }
                    Err(_) => {
                        rt.status.healthy = false;
                        rt.status.status = "error".into();
                        rt.status.last_error = Some("cloudflared state unavailable".into());
                        self.update_snapshot(&rt.status);
                        return rt.status.clone();
                    }
                    Ok(None) => {}
                }
            }
            let next = rt
                .quick_url
                .as_ref()
                .and_then(|latest| latest.lock().ok()?.clone());
            if let Some(next) = next.filter(|v| rt.status.public_url.as_ref() != Some(v)) {
                rt.status.public_url = Some(next.clone());
                rt.status.effective_url = Some(rt.status.static_url.clone().unwrap_or(next));
                rt.status.checked_at_ms = None;
            }
            let fresh = rt.status.checked_at_ms.is_some_and(|last| {
                (0..TUNNEL_STATUS_CACHE_TTL_MS).contains(&now.saturating_sub(last))
            });
            if (!force_refresh && fresh)
                || self.closing.load(Ordering::Acquire)
                || !rt.status.enabled
                || (rt.child.is_none() && rt.tailscale.is_none())
            {
                self.update_snapshot(&rt.status);
                return rt.status.clone();
            }
            rt.status.effective_url.clone()
        };
        let skip = skip_public_probe();
        let local = async {
            port != 0
                && probe_health(&format!("http://127.0.0.1:{port}"), Duration::from_secs(2))
                    .await
                    .ok
        };
        let public = async {
            match effective_url.as_deref() {
                Some(url) if !skip => Some(probe_health(url, Duration::from_secs(8)).await),
                _ => None,
            }
        };
        let (local_ok, public) = tokio::join!(local, public);
        let public_ok = public
            .as_ref()
            .map_or(skip && effective_url.is_some(), |probe| probe.ok);
        let mut rt = self.runtime.lock().await;
        let status = &mut rt.status;
        status.public_probe_status = public.as_ref().and_then(|probe| probe.status);
        status.public_probe_latency_ms = public.map(|probe| probe.latency_ms);
        status.local_probe_ok = Some(local_ok);
        status.checked_at_ms = Some(peerpact_store::now_ms());
        status.healthy = local_ok && public_ok;
        let (state, error) = if !local_ok {
            ("error", Some("local ingress health probe failed"))
        } else if !public_ok {
            ("degraded", Some("public tunnel health probe failed"))
        } else {
            ("active", None)
        };
        status.status = state.to_owned();
        status.last_error = error.map(str::to_owned);
        self.update_snapshot(status);
        status.clone()
    }

    /// Enable Cloudflare quick or named publishing of the bound ingress only.
    ///
    /// # Errors
    ///
    /// Rejects unsafe ports, incomplete named credentials or failed starts.
    pub async fn enable_cloudflare(
        &self,
        req: CloudflareEnableRequest,
    ) -> Result<TunnelStatus, TunnelError> {
        let _operation = self.lifecycle.lock().await;
        self.ensure_open()?;
        validate_publish_port(self.ingress_port(), &self.ports)?;
        let req = normalize_cloudflare_fields(
            req,
            has_persisted_or_env_token(&self.data_dir),
            QuickProxyPolicy::RequireOrigin,
        )?;
        let cfg = PersistedTunnelConfig {
            provider: Some("cloudflare".into()),
            mode: req.mode,
            tailscale_mode: None,
            static_url: req.static_url,
            auto_restart: req.auto_restart.unwrap_or(false),
            enabled: true,
        };
        validate_config(&cfg)?;
        if let Some(secret) = req.token {
            write_cf_token_file(&self.data_dir, &secret)?;
        }
        self.start_locked(&cfg, true).await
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

    /// Enable Tailscale Funnel or Serve targeting the bound ingress only.
    ///
    /// # Errors
    ///
    /// Rejects unsafe ports or modes and reports login or CLI failures.
    pub async fn enable_tailscale(
        &self,
        req: TailscaleEnableRequest,
    ) -> Result<TunnelStatus, TunnelError> {
        let _operation = self.lifecycle.lock().await;
        self.ensure_open()?;
        validate_publish_port(self.ingress_port(), &self.ports)?;
        let mode = req
            .tailscale_mode
            .as_deref()
            .unwrap_or("funnel")
            .trim()
            .to_ascii_lowercase();
        let cfg = PersistedTunnelConfig {
            provider: Some("tailscale".into()),
            tailscale_mode: Some(mode),
            auto_restart: req.auto_restart.unwrap_or(false),
            enabled: true,
            ..PersistedTunnelConfig::default()
        };
        self.start_locked(&cfg, true).await
    }

    fn ensure_open(&self) -> Result<(), TunnelError> {
        if self.closing.load(Ordering::Acquire) {
            return Err(TunnelError::Unavailable(
                "tunnel manager is shutting down".into(),
            ));
        }
        Ok(())
    }

    // Caller owns lifecycle. Failed starts retain the desired provider and
    // auto-restart setting in RAM as well as in SQLite, without a stale URL.
    async fn start_locked(
        &self,
        cfg: &PersistedTunnelConfig,
        explicit: bool,
    ) -> Result<TunnelStatus, TunnelError> {
        self.ensure_open()?;
        validate_config(cfg)?;
        let port = self.ingress_port();
        if let Err(err) = validate_publish_port(port, &self.ports) {
            let rt = self.runtime.lock().await;
            if rt.child.is_some() || rt.tailscale.is_some() {
                return Err(err);
            }
        }
        if explicit {
            self.persist_config(cfg).await?;
        }
        self.stop_locked().await?;
        let mut status = TunnelStatus {
            enabled: true,
            provider: cfg.provider.clone(),
            mode: cfg.mode.clone(),
            tailscale_mode: cfg.tailscale_mode.clone(),
            static_url: cfg.static_url.clone(),
            auto_restart: cfg.auto_restart,
            status: "starting".into(),
            ..TunnelStatus::stopped(port, has_persisted_or_env_token(&self.data_dir))
        };
        {
            let mut rt = self.runtime.lock().await;
            rt.last_restart_ms = peerpact_store::now_ms();
            rt.status = status.clone();
            self.update_snapshot(&status);
        }
        let started = self.start_provider(cfg, port).await;
        let mut rt = self.runtime.lock().await;
        match started {
            Ok(provider) => {
                status.started_at_ms = Some(peerpact_store::now_ms());
                status.pid = provider.child.as_ref().map(ChildGuard::pid);
                status.effective_url = Some(
                    cfg.static_url
                        .clone()
                        .unwrap_or_else(|| provider.url.clone()),
                );
                status.public_url = Some(provider.url);
                rt.child = provider.child;
                rt.tailscale = provider.tailscale;
                rt.quick_url = provider.quick_url;
                rt.status = status;
            }
            Err(err) => {
                status.status = "error".into();
                status.last_error =
                    Some(format!("tunnel startup failed ({})", err.code().as_str()));
                status.checked_at_ms = Some(peerpact_store::now_ms());
                rt.status = status;
                self.update_snapshot(&rt.status);
                return Err(err);
            }
        }
        drop(rt);
        Ok(self.status_locked(true).await)
    }

    async fn start_provider(
        &self,
        cfg: &PersistedTunnelConfig,
        port: u16,
    ) -> Result<StartedProvider, TunnelError> {
        validate_publish_port(port, &self.ports)?;
        if let Some(mode) = cfg.tailscale_mode.as_ref() {
            let check = self.check_tailscale().await;
            if !check.installed {
                return Err(TunnelError::Unavailable(
                    "tailscale binary unavailable".into(),
                ));
            }
            let Some(url) = check
                .public_url
                .filter(|_| check.logged_in && check.running)
            else {
                let message = check.auth_url.as_deref().map_or_else(
                    || "tailscale needs login".to_owned(),
                    |url| format!("tailscale needs login; authenticate at {url}"),
                );
                return Err(TunnelError::NeedsLogin {
                    auth_url: check.auth_url,
                    message,
                });
            };
            crate::manual_auth::relay_url_invalid(&url)
                .map_err(|_| TunnelError::InvalidInput("invalid tailscale hostname".into()))?;
            self.ensure_open()?;
            let mode = mode.clone();
            let publication =
                tokio::task::spawn_blocking(move || TailscalePublication::start(mode, port))
                    .await
                    .map_err(|_| TunnelError::ProcessFailed("tailscale worker failed".into()))??;
            return Ok(StartedProvider {
                url,
                tailscale: Some(publication),
                child: None,
                quick_url: None,
            });
        }
        let data_dir = self.data_dir.clone();
        tokio::task::spawn_blocking(move || reap_stale_pid(&data_dir))
            .await
            .map_err(|_| TunnelError::ProcessFailed("pid cleanup failed".into()))?;
        // Never fall back to a different publishing provider during restoration.
        let bin = tokio::time::timeout(
            Duration::from_secs(28),
            ensure_cloudflared_bin(&self.data_dir),
        )
        .await
        .map_err(|_| TunnelError::Offline("cloudflared provisioning timed out".into()))??;
        self.ensure_open()?;
        if cfg.mode.as_deref() == Some("named") {
            let token = resolve_or_persist_cf_token(&self.data_dir, None)?;
            let url = cfg
                .static_url
                .clone()
                .ok_or_else(|| TunnelError::InvalidInput("missing static URL".into()))?;
            let child = spawn_cloudflared_named(bin, token, self.data_dir.clone()).await?;
            Ok(StartedProvider {
                url,
                child: Some(child),
                tailscale: None,
                quick_url: None,
            })
        } else {
            spawn_cloudflared_quick(bin, port, self.data_dir.clone(), Arc::clone(&self.rotation))
                .await
        }
    }

    /// Stop publication and persist the user's explicit disable request.
    pub async fn disable(&self) -> TunnelStatus {
        let _operation = self.lifecycle.lock().await;
        let saved = self.persist_config(&PersistedTunnelConfig::default()).await;
        let stopped = self.stop_locked().await;
        self.stop_result(saved.and(stopped)).await
    }

    /// Stop resources without changing the user's saved publishing intent.
    pub async fn disable_runtime_only(&self) -> TunnelStatus {
        let _operation = self.lifecycle.lock().await;
        let stopped = self.stop_locked().await;
        self.stop_result(stopped).await
    }

    /// Reject subsequent starts and wait for any in-flight transition to finish.
    pub async fn shutdown(&self) {
        self.closing.store(true, Ordering::Release);
        self.disable_runtime_only().await;
    }

    async fn stop_result(&self, result: Result<(), TunnelError>) -> TunnelStatus {
        if let Err(error) = result {
            tracing::warn!(
                code = error.code().as_str(),
                "tunnel stop or persistence failed"
            );
            let mut rt = self.runtime.lock().await;
            rt.status.status = "error".into();
            rt.status.last_error = Some(error.to_string());
            self.update_snapshot(&rt.status);
        }
        self.cached_status()
    }

    async fn stop_locked(&self) -> Result<(), TunnelError> {
        let (child, tailscale) = {
            let mut rt = self.runtime.lock().await;
            rt.quick_url = None;
            rt.consecutive_unhealthy_ticks = 0;
            rt.status = TunnelStatus::stopped(
                self.ingress_port(),
                has_persisted_or_env_token(&self.data_dir),
            );
            rt.status.checked_at_ms = Some(peerpact_store::now_ms());
            self.update_snapshot(&rt.status);
            (rt.child.take(), rt.tailscale.take())
        };
        if child.is_some() {
            terminate_child_off_runtime(child).await;
            remove_pid_file(&self.data_dir);
        }
        if let Some(mut publication) = tailscale {
            let (publication, stopped) = tokio::task::spawn_blocking(move || {
                let stopped = publication.stop();
                (publication, stopped)
            })
            .await
            .map_err(|_| TunnelError::ProcessFailed("tailscale cleanup failed".into()))?;
            if !stopped {
                self.runtime.lock().await.tailscale = Some(publication);
                return Err(TunnelError::ProcessFailed(
                    "tailscale publication could not be stopped".into(),
                ));
            }
        }
        Ok(())
    }

    /// Retry failed automatic starts after cooldown. A running provider is only
    /// restarted after repeated unhealthy ticks, preserving transient URLs.
    pub async fn watchdog_tick(&self) {
        let _operation = self.lifecycle.lock().await;
        if self.closing.load(Ordering::Acquire) {
            return;
        }
        let st = self.status_locked(true).await;
        if !st.enabled || !st.auto_restart {
            return;
        }
        {
            let mut rt = self.runtime.lock().await;
            if st.healthy {
                rt.consecutive_unhealthy_ticks = 0;
                return;
            }
            let elapsed = peerpact_store::now_ms().saturating_sub(rt.last_restart_ms);
            if (0..TUNNEL_RESTART_COOLDOWN_MS).contains(&elapsed) {
                return;
            }
            if rt.child.is_some() || rt.tailscale.is_some() {
                rt.consecutive_unhealthy_ticks = rt.consecutive_unhealthy_ticks.saturating_add(1);
                if rt.consecutive_unhealthy_ticks < CONSECUTIVE_UNHEALTHY_TICKS_BEFORE_RESTART {
                    return;
                }
            }
            rt.consecutive_unhealthy_ticks = 0;
        }
        let cfg = PersistedTunnelConfig {
            provider: st.provider,
            mode: st.mode,
            tailscale_mode: st.tailscale_mode,
            static_url: st.static_url,
            auto_restart: true,
            enabled: true,
        };
        if let Err(error) = self.start_locked(&cfg, false).await {
            tracing::warn!(
                code = error.code().as_str(),
                "tunnel watchdog restart failed"
            );
        }
    }

    async fn persist_config(&self, cfg: &PersistedTunnelConfig) -> Result<(), TunnelError> {
        let encoded = serde_json::to_string(cfg)
            .map_err(|_| TunnelError::InvalidInput("invalid tunnel configuration".into()))?;
        self.store
            .set_local(TUNNEL_CONFIG_KEY, &encoded)
            .await
            .map_err(|_| TunnelError::Unavailable("could not persist tunnel configuration".into()))
    }
}

fn validate_config(cfg: &PersistedTunnelConfig) -> Result<(), TunnelError> {
    let allowed = match (
        cfg.provider.as_deref(),
        cfg.mode.as_deref(),
        cfg.tailscale_mode.as_deref(),
    ) {
        (Some("cloudflare"), Some("quick"), None) => true,
        (Some("cloudflare"), Some("named"), None) => cfg.static_url.is_some(),
        (Some("tailscale"), None, Some("serve" | "funnel")) => cfg.static_url.is_none(),
        _ => false,
    };
    if !allowed
        || !cfg.enabled
        || cfg.static_url.as_deref().is_some_and(|url| {
            crate::manual_auth::relay_url_invalid(url).is_err()
                || url
                    .strip_prefix("https://")
                    .is_none_or(|host| host.contains('/'))
        })
    {
        return Err(TunnelError::InvalidInput(
            "invalid tunnel provider, mode or origin".into(),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct StartedProvider {
    url: String,
    child: Option<ChildGuard>,
    quick_url: Option<Arc<Mutex<Option<String>>>>,
    tailscale: Option<TailscalePublication>,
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

// Keep only the latest validated assignment, never arbitrary provider output.
fn read_quick_urls(
    stream: impl Read + Send + 'static,
    latest: Arc<Mutex<Option<String>>>,
    rotation: Arc<Notify>,
) -> Result<(), TunnelError> {
    std::thread::Builder::new()
        .spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            loop {
                line.clear();
                match reader.by_ref().take(8192).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let Some(url) = extract_trycloudflare_url(&String::from_utf8_lossy(&line)) else {
                    continue;
                };
                let Ok(mut current) = latest.lock() else {
                    break;
                };
                if current.as_ref() != Some(&url) && current.replace(url).is_some() {
                    rotation.notify_one();
                }
            }
        })
        .map_err(|_| TunnelError::ProcessFailed("cloudflared output reader failed".into()))?;
    Ok(())
}

async fn spawn_cloudflared_quick(
    bin: String,
    ingress_port: u16,
    data_dir: PathBuf,
    rotation: Arc<Notify>,
) -> Result<StartedProvider, TunnelError> {
    let timeout_ms = std::env::var("PEERPACT_TUNNEL_START_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| *v >= 100)
        .unwrap_or(20_000)
        .min(20_000);
    tokio::task::spawn_blocking(move || {
        let mut child = no_window_command(&bin)
            .args([
                "tunnel",
                "--no-autoupdate",
                "--url",
                &format!("http://127.0.0.1:{ingress_port}"),
            ])
            .env_remove("TUNNEL_TOKEN")
            .env_remove("PEERPACT_CONTROL_TOKEN")
            .env_remove("PEERPACT_CLOUDFLARED_TOKEN")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| TunnelError::ProcessFailed("cloudflared spawn failed".into()))?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let mut guard = ChildGuard::new(child);
        let latest = Arc::new(Mutex::new(None));
        if let Some(output) = stdout {
            read_quick_urls(output, Arc::clone(&latest), Arc::clone(&rotation))?;
        }
        if let Some(output) = stderr {
            read_quick_urls(output, Arc::clone(&latest), rotation)?;
        }
        write_pid_file(&data_dir, guard.pid(), &bin);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if !matches!(guard.try_wait(), Ok(None)) {
                remove_pid_file(&data_dir);
                return Err(TunnelError::ProcessFailed(
                    "cloudflared exited before startup".into(),
                ));
            }
            let assignment = latest.lock().ok().and_then(|g| g.clone());
            if let Some(url) = assignment {
                return Ok(StartedProvider {
                    url,
                    child: Some(guard),
                    quick_url: Some(latest),
                    tailscale: None,
                });
            }
            if Instant::now() >= deadline {
                remove_pid_file(&data_dir);
                return Err(TunnelError::ProcessFailed(
                    "cloudflared assignment timed out".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })
    .await
    .map_err(|_| TunnelError::ProcessFailed("cloudflared worker failed".into()))?
}

async fn spawn_cloudflared_named(
    bin: String,
    token: String,
    data_dir: PathBuf,
) -> Result<ChildGuard, TunnelError> {
    let settle_ms = std::env::var("PEERPACT_TUNNEL_NAMED_SETTLE_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| *v >= 20)
        .unwrap_or(250)
        .min(20_000);
    tokio::task::spawn_blocking(move || {
        let child = no_window_command(&bin)
            .args(["tunnel", "--no-autoupdate", "run"])
            .env_remove("PEERPACT_CONTROL_TOKEN")
            .env_remove("PEERPACT_CLOUDFLARED_TOKEN")
            .env("TUNNEL_TOKEN", token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| TunnelError::ProcessFailed("named cloudflared spawn failed".into()))?;
        let mut guard = ChildGuard::new(child);
        write_pid_file(&data_dir, guard.pid(), &bin);
        let deadline = Instant::now() + Duration::from_millis(settle_ms);
        loop {
            if !matches!(guard.try_wait(), Ok(None)) {
                remove_pid_file(&data_dir);
                return Err(TunnelError::ProcessFailed(
                    "named cloudflared exited prematurely [REDACTED]".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Ok(guard);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })
    .await
    .map_err(|_| TunnelError::ProcessFailed("named cloudflared worker failed".into()))?
}

// `--bg` changes the daemon, not merely the CLI child. Keep an owned lease
// so even a cancelled startup tears down just our mode, never a global reset.
#[derive(Debug)]
struct TailscalePublication {
    bin: String,
    mode: String,
    active: bool,
}

impl TailscalePublication {
    fn start(mode: String, port: u16) -> Result<Self, TunnelError> {
        let bin = resolve_tailscale_bin();
        let output = run_tailscale(&bin, &[&mode, "--bg", &port.to_string()])
            .map_err(|_| TunnelError::ProcessFailed("tailscale startup failed".into()))?;
        if !output.status.success() {
            return Err(TunnelError::ProcessFailed("tailscale enable failed".into()));
        }
        Ok(Self {
            bin,
            mode,
            active: true,
        })
    }

    fn stop(&mut self) -> bool {
        if self.active
            && run_tailscale(&self.bin, &[&self.mode, "--bg", "off"])
                .is_ok_and(|out| out.status.success())
        {
            self.active = false;
        }
        !self.active
    }
}

impl Drop for TailscalePublication {
    fn drop(&mut self) {
        if !self.stop() {
            tracing::warn!("tailscale publication could not be stopped");
        }
    }
}

fn run_tailscale(bin: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    let mut child = no_window_command(bin)
        .args(args)
        .env_remove("PEERPACT_CONTROL_TOKEN")
        .env_remove("PEERPACT_CLOUDFLARED_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take();
    let mut guard = ChildGuard::new(child);
    let stdout = stdout.ok_or_else(|| std::io::Error::other("missing tailscale output"))?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout
            .take(4 * 1024 * 1024)
            .read_to_end(&mut bytes)
            .map(|_| bytes);
        if tx.send(result).is_err() {
            tracing::debug!("tailscale reader cancelled");
        }
    })?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let timeout =
        || std::io::Error::new(std::io::ErrorKind::TimedOut, "tailscale command timed out");
    loop {
        if let Some(status) = guard.try_wait()? {
            let stdout = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| timeout())??;
            return Ok(std::process::Output {
                status,
                stdout,
                stderr: Vec::new(),
            });
        }
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn run_tailscale_check(bin: &str) -> TailscaleCheckResult {
    let now = peerpact_store::now_ms();
    let output = match run_tailscale(bin, &["status", "--json"]) {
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
        run_tailscale(bin, &["funnel", "status", "--json"]).is_ok_and(|out| out.status.success())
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

#[derive(Debug)]
struct HealthProbe {
    status: Option<u16>,
    latency_ms: u64,
    ok: bool,
}

async fn probe_health(base: &str, timeout: Duration) -> HealthProbe {
    let start = Instant::now();
    let mut status = None;
    let request = async {
        // /health is deliberately public; never send any ingress, control,
        // provider or shared relay credential to the assigned URL.
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .ok()?;
        let mut response = client
            .get(format!("{}/health", base.trim_end_matches('/')))
            .send()
            .await
            .ok()?;
        status = Some(response.status().as_u16());
        if response.status() != reqwest::StatusCode::OK {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len().saturating_add(chunk.len()) > 16 * 1024 {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        let data: Value = serde_json::from_slice(&body).ok()?;
        (data["status"] == "ok" && data["role"] == "relay").then_some(())
    };
    let ok = request.await.is_some();
    HealthProbe {
        status,
        latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        ok,
    }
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
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("replica.db")).await.unwrap();
        let manager = TunnelManager::new(store, Ports::default(), dir.path().join("tunnel-data"));

        // No ingress port or effective URL, so neither probe contacts a host.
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

    #[tokio::test]
    async fn restore_failure_retries_without_erasing_config_and_disable_persists() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_in_memory().await.unwrap();
        let manager = TunnelManager::new(store.clone(), Ports::default(), dir.path().to_path_buf());
        assert!(manager.restore_if_allowed(true).await.is_none());
        for (provider, mode, ts_mode) in [
            ("cloudflare", Some("quick"), None),
            ("tailscale", None, Some("serve")),
        ] {
            let config = serde_json::json!({"provider":provider,"mode":mode,"tailscale_mode":ts_mode,"enabled":true,"auto_restart":true}).to_string();
            store.set_local(TUNNEL_CONFIG_KEY, &config).await.unwrap();
            assert!(manager.restore_if_allowed(false).await.is_none());
            // No bound ingress: neither the network nor binaries can be contacted.
            assert!(matches!(
                manager.restore_if_allowed(true).await,
                Some(Err(TunnelError::PortRejected(_)))
            ));
            let status = manager.cached_status();
            assert!(status.enabled && status.auto_restart && !status.healthy);
            assert_eq!(status.provider.as_deref(), Some(provider));
            manager.runtime.lock().await.last_restart_ms = 0;
            manager.watchdog_tick().await;
            assert!(manager.runtime.lock().await.last_restart_ms > 0);
            manager.disable_runtime_only().await;
            assert_eq!(
                store.get_local(TUNNEL_CONFIG_KEY).await.unwrap(),
                Some(config)
            );
            manager.disable().await;
            let raw = store.get_local(TUNNEL_CONFIG_KEY).await.unwrap().unwrap();
            assert!(
                !serde_json::from_str::<PersistedTunnelConfig>(&raw)
                    .unwrap()
                    .enabled
            );
            assert!(manager.restore_if_allowed(true).await.is_none());
        }
    }

    #[tokio::test]
    async fn subscribe_url_changes_delivers_initial_and_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let manager = TunnelManager::new(
            Store::open_in_memory().await.unwrap(),
            Ports::default(),
            dir.path().to_path_buf(),
        );
        let mut status = manager.cached_status();
        status.enabled = true;
        status.status = "active".into();
        status.healthy = true;
        status.effective_url = Some("https://first.trycloudflare.com".into());
        manager.update_snapshot(&status);
        let mut rx = manager.subscribe_url_changes();
        assert_eq!(*rx.borrow_and_update(), status.effective_url);
        manager.update_snapshot(&status);
        assert!(!rx.has_changed().unwrap());
        status.effective_url = Some("https://second.trycloudflare.com".into());
        manager.update_snapshot(&status);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), status.effective_url);
        manager.disable_runtime_only().await;
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow(), None);
    }

    #[tokio::test]
    async fn health_requires_relay_json_and_reports_actual_status_without_redirects() {
        use axum::{
            http::{HeaderMap, StatusCode},
            response::Redirect,
            routing::get,
            Json, Router,
        };
        let app = Router::new()
            .route(
                "/health",
                get(|headers: HeaderMap| async move {
                    assert!(!headers.contains_key("authorization"));
                    Json(serde_json::json!({"status":"ok","role":"relay"}))
                }),
            )
            .route(
                "/wrong/health",
                get(|| async { Json(serde_json::json!({"status":"ok","role":"node"})) }),
            )
            .route(
                "/redirect/health",
                get(|| async { Redirect::temporary("/health") }),
            )
            .route("/gone/health", get(|| async { StatusCode::GONE }));
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await });
        for (path, code, healthy) in [
            ("", 200, true),
            ("/wrong", 200, false),
            ("/redirect", 307, false),
            ("/gone", 410, false),
        ] {
            let result = probe_health(&format!("{base}{path}"), Duration::from_secs(2)).await;
            assert_eq!(result.status, Some(code));
            assert_eq!(result.ok, healthy);
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
}
