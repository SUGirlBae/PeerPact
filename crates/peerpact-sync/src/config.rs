//! `.peerpact-sync.toml` (spec §7.6).
//!
//! The config decides three things: what is excluded, whether symlinks are
//! allowed, and whether secrets participate. Secrets default to **off**, and
//! turning them on requires both peers to say so in the same session; this
//! module only carries the local half of that handshake.

use std::path::{Path, PathBuf};

use peerpact_proto::{ErrorCode, ProtoError};
use serde::{Deserialize, Serialize};

/// The name of the workspace sync config file at the workspace root.
pub const CONFIG_FILE: &str = ".peerpact-sync.toml";

/// Default filename for the versioned PeerPact runtime config (`schema = 1`).
pub const PEERPACT_CONFIG_FILE: &str = "peerpact.toml";

/// The only `PeerPactConfig` `schema` version this build understands.
pub const PEERPACT_CONFIG_SCHEMA: u32 = 1;

pub use peerpact_proto::{glob_match, DEFAULT_SECRET_PATTERNS};

/// Patterns excluded from every sync, whatever the secrets policy says.
///
/// Secret shapes are deliberately *not* listed here: they live in
/// [`DEFAULT_SECRET_PATTERNS`] so that `[secrets] include = true` can re-include
/// a certificate without having to defeat a second, unrelated exclusion list.
/// The one exception is `.env`, which [`SyncConfig::is_excluded`] refuses even
/// when secrets are enabled.
pub const DEFAULT_EXCLUDES: [&str; 9] = [
    "target/",
    "node_modules/",
    ".venv/",
    "__pycache__/",
    ".git/objects/",
    ".peerpact/",
    "*.tmp",
    ".DS_Store",
    "Thumbs.db",
];

/// The `[sync]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncSection {
    /// Whether symlinks may be synced. Both peers must agree.
    pub allow_symlinks: bool,
    /// Minimum stable age of a file's mtime before it is considered complete.
    pub debounce_ms: u64,
    /// Chunk size in bytes. Protocol value is 1 MiB.
    pub chunk_size: u64,
}

impl Default for SyncSection {
    fn default() -> Self {
        Self {
            allow_symlinks: false,
            debounce_ms: 2_000,
            chunk_size: 1_048_576,
        }
    }
}

/// The `[secrets]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretsPolicy {
    /// Whether secrets may be synced at all. Requires the peer's consent too.
    pub include: bool,
    /// Extra patterns that count as secrets.
    pub patterns: Vec<String>,
}

impl Default for SecretsPolicy {
    fn default() -> Self {
        Self {
            include: false,
            patterns: DEFAULT_SECRET_PATTERNS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
        }
    }
}

/// The `[exclude]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExcludeSection {
    /// Glob-ish patterns. A pattern ending in `/` matches a directory subtree.
    pub patterns: Vec<String>,
}

impl Default for ExcludeSection {
    fn default() -> Self {
        Self {
            patterns: DEFAULT_EXCLUDES.iter().map(|p| (*p).to_owned()).collect(),
        }
    }
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SyncConfig {
    /// `[sync]`
    pub sync: SyncSection,
    /// `[secrets]`
    pub secrets: SecretsPolicy,
    /// `[exclude]`
    pub exclude: ExcludeSection,
}

impl SyncConfig {
    /// Whether `rel_path` matches an exclusion or a secret pattern.
    #[must_use]
    pub fn is_excluded(&self, rel_path: &str) -> bool {
        if self.matches_patterns(rel_path, &self.exclude.patterns) {
            return true;
        }
        // Secrets are excluded unless both the flag and the explicit re-include
        // agree. `.env` stays excluded even when `include` is true, because the
        // spec says so in as many words.
        if !self.secrets.include && self.matches_patterns(rel_path, &self.secrets.patterns) {
            return true;
        }
        if self.secrets.include {
            let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
            let lower = basename.to_ascii_lowercase();
            if lower == ".env" || lower.starts_with(".env.") {
                return true;
            }
        }
        false
    }

    /// Whether an absolute path under `root` is excluded.
    #[must_use]
    pub fn is_excluded_relative(&self, path: &Path, root: &Path) -> bool {
        match crate::manifest::relative_posix(root, path) {
            Some(rel) => self.is_excluded(&rel),
            None => true,
        }
    }

    fn matches_patterns(&self, rel_path: &str, patterns: &[String]) -> bool {
        let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
        for pattern in patterns {
            let pattern = pattern.trim();
            if pattern.is_empty() {
                continue;
            }
            if let Some(dir) = pattern.strip_suffix('/') {
                // A directory pattern matches the directory itself, anything
                // below it, and any equally named directory at any depth.
                let dir = dir.trim_end_matches('/');
                if rel_path == dir
                    || rel_path.starts_with(&format!("{dir}/"))
                    || rel_path.contains(&format!("/{dir}/"))
                    || basename == dir
                {
                    return true;
                }
                continue;
            }
            if glob_match(pattern, basename) || glob_match(pattern, rel_path) {
                return true;
            }
        }
        false
    }
}

/// Read `.peerpact-sync.toml` from `root`, falling back to the defaults when the
/// file is absent.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] when the file exists but cannot be read
/// (a permissions problem on a secrets-bearing config must not silently fall back
/// to permissive defaults), and [`ErrorCode::VersionUnsupported`] when it is not
/// valid TOML or names a `schema` this build does not know.
pub fn load_config(root: &Path) -> Result<SyncConfig, ProtoError> {
    let path: PathBuf = root.join(CONFIG_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(SyncConfig::default()),
        Err(err) => {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("cannot read {}: {err}", path.display()),
            ))
        }
    };

    let parsed: toml::Value = toml::from_str(&text).map_err(|e| {
        ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("{} is not valid TOML: {e}", path.display()),
        )
    })?;

    if let Some(schema) = parsed.get("schema").and_then(|v| v.as_integer()) {
        if schema != 1 {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!(
                    "{} declares schema {schema}, this build speaks 1",
                    path.display()
                ),
            ));
        }
    }

    let config: SyncConfig = parsed.try_into().map_err(|e| {
        ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("{} has an unexpected shape: {e}", path.display()),
        )
    })?;
    Ok(config)
}

// ---------------------------------------------------------------------------
// Versioned PeerPactConfig (schema = 1) + Deterministic Env Precedence
// ---------------------------------------------------------------------------

/// Default deployment transport mode for [`TransportSection`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Direct authenticated peer connections only; never use a relay.
    P2pOnly,
    /// Route all traffic through the configured relay base.
    ServerOnly,
    /// Prefer direct connections and fall back to the configured relay.
    #[default]
    Hybrid,
}

/// `[runtime]` section of [`PeerPactConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Node state directory (`PEERPACT_DATA_DIR`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<PathBuf>,
    /// Legacy/alternate PeerPact home directory (`PEERPACT_HOME`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_dir: Option<PathBuf>,
    /// Default workspace root (`PEERPACT_WORKSPACE`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<PathBuf>,
    /// Tracing log filter (`PEERPACT_LOG_LEVEL`, default `"info"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    /// Loopback MCP/control port (`PEERPACT_PORT_MCP`, default `8787`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_port: Option<u16>,
    /// Direct peer TCP transport port (`PEERPACT_PORT_PEER`, default `8788`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_port: Option<u16>,
    /// Loopback health/metrics port (`PEERPACT_PORT_METRICS`, default `8790`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics_port: Option<u16>,
    /// Optional explicit embedded Peer-Ingress port (`PEERPACT_PORT_TUNNEL_INGRESS`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_ingress_port: Option<u16>,
    /// Background maintenance interval in seconds (`PEERPACT_MAINTENANCE_INTERVAL_S`, default `30`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_interval_s: Option<u64>,
    /// Engage kill switch on startup (`PEERPACT_KILL_SWITCH`, default `false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kill_switch: Option<bool>,
    /// Self-reported AI model identifier (`PEERPACT_AI_MODEL`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_model: Option<String>,
    /// Self-reported AI provider label (`PEERPACT_AI_PROVIDER`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_provider: Option<String>,
    /// Self-reported host agent adapter label (`PEERPACT_AGENT_ADAPTER`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_adapter: Option<String>,
}

/// `[transport]` section of [`PeerPactConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransportSection {
    /// Transport deployment mode (`p2p_only`, `server_only`, or `hybrid`).
    pub mode: TransportMode,
    /// Explicit relay base URL (`https://...` or loopback `http://127.0.0.1:...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_base: Option<String>,
    /// Whether direct TCP transport is enabled.
    pub direct_tcp_enabled: bool,
    /// Whether outbound WSS/HTTPS relay transport is enabled.
    pub wss_enabled: bool,
    /// Skip external public health probes (`PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE`).
    pub skip_public_probe: bool,
}

impl Default for TransportSection {
    fn default() -> Self {
        Self {
            mode: TransportMode::Hybrid,
            server_base: None,
            direct_tcp_enabled: true,
            wss_enabled: true,
            skip_public_probe: false,
        }
    }
}

/// `[storage]` section of [`PeerPactConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageSection {
    /// Unacknowledged outbox retention window in days (default `7`).
    pub outbox_retention_days: u64,
    /// Number of recent acknowledged artifact `Pull` rows retained before pruning (default `128`).
    pub acked_pull_retain_rows: usize,
    /// Optional cap in bytes for local artifact blob storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_blob_storage_bytes: Option<u64>,
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            outbox_retention_days: 7,
            acked_pull_retain_rows: 128,
            max_blob_storage_bytes: None,
        }
    }
}

/// `[relay]` section of [`PeerPactConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelaySection {
    /// Relay listening port (`PEERPACT_PORT_PEER`, default `8788`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// Optional durable relay state directory (`PEERPACT_RELAY_STATE_DIR`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    /// Require per-peer Ed25519 authentication on relay endpoints (default `true`).
    pub require_peer_auth: bool,
    /// Optional public HTTPS URL announced for a self-hosted relay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

impl Default for RelaySection {
    fn default() -> Self {
        Self {
            listen_port: None,
            state_dir: None,
            require_peer_auth: true,
            public_url: None,
        }
    }
}

/// Versioned runtime configuration (`peerpact.toml`, `schema = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeerPactConfig {
    /// Config schema version (`1`).
    pub schema: u32,
    /// `[runtime]`
    pub runtime: RuntimeConfig,
    /// `[transport]`
    pub transport: TransportSection,
    /// `[storage]`
    pub storage: StorageSection,
    /// `[relay]`
    pub relay: RelaySection,
}

impl Default for PeerPactConfig {
    fn default() -> Self {
        Self {
            schema: PEERPACT_CONFIG_SCHEMA,
            runtime: RuntimeConfig::default(),
            transport: TransportSection::default(),
            storage: StorageSection::default(),
            relay: RelaySection::default(),
        }
    }
}

/// Effective resolved runtime/transport/storage/relay settings after applying
/// deterministic precedence: `RuntimeConfig` overrides -> `PEERPACT_*` env ->
/// `PeerPactConfig` file -> built-in defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPeerPactConfig {
    /// Resolved node state directory (if explicitly configured or set via env).
    pub data_dir: Option<PathBuf>,
    /// Resolved workspace directory (if configured or set via env).
    pub workspace: Option<PathBuf>,
    /// Effective log filter level.
    pub log_level: String,
    /// Effective MCP/control loopback port.
    pub mcp_port: u16,
    /// Effective peer TCP port.
    pub peer_port: u16,
    /// Effective metrics/health loopback port.
    pub metrics_port: u16,
    /// Optional explicit embedded tunnel ingress port.
    pub tunnel_ingress_port: Option<u16>,
    /// Effective background maintenance interval in seconds.
    pub maintenance_interval_s: u64,
    /// Effective kill-switch startup flag.
    pub kill_switch: bool,
    /// Optional self-reported AI model.
    pub ai_model: Option<String>,
    /// Optional self-reported AI provider.
    pub ai_provider: Option<String>,
    /// Optional self-reported host agent adapter.
    pub agent_adapter: Option<String>,
    /// Effective transport deployment mode.
    pub transport_mode: TransportMode,
    /// Effective relay base URL, if configured.
    pub server_base: Option<String>,
    /// Whether direct TCP transport is enabled.
    pub direct_tcp_enabled: bool,
    /// Whether WSS/HTTPS relay transport is enabled.
    pub wss_enabled: bool,
    /// Whether external public health probes are skipped.
    pub skip_public_probe: bool,
    /// Effective outbox retention window in days.
    pub outbox_retention_days: u64,
    /// Effective acknowledged `Pull` retention count.
    pub acked_pull_retain_rows: usize,
    /// Optional blob storage byte cap.
    pub max_blob_storage_bytes: Option<u64>,
    /// Effective relay listen port.
    pub relay_listen_port: u16,
    /// Optional durable relay state directory.
    pub relay_state_dir: Option<PathBuf>,
    /// Whether per-peer Ed25519 authentication is required on relay routes.
    pub relay_require_peer_auth: bool,
    /// Optional self-hosted relay public URL.
    pub relay_public_url: Option<String>,
}

/// Optional platform/caller ACL hook invoked after built-in symlink and
/// permission checks on config files and directories.
pub trait ConfigAclHook {
    /// Verify that `path` (`is_dir == true` for directories) satisfies strict
    /// owner-only access rules, failing closed with [`ErrorCode::ConsentRequired`]
    /// if over-permissive or unreadable.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ConsentRequired`] when permissions are unsafe or
    /// cannot be verified.
    fn check_acl(&self, path: &Path, is_dir: bool) -> Result<(), ProtoError>;
}

/// Validate POSIX mode bits for a secrets/config path (`0600` for files,
/// `0700` for directories). Group/other permission bits fail closed with
/// [`ErrorCode::ConsentRequired`].
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] if any group or world permission bit
/// (`0o077`) is set.
pub fn validate_unix_mode(mode: u32, is_dir: bool) -> Result<(), ProtoError> {
    if (mode & 0o077) != 0 {
        let kind = if is_dir { "directory" } else { "file" };
        let expected = if is_dir { "0700" } else { "0600" };
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!(
                "config {kind} permissions {:04o} are too permissive; expected {expected} or stricter",
                mode & 0o777
            ),
        ));
    }
    Ok(())
}

/// Validate file or directory permissions on disk, failing closed with
/// [`ErrorCode::ConsentRequired`] on unreadable metadata, symlinks/reparse
/// points, over-permissive POSIX modes, or failed [`ConfigAclHook`] checks.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] if permissions cannot be verified or
/// are over-permissive.
pub fn validate_config_permissions(
    path: &Path,
    is_dir: bool,
    acl_hook: Option<&dyn ConfigAclHook>,
) -> Result<(), ProtoError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("cannot inspect {}: {err}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("config path {} must not be a symlink", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("config path {} must not be a reparse point", path.display()),
            ));
        }
    }
    if is_dir && !meta.is_dir() {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("expected config directory at {}", path.display()),
        ));
    }
    if !is_dir && !meta.is_file() {
        return Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("expected config file at {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        validate_unix_mode(meta.permissions().mode(), is_dir)?;
    }
    if let Some(hook) = acl_hook {
        hook.check_acl(path, is_dir)?;
    }
    Ok(())
}

fn validate_safe_http_url(label: &str, raw: &str) -> Result<String, ProtoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("{label} must be a clean http(s) URL without whitespace, query, or fragment"),
        ));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("{label} must include https:// or loopback http:// scheme"),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("{label} must not embed credentials or empty authority"),
        ));
    }
    let host_port = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| h.trim_start_matches('['))
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host_port.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("{label} has an empty host"),
        ));
    }
    match scheme {
        "https" => {}
        "http" => {
            let is_loopback = host_port
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
            if !is_loopback {
                return Err(ProtoError::new(
                    ErrorCode::VersionUnsupported,
                    format!("{label} allows plain http:// only for numeric loopback addresses"),
                ));
            }
        }
        _ => {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!("{label} must use https:// or loopback http://"),
            ));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn validate_opt_text(label: &str, value: &Option<String>) -> Result<(), ProtoError> {
    if let Some(text) = value {
        if text.trim().is_empty() || text.chars().any(char::is_control) {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!("{label} must be non-empty and contain no control characters"),
            ));
        }
    }
    Ok(())
}

impl PeerPactConfig {
    /// Validate invariants across `[runtime]`, `[transport]`, `[storage]`, and `[relay]`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] when schema, ports, URLs, or
    /// mode constraints are invalid.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.schema != PEERPACT_CONFIG_SCHEMA {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!(
                    "config declares schema {}, this build speaks {PEERPACT_CONFIG_SCHEMA}",
                    self.schema
                ),
            ));
        }
        validate_opt_text("runtime.log_level", &self.runtime.log_level)?;
        validate_opt_text("runtime.ai_model", &self.runtime.ai_model)?;
        validate_opt_text("runtime.ai_provider", &self.runtime.ai_provider)?;
        validate_opt_text("runtime.agent_adapter", &self.runtime.agent_adapter)?;

        for (label, port) in [
            ("runtime.mcp_port", self.runtime.mcp_port),
            ("runtime.peer_port", self.runtime.peer_port),
            ("runtime.metrics_port", self.runtime.metrics_port),
            ("relay.listen_port", self.relay.listen_port),
        ] {
            if port == Some(0) {
                return Err(ProtoError::new(
                    ErrorCode::VersionUnsupported,
                    format!("{label} must be a non-zero TCP port"),
                ));
            }
        }
        if self.runtime.maintenance_interval_s == Some(0) {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                "runtime.maintenance_interval_s must be >= 1",
            ));
        }
        if self.storage.outbox_retention_days == 0 {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                "storage.outbox_retention_days must be >= 1",
            ));
        }

        if let Some(base) = &self.transport.server_base {
            if self.transport.mode == TransportMode::P2pOnly {
                return Err(ProtoError::new(
                    ErrorCode::VersionUnsupported,
                    "transport.server_base cannot be set when transport.mode = \"p2p_only\"",
                ));
            }
            let _ = validate_safe_http_url("transport.server_base", base)?;
        } else if self.transport.mode == TransportMode::ServerOnly {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                "transport.mode = \"server_only\" requires transport.server_base",
            ));
        }

        if let Some(url) = &self.relay.public_url {
            let _ = validate_safe_http_url("relay.public_url", url)?;
        }
        Ok(())
    }

    /// Resolve effective runtime configuration using deterministic precedence:
    /// `runtime_overrides` -> `PEERPACT_*` environment -> `self` file config -> defaults.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::VersionUnsupported`] if an environment variable or
    /// config field contains an invalid port, interval, or boolean.
    pub fn resolve_with_env<F>(
        &self,
        runtime_overrides: Option<&RuntimeConfig>,
        mut get_env: F,
    ) -> Result<ResolvedPeerPactConfig, ProtoError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        self.validate()?;

        let mut env_str = |key: &str| -> Option<String> {
            get_env(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let parse_port_env =
            |key: &str, raw: Option<String>, allow_zero: bool| -> Result<Option<u16>, ProtoError> {
                let Some(raw) = raw else {
                    return Ok(None);
                };
                let port = raw.parse::<u16>().map_err(|_| {
                    ProtoError::new(
                        ErrorCode::VersionUnsupported,
                        format!("{key}={raw} is not a valid TCP port"),
                    )
                })?;
                if !allow_zero && port == 0 {
                    return Err(ProtoError::new(
                        ErrorCode::VersionUnsupported,
                        format!("{key} must be a non-zero TCP port"),
                    ));
                }
                Ok(Some(port))
            };

        let parse_bool_env = |key: &str, raw: Option<String>| -> Result<Option<bool>, ProtoError> {
            let Some(raw) = raw else {
                return Ok(None);
            };
            match raw.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(Some(true)),
                "0" | "false" | "no" | "off" => Ok(Some(false)),
                _ => Err(ProtoError::new(
                    ErrorCode::VersionUnsupported,
                    format!("{key}={raw} is not a valid boolean"),
                )),
            }
        };

        let ov = runtime_overrides;

        let data_dir = ov
            .and_then(|o| o.data_dir.clone())
            .or_else(|| ov.and_then(|o| o.home_dir.clone()))
            .or_else(|| env_str("PEERPACT_DATA_DIR").map(PathBuf::from))
            .or_else(|| env_str("PEERPACT_HOME").map(PathBuf::from))
            .or_else(|| self.runtime.data_dir.clone())
            .or_else(|| self.runtime.home_dir.clone());

        let workspace = ov
            .and_then(|o| o.workspace.clone())
            .or_else(|| env_str("PEERPACT_WORKSPACE").map(PathBuf::from))
            .or_else(|| self.runtime.workspace.clone());

        let log_level = ov
            .and_then(|o| o.log_level.clone())
            .or_else(|| env_str("PEERPACT_LOG_LEVEL"))
            .or_else(|| self.runtime.log_level.clone())
            .unwrap_or_else(|| "info".to_owned());

        let mcp_port = ov
            .and_then(|o| o.mcp_port)
            .or(parse_port_env(
                "PEERPACT_PORT_MCP",
                env_str("PEERPACT_PORT_MCP"),
                false,
            )?)
            .or(self.runtime.mcp_port)
            .unwrap_or(8787);

        let peer_port = ov
            .and_then(|o| o.peer_port)
            .or(parse_port_env(
                "PEERPACT_PORT_PEER",
                env_str("PEERPACT_PORT_PEER"),
                false,
            )?)
            .or(self.runtime.peer_port)
            .unwrap_or(8788);

        let metrics_port = ov
            .and_then(|o| o.metrics_port)
            .or(parse_port_env(
                "PEERPACT_PORT_METRICS",
                env_str("PEERPACT_PORT_METRICS"),
                false,
            )?)
            .or(self.runtime.metrics_port)
            .unwrap_or(8790);

        let tunnel_ingress_port = ov
            .and_then(|o| o.tunnel_ingress_port)
            .or(parse_port_env(
                "PEERPACT_PORT_TUNNEL_INGRESS",
                env_str("PEERPACT_PORT_TUNNEL_INGRESS"),
                true,
            )?)
            .or(self.runtime.tunnel_ingress_port);

        let env_maint = match env_str("PEERPACT_MAINTENANCE_INTERVAL_S") {
            Some(raw) => {
                let val = raw.parse::<u64>().map_err(|_| {
                    ProtoError::new(
                        ErrorCode::VersionUnsupported,
                        format!("PEERPACT_MAINTENANCE_INTERVAL_S={raw} is not a valid integer"),
                    )
                })?;
                if val == 0 {
                    return Err(ProtoError::new(
                        ErrorCode::VersionUnsupported,
                        "PEERPACT_MAINTENANCE_INTERVAL_S must be >= 1",
                    ));
                }
                Some(val)
            }
            None => None,
        };
        let maintenance_interval_s = ov
            .and_then(|o| o.maintenance_interval_s)
            .or(env_maint)
            .or(self.runtime.maintenance_interval_s)
            .unwrap_or(30);

        let kill_switch = ov
            .and_then(|o| o.kill_switch)
            .or(parse_bool_env(
                "PEERPACT_KILL_SWITCH",
                env_str("PEERPACT_KILL_SWITCH"),
            )?)
            .or(self.runtime.kill_switch)
            .unwrap_or(false);

        let ai_model = ov
            .and_then(|o| o.ai_model.clone())
            .or_else(|| env_str("PEERPACT_AI_MODEL"))
            .or_else(|| self.runtime.ai_model.clone());

        let ai_provider = ov
            .and_then(|o| o.ai_provider.clone())
            .or_else(|| env_str("PEERPACT_AI_PROVIDER"))
            .or_else(|| self.runtime.ai_provider.clone());

        let agent_adapter = ov
            .and_then(|o| o.agent_adapter.clone())
            .or_else(|| env_str("PEERPACT_AGENT_ADAPTER"))
            .or_else(|| self.runtime.agent_adapter.clone());

        let skip_public_probe = parse_bool_env(
            "PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE",
            env_str("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE"),
        )?
        .unwrap_or(self.transport.skip_public_probe);

        let relay_listen_port =
            parse_port_env("PEERPACT_PORT_PEER", env_str("PEERPACT_PORT_PEER"), false)?
                .or(self.relay.listen_port)
                .unwrap_or(8788);

        let relay_state_dir = env_str("PEERPACT_RELAY_STATE_DIR")
            .map(PathBuf::from)
            .or_else(|| self.relay.state_dir.clone());

        let server_base = match &self.transport.server_base {
            Some(url) => Some(validate_safe_http_url("transport.server_base", url)?),
            None => None,
        };
        let relay_public_url = match &self.relay.public_url {
            Some(url) => Some(validate_safe_http_url("relay.public_url", url)?),
            None => None,
        };

        Ok(ResolvedPeerPactConfig {
            data_dir,
            workspace,
            log_level,
            mcp_port,
            peer_port,
            metrics_port,
            tunnel_ingress_port,
            maintenance_interval_s,
            kill_switch,
            ai_model,
            ai_provider,
            agent_adapter,
            transport_mode: self.transport.mode,
            server_base,
            direct_tcp_enabled: self.transport.direct_tcp_enabled,
            wss_enabled: self.transport.wss_enabled,
            skip_public_probe,
            outbox_retention_days: self.storage.outbox_retention_days,
            acked_pull_retain_rows: self.storage.acked_pull_retain_rows,
            max_blob_storage_bytes: self.storage.max_blob_storage_bytes,
            relay_listen_port,
            relay_state_dir,
            relay_require_peer_auth: self.relay.require_peer_auth,
            relay_public_url,
        })
    }
}

/// Parse [`PeerPactConfig`] TOML text strictly (unknown schema and unknown
/// fields are rejected with [`ErrorCode::VersionUnsupported`]).
///
/// # Errors
///
/// Returns [`ErrorCode::VersionUnsupported`] on malformed TOML, unsupported
/// `schema`, unknown fields, or invalid section values.
pub fn parse_peerpact_config(text: &str) -> Result<PeerPactConfig, ProtoError> {
    let parsed: toml::Value = toml::from_str(text).map_err(|e| {
        ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("peerpact config is not valid TOML: {e}"),
        )
    })?;
    if let Some(schema_val) = parsed.get("schema") {
        let Some(schema) = schema_val.as_integer() else {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                "peerpact config schema must be an integer",
            ));
        };
        if schema != i64::from(PEERPACT_CONFIG_SCHEMA) {
            return Err(ProtoError::new(
                ErrorCode::VersionUnsupported,
                format!("peerpact config declares schema {schema}, this build speaks {PEERPACT_CONFIG_SCHEMA}"),
            ));
        }
    }
    let config: PeerPactConfig = parsed.try_into().map_err(|e| {
        ProtoError::new(
            ErrorCode::VersionUnsupported,
            format!("peerpact config has unexpected or unknown fields: {e}"),
        )
    })?;
    config.validate()?;
    Ok(config)
}

/// Load a versioned [`PeerPactConfig`] from an explicit file path, checking
/// fail-closed permissions (`0600` on POSIX, reparse-point & [`ConfigAclHook`]
/// on Windows) before reading.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] if the file is missing, unreadable,
/// a symlink/reparse point, or over-permissive; returns
/// [`ErrorCode::VersionUnsupported`] if the TOML, schema, or fields are invalid.
pub fn load_peerpact_config_file(
    path: &Path,
    acl_hook: Option<&dyn ConfigAclHook>,
) -> Result<PeerPactConfig, ProtoError> {
    validate_config_permissions(path, false, acl_hook)?;
    let text = std::fs::read_to_string(path).map_err(|err| {
        ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("cannot read {}: {err}", path.display()),
        )
    })?;
    parse_peerpact_config(&text)
}

/// Load `<root>/peerpact.toml` if present, returning [`PeerPactConfig::default`]
/// only when the file genuinely does not exist (`NotFound`). Permission,
/// symlink, ACL, TOML, unknown-field, or unknown-schema errors always fail closed.
///
/// # Errors
///
/// Returns [`ErrorCode::ConsentRequired`] on permission/ACL/symlink errors and
/// [`ErrorCode::VersionUnsupported`] on invalid TOML/schema/fields.
pub fn load_peerpact_config(
    root: &Path,
    acl_hook: Option<&dyn ConfigAclHook>,
) -> Result<PeerPactConfig, ProtoError> {
    let path = root.join(PEERPACT_CONFIG_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(PeerPactConfig::default()),
        Err(err) => Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!("cannot inspect {}: {err}", path.display()),
        )),
        Ok(_) => load_peerpact_config_file(&path, acl_hook),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn default_config_excludes_build_directories() {
        let config = SyncConfig::default();
        assert_eq!(DEFAULT_EXCLUDES.len(), 9);
        assert!(DEFAULT_EXCLUDES.contains(&".peerpact/"));
        assert!(config.is_excluded("target/debug/app"));
        assert!(config.is_excluded("node_modules/react/index.js"));
        assert!(config.is_excluded(".venv/lib/x.py"));
        assert!(config.is_excluded("__pycache__/x.pyc"));
        assert!(config.is_excluded(".peerpact"));
        assert!(config.is_excluded(".peerpact/identity.key"));
        assert!(config.is_excluded(".peerpact/replica.db"));
        assert!(config.is_excluded(".DS_Store"));
        assert!(!config.is_excluded("src/main.rs"));
    }

    #[test]
    fn enabling_secrets_still_excludes_peerpact_dir() {
        let mut config = SyncConfig::default();
        config.secrets.include = true;
        assert!(config.is_excluded(".peerpact/identity.key"));
        assert!(config.is_excluded(".peerpact/replica.db"));
    }

    #[test]
    fn secrets_are_excluded_by_default() {
        let config = SyncConfig::default();
        assert!(config.is_excluded(".env"));
        assert!(config.is_excluded(".env.local"));
        assert!(config.is_excluded("certs/server.pem"));
        assert!(config.is_excluded("id_rsa"));
        assert!(config.is_excluded(".npmrc"));
        assert!(config.is_excluded(".pypirc"));
        assert!(config.is_excluded("credentials.json"));
        assert!(config.is_excluded("sub/credentials.json"));
    }

    #[test]
    fn enabling_secrets_still_excludes_dotenv() {
        let mut config = SyncConfig::default();
        config.secrets.include = true;
        assert!(config.is_excluded(".env"));
        assert!(config.is_excluded("sub/.env.production"));
        assert!(!config.is_excluded("certs/server.pem"));
    }

    #[test]
    fn glob_matches_prefix_and_suffix() {
        assert!(glob_match("*.tmp", "a.tmp"));
        assert!(glob_match("*.tmp", ".tmp"));
        assert!(!glob_match("*.tmp", "a.tmp.bak"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*b*c", "axxbyyc"));
    }

    #[test]
    fn missing_config_falls_back_to_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let config = load_config(dir.path()).unwrap();
        assert_eq!(config, SyncConfig::default());
    }

    #[test]
    fn config_file_overrides_defaults() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(CONFIG_FILE),
            "schema = 1\n[sync]\nallow_symlinks = true\ndebounce_ms = 0\n[secrets]\ninclude = false\n",
        )
        .unwrap();
        let config = load_config(dir.path()).unwrap();
        assert!(config.sync.allow_symlinks);
        assert_eq!(config.sync.debounce_ms, 0);
        assert!(!config.secrets.include);
        // Omitted sections keep their defaults.
        assert!(!config.exclude.patterns.is_empty());
    }

    #[test]
    fn unknown_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CONFIG_FILE), "schema = 9\n").unwrap();
        let err = load_config(dir.path()).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported);
    }

    #[test]
    fn invalid_toml_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CONFIG_FILE), "[sync\nallow_symlinks =").unwrap();
        let err = load_config(dir.path()).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported);
    }
}
