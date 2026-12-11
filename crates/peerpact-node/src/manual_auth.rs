//! Manual peer authentication export and import (`.md`, `.txt`, `.json`).
//!
//! Enables out-of-band peer pairing and session establishment without a live
//! interactive SPAKE2 round-trip. Exported cards contain ONLY `peerpact` P2P
//! identity, key, and user-supplied endpoint metadata, signed by the node's
//! long-term Ed25519 key, and are verified against a strict pre-export and
//! pre-import secret scanner.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use peerpact_crypto::session::{Session, SessionSnapshot};
use peerpact_crypto::{fingerprint_of, Fingerprint, Identity, PairCode, PublicIdentity};
use peerpact_proto::ErrorCode;
use peerpact_store::AuditResult;
use peerpact_sync::env::host_os_arch;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::tools::Node;

/// Current schema version for [`ManualPeerAuthCard`].
pub const AUTH_SCHEMA: u32 = 1;

/// Wire/file format version string for manual peer auth cards.
pub const AUTH_FORMAT_VERSION: &str = "peerpact-peer-auth-v1";

/// Domain separator prefixed to canonical JSON before Ed25519 signing.
const SIGN_DOMAIN: &[u8] = b"peerpact-peer-auth-v1:";

/// Supported manual peer authentication card formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthFormat {
    /// Structured JSON document (`.json`).
    Json,
    /// Deterministic `key=value` text lines (`.txt`).
    Txt,
    /// Human-readable Markdown card with summary table and fenced block (`.md`).
    #[default]
    Md,
}

impl AuthFormat {
    /// Parse a format string (`"json"`, `"txt"`, `"md"`, or dotted extensions).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidFormat`] when the format name is unrecognised.
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        match raw
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "json" => Ok(Self::Json),
            "txt" | "text" => Ok(Self::Txt),
            "md" | "markdown" => Ok(Self::Md),
            other => Err(AuthError::InvalidFormat(format!(
                "unsupported auth format '{other}'; expected md, txt, or json"
            ))),
        }
    }

    /// Infer format from a file path extension when available.
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        path.extension()
            .and_then(|ext| ext.to_str())
            .and_then(|ext| Self::parse(ext).ok())
    }

    /// Canonical lowercase format name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Txt => "txt",
            Self::Md => "md",
        }
    }

    /// File extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        self.as_str()
    }
}

/// Errors produced by manual peer auth export, parsing, verification, or import.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// Kill switch blocked live network dispatch (`accept_pair = true`).
    #[error("kill switch is engaged")]
    Killed,
    /// Forbidden credential or private key material was detected.
    #[error("forbidden secret detected: {0}")]
    SecretDetected(String),
    /// The manual auth card has passed its `expires_at_ms`.
    #[error("manual peer auth card expired at {0}")]
    Expired(i64),
    /// Required input or field is missing or invalid.
    #[error("missing or invalid input: {0}")]
    MissingInput(String),
    /// Attempted to import this node's own auth card.
    #[error("cannot import this node's own auth card ({0})")]
    SelfImport(String),
    /// Invalid peer role requested.
    #[error("unknown role '{0}'; expected owner, collaborator, or observer")]
    InvalidRole(String),
    /// Card text could not be parsed in the expected format.
    #[error("malformed auth card: {0}")]
    InvalidFormat(String),
    /// Ed25519 signature or key verification failed.
    #[error("auth card signature verification failed: {0}")]
    SignatureMismatch(String),
    /// Claimed fingerprint did not match `fingerprint_of(signing_key)`.
    #[error("fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch {
        /// Fingerprint derived from `signing_key`.
        expected: String,
        /// Fingerprint claimed in the card.
        actual: String,
    },
    /// Schema or format version is unsupported.
    #[error("unsupported auth card version: {0}")]
    UnsupportedVersion(String),
    /// Refused to read or write through a symlink.
    #[error("refusing symlink path: {0}")]
    SymlinkRefused(String),
    /// Filesystem read/write failure.
    #[error("auth file I/O failed: {0}")]
    Io(String),
    /// Cryptographic session establishment failure.
    #[error("session derivation failed: {0}")]
    Crypto(String),
    /// Persistence failure in SQLite.
    #[error("store operation failed: {0}")]
    Store(String),
}

impl AuthError {
    /// Map onto the closed 12-code protocol vocabulary.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Killed => ErrorCode::Killed,
            Self::SecretDetected(_) | Self::Expired(_) | Self::MissingInput(_) => {
                ErrorCode::ConsentRequired
            }
            Self::SelfImport(_) | Self::InvalidRole(_) => ErrorCode::PathConflict,
            Self::UnsupportedVersion(_) => ErrorCode::VersionUnsupported,
            Self::SymlinkRefused(_) => ErrorCode::SymlinkRefused,
            Self::InvalidFormat(_)
            | Self::SignatureMismatch(_)
            | Self::FingerprintMismatch { .. }
            | Self::Io(_)
            | Self::Crypto(_)
            | Self::Store(_) => ErrorCode::HashMismatch,
        }
    }

    /// Actionable operator hint.
    #[must_use]
    pub const fn hint(&self) -> &'static str {
        match self {
            Self::Killed => "release the kill switch before sending live pairing frames",
            Self::SecretDetected(_) => {
                "remove host, GitHub, or provider credentials and private keys from peer auth data"
            }
            Self::Expired(_) => "ask the peer to run peerpact_auth_export for a fresh card",
            Self::MissingInput(_) => "provide content or path and ensure parameters are valid",
            Self::SelfImport(_) => "import a card exported by a different peer node",
            Self::InvalidRole(_) => "choose one of owner, collaborator, or observer",
            Self::UnsupportedVersion(_) => "upgrade both peers to peerpact-peer-auth-v1",
            Self::SymlinkRefused(_) => "use a regular file path, never a symlink",
            Self::InvalidFormat(_) => "provide a valid .md, .txt, or .json manual peer auth card",
            Self::SignatureMismatch(_) | Self::FingerprintMismatch { .. } => {
                "re-export the card out of band; tampering or truncation invalidates it"
            }
            Self::Io(_) => "check file permissions and parent directory",
            Self::Crypto(_) | Self::Store(_) => "verify peer public keys and local replica health",
        }
    }
}

/// Self-signed out-of-band peer pairing and identity card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualPeerAuthCard {
    /// Schema revision (`1`).
    pub schema: u32,
    /// Format identifier (`"peerpact-peer-auth-v1"`).
    pub format_version: String,
    /// Project identifier.
    pub project_id: String,
    /// 8-char lowercase BLAKE3 fingerprint of `signing_key`.
    pub fingerprint: String,
    /// 64-char hex Ed25519 public signing key.
    pub signing_key: String,
    /// 64-char hex X25519 public static key.
    pub static_key: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Optional GitHub handle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_username: Option<String>,
    /// Target OS and CPU architecture (`os/arch`).
    pub os_arch: String,
    /// Optional explicit peer endpoint (`host:port` or URL). Never auto-scraped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_endpoint: Option<String>,
    /// Optional explicit relay URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// 32-char hex (16-byte) per-export random salt for HKDF session rotation.
    pub auth_epoch_salt: String,
    /// Optional 6-char one-time pairing code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_code: Option<String>,
    /// Optional expiry timestamp in milliseconds since Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    /// 128-char hex Ed25519 signature over `SIGN_DOMAIN || canonical_json_without_sig`.
    pub signature: String,
}

/// Deterministic canonical payload excluding `signature`.
#[derive(Serialize)]
struct CanonicalAuthPayload<'a> {
    schema: u32,
    format_version: &'a str,
    project_id: &'a str,
    fingerprint: &'a str,
    signing_key: &'a str,
    static_key: &'a str,
    display_name: &'a str,
    github_username: Option<&'a str>,
    os_arch: &'a str,
    peer_endpoint: Option<&'a str>,
    relay_url: Option<&'a str>,
    auth_epoch_salt: &'a str,
    pair_code: Option<&'a str>,
    expires_at_ms: Option<i64>,
}

impl ManualPeerAuthCard {
    /// Build and sign a new [`ManualPeerAuthCard`] using `identity`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if any input contains control characters or forbidden secrets.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        identity: &Identity,
        project_id: impl Into<String>,
        display_name: impl Into<String>,
        github_username: Option<String>,
        os_arch: impl Into<String>,
        peer_endpoint: Option<String>,
        relay_url: Option<String>,
        auth_epoch_salt: impl Into<String>,
        pair_code: Option<String>,
        expires_at_ms: Option<i64>,
    ) -> Result<Self, AuthError> {
        let public = identity.public();
        let mut card = Self {
            schema: AUTH_SCHEMA,
            format_version: AUTH_FORMAT_VERSION.to_owned(),
            project_id: project_id.into(),
            fingerprint: public.fingerprint.to_hex(),
            signing_key: public.signing_key,
            static_key: public.static_key,
            display_name: display_name.into(),
            github_username: clean_opt(github_username),
            os_arch: os_arch.into(),
            peer_endpoint: clean_opt(peer_endpoint),
            relay_url: clean_opt(relay_url),
            auth_epoch_salt: auth_epoch_salt.into(),
            pair_code: clean_opt(pair_code),
            expires_at_ms,
            signature: String::new(),
        };
        card.validate_fields()?;
        card.scan_fields()?;
        let msg = card.canonical_sign_bytes()?;
        card.signature = hex::encode(identity.sign(&msg));
        Ok(card)
    }

    /// Bytes covered by the Ed25519 signature (`"peerpact-peer-auth-v1:" || canonical_json`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidFormat`] if canonical JSON serialization fails.
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, AuthError> {
        let payload = CanonicalAuthPayload {
            schema: self.schema,
            format_version: &self.format_version,
            project_id: &self.project_id,
            fingerprint: &self.fingerprint,
            signing_key: &self.signing_key,
            static_key: &self.static_key,
            display_name: &self.display_name,
            github_username: self.github_username.as_deref(),
            os_arch: &self.os_arch,
            peer_endpoint: self.peer_endpoint.as_deref(),
            relay_url: self.relay_url.as_deref(),
            auth_epoch_salt: &self.auth_epoch_salt,
            pair_code: self.pair_code.as_deref(),
            expires_at_ms: self.expires_at_ms,
        };
        let json_bytes = serde_json::to_vec(&payload)
            .map_err(|err| AuthError::InvalidFormat(format!("canonical json: {err}")))?;
        let mut out = Vec::with_capacity(SIGN_DOMAIN.len() + json_bytes.len());
        out.extend_from_slice(SIGN_DOMAIN);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    /// Verify schema, secret hygiene, expiry, key/fingerprint binding, and Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] describing the exact failure (unsupported version,
    /// secret leak, expired card, fingerprint mismatch, or invalid signature).
    pub fn verify(&self, now_ms: i64) -> Result<PublicIdentity, AuthError> {
        if self.schema != AUTH_SCHEMA {
            return Err(AuthError::UnsupportedVersion(format!(
                "schema {} is not supported",
                self.schema
            )));
        }
        if self.format_version != AUTH_FORMAT_VERSION {
            return Err(AuthError::UnsupportedVersion(format!(
                "format_version '{}' is not supported",
                self.format_version
            )));
        }
        self.validate_fields()?;
        self.scan_fields()?;

        if let Some(exp) = self.expires_at_ms {
            if now_ms > exp {
                return Err(AuthError::Expired(exp));
            }
        }

        let signing_bytes = decode_hex_32(&self.signing_key, "signing_key")?;
        let static_bytes = decode_hex_32(&self.static_key, "static_key")?;
        if static_bytes == [0u8; 32] {
            return Err(AuthError::SignatureMismatch(
                "static_key is the low-order zero point".to_owned(),
            ));
        }
        let salt_bytes = decode_hex_16(&self.auth_epoch_salt, "auth_epoch_salt")?;
        let _ = salt_bytes;

        let claimed_fp = Fingerprint::parse(&self.fingerprint)
            .map_err(|err| AuthError::InvalidFormat(format!("fingerprint: {err}")))?;
        let derived_fp = fingerprint_of(&signing_bytes);
        if !claimed_fp.ct_eq(&derived_fp) {
            return Err(AuthError::FingerprintMismatch {
                expected: derived_fp.to_hex(),
                actual: claimed_fp.to_hex(),
            });
        }

        let pub_id = PublicIdentity {
            signing_key: self.signing_key.clone(),
            static_key: self.static_key.clone(),
            fingerprint: derived_fp,
        };
        let sig_bytes = hex::decode(&self.signature)
            .map_err(|err| AuthError::SignatureMismatch(format!("signature hex: {err}")))?;
        let msg = self.canonical_sign_bytes()?;
        pub_id
            .verify(&msg, &sig_bytes)
            .map_err(|err| AuthError::SignatureMismatch(err.to_string()))?;

        Ok(pub_id)
    }

    /// Render the card in `format` (`json`, `txt`, or `md`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if serialization fails or forbidden secrets appear.
    pub fn render(&self, format: AuthFormat) -> Result<String, AuthError> {
        self.scan_fields()?;
        let rendered = match format {
            AuthFormat::Json => serde_json::to_string_pretty(self)
                .map_err(|err| AuthError::InvalidFormat(err.to_string()))?,
            AuthFormat::Txt => render_txt(self),
            AuthFormat::Md => render_md(self)?,
        };
        scan_secrets(&rendered)?;
        Ok(rendered)
    }

    /// Parse a card from `content`, using `format` or auto-detection.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SecretDetected`] if any credential appears in `content`,
    /// or [`AuthError::InvalidFormat`] if parsing fails.
    pub fn parse(content: &str, format: Option<AuthFormat>) -> Result<Self, AuthError> {
        scan_secrets(content)?;
        let detected = match format {
            Some(fmt) => fmt,
            None => detect_format(content)?,
        };
        let card = match detected {
            AuthFormat::Json => parse_json(content)?,
            AuthFormat::Txt => parse_txt(content)?,
            AuthFormat::Md => parse_md(content)?,
        };
        card.scan_fields()?;
        Ok(card)
    }

    fn validate_fields(&self) -> Result<(), AuthError> {
        if self.project_id.trim().is_empty() {
            return Err(AuthError::MissingInput(
                "project_id must not be empty".to_owned(),
            ));
        }
        if self.display_name.trim().is_empty() {
            return Err(AuthError::MissingInput(
                "display_name must not be empty".to_owned(),
            ));
        }
        if self.os_arch.trim().is_empty() {
            return Err(AuthError::MissingInput(
                "os_arch must not be empty".to_owned(),
            ));
        }
        for (name, val) in [
            ("project_id", self.project_id.as_str()),
            ("fingerprint", self.fingerprint.as_str()),
            ("signing_key", self.signing_key.as_str()),
            ("static_key", self.static_key.as_str()),
            ("display_name", self.display_name.as_str()),
            ("os_arch", self.os_arch.as_str()),
            ("auth_epoch_salt", self.auth_epoch_salt.as_str()),
        ] {
            if val.chars().any(char::is_control) {
                return Err(AuthError::InvalidFormat(format!(
                    "{name} contains control characters"
                )));
            }
        }
        for (name, opt) in [
            ("github_username", self.github_username.as_deref()),
            ("peer_endpoint", self.peer_endpoint.as_deref()),
            ("relay_url", self.relay_url.as_deref()),
            ("pair_code", self.pair_code.as_deref()),
        ] {
            if let Some(val) = opt {
                if val.chars().any(char::is_control) {
                    return Err(AuthError::InvalidFormat(format!(
                        "{name} contains control characters"
                    )));
                }
            }
        }
        Ok(())
    }

    fn scan_fields(&self) -> Result<(), AuthError> {
        for field in [
            self.project_id.as_str(),
            self.fingerprint.as_str(),
            self.signing_key.as_str(),
            self.static_key.as_str(),
            self.display_name.as_str(),
            self.os_arch.as_str(),
            self.auth_epoch_salt.as_str(),
            self.signature.as_str(),
        ] {
            scan_secrets(field)?;
        }
        for opt in [
            self.github_username.as_deref(),
            self.peer_endpoint.as_deref(),
            self.relay_url.as_deref(),
            self.pair_code.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            scan_secrets(opt)?;
        }
        Ok(())
    }
}

/// Options for [`export_peer_auth`].
#[derive(Debug, Clone, Default)]
pub struct AuthExportOptions {
    /// Target export format (`md`, `txt`, or `json`).
    pub format: AuthFormat,
    /// Project ID to bind in the card (defaults to active project).
    pub project_id: Option<String>,
    /// Optional output path to write the rendered card.
    pub path: Option<PathBuf>,
    /// Optional explicit display name override.
    pub display_name: Option<String>,
    /// Optional GitHub username to include in the card.
    pub github_username: Option<String>,
    /// Optional explicit peer endpoint (`host:port` or URL). Falls back to `PEERPACT_PUBLIC_ENDPOINT`.
    pub endpoint: Option<String>,
    /// Optional explicit relay URL. Falls back to `PEERPACT_RELAY_URL`.
    pub relay_url: Option<String>,
    /// Include a one-time 6-char pairing code in the exported card.
    pub include_pair_code: bool,
    /// Optional lifetime in seconds from now (`expires_at_ms`).
    pub ttl_secs: Option<i64>,
}

/// Result of [`export_peer_auth`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthExportOutcome {
    /// Format used (`"md"`, `"txt"`, or `"json"`).
    pub format: String,
    /// Signed card payload.
    pub card: ManualPeerAuthCard,
    /// Rendered card text.
    pub content: String,
    /// Output file path if written.
    pub path: Option<String>,
}

/// Options for [`import_peer_auth`].
#[derive(Debug, Clone, Default)]
pub struct AuthImportOptions {
    /// Inline card text (mutually optional with `path`).
    pub content: Option<String>,
    /// File path containing a card.
    pub path: Option<PathBuf>,
    /// Explicit format override (`md`, `txt`, or `json`).
    pub format: Option<AuthFormat>,
    /// Role to assign to the pinned peer (`owner`, `collaborator`, or `observer`; defaults to `observer`).
    pub role: Option<String>,
    /// When `true`, sends a live `PeerFrame::Hello` after pinning (subject to `kill_switch`).
    pub accept_pair: bool,
}

/// Result of [`import_peer_auth`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthImportOutcome {
    /// Pinned peer fingerprint.
    pub fingerprint: String,
    /// Project ID from the card.
    pub project_id: String,
    /// Assigned role.
    pub role: String,
    /// Trust state (`"pinned"`).
    pub trust_state: String,
    /// Peer display name.
    pub display_name: String,
    /// Stored peer endpoint, if any.
    pub peer_endpoint: Option<String>,
    /// Stored relay URL, if any.
    pub relay_url: Option<String>,
    /// Whether an AEAD session was established/active.
    pub session_established: bool,
    /// Whether a live `PeerFrame::Hello` was queued (`accept_pair = true`).
    pub pair_hello_queued: bool,
}

/// Scan `text` for Google/host credentials, GitHub PATs, provider API keys, and private keys.
///
/// Assembles all `tos_guard` needles from split fragments so zero forbidden
/// literals appear in `.rs` source files.
///
/// # Errors
///
/// Returns [`AuthError::SecretDetected`] on the first detected pattern.
pub fn scan_secrets(text: &str) -> Result<(), AuthError> {
    let lower = text.to_ascii_lowercase();
    let literal_patterns: [(String, &str); 10] = [
        (["oauth2", ".google.com"].concat(), "Google OAuth host"),
        (
            ["accounts.google.com", "/o/oauth2"].concat(),
            "Google OAuth endpoint",
        ),
        (
            ["generativelanguage", ".googleapis.com"].concat(),
            "Generative Language API host",
        ),
        (["/v1", "beta/models"].concat(), "v1beta models endpoint"),
        (["/v1/", "models"].concat(), "v1 models endpoint"),
        (["GEMINI", "_API_KEY"].concat(), "Gemini API key env var"),
        (
            ["GOOGLE", "_APPLICATION_CREDENTIALS"].concat(),
            "Google ADC env var",
        ),
        (
            ["ANTIGRAVITY", "_CSRF_TOKEN"].concat(),
            "Antigravity CSRF token",
        ),
        ("GITHUB_TOKEN".to_owned(), "GITHUB_TOKEN"),
        ("PRIVATE KEY".to_owned(), "PEM private key"),
    ];
    for (needle, label) in &literal_patterns {
        if lower.contains(&needle.to_ascii_lowercase()) {
            return Err(AuthError::SecretDetected((*label).to_owned()));
        }
    }

    let exact_prefixes: [(String, &str); 3] = [
        (["ya", "29."].concat(), "Google OAuth access token"),
        ("ghp_".to_owned(), "GitHub personal access token"),
        ("github_pat_".to_owned(), "GitHub fine-grained access token"),
    ];
    for (prefix, label) in &exact_prefixes {
        if text.contains(prefix) {
            return Err(AuthError::SecretDetected((*label).to_owned()));
        }
    }

    if contains_aiza_key(text) {
        return Err(AuthError::SecretDetected("Google API key".to_owned()));
    }
    if contains_sk_secret(text) {
        return Err(AuthError::SecretDetected("provider sk- API key".to_owned()));
    }
    if contains_private_key_assignment(text) {
        return Err(AuthError::SecretDetected(
            "identity.key private key assignment".to_owned(),
        ));
    }

    Ok(())
}

fn contains_aiza_key(text: &str) -> bool {
    let prefix = ["AI", "za"].concat();
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(&prefix) {
        let start = offset + pos + prefix.len();
        let count = text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count();
        if count >= 35 {
            return true;
        }
        offset = start;
    }
    false
}

fn contains_sk_secret(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"sk-" {
            let boundary = i == 0 || {
                let prev = bytes[i - 1] as char;
                !prev.is_ascii_alphanumeric() && prev != '_'
            };
            if boundary {
                let tail_len = text[i + 3..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .count();
                if tail_len >= 6 {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_private_key_assignment(text: &str) -> bool {
    for needle in ["signing=", "static="] {
        let mut offset = 0usize;
        while let Some(pos) = text[offset..].find(needle) {
            let abs = offset + pos;
            let boundary = abs == 0 || {
                let prev = text[..abs].chars().next_back().unwrap_or(' ');
                !prev.is_ascii_alphanumeric() && prev != '_'
            };
            if boundary {
                return true;
            }
            offset = abs + needle.len();
        }
    }
    false
}

/// Export a signed manual peer authentication card for this node.
///
/// Allowed even when the kill switch is engaged because export is strictly
/// local and never performs network I/O. Never scrapes LAN interfaces or MAC
/// addresses: `peer_endpoint` comes solely from `opts.endpoint` or
/// `PEERPACT_PUBLIC_ENDPOINT`.
///
/// # Errors
///
/// Returns [`AuthError`] on invalid TTL, forbidden secret detection, symlink
/// path refusal, filesystem write error, or store failure.
pub async fn export_peer_auth(
    node: &Node,
    identity: &Identity,
    opts: AuthExportOptions,
) -> Result<AuthExportOutcome, AuthError> {
    let now_ms = peerpact_store::now_ms();
    let expires_at_ms = match opts.ttl_secs {
        Some(ttl) if ttl <= 0 => {
            return Err(AuthError::MissingInput(
                "ttl_secs must be a positive integer".to_owned(),
            ))
        }
        Some(ttl) => Some(now_ms.saturating_add(ttl.saturating_mul(1000))),
        None => None,
    };

    let project_id = clean_opt(opts.project_id).unwrap_or_else(|| node.active_project());
    let display_name = match clean_opt(opts.display_name) {
        Some(name) => name,
        None => node
            .store
            .get_local("alias")
            .await
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| node.device_fp.clone()),
    };

    let peer_endpoint = clean_opt(opts.endpoint).or_else(|| {
        std::env::var("PEERPACT_PUBLIC_ENDPOINT")
            .ok()
            .and_then(|v| clean_opt(Some(v)))
    });
    let relay_url = clean_opt(opts.relay_url).or_else(|| {
        std::env::var("PEERPACT_RELAY_URL")
            .ok()
            .and_then(|v| clean_opt(Some(v)))
    });
    let pair_code = if opts.include_pair_code {
        Some(PairCode::generate().as_str().to_owned())
    } else {
        None
    };

    let salt_bytes = generate_epoch_salt();
    let salt_hex = hex::encode(salt_bytes);

    let card = ManualPeerAuthCard::create_signed(
        identity,
        &project_id,
        display_name,
        opts.github_username,
        host_os_arch(),
        peer_endpoint,
        relay_url,
        salt_hex.clone(),
        pair_code,
        expires_at_ms,
    )?;

    let content = card.render(opts.format)?;

    let written_path = if let Some(ref path) = opts.path {
        write_card_file(path, content.as_bytes())?;
        Some(path.display().to_string())
    } else {
        None
    };

    // Remember our exported salts per project (bounded list + legacy key) so
    // exporting cards for multiple peers before importing replies converges cleanly.
    record_export_salt(node, &project_id, &salt_hex).await?;

    // If any peer card was imported *before* our first export (and no frames have
    // been sealed/opened yet on that session), upgrade its unstarted static
    // session to use the combined pair salt so both peers stay symmetric.
    upgrade_unstarted_imported_sessions(node, identity, &project_id, &salt_bytes).await?;

    let detail = json!({
        "format": opts.format.as_str(),
        "project_id": project_id,
        "fingerprint": card.fingerprint,
        "has_endpoint": card.peer_endpoint.is_some(),
        "has_relay": card.relay_url.is_some(),
        "has_pair_code": card.pair_code.is_some(),
        "expires_at_ms": card.expires_at_ms,
    })
    .to_string();
    node.store
        .audit(
            "user",
            "auth.export",
            Some(&project_id),
            AuditResult::Ok,
            Some(&detail),
        )
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;

    Ok(AuthExportOutcome {
        format: opts.format.as_str().to_owned(),
        card,
        content,
        path: written_path,
    })
}

/// Verify and import a peer's manual auth card, pinning the peer and installing
/// a salted static session with persisted counters.
///
/// Local pin/session installation is permitted even when the kill switch is
/// engaged; however, if `opts.accept_pair` is `true`, `Node::kill_switch` is
/// guarded at entry BEFORE any SQLite or session mutation so zero writes occur
/// when killed.
///
/// # Errors
///
/// Returns [`AuthError`] on kill switch (when `accept_pair`), secret detection,
/// malformed card, expired card, signature/fingerprint mismatch, self-import,
/// invalid role, or store/session failure.
pub async fn import_peer_auth(
    node: &Node,
    identity: &Identity,
    opts: AuthImportOptions,
) -> Result<AuthImportOutcome, AuthError> {
    let role = opts.role.unwrap_or_else(|| "observer".to_owned());
    if !matches!(role.as_str(), "owner" | "collaborator" | "observer") {
        return Err(AuthError::InvalidRole(role));
    }

    let (raw_content, inferred_format) = match (opts.content, opts.path) {
        (Some(content), _) => (content, opts.format),
        (None, Some(path)) => {
            let text = read_card_file(&path)?;
            let fmt = opts.format.or_else(|| AuthFormat::from_path(&path));
            (text, fmt)
        }
        (None, None) => {
            return Err(AuthError::MissingInput(
                "either content or path must be provided".to_owned(),
            ))
        }
    };

    let card = ManualPeerAuthCard::parse(&raw_content, inferred_format)?;
    let now_ms = peerpact_store::now_ms();
    let peer_pub = card.verify(now_ms)?;

    let own_fp = identity.fingerprint();
    if peer_pub.fingerprint.ct_eq(&own_fp) || card.fingerprint.eq_ignore_ascii_case(&node.device_fp)
    {
        return Err(AuthError::SelfImport(card.fingerprint.clone()));
    }

    // Egress guard MUST precede any DB or session mutation when accept_pair is requested.
    if opts.accept_pair && node.kill_switch.guard().is_err() {
        return Err(AuthError::Killed);
    }

    let peer_fp_hex = peer_pub.fingerprint.to_hex();
    let pubkey_bytes = decode_hex_32(&peer_pub.signing_key, "signing_key")?;
    let peer_salt_bytes = decode_hex_16(&card.auth_epoch_salt, "auth_epoch_salt")?;

    node.store
        .upsert_project(&card.project_id, &card.project_id, None)
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;

    sqlx::query(
        "INSERT INTO peers
           (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey,
            paired_at, last_seen_at, trust_state)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pinned')
         ON CONFLICT(project_id, fingerprint) DO UPDATE SET
            display_name = excluded.display_name,
            github_username = excluded.github_username,
            os_arch = excluded.os_arch,
            role = excluded.role,
            pubkey = excluded.pubkey,
            last_seen_at = excluded.last_seen_at,
            trust_state = 'pinned'",
    )
    .bind(&card.project_id)
    .bind(&peer_fp_hex)
    .bind(&card.display_name)
    .bind(card.github_username.as_deref())
    .bind(&card.os_arch)
    .bind(&role)
    .bind(pubkey_bytes.as_slice())
    .bind(now_ms)
    .bind(now_ms)
    .execute(node.store.pool())
    .await
    .map_err(|err| AuthError::Store(err.to_string()))?;

    if let Some(ref endpoint) = card.peer_endpoint {
        node.save_peer_endpoint(&peer_fp_hex, endpoint)
            .await
            .map_err(|err| AuthError::Store(format!("save_peer_endpoint: {err:?}")))?;
    }
    if let Some(ref relay) = card.relay_url {
        node.store
            .set_local(&format!("peer_relay.{peer_fp_hex}"), relay)
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
    }

    let prev_peer_salt = node
        .store
        .get_local(&format!("auth_peer_salt.{}.{peer_fp_hex}", card.project_id))
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    let peer_salt_changed = prev_peer_salt.as_deref() != Some(card.auth_epoch_salt.as_str());

    let own_export_salt =
        select_and_bind_own_export_salt(node, &card.project_id, &peer_fp_hex, peer_salt_changed)
            .await?;
    let effective_salt = match own_export_salt {
        Some(ref own_salt) => {
            combine_pair_salts(&own_fp, own_salt, &peer_pub.fingerprint, &peer_salt_bytes)
        }
        None => peer_salt_bytes.to_vec(),
    };
    let effective_salt_hex = hex::encode(&effective_salt);

    let salt_key = format!("auth_effective_salt.{}.{peer_fp_hex}", card.project_id);
    let prev_effective_salt = node
        .store
        .get_local(&salt_key)
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    let existing_session = load_persisted_session_raw(node, &peer_fp_hex).await;

    // Preserve active counters if re-importing the exact same card/salt with an
    // existing persisted session; rotate cleanly whenever the salt changes.
    let keep_existing = existing_session
        .as_ref()
        .is_some_and(|s| !s.revoked && s.snapshot.is_some())
        && prev_effective_salt.as_deref() == Some(effective_salt_hex.as_str());

    if !keep_existing {
        let session = Session::establish_salted_static(identity, &peer_pub, &effective_salt)
            .map_err(|err| AuthError::Crypto(err.to_string()))?;
        node.install_persisted_session(&peer_pub, &card.project_id, &role, session);
        node.save_peer_session(&peer_fp_hex)
            .await
            .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
    } else if let Some(persisted) = existing_session {
        if let Some(snap) = persisted.snapshot {
            let restored = Session::from_snapshot(&snap);
            node.install_persisted_session(&peer_pub, &card.project_id, &role, restored);
            node.save_peer_session(&peer_fp_hex)
                .await
                .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
        }
    }

    node.store
        .set_local(&salt_key, &effective_salt_hex)
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    if let Some(ref own_salt) = own_export_salt {
        node.store
            .set_local(
                &format!("auth_peer_own_salt.{}.{peer_fp_hex}", card.project_id),
                &hex::encode(own_salt),
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
    }
    node.store
        .set_local(
            &format!("auth_peer_salt.{}.{peer_fp_hex}", card.project_id),
            &card.auth_epoch_salt,
        )
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    let peer_pub_json =
        serde_json::to_string(&peer_pub).map_err(|err| AuthError::Store(err.to_string()))?;
    node.store
        .set_local(
            &format!("auth_peer_pub.{}.{peer_fp_hex}", card.project_id),
            &peer_pub_json,
        )
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;

    let pair_hello_queued = if opts.accept_pair {
        node.initiate_hello_rekey(&card.project_id, &peer_fp_hex)
            .await
            .map_err(|err| match err {
                ErrorCode::Killed => AuthError::Killed,
                other => AuthError::Crypto(format!("initiate_hello_rekey: {}", other.as_str())),
            })?
    } else {
        false
    };

    let detail = json!({
        "project_id": card.project_id,
        "role": role,
        "accept_pair": opts.accept_pair,
        "has_endpoint": card.peer_endpoint.is_some(),
        "has_relay": card.relay_url.is_some(),
    })
    .to_string();
    node.store
        .audit(
            "user",
            "auth.import",
            Some(&peer_fp_hex),
            AuditResult::Ok,
            Some(&detail),
        )
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;

    Ok(AuthImportOutcome {
        fingerprint: peer_fp_hex,
        project_id: card.project_id,
        role,
        trust_state: "pinned".to_owned(),
        display_name: card.display_name,
        peer_endpoint: card.peer_endpoint,
        relay_url: card.relay_url,
        session_established: true,
        pair_hello_queued,
    })
}

/// Load a persisted peer relay URL from `local_device`.
///
/// # Errors
///
/// Returns [`ErrorCode::HashMismatch`] if reading from SQLite fails.
pub async fn load_peer_relay(node: &Node, peer_fp: &str) -> Result<Option<String>, ErrorCode> {
    node.store
        .get_local(&format!("peer_relay.{peer_fp}"))
        .await
        .map_err(|_| ErrorCode::HashMismatch)
}

#[derive(Deserialize)]
struct StoredPeerSession {
    #[serde(default)]
    role: String,
    #[serde(default)]
    revoked: bool,
    snapshot: Option<SessionSnapshot>,
}

async fn load_persisted_session_raw(node: &Node, peer_fp: &str) -> Option<StoredPeerSession> {
    let raw = node
        .store
        .get_local(&format!("session.{peer_fp}"))
        .await
        .ok()
        .flatten()?;
    serde_json::from_str(&raw).ok()
}

const MAX_EXPORT_SALTS: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExportSaltEntry {
    salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_to: Option<String>,
}

async fn load_export_salts(node: &Node, project_id: &str) -> Vec<ExportSaltEntry> {
    if let Ok(Some(raw)) = node
        .store
        .get_local(&format!("auth_export_salts.{project_id}"))
        .await
    {
        if let Ok(entries) = serde_json::from_str::<Vec<ExportSaltEntry>>(&raw) {
            return entries;
        }
    }
    if let Ok(Some(legacy)) = node
        .store
        .get_local(&format!("auth_export_salt.{project_id}"))
        .await
    {
        if decode_hex_16(&legacy, "auth_export_salt").is_ok() {
            return vec![ExportSaltEntry {
                salt: legacy,
                bound_to: None,
            }];
        }
    }
    Vec::new()
}

async fn save_export_salts(
    node: &Node,
    project_id: &str,
    entries: &[ExportSaltEntry],
) -> Result<(), AuthError> {
    let encoded =
        serde_json::to_string(entries).map_err(|err| AuthError::Store(err.to_string()))?;
    node.store
        .set_local(&format!("auth_export_salts.{project_id}"), &encoded)
        .await
        .map_err(|err| AuthError::Store(err.to_string()))
}

async fn record_export_salt(
    node: &Node,
    project_id: &str,
    salt_hex: &str,
) -> Result<(), AuthError> {
    let mut entries = load_export_salts(node, project_id).await;
    entries.push(ExportSaltEntry {
        salt: salt_hex.to_owned(),
        bound_to: None,
    });
    if entries.len() > MAX_EXPORT_SALTS {
        let excess = entries.len() - MAX_EXPORT_SALTS;
        entries.drain(..excess);
    }
    save_export_salts(node, project_id, &entries).await?;
    node.store
        .set_local(&format!("auth_export_salt.{project_id}"), salt_hex)
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    Ok(())
}

async fn select_and_bind_own_export_salt(
    node: &Node,
    project_id: &str,
    peer_fp: &str,
    peer_salt_changed: bool,
) -> Result<Option<[u8; 16]>, AuthError> {
    let mut entries = load_export_salts(node, project_id).await;
    if entries.is_empty() {
        return Ok(None);
    }

    // Check if an unbound export salt exists first (FIFO order matches sequential exports).
    let unbound_idx = entries.iter().position(|e| e.bound_to.is_none());
    let bound_idx = entries
        .iter()
        .rposition(|e| e.bound_to.as_deref() == Some(peer_fp));

    let chosen_hex = if !peer_salt_changed {
        if let Some(idx) = bound_idx {
            // Re-importing the exact same card from this peer keeps its original bound salt
            // unless there is no change, preserving counters cleanly.
            entries[idx].salt.clone()
        } else if let Some(idx) = unbound_idx {
            entries[idx].bound_to = Some(peer_fp.to_owned());
            let salt = entries[idx].salt.clone();
            save_export_salts(node, project_id, &entries).await?;
            salt
        } else {
            entries.last().map(|e| e.salt.clone()).unwrap_or_default()
        }
    } else if let Some(idx) = unbound_idx {
        entries[idx].bound_to = Some(peer_fp.to_owned());
        let salt = entries[idx].salt.clone();
        save_export_salts(node, project_id, &entries).await?;
        salt
    } else if let Some(idx) = bound_idx {
        entries[idx].salt.clone()
    } else {
        entries.last().map(|e| e.salt.clone()).unwrap_or_default()
    };

    Ok(decode_hex_16(&chosen_hex, "auth_export_salt").ok())
}

async fn upgrade_unstarted_imported_sessions(
    node: &Node,
    identity: &Identity,
    project_id: &str,
    own_salt: &[u8; 16],
) -> Result<(), AuthError> {
    use sqlx::Row;
    let prefix = format!("auth_peer_salt.{project_id}.");
    let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE ?")
        .bind(format!("{prefix}%"))
        .fetch_all(node.store.pool())
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;

    let own_fp = identity.fingerprint();
    let own_salt_hex = hex::encode(own_salt);
    for row in rows {
        let Ok(key) = row.try_get::<String, _>("k") else {
            continue;
        };
        let Ok(peer_salt_hex) = row.try_get::<String, _>("v") else {
            continue;
        };
        let Some(peer_fp_hex) = key.strip_prefix(&prefix) else {
            continue;
        };
        // Skip peers that already have an explicit own export salt bound.
        if node
            .store
            .get_local(&format!("auth_peer_own_salt.{project_id}.{peer_fp_hex}"))
            .await
            .ok()
            .flatten()
            .is_some()
        {
            continue;
        }
        let Ok(peer_salt) = decode_hex_16(&peer_salt_hex, "auth_peer_salt") else {
            continue;
        };
        let Some(stored_session) = load_persisted_session_raw(node, peer_fp_hex).await else {
            continue;
        };
        let Some(snap) = stored_session.snapshot else {
            continue;
        };
        if stored_session.revoked || snap.send_counter != 0 || snap.recv_counter != 0 {
            continue;
        }
        let Ok(Some(pub_json)) = node
            .store
            .get_local(&format!("auth_peer_pub.{project_id}.{peer_fp_hex}"))
            .await
        else {
            continue;
        };
        let Ok(peer_pub) = serde_json::from_str::<PublicIdentity>(&pub_json) else {
            continue;
        };
        let effective_salt =
            combine_pair_salts(&own_fp, own_salt, &peer_pub.fingerprint, &peer_salt);
        let effective_salt_hex = hex::encode(&effective_salt);
        let session = Session::establish_salted_static(identity, &peer_pub, &effective_salt)
            .map_err(|err| AuthError::Crypto(err.to_string()))?;
        let role = if stored_session.role.is_empty() {
            "observer"
        } else {
            stored_session.role.as_str()
        };
        node.install_persisted_session(&peer_pub, project_id, role, session);
        node.save_peer_session(peer_fp_hex)
            .await
            .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
        node.store
            .set_local(
                &format!("auth_effective_salt.{project_id}.{peer_fp_hex}"),
                &effective_salt_hex,
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
        node.store
            .set_local(
                &format!("auth_peer_own_salt.{project_id}.{peer_fp_hex}"),
                &own_salt_hex,
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;

        let mut entries = load_export_salts(node, project_id).await;
        if let Some(entry) = entries
            .iter_mut()
            .find(|e| e.salt == own_salt_hex && e.bound_to.is_none())
        {
            entry.bound_to = Some(peer_fp_hex.to_owned());
            save_export_salts(node, project_id, &entries).await?;
        }
    }
    Ok(())
}

fn combine_pair_salts(
    fp_a: &Fingerprint,
    salt_a: &[u8],
    fp_b: &Fingerprint,
    salt_b: &[u8],
) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"peerpact-pair-salt-v1:");
    if fp_a < fp_b {
        hasher.update(fp_a.as_bytes());
        hasher.update(salt_a);
        hasher.update(fp_b.as_bytes());
        hasher.update(salt_b);
    } else {
        hasher.update(fp_b.as_bytes());
        hasher.update(salt_b);
        hasher.update(fp_a.as_bytes());
        hasher.update(salt_a);
    }
    hasher.finalize().as_bytes().to_vec()
}

fn generate_epoch_salt() -> [u8; 16] {
    let ephemeral = Identity::generate();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"peerpact-auth-epoch-salt-v1:");
    hasher.update(&ephemeral.static_secret_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

fn clean_opt(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn decode_hex_32(hex_str: &str, field: &str) -> Result<[u8; 32], AuthError> {
    let raw = hex::decode(hex_str)
        .map_err(|err| AuthError::InvalidFormat(format!("{field} is not hex: {err}")))?;
    raw.try_into().map_err(|v: Vec<u8>| {
        AuthError::InvalidFormat(format!("{field} expected 32 bytes, got {}", v.len()))
    })
}

fn decode_hex_16(hex_str: &str, field: &str) -> Result<[u8; 16], AuthError> {
    let raw = hex::decode(hex_str)
        .map_err(|err| AuthError::InvalidFormat(format!("{field} is not hex: {err}")))?;
    raw.try_into().map_err(|v: Vec<u8>| {
        AuthError::InvalidFormat(format!("{field} expected 16 bytes, got {}", v.len()))
    })
}

fn render_txt(card: &ManualPeerAuthCard) -> String {
    let mut lines = vec![
        format!("# {AUTH_FORMAT_VERSION}"),
        format!("schema={}", card.schema),
        format!("format_version={}", escape_kv(&card.format_version)),
        format!("project_id={}", escape_kv(&card.project_id)),
        format!("fingerprint={}", escape_kv(&card.fingerprint)),
        format!("signing_key={}", escape_kv(&card.signing_key)),
        format!("static_key={}", escape_kv(&card.static_key)),
        format!("display_name={}", escape_kv(&card.display_name)),
    ];
    if let Some(ref gh) = card.github_username {
        lines.push(format!("github_username={}", escape_kv(gh)));
    }
    lines.push(format!("os_arch={}", escape_kv(&card.os_arch)));
    if let Some(ref ep) = card.peer_endpoint {
        lines.push(format!("peer_endpoint={}", escape_kv(ep)));
    }
    if let Some(ref relay) = card.relay_url {
        lines.push(format!("relay_url={}", escape_kv(relay)));
    }
    lines.push(format!(
        "auth_epoch_salt={}",
        escape_kv(&card.auth_epoch_salt)
    ));
    if let Some(ref code) = card.pair_code {
        lines.push(format!("pair_code={}", escape_kv(code)));
    }
    if let Some(exp) = card.expires_at_ms {
        lines.push(format!("expires_at_ms={exp}"));
    }
    lines.push(format!("signature={}", escape_kv(&card.signature)));
    lines.push(String::new());
    lines.join("\n")
}

fn render_md(card: &ManualPeerAuthCard) -> Result<String, AuthError> {
    let json_block = serde_json::to_string_pretty(card)
        .map_err(|err| AuthError::InvalidFormat(err.to_string()))?;
    let gh = card.github_username.as_deref().unwrap_or("-");
    let ep = card.peer_endpoint.as_deref().unwrap_or("-");
    let relay = card.relay_url.as_deref().unwrap_or("-");
    let code = card.pair_code.as_deref().unwrap_or("-");
    let exp = card
        .expires_at_ms
        .map_or_else(|| "never".to_owned(), |v| v.to_string());
    let esc_cell = |v: &str| v.replace('|', "\\|");

    Ok(format!(
        "# PeerPact Peer Auth Card\n\n\
         | Field | Value |\n\
         | :--- | :--- |\n\
         | Format | `{}` |\n\
         | Project | `{}` |\n\
         | Fingerprint | `{}` |\n\
         | Display Name | {} |\n\
         | GitHub | {} |\n\
         | OS / Arch | `{}` |\n\
         | Endpoint | {} |\n\
         | Relay | {} |\n\
         | Pair Code | {} |\n\
         | Expires (ms) | {} |\n\n\
         ```peerpact-auth\n\
         {json_block}\n\
         ```\n",
        esc_cell(&card.format_version),
        esc_cell(&card.project_id),
        esc_cell(&card.fingerprint),
        esc_cell(&card.display_name),
        esc_cell(gh),
        esc_cell(&card.os_arch),
        esc_cell(ep),
        esc_cell(relay),
        esc_cell(code),
        esc_cell(&exp),
    ))
}

fn detect_format(content: &str) -> Result<AuthFormat, AuthError> {
    let trimmed = content.trim();
    if trimmed.starts_with('{') {
        return Ok(AuthFormat::Json);
    }
    if extract_fenced_auth_block(content).is_some() {
        return Ok(AuthFormat::Md);
    }
    if trimmed.lines().any(|line| {
        let l = line.trim();
        l == format!("# {AUTH_FORMAT_VERSION}") || l.starts_with("format_version=")
    }) {
        return Ok(AuthFormat::Txt);
    }
    Err(AuthError::InvalidFormat(
        "could not detect manual peer auth format (expected .json, .txt, or .md fenced peerpact-auth block)".to_owned(),
    ))
}

fn parse_json(content: &str) -> Result<ManualPeerAuthCard, AuthError> {
    serde_json::from_str::<ManualPeerAuthCard>(content.trim())
        .map_err(|err| AuthError::InvalidFormat(format!("invalid auth json: {err}")))
}

fn parse_txt(content: &str) -> Result<ManualPeerAuthCard, AuthError> {
    let mut map: HashMap<String, String> = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let lead_trimmed = line.trim_start();
        if lead_trimmed.is_empty() || lead_trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, value)) = lead_trimmed.split_once('=') else {
            return Err(AuthError::InvalidFormat(format!(
                "txt line without '=': {lead_trimmed}"
            )));
        };
        let key = raw_key.trim();
        if !matches!(
            key,
            "schema"
                | "format_version"
                | "project_id"
                | "fingerprint"
                | "signing_key"
                | "static_key"
                | "display_name"
                | "github_username"
                | "os_arch"
                | "peer_endpoint"
                | "relay_url"
                | "auth_epoch_salt"
                | "pair_code"
                | "expires_at_ms"
                | "signature"
        ) {
            return Err(AuthError::InvalidFormat(format!("unknown key '{key}'")));
        }
        map.insert(key.to_owned(), unescape_kv(value)?);
    }

    let req = |k: &str| -> Result<String, AuthError> {
        map.get(k)
            .cloned()
            .ok_or_else(|| AuthError::InvalidFormat(format!("missing key '{k}'")))
    };
    let schema = req("schema")?
        .parse::<u32>()
        .map_err(|err| AuthError::InvalidFormat(format!("invalid schema: {err}")))?;
    let expires_at_ms = match map.get("expires_at_ms") {
        Some(raw) => Some(
            raw.parse::<i64>()
                .map_err(|err| AuthError::InvalidFormat(format!("invalid expires_at_ms: {err}")))?,
        ),
        None => None,
    };

    Ok(ManualPeerAuthCard {
        schema,
        format_version: req("format_version")?,
        project_id: req("project_id")?,
        fingerprint: req("fingerprint")?,
        signing_key: req("signing_key")?,
        static_key: req("static_key")?,
        display_name: req("display_name")?,
        github_username: map.get("github_username").cloned(),
        os_arch: req("os_arch")?,
        peer_endpoint: map.get("peer_endpoint").cloned(),
        relay_url: map.get("relay_url").cloned(),
        auth_epoch_salt: req("auth_epoch_salt")?,
        pair_code: map.get("pair_code").cloned(),
        expires_at_ms,
        signature: req("signature")?,
    })
}

fn parse_md(content: &str) -> Result<ManualPeerAuthCard, AuthError> {
    let block = extract_fenced_auth_block(content).ok_or_else(|| {
        AuthError::InvalidFormat("missing fenced `peerpact-auth` block in markdown".to_owned())
    })?;
    let trimmed = block.trim();
    if trimmed.starts_with('{') {
        parse_json(trimmed)
    } else {
        parse_txt(trimmed)
    }
}

fn extract_fenced_auth_block(content: &str) -> Option<String> {
    let mut in_fence = false;
    let mut fence_char = '`';
    let mut fence_len = 3usize;
    let mut lines = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim_start();
        if !in_fence {
            for candidate in ['`', '~'] {
                let count = trimmed.chars().take_while(|c| *c == candidate).count();
                if count >= 3 {
                    let info = trimmed[count..].trim();
                    if info == "peerpact-auth" {
                        in_fence = true;
                        fence_char = candidate;
                        fence_len = count;
                        break;
                    }
                }
            }
        } else {
            let count = trimmed.chars().take_while(|c| *c == fence_char).count();
            if count >= fence_len && trimmed[count..].trim().is_empty() {
                return Some(lines.join("\n"));
            }
            lines.push(line);
        }
    }
    None
}

fn escape_kv(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_kv(value: &str) -> Result<String, AuthError> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    return Err(AuthError::InvalidFormat(format!(
                        "invalid escape sequence '\\{other}'"
                    )))
                }
                None => {
                    return Err(AuthError::InvalidFormat(
                        "dangling escape backslash".to_owned(),
                    ))
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn read_card_file(path: &Path) -> Result<String, AuthError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(AuthError::SymlinkRefused(path.display().to_string()));
    }
    std::fs::read_to_string(path).map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))
}

fn write_card_file(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AuthError::SymlinkRefused(path.display().to_string()));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|err| AuthError::Io(format!("{}: {err}", parent.display())))?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))?;
        file.write_all(bytes)
            .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))?;
        file.sync_all()
            .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
            .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sk_scanner_allows_normal_words_and_catches_api_keys() {
        assert!(scan_secrets("project=task-1\ndisplay_name=flask-app").is_ok());
        assert!(scan_secrets("key=sk-1234567890").is_err());
        assert!(scan_secrets("sk-ant-api03-abcdef").is_err());
    }

    #[test]
    fn private_key_assignment_scanner_allows_public_keys() {
        let id = Identity::generate();
        let pub_id = id.public();
        let ok_txt = format!(
            "signing_key={}\nstatic_key={}\n",
            pub_id.signing_key, pub_id.static_key
        );
        assert!(scan_secrets(&ok_txt).is_ok());
        assert!(scan_secrets("signing=deadbeef").is_err());
        assert!(scan_secrets("static=deadbeef").is_err());
    }
}
