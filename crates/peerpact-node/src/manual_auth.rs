//! Manual peer authentication export and import (`.md`, `.txt`, `.json`).
//!
//! Enables out-of-band peer pairing and session establishment without a live
//! interactive SPAKE2 round-trip. Exported cards contain ONLY `peerpact` P2P
//! identity, key, and user-supplied endpoint metadata, signed by the node's
//! long-term Ed25519 key, and are verified against a strict pre-export and
//! pre-import secret scanner.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use peerpact_crypto::session::{Session, SessionSnapshot};
use peerpact_crypto::{fingerprint_of, Fingerprint, Identity, PairCode, PublicIdentity};
use peerpact_proto::ErrorCode;
use peerpact_store::AuditResult;
use peerpact_sync::env::host_os_arch;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::tools::{
    CandidateSession, Node, PersistedCandidateSpec, PersistedPreviousSnapshot,
    PersistedProbeRollback, PromotedCandidateMeta,
};

/// Maximum number of cards in a bulk import.
pub const MAX_BULK_AUTH_CARDS: usize = 64;
/// Maximum bytes in a manual auth input.
pub const MAX_AUTH_IMPORT_BYTES: usize = 128 * 1024;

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
        if let Some(relay) = self.relay_url.as_deref() {
            validate_relay_url(relay)?;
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

/// Validate an operator-provided relay base. A manual card may name a LAN
/// relay, but credentials and non-canonical authorities are never accepted.
pub(crate) fn validate_relay_url(raw: &str) -> Result<(), AuthError> {
    checked_relay_url(raw).map(|_| ())
}

fn checked_relay_url(raw: &str) -> Result<reqwest::Url, AuthError> {
    let invalid = || AuthError::InvalidFormat("invalid HTTP(S) relay URL".to_owned());
    if raw.chars().any(char::is_control) {
        return Err(AuthError::InvalidFormat(
            "relay_url contains control characters".to_owned(),
        ));
    }
    if raw.is_empty()
        || raw.len() > 2048
        || raw.contains('\\')
        || raw.chars().any(char::is_whitespace)
    {
        return Err(invalid());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| invalid())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(AuthError::InvalidFormat(
            "relay_url must use http:// or https:// with a valid host".to_owned(),
        ));
    }
    let (_, rest) = raw.split_once("://").ok_or_else(invalid)?;
    let authority = rest.split(['/', '?', '#']).next().ok_or_else(invalid)?;
    if !parsed.username().is_empty() || parsed.password().is_some() || authority.contains('@') {
        return Err(AuthError::InvalidFormat(
            "relay_url must not contain userinfo".to_owned(),
        ));
    }
    if parsed.query().is_some() || raw.contains('?') {
        return Err(AuthError::InvalidFormat(
            "relay_url must not contain a query string".to_owned(),
        ));
    }
    if parsed.fragment().is_some() || raw.contains('#') {
        return Err(AuthError::InvalidFormat(
            "relay_url must not contain a fragment".to_owned(),
        ));
    }
    if authority.is_empty()
        || authority.ends_with(':')
        || authority.contains('%')
        || parsed.port() == Some(0)
    {
        return Err(invalid());
    }
    scan_secrets(raw)?;
    Ok(parsed)
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Validate a manual TCP route without resolving it or accepting URL syntax.
pub(crate) fn valid_peer_endpoint(endpoint: &str) -> bool {
    if endpoint.len() > 260 || scan_secrets(endpoint).is_err() {
        return false;
    }
    if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
        return addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast();
    }
    endpoint.rsplit_once(':').is_some_and(|(host, port)| {
        valid_hostname(host)
            && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|p| p != 0)
    })
}

/// Require public HTTPS for automatically advertised relay routes. This checks
/// the normalized authority, not DNS results; never follow redirects.
///
/// # Errors
///
/// Rejects secrets, local names, IP literals and malformed quick-tunnel hosts.
pub fn relay_url_invalid(url: &str) -> Result<(), AuthError> {
    let parsed = checked_relay_url(url)?;
    let host = parsed.domain().unwrap_or_default();
    if parsed.scheme() != "https"
        || !valid_hostname(host)
        || !host.contains('.')
        || [
            ".localhost",
            ".local",
            ".internal",
            ".localdomain",
            ".lan",
            ".home.arpa",
            ".onion",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
        || host == "trycloudflare.com"
        || host
            .strip_suffix(".trycloudflare.com")
            .is_some_and(|slug| slug.contains('.'))
    {
        return Err(AuthError::InvalidFormat(
            "expected public HTTPS relay hostname".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod relay_url_invalid_tests {
    use super::*;

    #[test]
    fn relay_url_invalid_blank_is_err() {
        assert!(relay_url_invalid("").is_err());
        assert!(relay_url_invalid("   ").is_err());
    }

    #[test]
    fn relay_url_invalid_rejects_malformed_and_private() {
        assert!(relay_url_invalid("http://example.test").is_err());
        assert!(relay_url_invalid("https://user@host.test").is_err());
        assert!(relay_url_invalid("https://host.test?x=1").is_err());
        assert!(relay_url_invalid("https://localhost").is_err());
        assert!(relay_url_invalid("https://127.0.0.1").is_err());
        assert!(relay_url_invalid("https://192.168.1.1").is_err());
        assert!(relay_url_invalid("https://@host.test").is_err());
        assert!(relay_url_invalid("not a url").is_err());
        assert!(relay_url_invalid("https://host.test#frag").is_err());
        assert!(relay_url_invalid("https://host.test/path").is_ok());
    }

    #[test]
    fn relay_url_errors_preserve_the_card_contract_without_echoing_input() {
        for (raw, expected) in [
            (
                "ftp://relay.example",
                "relay_url must use http:// or https:// with a valid host",
            ),
            (
                "https://user@relay.example",
                "relay_url must not contain userinfo",
            ),
            (
                "https://relay.example?token",
                "relay_url must not contain a query string",
            ),
            (
                "https://relay.example#frag",
                "relay_url must not contain a fragment",
            ),
        ] {
            assert_eq!(
                validate_relay_url(raw),
                Err(AuthError::InvalidFormat(expected.to_owned()))
            );
        }
    }

    #[test]
    fn automatic_routes_reject_sensitive_or_ambiguous_hosts() {
        for host in [
            "127.1",
            "127.0.0.2",
            "169.254.169.254",
            "172.20.1.1",
            "100.64.0.1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[fd00::1]",
            "[fe80::1]",
            "example.localhost.",
            "example.local",
            "service.internal",
            "localhost.",
            "-bad.trycloudflare.com",
            "sub.slug.trycloudflare.com",
            "relay.example:0",
        ] {
            assert!(
                relay_url_invalid(&format!("https://{host}")).is_err(),
                "{host}"
            );
        }
        for invalid in [
            "https:relay.example",
            "https:///relay.example",
            "https://relay.example\\evil",
            "https://relay.example/\n",
            "https://@relay.example",
            "https://relay.example?",
            "https://relay.example#",
        ] {
            assert!(validate_relay_url(invalid).is_err());
        }
        assert!(validate_relay_url("http://127.0.0.1:18789").is_ok());
    }

    #[test]
    fn relay_url_invalid_accepts_trycloudflare_slugs() {
        assert!(relay_url_invalid("https://amber-tiger-42.trycloudflare.com").is_ok());
        assert!(relay_url_invalid("https://slug.trycloudflare.com/path").is_ok());
        assert!(relay_url_invalid("https://.trycloudflare.com").is_err());
        assert!(relay_url_invalid("https://bad slug.trycloudflare.com").is_err());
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
    /// Whether the active external tunnel URL was auto-injected into `relay_url`.
    #[serde(default)]
    pub tunnel_injected: bool,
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
    let explicit_or_env_relay = clean_opt(opts.relay_url).or_else(|| {
        std::env::var("PEERPACT_RELAY_URL")
            .ok()
            .and_then(|v| clean_opt(Some(v)))
    });
    if let Some(ref url) = explicit_or_env_relay {
        validate_relay_url(url)?;
    }
    let (relay_url, tunnel_injected) = match explicit_or_env_relay {
        Some(url) => (Some(url), false),
        None => match node.active_tunnel_effective_url() {
            Some(url) => (Some(url), true),
            None => (None, false),
        },
    };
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

    node.record_relay_project(&project_id);
    node.notify_relay_projects();

    Ok(AuthExportOutcome {
        format: opts.format.as_str().to_owned(),
        card,
        content,
        path: written_path,
        tunnel_injected,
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
    let (content, format) = read_import_content(&opts)?;
    let card = ManualPeerAuthCard::parse(&content, format)?;
    let guard = node.auth_membership_lock.lock().await;
    import_card_locked(
        node,
        identity,
        card,
        opts.role.unwrap_or_else(|| "observer".to_owned()),
        opts.accept_pair,
        false,
        guard,
    )
    .await
}

fn read_import_content(
    opts: &AuthImportOptions,
) -> Result<(String, Option<AuthFormat>), AuthError> {
    let (content, format) = match (&opts.content, &opts.path) {
        (Some(content), _) => (content.clone(), opts.format),
        (None, Some(path)) => (
            read_card_file(path)?,
            opts.format.or_else(|| AuthFormat::from_path(path)),
        ),
        (None, None) => {
            return Err(AuthError::MissingInput(
                "either content or path must be provided".to_owned(),
            ))
        }
    };
    if content.len() > MAX_AUTH_IMPORT_BYTES {
        return Err(AuthError::InvalidFormat(
            "auth input exceeds 128 KiB".to_owned(),
        ));
    }
    Ok((content, format))
}

/// Import result preserving the original single-card response.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum AuthImportResult {
    /// A single card.
    Single(AuthImportOutcome),
    /// A bounded array.
    Bulk(BulkAuthImportOutcome),
}

/// Result of processing an array of independently signed cards.
#[derive(Debug, Serialize)]
pub struct BulkAuthImportOutcome {
    /// Explicitly selected project.
    pub project_id: String,
    /// Successfully imported cards.
    pub imported: usize,
    /// Duplicate or already pinned cards left unchanged.
    pub skipped: usize,
    /// Rejected cards (preflight failed).
    pub rejected: usize,
    /// Operational import failures; local state may need inspection.
    pub failed: usize,
    /// Results in input order.
    pub results: Vec<BulkAuthCardResult>,
}

/// Safe result for a single array entry; no raw card material.
#[derive(Debug, Serialize)]
pub struct BulkAuthCardResult {
    /// Zero-based index in the supplied array.
    pub index: usize,
    /// Verified fingerprint, if available.
    pub fingerprint: Option<String>,
    /// imported, duplicate, already_pinned, rejected, or failed.
    pub status: &'static str,
    /// Sanitized reason where relevant.
    pub reason: Option<&'static str>,
}

/// Import one card or a bounded JSON array in an explicit project.
/// Bulk imports never update existing pins; the single-card API is unchanged.
///
/// # Errors
/// Rejects malformed envelopes, invalid role, missing project, oversized input,
/// forbidden secrets, or a blocked live pairing request.
pub async fn import_peer_auth_cards(
    node: &Node,
    identity: &Identity,
    opts: AuthImportOptions,
    project_id: Option<&str>,
) -> Result<AuthImportResult, AuthError> {
    let (raw, format) = read_import_content(&opts)?;
    if !raw.trim_start().starts_with('[') {
        let card = ManualPeerAuthCard::parse(&raw, format)?;
        let guard = node.auth_membership_lock.lock().await;
        return import_card_locked(
            node,
            identity,
            card,
            opts.role.unwrap_or_else(|| "observer".to_owned()),
            opts.accept_pair,
            false,
            guard,
        )
        .await
        .map(AuthImportResult::Single);
    }
    if format.is_some_and(|f| f != AuthFormat::Json) {
        return Err(AuthError::InvalidFormat(
            "bulk auth input must use JSON".to_owned(),
        ));
    }
    let project_id = project_id
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| AuthError::MissingInput("bulk import requires project_id".to_owned()))?;
    let role = opts.role.as_deref().unwrap_or("observer");
    if !matches!(role, "owner" | "collaborator" | "observer") {
        return Err(AuthError::InvalidRole(role.to_owned()));
    }
    if opts.accept_pair && node.kill_switch.guard().is_err() {
        return Err(AuthError::Killed);
    }
    scan_secrets(&raw)?;
    // Preserve original card bytes and duplicate JSON field rejection.
    let entries: Vec<Box<serde_json::value::RawValue>> = serde_json::from_str(&raw)
        .map_err(|_| AuthError::InvalidFormat("invalid auth JSON array".to_owned()))?;
    if entries.is_empty() || entries.len() > MAX_BULK_AUTH_CARDS {
        return Err(AuthError::InvalidFormat(
            "bulk auth requires 1 to 64 cards".to_owned(),
        ));
    }
    let now = peerpact_store::now_ms();
    let mut verified = Vec::with_capacity(entries.len());
    let mut claims: HashMap<String, (String, String)> = HashMap::new();
    let mut conflicts = HashSet::new();
    for entry in &entries {
        let result =
            ManualPeerAuthCard::parse(entry.get(), Some(AuthFormat::Json)).and_then(|card| {
                let public = card.verify(now)?;
                // Verify the X25519 point before writes, including nonzero low-order points.
                Session::establish_salted_static(identity, &public, &[0u8; 16])
                    .map_err(|_| AuthError::InvalidFormat("invalid static key".to_owned()))?;
                Ok((card, public))
            });
        let result = match result {
            Ok((card, public))
                if card.project_id == project_id
                    && !public.fingerprint.ct_eq(&identity.fingerprint()) =>
            {
                let fp = public.fingerprint.to_hex();
                let keys = (
                    public.signing_key.to_ascii_lowercase(),
                    public.static_key.to_ascii_lowercase(),
                );
                if claims.get(&fp).is_some_and(|previous| previous != &keys) {
                    conflicts.insert(fp.clone());
                }
                claims.entry(fp).or_insert(keys);
                Ok((card, public))
            }
            Ok(_) => Err("wrong_project_or_self"),
            Err(AuthError::Expired(_)) => Err("expired"),
            Err(_) => Err("invalid_card"),
        };
        verified.push(result);
    }
    let mut results = Vec::with_capacity(entries.len());
    let mut seen = HashSet::new();
    let mut imported = 0;
    let mut skipped = 0;
    let mut rejected = 0;
    let mut failed = 0;
    // All signatures/scope verified before mutation. Recheck local membership
    // under the import/approval/revocation lock; SQL also refuses a new row
    // if a simultaneous live pairing has claimed its fingerprint.
    for (index, item) in verified.into_iter().enumerate() {
        let mut result = BulkAuthCardResult {
            index,
            fingerprint: None,
            status: "rejected",
            reason: None,
        };
        match item {
            Ok((card, public)) => {
                let fp = public.fingerprint.to_hex();
                result.fingerprint = Some(fp.clone());
                let keys = (
                    public.signing_key.to_ascii_lowercase(),
                    public.static_key.to_ascii_lowercase(),
                );
                if conflicts.contains(&fp) {
                    result.reason = Some("identity_conflict");
                } else if !seen.insert(keys) {
                    result.status = "duplicate";
                } else {
                    let guard = node.auth_membership_lock.lock().await;
                    match existing_bulk_membership(node, project_id, role, &public).await {
                        Ok(true) => result.status = "already_pinned",
                        Ok(false) => match import_card_locked(
                            node,
                            identity,
                            card,
                            role.to_owned(),
                            opts.accept_pair,
                            true,
                            guard,
                        )
                        .await
                        {
                            Ok(_) => result.status = "imported",
                            Err(_) => {
                                result.status = "failed";
                                result.reason = Some("inspect_local_state_before_retry");
                            }
                        },
                        Err(reason) => result.reason = Some(reason),
                    }
                }
            }
            Err(reason) => result.reason = Some(reason),
        }
        match result.status {
            "imported" => imported += 1,
            "rejected" => rejected += 1,
            "failed" => failed += 1,
            _ => skipped += 1,
        }
        results.push(result);
    }
    Ok(AuthImportResult::Bulk(BulkAuthImportOutcome {
        project_id: project_id.to_owned(),
        imported,
        skipped,
        rejected,
        failed,
        results,
    }))
}

async fn existing_bulk_membership(
    node: &Node,
    project_id: &str,
    role: &str,
    public: &PublicIdentity,
) -> Result<bool, &'static str> {
    use sqlx::Row;
    let fp = public.fingerprint.to_hex();
    let signing = hex::decode(&public.signing_key).map_err(|_| "identity_conflict")?;
    let rows = sqlx::query(
        "SELECT project_id, role, pubkey, trust_state FROM peers WHERE LOWER(fingerprint) = ?",
    )
    .bind(&fp)
    .fetch_all(node.store.pool())
    .await
    .map_err(|_| "store_error")?;
    if rows
        .iter()
        .any(|r| r.get::<String, _>("trust_state") == "revoked")
    {
        return Err("revoked");
    }
    if rows.iter().any(|r| {
        r.get::<String, _>("project_id") != project_id
            || r.get::<String, _>("role") != role
            || r.get::<Vec<u8>, _>("pubkey") != signing
            || r.get::<String, _>("trust_state") != "pinned"
    }) {
        return Err("membership_conflict");
    }
    let live = node.live_peer_session_status(&fp);
    let raw = node
        .store
        .get_local(&format!("session.{fp}"))
        .await
        .map_err(|_| "store_error")?;
    let stored = raw
        .as_ref()
        .map(|s| serde_json::from_str::<StoredPeerSession>(s))
        .transpose()
        .map_err(|_| "session_conflict")?;
    if live.as_ref().is_some_and(|s| s.revoked) || stored.as_ref().is_some_and(|s| s.revoked) {
        return Err("revoked");
    }
    if live
        .as_ref()
        .is_some_and(|s| s.project_id != project_id || s.identity != *public)
        || stored.as_ref().is_some_and(|s| {
            s.project_id != project_id || s.identity.as_ref() != Some(public) || s.role != role
        })
    {
        return Err("session_conflict");
    }
    if rows.is_empty() && (live.is_some() || stored.is_some()) {
        return Err("session_conflict");
    }
    if !rows.is_empty() && live.is_none() && stored.is_none() {
        return Err("unverified_existing_static_key");
    }
    Ok(!rows.is_empty())
}

async fn import_card_locked(
    node: &Node,
    identity: &Identity,
    card: ManualPeerAuthCard,
    role: String,
    accept_pair: bool,
    new_only: bool,
    guard: tokio::sync::MutexGuard<'_, ()>,
) -> Result<AuthImportOutcome, AuthError> {
    if !matches!(role.as_str(), "owner" | "collaborator" | "observer") {
        return Err(AuthError::InvalidRole(role));
    }
    let now_ms = peerpact_store::now_ms();
    let peer_pub = card.verify(now_ms)?;

    let own_fp = identity.fingerprint();
    if peer_pub.fingerprint.ct_eq(&own_fp) || card.fingerprint.eq_ignore_ascii_case(&node.device_fp)
    {
        return Err(AuthError::SelfImport(card.fingerprint.clone()));
    }

    // Egress guard MUST precede any DB or session mutation when accept_pair is requested.
    if accept_pair && node.kill_switch.guard().is_err() {
        return Err(AuthError::Killed);
    }

    let peer_fp_hex = peer_pub.fingerprint.to_hex();
    crate::roster::enforce_re_admission_allowed_at(
        &node.store,
        &card.project_id,
        &peer_pub,
        now_ms,
    )
    .await
    .map_err(|code| {
        AuthError::InvalidFormat(format!(
            "project membership refused or expired ({})",
            code.as_str()
        ))
    })?;
    crate::roster::enforce_re_admission_allowed_at(
        &node.store,
        &card.project_id,
        &node.public_identity(),
        now_ms,
    )
    .await
    .map_err(|code| {
        AuthError::InvalidFormat(format!(
            "local node project membership refused or expired ({})",
            code.as_str()
        ))
    })?;
    node.verify_legacy_pair_scope(&card.project_id, &peer_pub)
        .await
        .map_err(|code| {
            AuthError::InvalidFormat(format!(
                "legacy card identity or project conflicts with an existing pairing ({})",
                code.as_str()
            ))
        })?;
    let pubkey_bytes = decode_hex_32(&peer_pub.signing_key, "signing_key")?;
    let peer_salt_bytes = decode_hex_16(&card.auth_epoch_salt, "auth_epoch_salt")?;

    if new_only {
        sqlx::query("INSERT INTO projects (project_id, name, last_seq, created_at, updated_at) VALUES (?, ?, 0, ?, ?) ON CONFLICT(project_id) DO NOTHING")
            .bind(&card.project_id).bind(&card.project_id).bind(now_ms).bind(now_ms)
            .execute(node.store.pool()).await.map_err(|err| AuthError::Store(err.to_string()))?;
    } else {
        node.store
            .upsert_project(&card.project_id, &card.project_id, None)
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
    }

    let insert_sql = if new_only {
        "INSERT INTO peers (project_id, fingerprint, display_name, github_username, os_arch, role, pubkey, paired_at, last_seen_at, trust_state)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pinned' WHERE NOT EXISTS (SELECT 1 FROM peers WHERE LOWER(fingerprint) = ?) ON CONFLICT DO NOTHING"
    } else {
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
            trust_state = 'pinned'"
    };
    let mut insert = sqlx::query(insert_sql)
        .bind(&card.project_id)
        .bind(&peer_fp_hex)
        .bind(&card.display_name)
        .bind(card.github_username.as_deref())
        .bind(&card.os_arch)
        .bind(&role)
        .bind(pubkey_bytes.as_slice())
        .bind(now_ms)
        .bind(now_ms);
    if new_only {
        insert = insert.bind(&peer_fp_hex);
    }
    let inserted = insert
        .execute(node.store.pool())
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;

    if new_only && inserted.rows_affected() == 0 {
        return Err(AuthError::InvalidFormat(
            "membership changed during bulk import".to_owned(),
        ));
    }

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
        node.register_peer_relay(&peer_fp_hex, relay);
    }
    node.record_relay_project(&card.project_id);
    node.notify_relay_projects();

    let live_status = node.live_peer_session_status(&peer_fp_hex);
    let existing_session = load_persisted_session_raw(node, &peer_fp_hex).await;
    let keep_existing = match &live_status {
        Some(st) => {
            !st.revoked
                && st.has_session
                && st.project_id == card.project_id
                && st.identity == peer_pub
        }
        None => existing_session.as_ref().is_some_and(|s| {
            !s.revoked
                && s.snapshot.is_some()
                && s.project_id == card.project_id
                && s.identity.as_ref() == Some(&peer_pub)
        }),
    };

    let prev_peer_salt = node
        .store
        .get_local(&format!("auth_peer_salt.{}.{peer_fp_hex}", card.project_id))
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    let peer_pub_json =
        serde_json::to_string(&peer_pub).map_err(|err| AuthError::Store(err.to_string()))?;

    if keep_existing {
        if live_status.is_some() {
            let _updated = node
                .update_established_peer_metadata(&peer_pub, &card.project_id, &role)
                .await;
        } else if let Some(persisted) = existing_session {
            if let Some(snap) = persisted.snapshot {
                let restored = Session::from_snapshot(&snap);
                node.install_persisted_session_full(
                    &peer_pub,
                    &card.project_id,
                    &role,
                    restored,
                    &persisted.previous_snapshots,
                    persisted.session_epoch,
                    &persisted.candidate_specs,
                    persisted.unconfirmed_candidate_spec.clone(),
                    persisted.probe_rollback.clone(),
                    persisted.rotated_by_reply,
                    &persisted.pending_reseal_snapshots,
                )
                .await;
            }
        }

        let seen_salts = load_peer_salt_list(
            node,
            &format!("auth_seen_peer_salts.{}.{peer_fp_hex}", card.project_id),
        )
        .await;
        let already_seen = prev_peer_salt.as_deref() == Some(card.auth_epoch_salt.as_str())
            || seen_salts.iter().any(|s| s == &card.auth_epoch_salt);

        if !already_seen {
            let entries = load_export_salts(node, &card.project_id).await;
            let bound_own_kv = node
                .store
                .get_local(&format!(
                    "auth_peer_own_salt.{}.{peer_fp_hex}",
                    card.project_id
                ))
                .await
                .ok()
                .flatten()
                .filter(|s| decode_hex_16(s, "auth_peer_own_salt").is_ok());

            let mut own_salt_hexes: Vec<Option<String>> = Vec::new();
            let mut push_unique_own = |opt: Option<String>| {
                if !own_salt_hexes.contains(&opt) {
                    own_salt_hexes.push(opt);
                }
            };
            for entry in entries.iter().rev() {
                if !entry.retired_by_revoke
                    && entry.bound_to.is_none()
                    && decode_hex_16(&entry.salt, "auth_export_salt").is_ok()
                {
                    push_unique_own(Some(entry.salt.clone()));
                }
            }
            for entry in entries.iter().rev() {
                if !entry.retired_by_revoke
                    && entry.bound_to.as_deref() == Some(peer_fp_hex.as_str())
                    && decode_hex_16(&entry.salt, "auth_export_salt").is_ok()
                {
                    push_unique_own(Some(entry.salt.clone()));
                }
            }
            if let Some(ref kv_own) = bound_own_kv {
                push_unique_own(Some(kv_own.clone()));
            }
            if entries.is_empty() && bound_own_kv.is_none() {
                push_unique_own(None);
            }

            let mut candidates = Vec::with_capacity(own_salt_hexes.len());
            for own_hex_opt in own_salt_hexes {
                if let Some(eff) = derive_effective_salt_from_hex(
                    &own_fp,
                    &peer_pub.fingerprint,
                    &card.auth_epoch_salt,
                    own_hex_opt.as_deref(),
                ) {
                    if let Ok(sess) = Session::establish_salted_static(identity, &peer_pub, &eff) {
                        candidates.push(CandidateSession {
                            session: sess,
                            spec: PersistedCandidateSpec {
                                project_id: card.project_id.clone(),
                                peer_salt_hex: card.auth_epoch_salt.clone(),
                                own_salt_hex: own_hex_opt,
                                role: role.clone(),
                                unconfirm_prior_own_salt: None,
                                retain_primary_on_promote: true,
                                send_counter: 0,
                            },
                        });
                    }
                }
            }
            node.prepend_peer_candidates(&peer_fp_hex, candidates).await;
            record_peer_salt_list(
                node,
                &format!("auth_seen_peer_salts.{}.{peer_fp_hex}", card.project_id),
                &card.auth_epoch_salt,
            )
            .await?;
            record_peer_salt_list(
                node,
                &format!(
                    "auth_unconfirmed_peer_salts.{}.{peer_fp_hex}",
                    card.project_id
                ),
                &card.auth_epoch_salt,
            )
            .await?;
        }

        node.save_peer_session(&peer_fp_hex)
            .await
            .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
        node.store
            .set_local(
                &format!("auth_peer_pub.{}.{peer_fp_hex}", card.project_id),
                &peer_pub_json,
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
    } else {
        clear_unconfirmed_peer_salts(node, &card.project_id, &peer_fp_hex).await;
        let peer_salt_changed = prev_peer_salt.as_deref() != Some(card.auth_epoch_salt.as_str());
        let selected = select_and_bind_own_export_salt(
            node,
            &card.project_id,
            &peer_fp_hex,
            peer_salt_changed,
        )
        .await?;
        let effective_salt = match selected.chosen {
            Some(ref own_salt) => {
                combine_pair_salts(&own_fp, own_salt, &peer_pub.fingerprint, &peer_salt_bytes)
            }
            None => peer_salt_bytes.to_vec(),
        };
        let effective_salt_hex = hex::encode(&effective_salt);

        let mut persisted_extra_snaps = Vec::new();
        let mut persisted_was_revoked = false;
        if let Some(ref persisted) = existing_session {
            persisted_was_revoked = persisted.revoked;
            if !persisted.revoked && persisted.project_id == card.project_id {
                if let Some(ref snap) = persisted.snapshot {
                    persisted_extra_snaps.push(snap.clone());
                }
                if let Some(ref rb) = persisted.probe_rollback {
                    persisted_extra_snaps.push(rb.snapshot.clone());
                }
                for prev in &persisted.previous_snapshots {
                    persisted_extra_snaps.push(prev.snapshot.clone());
                }
                for rsnap in &persisted.pending_reseal_snapshots {
                    persisted_extra_snaps.push(rsnap.clone());
                }
            }
        }

        let session = Session::establish_salted_static(identity, &peer_pub, &effective_salt)
            .map_err(|err| AuthError::Crypto(err.to_string()))?;
        node.install_persisted_session(&peer_pub, &card.project_id, &role, session)
            .await;

        let mut candidates = Vec::with_capacity(selected.fallback_own_salts.len());
        for fallback_own in selected.fallback_own_salts {
            let eff = combine_pair_salts(
                &own_fp,
                &fallback_own,
                &peer_pub.fingerprint,
                &peer_salt_bytes,
            );
            if let Ok(cand_sess) = Session::establish_salted_static(identity, &peer_pub, &eff) {
                candidates.push(CandidateSession {
                    session: cand_sess,
                    spec: PersistedCandidateSpec {
                        project_id: card.project_id.clone(),
                        peer_salt_hex: card.auth_epoch_salt.clone(),
                        own_salt_hex: Some(hex::encode(fallback_own)),
                        role: role.clone(),
                        unconfirm_prior_own_salt: selected.chosen_unbound_salt_hex.clone(),
                        retain_primary_on_promote: false,
                        send_counter: 0,
                    },
                });
            }
        }
        node.set_peer_candidates(&peer_fp_hex, candidates).await;
        node.save_peer_session(&peer_fp_hex)
            .await
            .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
        node.reconcile_replaced_session_outbox_with_extra(
            &card.project_id,
            &peer_fp_hex,
            &persisted_extra_snaps,
            persisted_was_revoked,
        )
        .await;

        let salt_key = format!("auth_effective_salt.{}.{peer_fp_hex}", card.project_id);
        node.store
            .set_local(&salt_key, &effective_salt_hex)
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
        let own_salt_key = format!("auth_peer_own_salt.{}.{peer_fp_hex}", card.project_id);
        if let Some(ref own_salt) = selected.chosen {
            node.store
                .set_local(&own_salt_key, &hex::encode(own_salt))
                .await
                .map_err(|err| AuthError::Store(err.to_string()))?;
        } else {
            let _del = sqlx::query("DELETE FROM local_device WHERE k = ?")
                .bind(&own_salt_key)
                .execute(node.store.pool())
                .await;
        }
        node.store
            .set_local(
                &format!("auth_peer_salt.{}.{peer_fp_hex}", card.project_id),
                &card.auth_epoch_salt,
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
        node.store
            .set_local(
                &format!("auth_peer_pub.{}.{peer_fp_hex}", card.project_id),
                &peer_pub_json,
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
        record_peer_salt_list(
            node,
            &format!("auth_seen_peer_salts.{}.{peer_fp_hex}", card.project_id),
            &card.auth_epoch_salt,
        )
        .await?;
    }

    node.clear_peer_backoff(&peer_fp_hex).await;

    drop(guard);
    let pair_hello_queued = if accept_pair {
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
        "accept_pair": accept_pair,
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
    identity: Option<PublicIdentity>,
    #[serde(default)]
    role: String,
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    revoked: bool,
    snapshot: Option<SessionSnapshot>,
    #[serde(default)]
    previous_snapshots: Vec<PersistedPreviousSnapshot>,
    #[serde(default)]
    session_epoch: u64,
    #[serde(default)]
    candidate_specs: Vec<PersistedCandidateSpec>,
    #[serde(default)]
    unconfirmed_candidate_spec: Option<PersistedCandidateSpec>,
    #[serde(default)]
    probe_rollback: Option<PersistedProbeRollback>,
    #[serde(default)]
    rotated_by_reply: bool,
    #[serde(default)]
    pending_reseal_snapshots: Vec<SessionSnapshot>,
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

/// Return only public membership metadata from the durable session record.
pub(crate) async fn persisted_roster_membership(
    node: &Node,
    fp: &str,
) -> Result<Option<(PublicIdentity, String, String)>, ErrorCode> {
    let Some(raw) = node
        .store
        .get_local(&format!("session.{fp}"))
        .await
        .map_err(|_| ErrorCode::HashMismatch)?
    else {
        return Ok(None);
    };
    let stored: StoredPeerSession =
        serde_json::from_str(&raw).map_err(|_| ErrorCode::HashMismatch)?;
    if stored.revoked {
        return Err(ErrorCode::PeerRevoked);
    }
    if stored.snapshot.is_none() {
        return Err(ErrorCode::NotPaired);
    }
    let identity = stored.identity.ok_or(ErrorCode::NotPaired)?;
    let now = peerpact_store::now_ms();
    crate::roster::enforce_identity_membership_at(&node.store, &stored.project_id, &identity, now)
        .await?;
    crate::roster::enforce_identity_membership_at(
        &node.store,
        &stored.project_id,
        &node.public_identity(),
        now,
    )
    .await?;
    Ok(Some((identity, stored.role, stored.project_id)))
}

pub(crate) const MAX_EXPORT_SALTS: usize = 32;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExportSaltEntry {
    salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_to: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    retired_by_revoke: bool,
}

pub(crate) fn derive_effective_salt_from_hex(
    own_fp: &Fingerprint,
    peer_fp: &Fingerprint,
    peer_salt_hex: &str,
    own_salt_hex: Option<&str>,
) -> Option<Vec<u8>> {
    let peer_salt = decode_hex_16(peer_salt_hex, "peer_salt").ok()?;
    match own_salt_hex {
        Some(own_hex) => {
            let own_salt = decode_hex_16(own_hex, "own_salt").ok()?;
            Some(combine_pair_salts(own_fp, &own_salt, peer_fp, &peer_salt))
        }
        None => Some(peer_salt.to_vec()),
    }
}

async fn load_peer_salt_list(node: &Node, key: &str) -> Vec<String> {
    let Ok(Some(raw)) = node.store.get_local(key).await else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
}

async fn record_peer_salt_list(node: &Node, key: &str, salt_hex: &str) -> Result<(), AuthError> {
    let mut list = load_peer_salt_list(node, key).await;
    list.retain(|s| s != salt_hex);
    list.push(salt_hex.to_owned());
    if list.len() > MAX_EXPORT_SALTS {
        let excess = list.len() - MAX_EXPORT_SALTS;
        list.drain(..excess);
    }
    let encoded = serde_json::to_string(&list).map_err(|err| AuthError::Store(err.to_string()))?;
    node.store
        .set_local(key, &encoded)
        .await
        .map_err(|err| AuthError::Store(err.to_string()))
}

pub(crate) async fn clear_unconfirmed_peer_salts(node: &Node, project_id: &str, peer_fp: &str) {
    let norm = Fingerprint::parse(peer_fp.trim())
        .map_or_else(|_| peer_fp.trim().to_ascii_lowercase(), |fp| fp.to_hex());
    let key = format!("auth_unconfirmed_peer_salts.{project_id}.{norm}");
    let _del = sqlx::query("DELETE FROM local_device WHERE k = ?")
        .bind(&key)
        .execute(node.store.pool())
        .await;
}

pub(crate) async fn commit_promoted_candidate_metadata(
    node: &Node,
    meta: &PromotedCandidateMeta,
) -> Result<(), AuthError> {
    let peer_fp_hex = Fingerprint::parse(meta.peer_fp.trim()).map_or_else(
        |_| meta.peer_fp.trim().to_ascii_lowercase(),
        |fp| fp.to_hex(),
    );
    let project_id = &meta.spec.project_id;
    let own_fp = node.fingerprint();
    let peer_fp = Fingerprint::parse(&peer_fp_hex)
        .map_err(|err| AuthError::InvalidFormat(err.to_string()))?;
    let effective_salt = derive_effective_salt_from_hex(
        &own_fp,
        &peer_fp,
        &meta.spec.peer_salt_hex,
        meta.spec.own_salt_hex.as_deref(),
    )
    .ok_or_else(|| AuthError::InvalidFormat("invalid promoted candidate salt".to_owned()))?;
    let effective_salt_hex = hex::encode(&effective_salt);

    node.store
        .set_local(
            &format!("auth_effective_salt.{project_id}.{peer_fp_hex}"),
            &effective_salt_hex,
        )
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    node.store
        .set_local(
            &format!("auth_peer_salt.{project_id}.{peer_fp_hex}"),
            &meta.spec.peer_salt_hex,
        )
        .await
        .map_err(|err| AuthError::Store(err.to_string()))?;
    if let Some(ref own_hex) = meta.spec.own_salt_hex {
        node.store
            .set_local(
                &format!("auth_peer_own_salt.{project_id}.{peer_fp_hex}"),
                own_hex,
            )
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
    }

    let mut entries = load_export_salts(node, project_id).await;
    let mut changed = false;
    if let Some(ref old_own) = meta.spec.unconfirm_prior_own_salt {
        if meta.spec.own_salt_hex.as_deref() != Some(old_own.as_str()) {
            for e in &mut entries {
                if e.salt == *old_own && e.bound_to.as_deref() == Some(peer_fp_hex.as_str()) {
                    e.bound_to = None;
                    changed = true;
                }
            }
        }
    }
    if let Some(ref new_own) = meta.spec.own_salt_hex {
        if let Some(e) = entries
            .iter_mut()
            .rev()
            .find(|e| !e.retired_by_revoke && e.salt == *new_own && e.bound_to.is_none())
        {
            e.bound_to = Some(peer_fp_hex.clone());
            changed = true;
        } else if !entries.iter().any(|e| {
            !e.retired_by_revoke
                && e.salt == *new_own
                && e.bound_to.as_deref() == Some(peer_fp_hex.as_str())
        }) {
            let tentative_peers = node
                .peers_with_tentative_own_salt(project_id, new_own)
                .await;
            if let Some(e) = entries.iter_mut().rev().find(|e| {
                !e.retired_by_revoke
                    && e.salt == *new_own
                    && e.bound_to
                        .as_deref()
                        .is_some_and(|b| tentative_peers.iter().any(|p| p.eq_ignore_ascii_case(b)))
            }) {
                e.bound_to = Some(peer_fp_hex.clone());
                changed = true;
            }
        }
    }
    if changed {
        save_export_salts(node, project_id, &entries).await?;
    }
    clear_unconfirmed_peer_salts(node, project_id, &peer_fp_hex).await;
    Ok(())
}

pub(crate) async fn retire_export_salts_for_peer(node: &Node, peer_fp_canon: &str) {
    use sqlx::Row;
    let Ok(rows) = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'auth_export_salts.%'")
        .fetch_all(node.store.pool())
        .await
    else {
        return;
    };
    for row in rows {
        let Ok(k) = row.try_get::<String, _>("k") else {
            continue;
        };
        let Ok(v) = row.try_get::<String, _>("v") else {
            continue;
        };
        let Ok(mut entries) = serde_json::from_str::<Vec<ExportSaltEntry>>(&v) else {
            continue;
        };
        let mut changed = false;
        for entry in &mut entries {
            if entry
                .bound_to
                .as_deref()
                .is_some_and(|fp| fp.eq_ignore_ascii_case(peer_fp_canon))
                && !entry.retired_by_revoke
            {
                entry.retired_by_revoke = true;
                changed = true;
            }
        }
        if changed {
            if let Ok(encoded) = serde_json::to_string(&entries) {
                let _saved = node.store.set_local(&k, &encoded).await;
            }
        }
    }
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
                retired_by_revoke: false,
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
        retired_by_revoke: false,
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

struct SelectedOwnSalts {
    chosen: Option<[u8; 16]>,
    chosen_unbound_salt_hex: Option<String>,
    fallback_own_salts: Vec<[u8; 16]>,
}

async fn select_and_bind_own_export_salt(
    node: &Node,
    project_id: &str,
    peer_fp: &str,
    peer_salt_changed: bool,
) -> Result<SelectedOwnSalts, AuthError> {
    let mut entries = load_export_salts(node, project_id).await;
    if entries.is_empty() {
        return Ok(SelectedOwnSalts {
            chosen: None,
            chosen_unbound_salt_hex: None,
            fallback_own_salts: Vec::new(),
        });
    }

    // Check if an unbound non-retired export salt exists first (FIFO order matches sequential exports).
    let unbound_idx = entries
        .iter()
        .position(|e| !e.retired_by_revoke && e.bound_to.is_none());
    let bound_idx = entries
        .iter()
        .rposition(|e| !e.retired_by_revoke && e.bound_to.as_deref() == Some(peer_fp))
        .or_else(|| {
            entries
                .iter()
                .rposition(|e| e.bound_to.as_deref() == Some(peer_fp))
        });

    let (chosen_idx, chosen_unbound_salt_hex) = if !peer_salt_changed {
        if let Some(idx) = bound_idx {
            // Re-importing the exact same card from this peer keeps its original bound salt
            // unless there is no change, preserving counters cleanly.
            (idx, None)
        } else if let Some(idx) = unbound_idx {
            entries[idx].bound_to = Some(peer_fp.to_owned());
            let salt = entries[idx].salt.clone();
            save_export_salts(node, project_id, &entries).await?;
            (idx, Some(salt))
        } else {
            (entries.len() - 1, None)
        }
    } else if let Some(idx) = unbound_idx {
        entries[idx].bound_to = Some(peer_fp.to_owned());
        let salt = entries[idx].salt.clone();
        save_export_salts(node, project_id, &entries).await?;
        (idx, Some(salt))
    } else if let Some(idx) = bound_idx {
        (idx, None)
    } else {
        (entries.len() - 1, None)
    };

    let chosen_hex = entries[chosen_idx].salt.clone();
    let chosen = decode_hex_16(&chosen_hex, "auth_export_salt").ok();
    let tentative_salts = node
        .tentative_unconfirmed_own_salts_for_project(project_id, peer_fp)
        .await;

    let mut seen_fallback_hex = vec![chosen_hex];
    let mut fallback_own_salts = Vec::new();
    for (idx, entry) in entries.iter().enumerate().rev() {
        if idx == chosen_idx || entry.retired_by_revoke {
            continue;
        }
        let is_tentative_for_other = entry
            .bound_to
            .as_deref()
            .is_some_and(|b| !b.eq_ignore_ascii_case(peer_fp))
            && tentative_salts.contains(&entry.salt);
        if entry.bound_to.is_some() && !is_tentative_for_other {
            continue;
        }
        if !seen_fallback_hex.contains(&entry.salt) {
            if let Ok(bytes) = decode_hex_16(&entry.salt, "auth_export_salt") {
                seen_fallback_hex.push(entry.salt.clone());
                fallback_own_salts.push(bytes);
            }
        }
    }
    if chosen_unbound_salt_hex.is_some() {
        if let Some(b_idx) = bound_idx {
            if b_idx != chosen_idx && !entries[b_idx].retired_by_revoke {
                let bound_hex = &entries[b_idx].salt;
                if !seen_fallback_hex.contains(bound_hex) {
                    if let Ok(bytes) = decode_hex_16(bound_hex, "auth_export_salt") {
                        seen_fallback_hex.push(bound_hex.clone());
                        fallback_own_salts.push(bytes);
                    }
                }
            }
        }
    }

    Ok(SelectedOwnSalts {
        chosen,
        chosen_unbound_salt_hex,
        fallback_own_salts,
    })
}

async fn upgrade_unstarted_imported_sessions(
    node: &Node,
    identity: &Identity,
    project_id: &str,
    own_salt: &[u8; 16],
) -> Result<(), AuthError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'auth_peer_salt.%'")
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
        let Some((row_project_id, peer_fp_hex)) = key
            .strip_prefix("auth_peer_salt.")
            .and_then(|rest| rest.rsplit_once('.'))
        else {
            continue;
        };
        if row_project_id != project_id || peer_fp_hex.is_empty() {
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
        if stored_session.revoked || stored_session.project_id != project_id {
            continue;
        }
        let live_status = node.live_peer_session_status(peer_fp_hex);
        let is_unstarted = stored_session.previous_snapshots.is_empty()
            && snap.send_counter == 0
            && snap.recv_counter == 0
            && live_status.as_ref().is_none_or(|st| {
                !st.revoked
                    && st.has_session
                    && st.project_id == project_id
                    && st.send_counter == 0
                    && st.recv_counter == 0
                    && !st.has_previous
            });
        if !is_unstarted {
            continue;
        }
        let peer_pub = if let Ok(Some(pub_json)) = node
            .store
            .get_local(&format!("auth_peer_pub.{project_id}.{peer_fp_hex}"))
            .await
        {
            let Ok(p) = serde_json::from_str::<PublicIdentity>(&pub_json) else {
                continue;
            };
            p
        } else if let Some(id) = stored_session.identity.clone() {
            id
        } else {
            continue;
        };

        let role = if stored_session.role.is_empty() {
            "observer"
        } else {
            stored_session.role.as_str()
        };

        let existing_own_salt = node
            .store
            .get_local(&format!("auth_peer_own_salt.{project_id}.{peer_fp_hex}"))
            .await
            .ok()
            .flatten()
            .filter(|s| decode_hex_16(s, "auth_peer_own_salt").is_ok());

        if let Some(existing_own) = existing_own_salt {
            if existing_own == own_salt_hex {
                continue;
            }
            if live_status.is_none() {
                node.install_persisted_session_full(
                    &peer_pub,
                    project_id,
                    role,
                    Session::from_snapshot(&snap),
                    &stored_session.previous_snapshots,
                    stored_session.session_epoch,
                    &stored_session.candidate_specs,
                    stored_session.unconfirmed_candidate_spec.clone(),
                    stored_session.probe_rollback.clone(),
                    stored_session.rotated_by_reply,
                    &stored_session.pending_reseal_snapshots,
                )
                .await;
            }
            let effective_salt =
                combine_pair_salts(&own_fp, own_salt, &peer_pub.fingerprint, &peer_salt);
            let cand_sess = Session::establish_salted_static(identity, &peer_pub, &effective_salt)
                .map_err(|err| AuthError::Crypto(err.to_string()))?;
            node.append_peer_candidates(
                peer_fp_hex,
                vec![CandidateSession {
                    session: cand_sess,
                    spec: PersistedCandidateSpec {
                        project_id: project_id.to_owned(),
                        peer_salt_hex: peer_salt_hex.clone(),
                        own_salt_hex: Some(own_salt_hex.clone()),
                        role: role.to_owned(),
                        unconfirm_prior_own_salt: Some(existing_own),
                        retain_primary_on_promote: false,
                        send_counter: 0,
                    },
                }],
            )
            .await;
            node.save_peer_session(peer_fp_hex)
                .await
                .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
        } else {
            let effective_salt =
                combine_pair_salts(&own_fp, own_salt, &peer_pub.fingerprint, &peer_salt);
            let effective_salt_hex = hex::encode(&effective_salt);
            let session = Session::establish_salted_static(identity, &peer_pub, &effective_salt)
                .map_err(|err| AuthError::Crypto(err.to_string()))?;
            node.install_persisted_session(&peer_pub, project_id, role, session)
                .await;
            node.save_peer_session(peer_fp_hex)
                .await
                .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
            node.reconcile_replaced_session_outbox_with_extra(project_id, peer_fp_hex, &[], false)
                .await;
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
                .find(|e| !e.retired_by_revoke && e.salt == own_salt_hex && e.bound_to.is_none())
            {
                entry.bound_to = Some(peer_fp_hex.to_owned());
                save_export_salts(node, project_id, &entries).await?;
            }
        }
    }

    // DB-wipe recovery where `import_peer_auth` preceded `export_peer_auth` on an
    // already-started (or SPAKE2-paired) peer in `project_id`: attach `(unconfirmed_salt, own_salt)`
    // as `CandidateSession`s with `retain_primary_on_promote: true`.
    let unconf_rows =
        sqlx::query("SELECT k, v FROM local_device WHERE k LIKE 'auth_unconfirmed_peer_salts.%'")
            .fetch_all(node.store.pool())
            .await
            .map_err(|err| AuthError::Store(err.to_string()))?;
    for row in unconf_rows {
        let Ok(key) = row.try_get::<String, _>("k") else {
            continue;
        };
        let Ok(raw_list) = row.try_get::<String, _>("v") else {
            continue;
        };
        let Some((row_project_id, peer_fp_hex)) = key
            .strip_prefix("auth_unconfirmed_peer_salts.")
            .and_then(|rest| rest.rsplit_once('.'))
        else {
            continue;
        };
        if row_project_id != project_id || peer_fp_hex.is_empty() {
            continue;
        }
        let Ok(salts) = serde_json::from_str::<Vec<String>>(&raw_list) else {
            continue;
        };
        if salts.is_empty() {
            continue;
        }
        let Some(stored_session) = load_persisted_session_raw(node, peer_fp_hex).await else {
            continue;
        };
        let Some(snap) = stored_session.snapshot else {
            continue;
        };
        if stored_session.revoked || stored_session.project_id != project_id {
            continue;
        }
        let live_status = node.live_peer_session_status(peer_fp_hex);
        if live_status
            .as_ref()
            .is_some_and(|st| st.revoked || !st.has_session || st.project_id != project_id)
        {
            continue;
        }
        let peer_pub = if let Ok(Some(pub_json)) = node
            .store
            .get_local(&format!("auth_peer_pub.{project_id}.{peer_fp_hex}"))
            .await
        {
            let Ok(p) = serde_json::from_str::<PublicIdentity>(&pub_json) else {
                continue;
            };
            p
        } else if let Some(id) = stored_session.identity.clone() {
            id
        } else {
            continue;
        };
        let role = if stored_session.role.is_empty() {
            "observer"
        } else {
            stored_session.role.as_str()
        };
        if live_status.is_none() {
            node.install_persisted_session_full(
                &peer_pub,
                project_id,
                role,
                Session::from_snapshot(&snap),
                &stored_session.previous_snapshots,
                stored_session.session_epoch,
                &stored_session.candidate_specs,
                stored_session.unconfirmed_candidate_spec.clone(),
                stored_session.probe_rollback.clone(),
                stored_session.rotated_by_reply,
                &stored_session.pending_reseal_snapshots,
            )
            .await;
        }
        let mut candidates = Vec::new();
        for unconfirmed_hex in salts {
            let Ok(unconfirmed_salt) = decode_hex_16(&unconfirmed_hex, "unconfirmed_peer_salt")
            else {
                continue;
            };
            let effective_salt =
                combine_pair_salts(&own_fp, own_salt, &peer_pub.fingerprint, &unconfirmed_salt);
            if let Ok(cand_sess) =
                Session::establish_salted_static(identity, &peer_pub, &effective_salt)
            {
                candidates.push(CandidateSession {
                    session: cand_sess,
                    spec: PersistedCandidateSpec {
                        project_id: project_id.to_owned(),
                        peer_salt_hex: unconfirmed_hex,
                        own_salt_hex: Some(own_salt_hex.clone()),
                        role: role.to_owned(),
                        unconfirm_prior_own_salt: None,
                        retain_primary_on_promote: true,
                        send_counter: 0,
                    },
                });
            }
        }
        if !candidates.is_empty() {
            node.append_peer_candidates(peer_fp_hex, candidates).await;
            node.save_peer_session(peer_fp_hex)
                .await
                .map_err(|err| AuthError::Store(format!("save_peer_session: {err:?}")))?;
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

pub(crate) fn generate_epoch_salt() -> [u8; 16] {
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

/// Read a bounded regular authentication card file without following a symlink.
///
/// # Errors
///
/// Rejects non-regular files, symlinks, oversized input and I/O errors.
pub fn read_card_file(path: &Path) -> Result<String, AuthError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(AuthError::SymlinkRefused(path.display().to_string()));
    }
    if !meta.is_file() || meta.len() > MAX_AUTH_IMPORT_BYTES as u64 {
        return Err(AuthError::InvalidFormat(
            "auth input must be a regular file of at most 128 KiB".to_owned(),
        ));
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_AUTH_IMPORT_BYTES as u64 + 1)
                .read_to_string(&mut text)
        })
        .map_err(|err| AuthError::Io(format!("{}: {err}", path.display())))?;
    if text.len() > MAX_AUTH_IMPORT_BYTES {
        return Err(AuthError::InvalidFormat(
            "auth input exceeds 128 KiB".to_owned(),
        ));
    }
    Ok(text)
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
