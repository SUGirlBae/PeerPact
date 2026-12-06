//! `.aicomm-sync.toml` (spec §7.6).
//!
//! The config decides three things: what is excluded, whether symlinks are
//! allowed, and whether secrets participate. Secrets default to **off**, and
//! turning them on requires both peers to say so in the same session; this
//! module only carries the local half of that handshake.

use std::path::{Path, PathBuf};

use aicomm_proto::{ErrorCode, ProtoError};
use serde::{Deserialize, Serialize};

/// The name of the config file at the workspace root.
pub const CONFIG_FILE: &str = ".aicomm-sync.toml";

/// Secret patterns that are excluded unless the operator explicitly re-includes
/// them. `.env` itself stays excluded even then.
pub const DEFAULT_SECRET_PATTERNS: [&str; 10] = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_ed25519",
    ".aicomm/identity.key",
    "*.keystore",
];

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
    ".aicomm/",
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
            if basename == ".env" || basename.starts_with(".env.") {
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

/// A tiny glob matcher supporting `*` and `?` only.
///
/// That is deliberate: a full glob engine would let a config author write a
/// pattern with surprising backtracking behaviour, and the patterns this project
/// needs are all of the `*.ext` and `dir/` shape.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star: Option<usize> = None;
    let mut match_after_star = 0usize;

    while t < text.len() {
        match (pattern.get(p), text.get(t)) {
            (Some('*'), _) => {
                star = Some(p);
                match_after_star = t;
                p += 1;
            }
            (Some('?'), Some(_)) => {
                p += 1;
                t += 1;
            }
            (Some(pc), Some(tc)) if pc == tc => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some(star_p) => {
                    p = star_p + 1;
                    match_after_star += 1;
                    t = match_after_star;
                }
                None => return false,
            },
        }
    }

    while pattern.get(p) == Some(&'*') {
        p += 1;
    }
    p == pattern.len()
}

/// Read `.aicomm-sync.toml` from `root`, falling back to the defaults when the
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn default_config_excludes_build_directories() {
        let config = SyncConfig::default();
        assert_eq!(DEFAULT_EXCLUDES.len(), 9);
        assert!(DEFAULT_EXCLUDES.contains(&".aicomm/"));
        assert!(config.is_excluded("target/debug/app"));
        assert!(config.is_excluded("node_modules/react/index.js"));
        assert!(config.is_excluded(".venv/lib/x.py"));
        assert!(config.is_excluded("__pycache__/x.pyc"));
        assert!(config.is_excluded(".aicomm"));
        assert!(config.is_excluded(".aicomm/identity.key"));
        assert!(config.is_excluded(".aicomm/replica.db"));
        assert!(config.is_excluded(".DS_Store"));
        assert!(!config.is_excluded("src/main.rs"));
    }

    #[test]
    fn enabling_secrets_still_excludes_aicomm_dir() {
        let mut config = SyncConfig::default();
        config.secrets.include = true;
        assert!(config.is_excluded(".aicomm/identity.key"));
        assert!(config.is_excluded(".aicomm/replica.db"));
    }

    #[test]
    fn secrets_are_excluded_by_default() {
        let config = SyncConfig::default();
        assert!(config.is_excluded(".env"));
        assert!(config.is_excluded(".env.local"));
        assert!(config.is_excluded("certs/server.pem"));
        assert!(config.is_excluded("id_rsa"));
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
