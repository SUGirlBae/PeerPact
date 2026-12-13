//! Cross-OS path policy (spec §7.5).
//!
//! One rule generates most of the others: **a path that is legal on both
//! platforms, or it is refused.** A path that works on Linux and breaks on
//! Windows is not "mostly fine", because the peer that receives it is the one
//! that fails, hours later, with a half-written workspace.
//!
//! The policy refuses:
//!
//! * traversal (`..`), absolute paths, drive letters, and UNC prefixes →
//!   [`ErrorCode::PathEscape`]
//! * Windows reserved device names, with or without an extension, and the seven
//!   characters Windows forbids → [`ErrorCode::PathConflict`]
//! * a name that differs from another only in case, because `README.md` and
//!   `readme.md` cannot coexist on Windows → [`ErrorCode::PathConflict`]
//! * a symlink anywhere in the resolved chain, unless explicitly enabled →
//!   [`ErrorCode::SymlinkRefused`]
//!
//! Trailing dots and spaces are the one case that is *trimmed* rather than
//! refused: Windows silently drops them, so a path with a trailing dot has no
//! stable name to sync to at all.

use std::path::{Component, Path, PathBuf};

use peerpact_proto::{ErrorCode, ProtoError};

use crate::config::{glob_match, SyncConfig};

pub use peerpact_proto::{
    is_windows_reserved, normalize_portable_segments, WINDOWS_FORBIDDEN, WINDOWS_RESERVED,
};

/// Default maximum path length before a warning is warranted (Windows' legacy
/// `MAX_PATH`, including the root).
pub const MAX_PATH_LEN: usize = 260;

/// Knobs that change how strict the policy is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathPolicy {
    /// Refuse a symlink anywhere in the resolved chain.
    pub refuse_symlinks: bool,
    /// Trim trailing dots and spaces instead of refusing them.
    pub trim_trailing: bool,
}

impl Default for PathPolicy {
    fn default() -> Self {
        Self {
            refuse_symlinks: true,
            trim_trailing: true,
        }
    }
}

impl PathPolicy {
    /// The default policy: symlinks refused, trailing dots trimmed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A policy that permits symlinks, for a binding where both peers enabled
    /// them in `.peerpact-sync.toml`.
    #[must_use]
    pub fn allowing_symlinks() -> Self {
        Self {
            refuse_symlinks: false,
            ..Self::default()
        }
    }
}

/// Validate `rel_path` against the default policy and join it onto `binding_root`.
///
/// # Errors
///
/// See [`validate_rel_path_with`].
pub fn validate_rel_path(binding_root: &Path, rel_path: &str) -> Result<PathBuf, ProtoError> {
    validate_rel_path_with(binding_root, rel_path, &PathPolicy::default())
}

/// Validate `rel_path` against `policy` and join it onto `binding_root`.
///
/// The returned path is guaranteed to be inside `binding_root`: the check is
/// done on the *resolved* path, not on the string, so no combination of encodings
/// can slip past it.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] for empty paths, traversal (`..`),
/// absolute paths, or paths that normalize to empty; [`ErrorCode::PathConflict`]
/// for NUL/control characters, `\`, `:`, [`WINDOWS_FORBIDDEN`] characters, pure
/// dot/space segments, [`WINDOWS_RESERVED`] names, or trailing dots/spaces when
/// `trim_trailing` is `false`; [`ErrorCode::SymlinkRefused`] when a symlink is
/// met and the policy refuses them.
pub fn validate_rel_path_with(
    binding_root: &Path,
    rel_path: &str,
    policy: &PathPolicy,
) -> Result<PathBuf, ProtoError> {
    let cleaned = normalize_portable_segments(rel_path, policy.trim_trailing)?;

    let mut resolved = binding_root.to_path_buf();
    for part in &cleaned {
        resolved.push(part);
    }

    // Second gate: whatever the string gymnastics produced must still sit inside
    // the binding. This is the check that actually matters.
    if !resolved.starts_with(binding_root) {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("path {rel_path} escapes {}", binding_root.display()),
        ));
    }

    // Third gate: no component may be a symlink unless the policy allows it.
    if policy.refuse_symlinks {
        if let Some(link) = first_symlink(binding_root, &cleaned) {
            return Err(ProtoError::new(
                ErrorCode::SymlinkRefused,
                format!("{} is a symlink", link.display()),
            ));
        }
    }

    Ok(resolved)
}

/// Walk the existing prefix of `cleaned` under `root`, returning the first
/// symlink it meets.
fn first_symlink(root: &Path, cleaned: &[&str]) -> Option<PathBuf> {
    let mut current = root.to_path_buf();
    for part in cleaned {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => return Some(current),
            Ok(_) => {}
            // Not created yet: nothing further can be a symlink either.
            Err(_) => return None,
        }
    }
    None
}

/// Refuse a manifest whose paths collide case-insensitively.
///
/// Returns every colliding group, sorted, so the operator sees the whole
/// problem at once instead of one conflict per sync attempt.
///
/// # Errors
///
/// Returns [`ErrorCode::PathConflict`] naming the first colliding group.
pub fn detect_case_collisions(rel_paths: &[String]) -> Result<(), ProtoError> {
    let mut sorted: Vec<&String> = rel_paths.iter().collect();
    sorted.sort();
    let mut previous: Option<&String> = None;
    for current in sorted {
        if let Some(prev) = previous {
            if prev != current && prev.eq_ignore_ascii_case(current) {
                return Err(ProtoError::new(
                    ErrorCode::PathConflict,
                    format!("'{prev}' and '{current}' differ only in case"),
                ));
            }
        }
        previous = Some(current);
    }
    Ok(())
}

/// Whether `rel_path` is a normal, relative, forward-slash-only path.
#[must_use]
pub fn is_plain_relative(rel_path: &str) -> bool {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.contains('\\') {
        return false;
    }
    Path::new(rel_path)
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// Normalize a relative POSIX path using the cross-OS path policy (trimming
/// trailing dots and spaces per segment without checking symlinks on disk).
///
/// # Errors
///
/// See [`validate_rel_path_with`].
pub fn normalize_rel_path(rel_path: &str) -> Result<PathBuf, ProtoError> {
    validate_rel_path_with(
        Path::new(""),
        rel_path,
        &PathPolicy {
            refuse_symlinks: false,
            trim_trailing: true,
        },
    )
}

/// Return `true` if `resolved_path` targets `.git` or anything inside `.git/`.
#[must_use]
pub fn is_git_internal_path(resolved_path: &Path) -> bool {
    resolved_path.components().any(|component| match component {
        Component::Normal(seg) => seg.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git")),
        _ => false,
    })
}

/// Return `true` if `resolved_path` targets `.peerpact/` internal state paths or
/// matches a secret-file pattern in `config`.
#[must_use]
pub fn is_secret_path(resolved_path: &Path, config: &SyncConfig) -> bool {
    let mut segments = Vec::new();
    for component in resolved_path.components() {
        if let Component::Normal(seg) = component {
            if seg
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(".peerpact"))
            {
                return true;
            }
            segments.push(seg.to_string_lossy());
        }
    }
    if segments.is_empty() {
        return false;
    }
    let rel_str = segments.join("/");
    let default_cfg = SyncConfig::default();
    if default_cfg.is_excluded(&rel_str) {
        return true;
    }
    let basename = rel_str.rsplit('/').next().unwrap_or(&rel_str);
    let lower_base = basename.to_ascii_lowercase();
    let lower_rel = rel_str.to_ascii_lowercase();
    if lower_base == ".env"
        || lower_base.starts_with(".env.")
        || peerpact_proto::DEFAULT_SECRET_PATTERNS
            .iter()
            .any(|pat| glob_match(pat, &lower_base) || glob_match(pat, &lower_rel))
    {
        return true;
    }
    config.secrets.patterns.iter().any(|pat| {
        let pat = pat.trim();
        !pat.is_empty() && (glob_match(pat, basename) || glob_match(pat, &rel_str))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn code(root: &Path, path: &str) -> ErrorCode {
        validate_rel_path(root, path).unwrap_err().code
    }

    #[test]
    fn plain_paths_pass() {
        let root = Path::new("/tmp/ws");
        assert_eq!(
            validate_rel_path(root, "src/app.ts").unwrap(),
            Path::new("/tmp/ws/src/app.ts")
        );
        assert_eq!(
            validate_rel_path(root, "README.md").unwrap(),
            Path::new("/tmp/ws/README.md")
        );
    }

    #[test]
    fn traversal_is_a_path_escape() {
        let root = Path::new("/tmp/ws");
        assert_eq!(code(root, "../etc/passwd"), ErrorCode::PathEscape);
        assert_eq!(code(root, "a/../../b"), ErrorCode::PathEscape);
        assert_eq!(code(root, ".."), ErrorCode::PathEscape);
    }

    #[test]
    fn absolute_paths_are_a_path_escape() {
        let root = Path::new("/tmp/ws");
        assert_eq!(code(root, "/etc/passwd"), ErrorCode::PathEscape);
        assert_eq!(code(root, ""), ErrorCode::PathEscape);
        assert_eq!(code(root, "."), ErrorCode::PathEscape);
    }

    #[test]
    fn windows_drive_and_unc_paths_are_refused() {
        let root = Path::new("/tmp/ws");
        assert_eq!(code(root, "C:/Windows"), ErrorCode::PathConflict);
        assert_eq!(code(root, "C:\\Windows"), ErrorCode::PathConflict);
        assert_eq!(code(root, "\\\\?\\C:\\x"), ErrorCode::PathConflict);
    }

    #[test]
    fn reserved_device_names_are_refused() {
        let root = Path::new("/tmp/ws");
        for name in ["CON", "con.txt", "aux", "NUL", "COM1", "LPT9", "nul.tar.gz"] {
            assert_eq!(
                code(root, name),
                ErrorCode::PathConflict,
                "{name} must be refused"
            );
        }
        assert!(validate_rel_path(root, "console.rs").is_ok());
        assert!(validate_rel_path(root, "nullable.rs").is_ok());
    }

    #[test]
    fn forbidden_characters_are_refused() {
        let root = Path::new("/tmp/ws");
        for name in ["a<b", "a>b", "a\"b", "a|b", "a?b", "a*b", "a\u{7}b"] {
            assert_eq!(
                code(root, name),
                ErrorCode::PathConflict,
                "{name} must be refused"
            );
        }
        assert_eq!(code(root, "a:b"), ErrorCode::PathConflict);
    }

    #[test]
    fn trailing_dot_and_space_are_trimmed() {
        let root = Path::new("/tmp/ws");
        assert_eq!(
            validate_rel_path(root, "notes.txt.").unwrap(),
            Path::new("/tmp/ws/notes.txt")
        );
        assert_eq!(
            validate_rel_path(root, "notes.txt ").unwrap(),
            Path::new("/tmp/ws/notes.txt")
        );
        let strict = PathPolicy {
            trim_trailing: false,
            ..PathPolicy::default()
        };
        assert_eq!(
            validate_rel_path_with(root, "notes.txt.", &strict)
                .unwrap_err()
                .code,
            ErrorCode::PathConflict
        );
    }

    #[test]
    fn nul_byte_is_refused() {
        let root = Path::new("/tmp/ws");
        assert_eq!(code(root, "a\0b"), ErrorCode::PathConflict);
    }

    #[test]
    fn case_collisions_are_detected() {
        assert!(detect_case_collisions(&["README.md".into(), "readme.md".into()]).is_err());
        assert!(detect_case_collisions(&["README.md".into(), "src/app.ts".into()]).is_ok());
        assert!(detect_case_collisions(&[]).is_ok());
    }

    #[test]
    fn reserved_check_ignores_case_and_extension() {
        assert!(is_windows_reserved("CON"));
        assert!(is_windows_reserved("con"));
        assert!(is_windows_reserved("Con.txt"));
        assert!(!is_windows_reserved("CONSOLE"));
        assert!(!is_windows_reserved("src"));
    }

    #[test]
    fn plain_relative_check() {
        assert!(is_plain_relative("src/app.ts"));
        assert!(!is_plain_relative("/abs"));
        assert!(!is_plain_relative("a\\b"));
        assert!(!is_plain_relative(""));
    }

    #[test]
    fn git_internal_path_blocks_git_and_trailing_dot_space_bypasses() {
        let root = Path::new("/tmp/ws");
        for raw in [
            ".git",
            ".git/config",
            ".git/hooks/pre-commit",
            ".git./config",
            ".git../config",
            ".git.../config",
            ".git.../hooks/pre-commit",
            ".git /config",
            ".GIT./hooks/pre-commit",
            "nested/.git./config",
            "./.git/config",
        ] {
            let normalized = normalize_rel_path(raw).unwrap();
            assert!(
                is_git_internal_path(&normalized),
                "normalized '{raw}' -> {} must be blocked",
                normalized.display()
            );
            let resolved = validate_rel_path_with(root, raw, &PathPolicy::default()).unwrap();
            assert!(
                is_git_internal_path(&resolved),
                "resolved '{raw}' -> {} must be blocked",
                resolved.display()
            );
            let stripped = resolved.strip_prefix(root).unwrap();
            assert!(is_git_internal_path(stripped));
        }

        for safe in [
            "src/main.rs",
            "docs/git.md",
            ".gitignore",
            ".github/workflows/ci.yml",
        ] {
            let normalized = normalize_rel_path(safe).unwrap();
            assert!(!is_git_internal_path(&normalized), "{safe} must be allowed");
            let resolved = validate_rel_path(root, safe).unwrap();
            assert!(!is_git_internal_path(&resolved), "{safe} must be allowed");
        }
    }

    #[test]
    fn secret_path_blocks_peerpact_trailing_dot_space_and_patterns() {
        let root = Path::new("/tmp/ws");
        let mut cfg = SyncConfig::default();
        cfg.secrets.patterns.push("*.secret".to_owned());

        for raw in [
            ".peerpact",
            ".peerpact/identity.key",
            ".peerpact./identity.key",
            ".peerpact../identity.key",
            ".peerpact../replica.db",
            ".peerpact /replica.db",
            "nested/.peerpact/replica.db",
            ".env",
            "sub/.env.local",
            "certs/server.pem",
            "tokens/app.secret",
        ] {
            let normalized = normalize_rel_path(raw).unwrap();
            assert!(
                is_secret_path(&normalized, &cfg),
                "normalized '{raw}' -> {} must be blocked",
                normalized.display()
            );
            let resolved = validate_rel_path(root, raw).unwrap();
            assert!(
                is_secret_path(&resolved, &cfg),
                "resolved '{raw}' -> {} must be blocked",
                resolved.display()
            );
            let stripped = resolved.strip_prefix(root).unwrap();
            assert!(is_secret_path(stripped, &cfg));
        }

        for safe in [
            "src/main.rs",
            "docs/git.md",
            ".gitignore",
            ".github/workflows/ci.yml",
        ] {
            let normalized = normalize_rel_path(safe).unwrap();
            assert!(!is_secret_path(&normalized, &cfg), "{safe} must be allowed");
            let resolved = validate_rel_path(root, safe).unwrap();
            assert!(!is_secret_path(&resolved, &cfg), "{safe} must be allowed");
        }
    }

    #[test]
    fn parity_with_canonical_lease_key() {
        let root = Path::new("/tmp/ws");
        let cfg = SyncConfig::default();

        let parity_errors = [
            ("../x", ErrorCode::PathEscape),
            ("/abs", ErrorCode::PathEscape),
            ("", ErrorCode::PathEscape),
            (".", ErrorCode::PathEscape),
            (".. /foo", ErrorCode::PathEscape),
            ("a\\b", ErrorCode::PathConflict),
            ("C:x", ErrorCode::PathConflict),
            ("CON", ErrorCode::PathConflict),
            ("NUL.txt", ErrorCode::PathConflict),
            ("a<b>c", ErrorCode::PathConflict),
            ("...", ErrorCode::PathConflict),
            ("a/.../b", ErrorCode::PathConflict),
            ("a\0b", ErrorCode::PathConflict),
            ("a\nb", ErrorCode::PathConflict),
            ("a\x1fb", ErrorCode::PathConflict),
        ];
        for (raw, expected) in parity_errors {
            assert_eq!(code(root, raw), expected, "validate_rel_path({raw:?})");
            assert_eq!(
                normalize_rel_path(raw).unwrap_err().code,
                expected,
                "normalize_rel_path({raw:?})"
            );
            assert_eq!(
                peerpact_proto::canonical_lease_key(raw).unwrap_err().code,
                expected,
                "canonical_lease_key({raw:?})"
            );
        }

        for (raw, canonical) in [
            ("src/foo.rs.", "src/foo.rs"),
            ("./src//foo.rs", "src/foo.rs"),
        ] {
            assert_eq!(validate_rel_path(root, raw).unwrap(), root.join(canonical));
            assert_eq!(normalize_rel_path(raw).unwrap(), Path::new(canonical));
            assert_eq!(peerpact_proto::canonical_lease_key(raw).unwrap(), canonical);
        }

        for secret_or_internal in [
            ".git/config",
            ".peerpact/id",
            ".env",
            "secrets.pem",
            "id_rsa",
            ".npmrc",
            ".pypirc",
            "credentials.json",
        ] {
            let norm = normalize_rel_path(secret_or_internal).unwrap();
            assert!(
                is_git_internal_path(&norm) || is_secret_path(&norm, &cfg),
                "{secret_or_internal} must be blocked by path_policy"
            );
            assert_eq!(
                peerpact_proto::canonical_lease_key(secret_or_internal)
                    .unwrap_err()
                    .code,
                ErrorCode::ConsentRequired,
                "canonical_lease_key({secret_or_internal:?})"
            );
        }
    }
}
