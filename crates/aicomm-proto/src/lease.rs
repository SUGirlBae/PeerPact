//! Pure canonicalization and policy checks for file lease keys.
//!
//! This module lives in `aicomm-proto` so `aicomm-store` can enforce the
//! canonical lease key invariant at the database boundary without depending on
//! `aicomm-sync` or the host filesystem.

use crate::error::{ErrorCode, ProtoError};

/// Canonicalize a relative path into a portable forward-slash lease key and
/// reject unsafe or forbidden paths.
///
/// # Errors
///
/// * [`ErrorCode::PathEscape`] when `raw` is empty, contains NUL or control
///   characters, starts with `/`, contains a `..` segment, or normalizes to an
///   empty path.
/// * [`ErrorCode::PathConflict`] when `raw` contains `\` or `:`.
/// * [`ErrorCode::ConsentRequired`] when any normalized segment is `.git` or
///   `.aicomm` (ASCII case-insensitive), or when the basename is `.env` or
///   starts with `.env.` (ASCII case-insensitive).
pub fn canonical_lease_key(raw: &str) -> Result<String, ProtoError> {
    if raw.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            "lease path is empty",
        ));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            "lease path contains NUL or control characters",
        ));
    }
    if raw.contains('\\') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("lease path {raw} contains a backslash"),
        ));
    }
    if raw.contains(':') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("lease path {raw} contains a colon"),
        ));
    }
    if raw.starts_with('/') {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("lease path {raw} is absolute"),
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for raw_part in raw.split('/') {
        if raw_part == ".." {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!("lease path {raw} contains a parent reference"),
            ));
        }
        if raw_part == "." || raw_part.is_empty() {
            continue;
        }
        let trimmed = raw_part.trim_end_matches(['.', ' ']);
        if trimmed == ".." {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!("lease path {raw} contains a parent reference"),
            ));
        }
        if trimmed.is_empty() {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!("lease path segment '{raw_part}' names nothing after trimming"),
            ));
        }
        if trimmed.eq_ignore_ascii_case(".git") || trimmed.eq_ignore_ascii_case(".aicomm") {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("lease path {raw} targets forbidden internal directory {trimmed}"),
            ));
        }
        segments.push(trimmed);
    }

    if segments.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("lease path {raw} names nothing after normalization"),
        ));
    }

    if let Some(basename) = segments.last() {
        let lower = basename.to_ascii_lowercase();
        if lower == ".env" || lower.starts_with(".env.") {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("lease path {raw} targets forbidden secret file {basename}"),
            ));
        }
    }

    Ok(segments.join("/"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_relative_variants_to_identical_key() {
        for raw in [
            "src/foo.rs",
            "./src/foo.rs",
            "src//foo.rs",
            "src/./foo.rs",
            "src/foo.rs.",
            "src/foo.rs ",
            "src./foo.rs. ",
        ] {
            assert_eq!(canonical_lease_key(raw).unwrap(), "src/foo.rs", "raw={raw}");
        }
    }

    #[test]
    fn rejects_empty_control_absolute_and_traversal_as_path_escape() {
        for bad in [
            "",
            ".",
            "./",
            "./.",
            "...",
            "a/.../b",
            "a\0b",
            "a\nb",
            "a\x1fb",
            "/etc/passwd",
            "../etc/passwd",
            "src/../../etc/passwd",
            "..",
            ".. /foo",
        ] {
            let err = canonical_lease_key(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PathEscape,
                "expected PathEscape for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_backslash_and_colon_as_path_conflict() {
        for bad in ["src\\foo.rs", "C:/x", "C:foo", "a:b"] {
            let err = canonical_lease_key(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PathConflict,
                "expected PathConflict for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_git_aicomm_and_env_variants_as_consent_required() {
        for bad in [
            ".git/config",
            ".git",
            ".GIT/hooks/pre-commit",
            ".git.../config",
            ".git ./config",
            "nested/.git/HEAD",
            ".aicomm/identity.key",
            ".AICOMM./replica.db",
            ".env",
            ".env ",
            ".env.",
            ".env.local",
            ".ENV.prod.",
            "sub/.env.secret",
        ] {
            let err = canonical_lease_key(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ConsentRequired,
                "expected ConsentRequired for {bad:?}, got {err:?}"
            );
        }

        // Safe lookalikes remain allowed.
        for ok in [".gitignore", ".github/workflows/ci.yml", "docs/env.md"] {
            assert!(canonical_lease_key(ok).is_ok(), "expected Ok for {ok}");
        }
    }
}
