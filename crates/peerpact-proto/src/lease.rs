//! Pure canonicalization and policy checks for file lease keys.
//!
//! This module lives in `peerpact-proto` so `peerpact-store` can enforce the
//! canonical lease key invariant at the database boundary without depending on
//! `peerpact-sync` or the host filesystem.

use crate::error::{ErrorCode, ProtoError};

/// The seven characters Windows forbids in a filename.
pub const WINDOWS_FORBIDDEN: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

/// Reserved device names on Windows, in every case, with or without extension.
pub const WINDOWS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Secret patterns that are excluded unless the operator explicitly re-includes
/// them. `.env` itself stays excluded even then.
pub const DEFAULT_SECRET_PATTERNS: [&str; 13] = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_ed25519",
    ".peerpact/identity.key",
    "*.keystore",
    ".npmrc",
    ".pypirc",
    "credentials.json",
];

/// Whether `segment` is a reserved Windows device name, with or without an
/// extension.
#[must_use]
pub fn is_windows_reserved(segment: &str) -> bool {
    let stem = match segment.split_once('.') {
        Some((stem, _)) => stem,
        None => segment,
    };
    let upper = stem.to_ascii_uppercase();
    WINDOWS_RESERVED.contains(&upper.as_str())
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

/// Parse and validate a relative POSIX path into portable path segments.
///
/// When `trim_trailing` is `true`, trailing dots and spaces are stripped from
/// each segment so Windows and POSIX resolve to the same canonical name; when
/// `false`, any segment ending in a dot or space is refused.
///
/// # Errors
///
/// * [`ErrorCode::PathEscape`] when `raw` is empty, starts with `/`, contains a
///   `..` segment, or normalizes to an empty path.
/// * [`ErrorCode::PathConflict`] when `raw` contains NUL/control characters,
///   `\`, `:`, any [`WINDOWS_FORBIDDEN`] character, a pure dot/space segment
///   (such as `"..."`), a [`WINDOWS_RESERVED`] device name, or (when
///   `trim_trailing` is `false`) a trailing dot or space.
pub fn normalize_portable_segments(
    raw: &str,
    trim_trailing: bool,
) -> Result<Vec<&str>, ProtoError> {
    if raw.is_empty() {
        return Err(ProtoError::new(ErrorCode::PathEscape, "path is empty"));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            "path contains NUL or control characters",
        ));
    }
    if raw.contains('\\') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("path {raw} contains a backslash"),
        ));
    }
    if raw.starts_with('/') {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("path {raw} is absolute"),
        ));
    }
    if raw.contains(':') {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("path {raw} contains a colon"),
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for raw_part in raw.split('/') {
        if raw_part == "." {
            continue;
        }
        if raw_part == ".." || raw_part.trim_end_matches(' ') == ".." {
            return Err(ProtoError::new(
                ErrorCode::PathEscape,
                format!("path {raw} contains a parent reference"),
            ));
        }
        let trimmed = raw_part.trim_end_matches(['.', ' ']);
        let was_trimmed = trimmed.len() != raw_part.len();
        if trimmed.is_empty() {
            if raw_part.is_empty() {
                continue;
            }
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("path segment '{raw_part}' names nothing after trimming"),
            ));
        }
        let part = if trim_trailing { trimmed } else { raw_part };
        if !trim_trailing && was_trimmed {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("path segment '{raw_part}' ends with a dot or space"),
            ));
        }
        if part.chars().any(|c| WINDOWS_FORBIDDEN.contains(&c)) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("path segment '{raw_part}' contains a character Windows forbids"),
            ));
        }
        if is_windows_reserved(part) {
            return Err(ProtoError::new(
                ErrorCode::PathConflict,
                format!("path segment '{raw_part}' is a reserved device name on Windows"),
            ));
        }
        segments.push(part);
    }

    if segments.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("path {raw} names nothing after normalization"),
        ));
    }

    Ok(segments)
}

/// Canonicalize a relative path into a portable forward-slash lease key and
/// reject unsafe or forbidden paths.
///
/// # Errors
///
/// * [`ErrorCode::PathEscape`] when `raw` is empty, starts with `/`, contains a
///   `..` segment, or normalizes to an empty path.
/// * [`ErrorCode::PathConflict`] when `raw` contains NUL/control characters,
///   `\`, `:`, any [`WINDOWS_FORBIDDEN`] character, a pure dot/space segment, or
///   a [`WINDOWS_RESERVED`] device name.
/// * [`ErrorCode::ConsentRequired`] when any normalized segment is `.git` or
///   `.peerpact` (ASCII case-insensitive), or when the path matches `.env`,
///   `.env.*`, or [`DEFAULT_SECRET_PATTERNS`] (ASCII case-insensitive).
pub fn canonical_lease_key(raw: &str) -> Result<String, ProtoError> {
    let segments = normalize_portable_segments(raw, true)?;
    for &seg in &segments {
        if seg.eq_ignore_ascii_case(".git") || seg.eq_ignore_ascii_case(".peerpact") {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("lease path {raw} targets forbidden internal directory {seg}"),
            ));
        }
    }

    let canonical = segments.join("/");
    if let Some(&basename) = segments.last() {
        let lower_base = basename.to_ascii_lowercase();
        let lower_canon = canonical.to_ascii_lowercase();
        if lower_base == ".env"
            || lower_base.starts_with(".env.")
            || DEFAULT_SECRET_PATTERNS
                .iter()
                .any(|pat| glob_match(pat, &lower_base) || glob_match(pat, &lower_canon))
        {
            return Err(ProtoError::new(
                ErrorCode::ConsentRequired,
                format!("lease path {raw} targets forbidden secret file {basename}"),
            ));
        }
    }

    Ok(canonical)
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
    fn rejects_empty_absolute_and_traversal_as_path_escape() {
        for bad in [
            "",
            ".",
            "./",
            "./.",
            "/etc/passwd",
            "/abs",
            "../etc/passwd",
            "../x",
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
    fn rejects_control_pure_dots_backslash_colon_and_windows_names_as_path_conflict() {
        for bad in [
            "...",
            "a/.../b",
            "a\0b",
            "a\nb",
            "a\x1fb",
            "src\\foo.rs",
            "a\\b",
            "C:/x",
            "C:foo",
            "C:x",
            "a:b",
            "a<b>c",
            "a\"b|c?d*e",
            "CON",
            "con.txt",
            "NUL.txt",
            "src/COM1",
            "src/LPT9.log",
        ] {
            let err = canonical_lease_key(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::PathConflict,
                "expected PathConflict for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_git_peerpact_env_and_default_secret_patterns_as_consent_required() {
        for bad in [
            ".git/config",
            ".git",
            ".GIT/hooks/pre-commit",
            ".git.../config",
            ".git ./config",
            "nested/.git/HEAD",
            ".peerpact/identity.key",
            ".peerpact/id",
            ".PEERPACT./replica.db",
            ".env",
            ".env ",
            ".env.",
            ".env.local",
            ".ENV.prod.",
            "sub/.env.secret",
            "secrets.pem",
            "SECRETS.PEM",
            "certs/server.key",
            "cert.p12",
            "cert.pfx",
            "id_rsa",
            "keys/id_ed25519",
            "app.keystore",
            ".npmrc",
            ".pypirc",
            "credentials.json",
            "sub/credentials.json",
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

    #[test]
    fn normalize_portable_segments_matches_canonical_lease_key_for_syntax_errors() {
        let cases = [
            ("../x", Err(ErrorCode::PathEscape)),
            ("/abs", Err(ErrorCode::PathEscape)),
            ("", Err(ErrorCode::PathEscape)),
            (".", Err(ErrorCode::PathEscape)),
            (".. /foo", Err(ErrorCode::PathEscape)),
            ("a\\b", Err(ErrorCode::PathConflict)),
            ("C:x", Err(ErrorCode::PathConflict)),
            ("CON", Err(ErrorCode::PathConflict)),
            ("NUL.txt", Err(ErrorCode::PathConflict)),
            ("a<b>c", Err(ErrorCode::PathConflict)),
            ("...", Err(ErrorCode::PathConflict)),
            ("a/.../b", Err(ErrorCode::PathConflict)),
            ("a\0b", Err(ErrorCode::PathConflict)),
            ("a\nb", Err(ErrorCode::PathConflict)),
            ("a\x1fb", Err(ErrorCode::PathConflict)),
            ("src/foo.rs.", Ok("src/foo.rs")),
            ("./src//foo.rs", Ok("src/foo.rs")),
        ];
        for (input, expected) in cases {
            let seg_res = normalize_portable_segments(input, true).map(|s| s.join("/"));
            let key_res = canonical_lease_key(input);
            match expected {
                Ok(canon) => {
                    assert_eq!(seg_res.as_deref(), Ok(canon), "input={input}");
                    assert_eq!(key_res.as_deref(), Ok(canon), "input={input}");
                }
                Err(code) => {
                    assert_eq!(seg_res.unwrap_err().code, code, "input={input}");
                    assert_eq!(key_res.unwrap_err().code, code, "input={input}");
                }
            }
        }
    }
}
