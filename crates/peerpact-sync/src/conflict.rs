//! Non-destructive conflict handling (spec §7.8, D9).
//!
//! When two peers write the same path and neither holds the lease, the arriving
//! bytes go to a sidecar named
//! `<file>.conflict.<peer>.<timestamp>` and the original file is not touched.
//!
//! That naming is the whole design: the original stays exactly as the local user
//! left it, the incoming version stays exactly as the peer sent it, and the
//! decision of which to keep belongs to a human. Last-write-wins is cheaper and
//! loses work; a hard lock is simpler and stalls a pipeline whenever one peer
//! goes offline.

use std::path::{Path, PathBuf};

use peerpact_proto::{ErrorCode, ProtoError};

use crate::path_policy::validate_rel_path;

/// The marker that separates a file name from its conflict descriptor.
pub const CONFLICT_MARKER: &str = ".conflict.";

/// Build the sidecar name for `rel_path` without touching the filesystem.
///
/// `peer` is sanitised to a single path segment: anything that is not
/// alphanumeric, `-` or `_` becomes `-`, so a peer display name cannot inject a
/// directory separator.
#[must_use]
pub fn sidecar_name(rel_path: &str, peer: &str, ts: &str) -> String {
    let safe_peer: String = peer
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let safe_ts: String = ts
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    format!("{rel_path}{CONFLICT_MARKER}{safe_peer}.{safe_ts}")
}

/// Split a sidecar name back into `(original_rel_path, peer, timestamp)`.
///
/// # Errors
///
/// Returns [`ErrorCode::PathConflict`] when `name` is not a sidecar name.
pub fn parse_sidecar_name(name: &str) -> Result<(String, String, String), ProtoError> {
    let Some((original, rest)) = name.rsplit_once(CONFLICT_MARKER) else {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("{name} is not a conflict sidecar"),
        ));
    };
    let (peer, ts) = rest.rsplit_once('.').ok_or_else(|| {
        ProtoError::new(
            ErrorCode::PathConflict,
            format!("{name} has no peer/timestamp suffix"),
        )
    })?;
    if original.is_empty() || peer.is_empty() || ts.is_empty() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("{name} has an empty segment"),
        ));
    }
    Ok((original.to_owned(), peer.to_owned(), ts.to_owned()))
}

/// Write `bytes` to a sidecar next to `rel_path`, leaving the original untouched.
///
/// Returns the absolute path of the sidecar that was written.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when `rel_path` escapes `root` (checked with
/// the full path policy, so a crafted peer name cannot reach outside either), and
/// [`ErrorCode::HashMismatch`] when the file cannot be written.
pub fn write_sidecar(
    root: &Path,
    rel_path: &str,
    peer: &str,
    ts: &str,
    bytes: &[u8],
) -> Result<PathBuf, ProtoError> {
    // Validate the original path first: the sidecar is named after it, so an
    // escaping original would produce an escaping sidecar.
    // Validate the original too: a sidecar is useless if the path it stands for
    // would itself be refused.
    let original = validate_rel_path(root, rel_path)?;
    let name = sidecar_name(rel_path, peer, ts);
    let path = validate_rel_path(root, &name)?;
    debug_assert!(path.starts_with(root));

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("cannot create {}: {e}", parent.display()),
            )
        })?;
    }

    // Refuse to clobber an earlier sidecar from the same peer and timestamp: that
    // would be a silent overwrite of a conflict record.
    if std::fs::metadata(&path).is_ok() {
        return Err(ProtoError::new(
            ErrorCode::PathConflict,
            format!("sidecar {} already exists", path.display()),
        ));
    }

    std::fs::write(&path, bytes).map_err(|e| {
        ProtoError::new(
            ErrorCode::HashMismatch,
            format!("cannot write {}: {e}", path.display()),
        )
    })?;

    debug_assert!(path.starts_with(root));
    debug_assert!(original.starts_with(root));
    Ok(path)
}

/// Every conflict sidecar under `root`, as POSIX relative paths, sorted.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when `root` cannot be walked.
pub fn list_sidecars(root: &Path) -> Result<Vec<String>, ProtoError> {
    let mut out = Vec::new();
    for item in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = item.map_err(|e| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("walk failed under {}: {e}", root.display()),
            )
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(rel) = crate::manifest::relative_posix(root, entry.path()) else {
            continue;
        };
        if rel.contains(CONFLICT_MARKER) && parse_sidecar_name(&rel).is_ok() {
            out.push(rel);
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_name_matches_the_spec_example() {
        assert_eq!(
            sidecar_name("src/app.ts", "mai-laptop", "20261204T041230Z"),
            "src/app.ts.conflict.mai-laptop.20261204T041230Z"
        );
    }

    #[test]
    fn sidecar_name_sanitises_the_peer() {
        assert_eq!(
            sidecar_name("a.txt", "../../etc", "T1"),
            "a.txt.conflict.------etc.T1"
        );
        assert!(!sidecar_name("a.txt", "../x", "T1").contains('/'));
    }

    #[test]
    fn parse_roundtrips() {
        let name = sidecar_name("src/app.ts", "mai-laptop", "20261204T041230Z");
        let (original, peer, ts) = parse_sidecar_name(&name).unwrap();
        assert_eq!(original, "src/app.ts");
        assert_eq!(peer, "mai-laptop");
        assert_eq!(ts, "20261204T041230Z");
    }

    #[test]
    fn parse_rejects_a_plain_file() {
        assert!(parse_sidecar_name("src/app.ts").is_err());
        assert!(parse_sidecar_name("app.ts.conflict.").is_err());
        assert!(parse_sidecar_name("app.ts.conflict.peer").is_err());
    }

    #[test]
    fn path_with_dots_still_parses() {
        let name = sidecar_name("a/b/c.tar.gz", "peer-1", "TS");
        let (original, peer, ts) = parse_sidecar_name(&name).unwrap();
        assert_eq!(original, "a/b/c.tar.gz");
        assert_eq!(peer, "peer-1");
        assert_eq!(ts, "TS");
    }
}
