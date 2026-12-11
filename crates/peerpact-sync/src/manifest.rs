//! Line-ending normalisation and the workspace manifest (spec §7.4, §7.5).
//!
//! A manifest is the list of what a workspace contains, hashed so two replicas
//! can find the difference without moving the bytes. Two rules make it portable:
//!
//! 1. Paths are POSIX relative. `C:\proj\a.rs` and `/home/dev/proj/a.rs` both
//!    become `a.rs`, which is what makes C: and D: able to share a project.
//! 2. Content is hashed after CRLF → LF normalisation. Without it, every file a
//!    Windows editor has touched would look different from the same file on
//!    Linux and sync would never converge.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use peerpact_proto::{ErrorCode, ProtoError};
use walkdir::WalkDir;

use crate::config::SyncConfig;

/// One file in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// POSIX relative path inside the binding root.
    pub rel_path: String,
    /// Size in bytes, after line-ending normalisation.
    pub size_bytes: u64,
    /// Permission bits; `0o644` on platforms without a mode.
    pub mode: u32,
    /// BLAKE3 hex digest of the normalised content.
    pub blake3: String,
    /// Modification time, milliseconds since the Unix epoch.
    pub mtime_ms: i64,
}

/// A workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Files, sorted by `rel_path`.
    pub entries: Vec<ManifestEntry>,
    /// BLAKE3 hex digest over every entry.
    pub hash: String,
}

impl Manifest {
    /// Build a manifest from already-collected entries.
    #[must_use]
    pub fn from_entries(mut entries: Vec<ManifestEntry>) -> Self {
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let hash = manifest_hash(&entries);
        Self { entries, hash }
    }

    /// Whether the manifest has no files.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry for `rel_path`, if present.
    #[must_use]
    pub fn get(&self, rel_path: &str) -> Option<&ManifestEntry> {
        self.entries
            .binary_search_by(|entry| entry.rel_path.as_str().cmp(rel_path))
            .ok()
            .and_then(|idx| self.entries.get(idx))
    }
}

/// Hash a manifest: BLAKE3 over `rel_path \0 blake3 \0 mode \n` per entry, in
/// sorted order.
#[must_use]
pub fn manifest_hash(entries: &[ManifestEntry]) -> String {
    let mut hasher = blake3::Hasher::new();
    for entry in entries {
        hasher.update(entry.rel_path.as_bytes());
        hasher.update(&[0]);
        hasher.update(entry.blake3.as_bytes());
        hasher.update(&[0]);
        hasher.update(&entry.mode.to_be_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

/// Convert CRLF to LF, leaving every other byte alone.
///
/// A lone `\r` (old Mac line endings, or a literal carriage return inside a
/// binary) is preserved: only the two-byte sequence `\r\n` is a line ending on
/// either platform this project syncs between.
#[must_use]
pub fn normalize_eol(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.windows(2).any(|pair| pair == b"\r\n") {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'\r' && bytes.get(idx + 1) == Some(&b'\n') {
            out.push(b'\n');
            idx += 2;
        } else {
            out.push(byte);
            idx += 1;
        }
    }
    Cow::Owned(out)
}

/// Build a manifest of `root` using the default exclusion rules.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when `root` cannot be read, and
/// [`ErrorCode::SymlinkRefused`] when a symlink is present and symlinks are not
/// enabled.
pub fn build_manifest(root: &Path) -> Result<Manifest, ProtoError> {
    build_manifest_with_config(root, &SyncConfig::default())
}

/// Build a manifest of `root` honouring `config`.
///
/// Directories are pruned as soon as they match an exclusion, so `target/` is
/// never walked. Files whose modification time is younger than
/// `config.sync.debounce_ms` are skipped: a file still being written has a
/// size that is about to change, and syncing it would send half a file.
///
/// # Errors
///
/// Returns [`ErrorCode::PathEscape`] when `root` cannot be read,
/// [`ErrorCode::SymlinkRefused`] for a symlink when symlinks are disabled, and
/// [`ErrorCode::HashMismatch`] when a filename is not valid UTF-8.
pub fn build_manifest_with_config(
    root: &Path,
    config: &SyncConfig,
) -> Result<Manifest, ProtoError> {
    let metadata = std::fs::metadata(root).map_err(|e| {
        ProtoError::new(
            ErrorCode::PathEscape,
            format!("cannot read workspace root {}: {e}", root.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(ProtoError::new(
            ErrorCode::PathEscape,
            format!("workspace root {} is not a directory", root.display()),
        ));
    }

    let now_ms = now_ms();
    let mut entries = Vec::new();

    for item in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            // Prune excluded directories before descending into them.
            if entry.file_type().is_dir() && entry.depth() > 0 {
                return !config.is_excluded_relative(entry.path(), root);
            }
            true
        })
    {
        let entry = item.map_err(|e| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("walk failed under {}: {e}", root.display()),
            )
        })?;
        if entry.depth() == 0 {
            continue;
        }
        let file_type = entry.file_type();

        if file_type.is_symlink() && !config.sync.allow_symlinks {
            return Err(ProtoError::new(
                ErrorCode::SymlinkRefused,
                format!("symlink at {}", entry.path().display()),
            ));
        }

        if !file_type.is_file() {
            continue;
        }

        let rel_path = relative_posix(root, entry.path()).ok_or_else(|| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("{} is outside {}", entry.path().display(), root.display()),
            )
        })?;

        if config.is_excluded(&rel_path) {
            continue;
        }

        let file_meta = entry.metadata().map_err(|e| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("cannot stat {}: {e}", entry.path().display()),
            )
        })?;

        let mtime_ms = file_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);

        // Debounce: a file touched less than the debounce window ago may still
        // be growing, so leave it for the next pass.
        if config.sync.debounce_ms > 0
            && now_ms.saturating_sub(mtime_ms) < config.sync.debounce_ms as i64
        {
            continue;
        }

        let raw = std::fs::read(entry.path()).map_err(|e| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("cannot read {}: {e}", entry.path().display()),
            )
        })?;
        let normalized = normalize_eol(&raw);
        let digest = blake3::hash(&normalized).to_hex().to_string();
        let size_bytes = u64::try_from(normalized.len()).unwrap_or(u64::MAX);
        let mode = mode_of(&file_meta);

        entries.push(ManifestEntry {
            rel_path,
            size_bytes,
            mode,
            blake3: digest,
            mtime_ms,
        });
    }

    Ok(Manifest::from_entries(entries))
}

/// The permission bits of a file, or `0o644` where the platform has no mode.
#[must_use]
pub fn mode_of(metadata: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _unused = metadata;
        0o644
    }
}

/// `path` as a POSIX relative path below `root`.
#[must_use]
pub fn relative_posix(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(part.to_str()?.to_owned()),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

/// Join a validated POSIX relative path onto `root`.
#[must_use]
pub fn join_posix(root: &Path, rel_path: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in rel_path.split('/') {
        if !part.is_empty() {
            out.push(part);
        }
    }
    out
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn normalize_eol_rewrites_crlf() {
        assert_eq!(&*normalize_eol(b"a\r\nb\r\n"), b"a\nb\n");
    }

    #[test]
    fn normalize_eol_borrows_when_clean() {
        let input = b"a\nb\n";
        assert!(matches!(normalize_eol(input), Cow::Borrowed(_)));
    }

    #[test]
    fn normalize_eol_keeps_lone_carriage_returns() {
        assert_eq!(&*normalize_eol(b"a\rb\r\n"), b"a\rb\n");
    }

    #[test]
    fn normalize_eol_handles_empty_and_trailing_cr() {
        assert!(normalize_eol(b"").is_empty());
        assert_eq!(&*normalize_eol(b"x\r"), b"x\r");
        assert_eq!(&*normalize_eol(b"x\r\n"), b"x\n");
    }

    #[test]
    fn manifest_hash_is_order_independent() {
        let a = ManifestEntry {
            rel_path: "a.txt".into(),
            size_bytes: 1,
            mode: 0o644,
            blake3: "aa".into(),
            mtime_ms: 0,
        };
        let b = ManifestEntry {
            rel_path: "b.txt".into(),
            size_bytes: 1,
            mode: 0o644,
            blake3: "bb".into(),
            mtime_ms: 0,
        };
        let first = Manifest::from_entries(vec![a.clone(), b.clone()]);
        let second = Manifest::from_entries(vec![b, a]);
        assert_eq!(first.hash, second.hash);
        assert_eq!(first.entries.first().unwrap().rel_path, "a.txt");
    }

    #[test]
    fn manifest_hash_changes_with_content() {
        let entry = ManifestEntry {
            rel_path: "a.txt".into(),
            size_bytes: 1,
            mode: 0o644,
            blake3: "aa".into(),
            mtime_ms: 0,
        };
        let mut changed = entry.clone();
        changed.blake3 = "ab".into();
        assert_ne!(
            Manifest::from_entries(vec![entry.clone()]).hash,
            Manifest::from_entries(vec![changed]).hash
        );
    }

    #[test]
    fn join_posix_ignores_empty_components() {
        let joined = join_posix(Path::new("/tmp/root"), "a//b/c.txt");
        assert_eq!(joined, Path::new("/tmp/root/a/b/c.txt"));
    }
}
