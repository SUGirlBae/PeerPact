//! Manifest tests (spec M5 step 2, §7.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_sync::{build_manifest, build_manifest_with_config, normalize_eol, SyncConfig};

#[test]
fn hash_matches_after_lf_normalization() {
    let crlf = b"line one\r\nline two\r\n";
    let lf = b"line one\nline two\n";
    assert_eq!(&*normalize_eol(crlf), &lf[..]);

    let dir = tempfile::tempdir().unwrap();
    let crlf_dir = dir.path().join("crlf");
    let lf_dir = dir.path().join("lf");
    std::fs::create_dir_all(&crlf_dir).unwrap();
    std::fs::create_dir_all(&lf_dir).unwrap();
    std::fs::write(crlf_dir.join("notes.txt"), crlf).unwrap();
    std::fs::write(lf_dir.join("notes.txt"), lf).unwrap();

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 0;
    let a = build_manifest_with_config(&crlf_dir, &config).unwrap();
    let b = build_manifest_with_config(&lf_dir, &config).unwrap();

    assert_eq!(a.hash, b.hash, "CRLF and LF must hash identically");
    assert_eq!(
        a.get("notes.txt").unwrap().blake3,
        b.get("notes.txt").unwrap().blake3
    );
}

#[test]
fn manifest_paths_are_posix_relative() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src/deep")).unwrap();
    std::fs::write(dir.path().join("src/deep/app.rs"), b"fn main() {}\n").unwrap();

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 0;
    let manifest = build_manifest_with_config(dir.path(), &config).unwrap();

    assert_eq!(manifest.entries.len(), 1);
    let entry = manifest.entries.first().unwrap();
    assert_eq!(entry.rel_path, "src/deep/app.rs");
    assert!(!entry.rel_path.contains('\\'));
    assert!(!entry.rel_path.starts_with('/'));
}

#[test]
fn debounce_skips_a_freshly_written_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("fresh.txt"), b"still being written").unwrap();

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 60_000;
    let manifest = build_manifest_with_config(dir.path(), &config).unwrap();
    assert!(
        manifest.is_empty(),
        "a file younger than debounce must be skipped"
    );

    config.sync.debounce_ms = 0;
    let manifest = build_manifest_with_config(dir.path(), &config).unwrap();
    assert_eq!(manifest.entries.len(), 1);
}

#[test]
fn excluded_directories_are_pruned() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    std::fs::write(dir.path().join("target/debug/app"), b"binary").unwrap();
    std::fs::write(dir.path().join("keep.rs"), b"fn x() {}\n").unwrap();

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 0;
    let manifest = build_manifest_with_config(dir.path(), &config).unwrap();
    let paths: Vec<&str> = manifest
        .entries
        .iter()
        .map(|e| e.rel_path.as_str())
        .collect();
    assert_eq!(paths, vec!["keep.rs"]);
}

#[test]
fn manifest_is_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["b.txt", "a.txt", "c/d.txt"] {
        let path = dir.path().join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, name.as_bytes()).unwrap();
    }

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 0;
    let first = build_manifest_with_config(dir.path(), &config).unwrap();
    let second = build_manifest_with_config(dir.path(), &config).unwrap();
    assert_eq!(first, second);
    let paths: Vec<&str> = first.entries.iter().map(|e| e.rel_path.as_str()).collect();
    assert_eq!(paths, vec!["a.txt", "b.txt", "c/d.txt"]);
}

#[test]
fn mode_preserved_in_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("build.sh");
    std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 0;
    let manifest = build_manifest_with_config(dir.path(), &config).unwrap();
    let entry = manifest.get("build.sh").unwrap();

    #[cfg(unix)]
    assert_eq!(entry.mode, 0o755);
    #[cfg(not(unix))]
    assert_eq!(entry.mode, 0o644);
}

#[test]
fn missing_root_is_a_path_escape() {
    let dir = tempfile::tempdir().unwrap();
    let err = build_manifest(&dir.path().join("does-not-exist")).unwrap_err();
    assert_eq!(err.code, peerpact_proto::ErrorCode::PathEscape);
}

#[test]
fn entry_hash_is_blake3_of_normalised_content() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("x.txt"), b"abc\r\ndef\r\n").unwrap();

    let mut config = SyncConfig::default();
    config.sync.debounce_ms = 0;
    let manifest = build_manifest_with_config(dir.path(), &config).unwrap();
    let entry = manifest.get("x.txt").unwrap();
    assert_eq!(
        entry.blake3,
        blake3::hash(b"abc\ndef\n").to_hex().to_string()
    );
    assert_eq!(entry.size_bytes, 8);
}

#[test]
fn peerpact_dir_never_enters_manifest_even_when_secrets_included() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".peerpact/blobs")).unwrap();
    std::fs::write(dir.path().join(".peerpact/identity.key"), b"secret-key").unwrap();
    std::fs::write(dir.path().join(".peerpact/replica.db"), b"sqlite-db").unwrap();
    std::fs::write(dir.path().join(".peerpact/blobs/abc"), b"blob").unwrap();
    std::fs::write(dir.path().join("src.rs"), b"fn main() {}\n").unwrap();

    let mut default_cfg = SyncConfig::default();
    default_cfg.sync.debounce_ms = 0;
    let manifest_default = build_manifest_with_config(dir.path(), &default_cfg).unwrap();
    let default_paths: Vec<&str> = manifest_default
        .entries
        .iter()
        .map(|e| e.rel_path.as_str())
        .collect();
    assert_eq!(default_paths, vec!["src.rs"]);

    let mut secrets_on_cfg = SyncConfig::default();
    secrets_on_cfg.sync.debounce_ms = 0;
    secrets_on_cfg.secrets.include = true;
    let manifest_secrets = build_manifest_with_config(dir.path(), &secrets_on_cfg).unwrap();
    let secrets_paths: Vec<&str> = manifest_secrets
        .entries
        .iter()
        .map(|e| e.rel_path.as_str())
        .collect();
    assert_eq!(secrets_paths, vec!["src.rs"]);
}
