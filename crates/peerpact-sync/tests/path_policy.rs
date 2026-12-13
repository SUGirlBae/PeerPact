//! Path policy tests (spec M5 step 3, §7.5). The 20 mandatory cases plus
//! symlink handling.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use peerpact_proto::ErrorCode;
use peerpact_sync::{
    detect_case_collisions, is_git_internal_path, is_secret_path, normalize_rel_path,
    validate_rel_path, validate_rel_path_with, PathPolicy, SyncConfig,
};

fn root() -> &'static Path {
    Path::new("/tmp/ws")
}

fn code(path: &str) -> ErrorCode {
    validate_rel_path(root(), path).unwrap_err().code
}

#[test]
fn accepts_ordinary_relative_paths() {
    for path in [
        "README.md",
        "src/app.ts",
        "src/deep/nested/file.rs",
        "a/b/c/d/e.txt",
        "notes.2026.md",
    ] {
        assert!(
            validate_rel_path(root(), path).is_ok(),
            "{path} should be accepted"
        );
    }
}

#[test]
fn traversal_is_path_escape() {
    assert_eq!(code("../etc/passwd"), ErrorCode::PathEscape);
    assert_eq!(code("../../x"), ErrorCode::PathEscape);
    assert_eq!(code("a/../../b"), ErrorCode::PathEscape);
    assert_eq!(code("src/../../etc/shadow"), ErrorCode::PathEscape);
}

#[test]
fn absolute_paths_are_path_escape() {
    assert_eq!(code("/etc/passwd"), ErrorCode::PathEscape);
    assert_eq!(code("/"), ErrorCode::PathEscape);
    assert_eq!(code(""), ErrorCode::PathEscape);
}

#[test]
fn windows_drive_and_unc_are_refused() {
    assert_eq!(code("C:\\Windows"), ErrorCode::PathConflict);
    assert_eq!(code("C:/Windows"), ErrorCode::PathConflict);
    assert_eq!(code("\\\\?\\C:\\x"), ErrorCode::PathConflict);
    assert_eq!(code("\\\\server\\share"), ErrorCode::PathConflict);
}

#[test]
fn reserved_device_names_are_refused() {
    for name in [
        "CON",
        "con.txt",
        "aux",
        "NUL",
        "COM1",
        "LPT9",
        "nul.log",
        "AUX.rs",
        "com9.json",
    ] {
        assert_eq!(code(name), ErrorCode::PathConflict, "{name}");
    }
}

#[test]
fn reserved_names_inside_a_directory_are_refused() {
    assert_eq!(code("src/CON"), ErrorCode::PathConflict);
    assert_eq!(code("src/deep/aux.txt"), ErrorCode::PathConflict);
}

#[test]
fn forbidden_characters_are_refused() {
    for name in ["a<b", "a>b", "a\"b", "a|b", "a?b", "a*b"] {
        assert_eq!(code(name), ErrorCode::PathConflict, "{name}");
    }
    assert_eq!(code("a:b"), ErrorCode::PathConflict);
    assert_eq!(code("a\0b"), ErrorCode::PathConflict);
    assert_eq!(code("a\u{1}b"), ErrorCode::PathConflict);
}

#[test]
fn trailing_dot_and_space_are_trimmed_to_a_stable_name() {
    assert_eq!(
        validate_rel_path(root(), "trailing.").unwrap(),
        root().join("trailing")
    );
    assert_eq!(
        validate_rel_path(root(), "trailing ").unwrap(),
        root().join("trailing")
    );
    assert_eq!(
        validate_rel_path(root(), "src/app.ts.").unwrap(),
        root().join("src/app.ts")
    );
}

#[test]
fn strict_policy_refuses_a_trailing_dot() {
    let strict = PathPolicy {
        trim_trailing: false,
        ..PathPolicy::default()
    };
    let err = validate_rel_path_with(root(), "trailing.", &strict).unwrap_err();
    assert_eq!(err.code, ErrorCode::PathConflict);
}

#[test]
fn case_collisions_are_reported() {
    let err = detect_case_collisions(&["README.md".into(), "readme.md".into()]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PathConflict);
    assert!(err.detail.contains("README.md") && err.detail.contains("readme.md"));
}

#[test]
fn distinct_paths_do_not_collide() {
    assert!(detect_case_collisions(&[
        "README.md".into(),
        "src/App.ts".into(),
        "docs/readme.md".into()
    ])
    .is_ok());
}

#[test]
fn returned_path_is_always_inside_the_root() {
    let inside = validate_rel_path(root(), "a/b/c.txt").unwrap();
    assert!(inside.starts_with(root()));
}

#[test]
fn dot_segments_are_collapsed() {
    assert_eq!(
        validate_rel_path(root(), "./src/./app.ts").unwrap(),
        root().join("src/app.ts")
    );
    assert_eq!(
        validate_rel_path(root(), "src//app.ts").unwrap(),
        root().join("src/app.ts")
    );
}

#[cfg(unix)]
#[test]
fn symlink_refused_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real.txt");
    std::fs::write(&target, b"x").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("link.txt")).unwrap();

    let err = validate_rel_path(dir.path(), "link.txt").unwrap_err();
    assert_eq!(err.code, ErrorCode::SymlinkRefused);

    let allowed = validate_rel_path_with(dir.path(), "link.txt", &PathPolicy::allowing_symlinks())
        .expect("explicit opt-in permits a symlink");
    assert!(allowed.starts_with(dir.path()));
}

#[cfg(unix)]
#[test]
fn symlink_in_a_directory_component_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real_dir = dir.path().join("real");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::write(real_dir.join("f.txt"), b"x").unwrap();
    std::os::unix::fs::symlink(&real_dir, dir.path().join("alias")).unwrap();

    let err = validate_rel_path(dir.path(), "alias/f.txt").unwrap_err();
    assert_eq!(err.code, ErrorCode::SymlinkRefused);
}

#[test]
fn not_yet_existing_paths_still_validate() {
    let dir = tempfile::tempdir().unwrap();
    assert!(validate_rel_path(dir.path(), "will/be/created.txt").is_ok());
}

#[cfg(unix)]
#[test]
fn symlink_escaping_the_root_is_refused_before_containment_matters() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), b"x").unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();

    let err = validate_rel_path(dir.path(), "escape/secret").unwrap_err();
    assert_eq!(err.code, ErrorCode::SymlinkRefused);
}

#[test]
fn git_internal_paths_block_resolved_and_trailing_dot_space_bypasses() {
    let dir = tempfile::tempdir().unwrap();
    let policy = PathPolicy::default();

    for blocked in [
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
        "./.git/HEAD",
        "sub/.git/index",
    ] {
        let normalized = normalize_rel_path(blocked).unwrap();
        assert!(
            is_git_internal_path(&normalized),
            "normalized '{blocked}' -> {} must be blocked as git-internal",
            normalized.display()
        );
        let resolved = validate_rel_path_with(dir.path(), blocked, &policy).unwrap();
        assert!(
            is_git_internal_path(&resolved),
            "resolved '{blocked}' -> {} must be blocked as git-internal",
            resolved.display()
        );
        let rel = resolved.strip_prefix(dir.path()).unwrap();
        assert!(
            is_git_internal_path(rel),
            "stripped '{blocked}' -> {} must be blocked as git-internal",
            rel.display()
        );
    }

    assert_eq!(
        normalize_rel_path(".\\.git\\config").unwrap_err().code,
        ErrorCode::PathConflict
    );

    for allowed in [
        "src/main.rs",
        "docs/git.md",
        ".gitignore",
        ".github/workflows/ci.yml",
        "my.git",
    ] {
        let normalized = normalize_rel_path(allowed).unwrap();
        assert!(
            !is_git_internal_path(&normalized),
            "{allowed} should not be flagged as git-internal"
        );
        let resolved = validate_rel_path(dir.path(), allowed).unwrap();
        assert!(
            !is_git_internal_path(&resolved),
            "{allowed} should not be flagged as git-internal"
        );
    }
}

#[test]
fn secret_paths_block_peerpact_bypasses_and_secret_globs() {
    let dir = tempfile::tempdir().unwrap();
    let config = SyncConfig::default();

    for blocked in [
        ".peerpact",
        ".peerpact/identity.key",
        ".peerpact/replica.db",
        ".peerpact./identity.key",
        ".peerpact../identity.key",
        ".peerpact../replica.db",
        ".peerpact /replica.db",
        "sub/.peerpact/state.json",
        ".env",
        ".env.production",
        "config/.env.local",
        "keys/server.key",
        "certs/ca.pem",
        "id_ed25519",
    ] {
        let normalized = normalize_rel_path(blocked).unwrap();
        assert!(
            is_secret_path(&normalized, &config),
            "normalized '{blocked}' -> {} must be blocked as secret/internal",
            normalized.display()
        );
        let resolved = validate_rel_path(dir.path(), blocked).unwrap();
        assert!(
            is_secret_path(&resolved, &config),
            "resolved '{blocked}' -> {} must be blocked as secret/internal",
            resolved.display()
        );
        let rel = resolved.strip_prefix(dir.path()).unwrap();
        assert!(
            is_secret_path(rel, &config),
            "stripped '{blocked}' -> {} must be blocked as secret/internal",
            rel.display()
        );
    }

    assert_eq!(
        normalize_rel_path(".\\.peerpact\\identity.key")
            .unwrap_err()
            .code,
        ErrorCode::PathConflict
    );

    for allowed in [
        "src/lib.rs",
        "src/main.rs",
        "docs/git.md",
        ".gitignore",
        ".github/workflows/ci.yml",
        "README.md",
    ] {
        let normalized = normalize_rel_path(allowed).unwrap();
        assert!(
            !is_secret_path(&normalized, &config),
            "{allowed} must not be flagged as secret/internal"
        );
        let resolved = validate_rel_path(dir.path(), allowed).unwrap();
        assert!(
            !is_secret_path(&resolved, &config),
            "{allowed} must not be flagged as secret/internal"
        );
    }
}
