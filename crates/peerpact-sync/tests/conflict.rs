//! Conflict sidecar tests (spec M5 step 4, §7.8).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use peerpact_proto::ErrorCode;
use peerpact_sync::{list_sidecars, parse_sidecar_name, sidecar_name, write_sidecar};

#[test]
fn sidecar_does_not_touch_original() {
    let dir = tempfile::tempdir().unwrap();
    let original = b"local version\n";
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/app.ts"), original).unwrap();

    let sidecar = write_sidecar(
        dir.path(),
        "src/app.ts",
        "mai-laptop",
        "20261204T041230Z",
        b"remote version\n",
    )
    .expect("sidecar");

    assert_eq!(
        std::fs::read(dir.path().join("src/app.ts")).unwrap(),
        original,
        "the original file must be byte-identical"
    );
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"remote version\n");
    assert!(sidecar.starts_with(dir.path()));
}

#[test]
fn sidecar_name_matches_spec() {
    assert_eq!(
        sidecar_name("src/app.ts", "mai-laptop", "20261204T041230Z"),
        "src/app.ts.conflict.mai-laptop.20261204T041230Z"
    );
}

#[test]
fn written_sidecar_is_in_the_sibling_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/app.ts"), b"x").unwrap();

    let path = write_sidecar(dir.path(), "src/app.ts", "peer1", "TS1", b"y").unwrap();
    assert_eq!(path, dir.path().join("src/app.ts.conflict.peer1.TS1"));
}

#[test]
fn a_second_write_to_the_same_sidecar_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/app.ts"), b"x").unwrap();

    write_sidecar(dir.path(), "src/app.ts", "peer1", "TS1", b"first").unwrap();
    let err = write_sidecar(dir.path(), "src/app.ts", "peer1", "TS1", b"second").unwrap_err();
    assert_eq!(err.code, ErrorCode::PathConflict);
    assert_eq!(
        std::fs::read(dir.path().join("src/app.ts.conflict.peer1.TS1")).unwrap(),
        b"first"
    );
}

#[test]
fn sidecar_for_an_escaping_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let err = write_sidecar(dir.path(), "../etc/passwd", "peer", "TS", b"x").unwrap_err();
    assert_eq!(err.code, ErrorCode::PathEscape);
    assert!(!dir.path().parent().unwrap().join("etc/passwd").exists());
}

#[test]
fn sidecar_for_a_peer_name_with_separators_stays_inside() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/app.ts"), b"x").unwrap();

    let path = write_sidecar(dir.path(), "src/app.ts", "../../evil", "TS", b"y").unwrap();
    assert!(path.starts_with(dir.path()));
    assert_eq!(path.parent(), Some(dir.path().join("src").as_path()));
}

#[test]
fn listing_finds_every_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/app.ts"), b"x").unwrap();
    std::fs::write(dir.path().join("notes.md"), b"n").unwrap();

    write_sidecar(dir.path(), "src/app.ts", "peer1", "TS1", b"a").unwrap();
    write_sidecar(dir.path(), "notes.md", "peer2", "TS2", b"b").unwrap();

    let found = list_sidecars(dir.path()).unwrap();
    assert_eq!(
        found,
        vec![
            "notes.md.conflict.peer2.TS2".to_owned(),
            "src/app.ts.conflict.peer1.TS1".to_owned()
        ]
    );
}

#[test]
fn listing_ignores_ordinary_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
    std::fs::write(dir.path().join("b.conflict"), b"b").unwrap();
    assert!(list_sidecars(dir.path()).unwrap().is_empty());
}

#[test]
fn parse_rejects_malformed_names() {
    assert!(parse_sidecar_name("a.txt").is_err());
    assert!(parse_sidecar_name("a.txt.conflict.").is_err());
    assert!(parse_sidecar_name("a.txt.conflict.peer").is_err());
    assert!(parse_sidecar_name(".conflict.peer.ts").is_err());
}
