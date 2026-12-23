//! The ToS guard (spec §3.3, §11.1).
//!
//! This test fails the build if the repository ever grows a code path that could
//! touch a Google credential or proxy a model request. The patterns are the ones
//! written verbatim in spec §3.3, and they are checked across source, script,
//! config, markdown, container, and web files in the tree.
//!
//! Only two places are exempt, and only because the spec says so: files under
//! top-level `docs/`, which must be able to *describe* what is forbidden, and
//! this file, which must contain the patterns in order to look for them.
//!
//! The second test is the one that keeps the first honest. A scanner that has
//! silently stopped scanning (`repo_is_clean` passing because it read no files at
//! all) is indistinguishable from a clean repository, so the scanner is proven to
//! catch a planted violation before its verdict on the real tree is trusted.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// The forbidden patterns, verbatim from spec §3.3.
///
/// Each entry is `(needle, is_regex)`. The three literal hostnames and the two
/// environment variable names are plain substrings; the API-key, access-token and
/// model-endpoint patterns are regexes.
const FORBIDDEN: [(&str, bool); 9] = [
    ("oauth2.google.com", false),
    ("accounts.google.com/o/oauth2", false),
    ("generativelanguage.googleapis.com", false),
    ("AIza[0-9A-Za-z_-]{35}", true),
    (r"ya29\.", true),
    ("/v1beta/models", false),
    ("/v1/models", false),
    ("GEMINI_API_KEY", false),
    ("GOOGLE_APPLICATION_CREDENTIALS", false),
];

/// File extensions the guard inspects.
const SCANNED_EXTENSIONS: [&str; 21] = [
    "rs", "mjs", "js", "ts", "tsx", "jsx", "json", "toml", "yml", "yaml", "sh", "bash", "ps1",
    "cmd", "bat", "py", "md", "html", "css", "svg", "env",
];

/// Extensionless special filenames the guard inspects.
const SPECIAL_FILENAMES: [&str; 5] = [
    "Dockerfile",
    "Containerfile",
    ".dockerignore",
    ".gitignore",
    ".gitattributes",
];

/// Top-level-only directories that are never scanned.
const TOP_LEVEL_SKIPPED_DIRS: [&str; 3] = ["docs", "target", "scratch"];

/// Directories that are never scanned at any depth.
const ALWAYS_SKIPPED_DIRS: [&str; 3] = [".git", "node_modules", ".peerpact"];

/// A violation found by the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The file the pattern was found in.
    pub path: PathBuf,
    /// The pattern that matched.
    pub pattern: String,
    /// The 1-based line number.
    pub line: usize,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{} contains forbidden pattern {}",
            self.path.display(),
            self.line,
            self.pattern
        )
    }
}

/// The workspace root, derived from this test binary's location.
fn workspace_root() -> PathBuf {
    // `CARGO_MANIFEST_DIR` is `<root>/crates/peerpact-node`.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

/// Whether `path` is the one root-relative guard file, which must contain the patterns.
fn is_the_guard_itself(path: &Path, root: &Path) -> bool {
    path.strip_prefix(root)
        .map(|relative| relative == Path::new("crates/peerpact-node/tests/tos_guard.rs"))
        .unwrap_or(false)
}

/// Whether `entry` is a directory the guard must not descend into.
///
/// `continue`-ing on a directory entry does not stop `WalkDir` from walking
/// into it, so `target/` was fully traversed before its files were discarded —
/// which on a drvfs mount took minutes. `filter_entry` prunes the branch itself.
fn is_skipped_dir(entry: &walkdir::DirEntry, root: &Path) -> bool {
    if !entry.file_type().is_dir() || entry.path() == root {
        return false;
    }
    let Some(name) = entry.file_name().to_str() else {
        return false;
    };
    if ALWAYS_SKIPPED_DIRS.contains(&name) {
        return true;
    }
    TOP_LEVEL_SKIPPED_DIRS.contains(&name) && entry.path() == root.join(name)
}

/// Whether the file extension is one the guard inspects.
fn has_scanned_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| SCANNED_EXTENSIONS.contains(&ext))
        .unwrap_or(false)
}

/// Whether the filename is an extensionless or dotenv special file the guard inspects.
fn is_special_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| {
            SPECIAL_FILENAMES.contains(&name) || name == ".env" || name.starts_with(".env.")
        })
        .unwrap_or(false)
}

/// Whether `path` should be scanned by the ToS guard.
fn is_scanned_file(path: &Path) -> bool {
    has_scanned_extension(path) || is_special_filename(path)
}

/// Match one pattern against one line.
fn line_matches(line: &str, needle: &str, is_regex: bool) -> bool {
    if is_regex {
        // A tiny hand-rolled matcher for the two regex shapes the spec uses, so
        // the guard has no dependency that could itself drift.
        match needle {
            "AIza[0-9A-Za-z_-]{35}" => line.match_indices("AIza").any(|(index, _)| {
                let tail = &line[index + 4..];
                let count = tail
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .count();
                count >= 35
            }),
            r"ya29\." => line.contains("ya29."),
            _ => false,
        }
    } else {
        line.contains(needle)
    }
}

/// Scan every eligible file under `root`, returning all violations.
///
/// # Errors
///
/// Returns an error string describing the first violation, so a failing test
/// prints something an operator can act on rather than a boolean.
pub fn scan_dir(root: &Path) -> Result<Vec<Violation>, String> {
    let mut violations = Vec::new();
    let mut scanned = 0usize;

    let walk = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_skipped_dir(entry, root));

    for entry in walk {
        let entry = entry.map_err(|err| {
            let path = err.path().unwrap_or(root);
            format!("failed to walk {}: {err}", path.display())
        })?;
        let path = entry.path();

        if path.is_dir() {
            continue;
        }

        if !is_scanned_file(path) || is_the_guard_itself(path, root) {
            continue;
        }

        let text = std::fs::read_to_string(path)
            .map_err(|err| format!("failed to read {} as UTF-8: {err}", path.display()))?;
        scanned += 1;

        for (index, line) in text.lines().enumerate() {
            for (needle, is_regex) in FORBIDDEN {
                if line_matches(line, needle, is_regex) {
                    violations.push(Violation {
                        path: path.to_path_buf(),
                        pattern: needle.to_owned(),
                        line: index + 1,
                    });
                }
            }
        }
    }

    if scanned == 0 {
        return Err(format!(
            "the guard scanned no files under {} — a passing verdict would be meaningless",
            root.display()
        ));
    }

    if violations.is_empty() {
        Ok(violations)
    } else {
        let rendered: Vec<String> = violations.iter().map(ToString::to_string).collect();
        Err(rendered.join("\n"))
    }
}

#[test]
fn repo_is_clean() {
    let root = workspace_root();
    assert!(
        root.join("Cargo.toml").is_file(),
        "workspace root {} does not look like the repo",
        root.display()
    );
    if let Err(report) = scan_dir(&root) {
        panic!("the repository contains a forbidden ToS pattern:\n{report}");
    }
}

#[test]
fn detects_known_violation() {
    let dir = tempfile::tempdir().expect("tempdir");

    // A Google API key shape: `AIza` plus 35 characters from the key alphabet.
    let api_key = format!("AIza{}", "A".repeat(35));
    let leak = format!("let k = \"{api_key}\";\n");
    std::fs::write(dir.path().join("leak.rs"), leak).expect("write");

    let report = scan_dir(dir.path()).expect_err("scanner must flag a known violation");
    assert!(report.contains("AIza"), "report was: {report}");
}

#[test]
fn detects_a_later_api_key_after_an_invalid_prefix_on_the_same_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let api_key = format!("AIza{}", "A".repeat(35));
    std::fs::write(
        dir.path().join("multi.rs"),
        format!("let keys = (\"AIza!\", \"{api_key}\", \"{api_key}\");\n"),
    )
    .expect("write");

    let report = scan_dir(dir.path()).expect_err("a later valid key must not be hidden");
    assert!(report.contains("multi.rs"), "report was: {report}");
    assert!(report.contains("AIza"), "report was: {report}");
}

#[test]
fn detects_every_pattern_shape() {
    let cases: [(&str, &str); 9] = [
        ("host.rs", "let u = \"https://oauth2.google.com/token\";"),
        (
            "oauth.rs",
            "let u = \"https://accounts.google.com/o/oauth2/auth\";",
        ),
        (
            "model.rs",
            "let u = \"https://generativelanguage.googleapis.com/x\";",
        ),
        (
            "key.rs",
            concat!(
                "let k = \"",
                "AI",
                "za",
                "00000000000000000000000000000000000",
                "\";"
            ),
        ),
        (
            "token.rs",
            concat!("let t = \"", "ya", "29.", "fake_fixture_0000", "\";"),
        ),
        ("beta.rs", "let p = \"/v1beta/models\";"),
        ("v1.rs", "let p = \"/v1/models\";"),
        ("env.rs", "let k = std::env::var(\"GEMINI_API_KEY\");"),
        (
            "adc.rs",
            "let k = std::env::var(\"GOOGLE_APPLICATION_CREDENTIALS\");",
        ),
    ];

    for (name, body) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(name), format!("{body}\n")).expect("write");
        // A violation is reported as `Err`, so `Err` is the pass and `Ok` is the
        // failure. Getting this the wrong way round would make the guard pass on
        // an empty result and silently stop protecting the tree.
        let report = scan_dir(dir.path())
            .err()
            .unwrap_or_else(|| panic!("scanner missed the pattern in {name}"));
        assert!(
            !report.is_empty(),
            "the report for {name} should name the pattern"
        );
    }
}

#[test]
fn docs_and_the_guard_itself_are_exempt() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("docs")).expect("docs");
    std::fs::write(
        dir.path().join("docs/security.md"),
        "never send a request to generativelanguage.googleapis.com\n",
    )
    .expect("write");
    std::fs::write(dir.path().join("src.rs"), "fn main() {}\n").expect("write");

    let empty = scan_dir(dir.path());
    // `src.rs` has no violation, so the scan reports the docs file by name only if
    // it is *not* exempt.
    assert!(
        empty.is_ok(),
        "docs must be exempt, but the scan reported: {empty:?}"
    );
}

#[test]
fn only_the_exact_root_relative_guard_is_exempt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let guard = dir.path().join("crates/peerpact-node/tests/tos_guard.rs");
    std::fs::create_dir_all(guard.parent().expect("guard parent")).expect("guard dir");
    std::fs::write(&guard, "generativelanguage.googleapis.com\n").expect("write guard");
    std::fs::write(dir.path().join("clean.rs"), "fn main() {}\n").expect("write clean");
    assert!(scan_dir(dir.path()).is_ok());

    let nested = dir.path().join("nested/tos_guard.rs");
    std::fs::create_dir_all(nested.parent().expect("nested parent")).expect("nested dir");
    std::fs::write(&nested, "generativelanguage.googleapis.com\n").expect("write nested");
    let report = scan_dir(dir.path()).expect_err("a nested basename twin must be scanned");
    assert!(
        report.replace('\\', "/").contains("nested/tos_guard.rs"),
        "report was: {report}"
    );
}

#[test]
fn walk_and_utf8_errors_are_path_qualified_failures() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing");
    let walk_report = scan_dir(&missing).expect_err("a failed walk must not look clean");
    assert!(walk_report.contains("failed to walk"), "{walk_report}");
    assert!(walk_report.contains("missing"), "{walk_report}");

    std::fs::write(dir.path().join("bad.rs"), [0xff, 0xfe, 0xfd]).expect("write invalid UTF-8");
    let read_report = scan_dir(dir.path()).expect_err("invalid UTF-8 must not be skipped");
    assert!(read_report.contains("bad.rs"), "{read_report}");
    assert!(read_report.contains("as UTF-8"), "{read_report}");
}

#[test]
fn unscanned_binary_extensions_are_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("logo.png"),
        "generativelanguage.googleapis.com\n",
    )
    .expect("write");
    std::fs::write(dir.path().join("code.rs"), "fn main() {}\n").expect("write");
    assert!(scan_dir(dir.path()).is_ok());
}

#[test]
fn scans_expanded_extensions_special_files_and_nested_docs() {
    let cases = [
        ("ci.yml", "KEY: generativelanguage.googleapis.com\n"),
        ("entrypoint.sh", "export GEMINI_API_KEY=secret\n"),
        ("README.md", "call https://oauth2.google.com/token\n"),
        ("Dockerfile", "ENV GOOGLE_APPLICATION_CREDENTIALS=/tmp/k\n"),
        (
            ".env.local",
            concat!("TOKEN=", "ya", "29.", "fake_fixture_0000\n"),
        ),
        (".gitignore", "/v1beta/models\n"),
        (
            "sub/docs/leak.md",
            "https://accounts.google.com/o/oauth2/auth\n",
        ),
        (
            "crates/x/docs/leak.rs",
            "const URL: &str = \"https://generativelanguage.googleapis.com/x\";\n",
        ),
    ];
    for (rel, body) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&target, body).expect("write");
        let report = scan_dir(dir.path())
            .err()
            .unwrap_or_else(|| panic!("scanner must flag planted violation in {rel}"));
        let normalized_report = report.replace('\\', "/");
        assert!(
            normalized_report.contains(rel),
            "report for {rel} should name file: {report}"
        );
    }

    // Root `docs/`, `target/`, and `scratch/` remain exempt, and `.git`/`node_modules`/`.peerpact` stay pruned everywhere.
    let dir = tempfile::tempdir().expect("tempdir");
    for skipped in [
        "docs/security.md",
        "target/debug/out.rs",
        "scratch/note.md",
        "sub/.git/config",
        "plugin/node_modules/pkg/index.js",
        "sub/.peerpact/config.toml",
    ] {
        let p = dir.path().join(skipped);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(&p, "generativelanguage.googleapis.com\n").expect("write");
    }
    std::fs::write(dir.path().join("clean.rs"), "fn main() {}\n").expect("write");
    assert!(scan_dir(dir.path()).is_ok());
}

#[test]
fn an_empty_tree_is_not_a_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report = scan_dir(dir.path()).expect_err("an empty tree must not report clean");
    assert!(report.contains("scanned no files"), "report was: {report}");
}

#[test]
fn the_scanner_actually_reads_the_repository() -> Result<(), String> {
    let root = workspace_root();
    // A directory scan of the real tree must see more than a handful of files; if
    // it does not, the guard is pointed at the wrong place.
    let mut count = 0usize;
    let walk = walkdir::WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_skipped_dir(entry, &root));
    for entry in walk {
        let entry = entry.map_err(|err| {
            let path = err.path().unwrap_or(&root);
            format!("failed to walk {}: {err}", path.display())
        })?;
        if entry.file_type().is_file() && is_scanned_file(entry.path()) {
            count += 1;
        }
    }
    assert!(
        count >= 10,
        "only {count} scannable files found under {}",
        root.display()
    );
    Ok(())
}
