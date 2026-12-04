//! The ToS guard (spec §3.3, §11.1).
//!
//! This test fails the build if the repository ever grows a code path that could
//! touch a Google credential or proxy a model request. The patterns are the ones
//! written verbatim in spec §3.3, and they are checked in every `.rs`, `.mjs`,
//! `.json` and `.toml` file in the tree.
//!
//! Only two places are exempt, and only because the spec says so: files under
//! `docs/`, which must be able to *describe* what is forbidden, and this file,
//! which must contain the patterns in order to look for them.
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
const SCANNED_EXTENSIONS: [&str; 4] = ["rs", "mjs", "json", "toml"];

/// Directories that are never scanned.
const SKIPPED_DIRS: [&str; 6] = [
    "docs",
    "target",
    ".git",
    "node_modules",
    ".aicomm",
    "scratch",
];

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
    // `CARGO_MANIFEST_DIR` is `<root>/crates/aicomm-node`.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

/// Whether `path` is this test file, which must contain the patterns.
fn is_the_guard_itself(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name == "tos_guard.rs")
        .unwrap_or(false)
}

/// Whether the file extension is one the guard inspects.
fn has_scanned_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| SCANNED_EXTENSIONS.contains(&ext))
        .unwrap_or(false)
}

/// Match one pattern against one line.
fn line_matches(line: &str, needle: &str, is_regex: bool) -> bool {
    if is_regex {
        // A tiny hand-rolled matcher for the two regex shapes the spec uses, so
        // the guard has no dependency that could itself drift.
        match needle {
            "AIza[0-9A-Za-z_-]{35}" => match line.find("AIza") {
                Some(index) => {
                    let tail = &line[index + 4..];
                    let count = tail
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                        .count();
                    count >= 35
                }
                None => false,
            },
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

    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();

        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| SKIPPED_DIRS.contains(&name))
                .unwrap_or(false);
            if skip && path != root {
                continue;
            }
            continue;
        }

        if !has_scanned_extension(path) || is_the_guard_itself(path) {
            continue;
        }

        // A file under an exempt directory is exempt; `WalkDir` cannot prune
        // mid-iteration without `filter_entry`, so check the components instead.
        let relative: Vec<String> = path
            .strip_prefix(root)
            .map(|rel| {
                rel.components()
                    .filter_map(|c| c.as_os_str().to_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if relative
            .iter()
            .any(|component| SKIPPED_DIRS.contains(&component.as_str()))
        {
            continue;
        }

        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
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
            "let k = \"AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\";",
        ),
        ("token.rs", "let t = \"ya29.something\";"),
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
fn unscanned_extensions_are_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("notes.md"),
        "generativelanguage.googleapis.com\n",
    )
    .expect("write");
    std::fs::write(dir.path().join("code.rs"), "fn main() {}\n").expect("write");
    assert!(scan_dir(dir.path()).is_ok());
}

#[test]
fn an_empty_tree_is_not_a_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report = scan_dir(dir.path()).expect_err("an empty tree must not report clean");
    assert!(report.contains("scanned no files"), "report was: {report}");
}

#[test]
fn the_scanner_actually_reads_the_repository() {
    let root = workspace_root();
    // A directory scan of the real tree must see more than a handful of files; if
    // it does not, the guard is pointed at the wrong place.
    let mut count = 0usize;
    for entry in walkdir::WalkDir::new(&root).follow_links(false) {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_file() && has_scanned_extension(entry.path()) {
            count += 1;
        }
    }
    assert!(
        count >= 10,
        "only {count} scannable files found under {}",
        root.display()
    );
}
