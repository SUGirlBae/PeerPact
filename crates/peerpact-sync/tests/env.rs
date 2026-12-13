//! Environment doctor and consent-gated bootstrap tests (spec §8).
//!
//! Every test uses a mock probe, so the suite never depends on what happens to
//! be installed on the machine running it. The bootstrap tests use a mock runner
//! that records argv and replays a scripted exit code, which is how the
//! "stop at the first failure" and TOCTOU rules get exercised without executing
//! anything.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::sync::Mutex;

use peerpact_proto::ErrorCode;
use peerpact_sync::env::{
    compute_plan_sha256, detect_env_manifest, detect_rust_msrv_floor, doctor_for_manifest,
    execute_bootstrap, load_env_manifest, msrv_shortfall_warning, parse_env_manifest,
    parse_verify_command, render_env_manifest, run_doctor, version_satisfies, BootstrapError,
    CommandOutput, CommandRunner, DoctorReport, EnvError, EnvManifest, EnvStatus, ManifestSource,
    OsFamily, PendingPlan, PlanStep, ToolProbe, ToolStatus, ENV_MANIFEST_FILE,
};

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

/// A probe that answers from a table and records what it was asked.
struct MockProbe {
    versions: Vec<(&'static str, &'static str)>,
    packages: Vec<(&'static str, bool)>,
    unverifiable: bool,
}

impl MockProbe {
    fn new(versions: &[(&'static str, &'static str)]) -> Self {
        Self {
            versions: versions.to_vec(),
            packages: Vec::new(),
            unverifiable: false,
        }
    }

    fn with_packages(mut self, packages: &[(&'static str, bool)]) -> Self {
        self.packages = packages.to_vec();
        self
    }

    fn without_package_inspection(mut self) -> Self {
        self.unverifiable = true;
        self
    }
}

impl ToolProbe for MockProbe {
    fn probe_version(&self, binary: &str) -> Option<String> {
        self.versions
            .iter()
            .find(|(name, _)| *name == binary)
            .map(|(_, version)| (*version).to_owned())
    }

    fn package_installed(&self, _family: OsFamily, package: &str) -> Option<bool> {
        if self.unverifiable {
            return None;
        }
        self.packages
            .iter()
            .find(|(name, _)| *name == package)
            .map(|(_, installed)| *installed)
    }
}

/// A runner that records every argv it is given and fails where told.
struct MockRunner {
    /// Exit code to return for the step at this index, `None` for success.
    fail_at: Option<usize>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl MockRunner {
    fn new() -> Self {
        Self {
            fail_at: None,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn failing_at(index: usize) -> Self {
        Self {
            fail_at: Some(index),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, argv: &[String], _requires_elevation: bool) -> CommandOutput {
        let index = {
            let mut calls = self.calls.lock().expect("calls lock");
            calls.push(argv.to_vec());
            calls.len() - 1
        };
        if self.fail_at == Some(index) {
            return CommandOutput {
                exit_code: Some(1),
                stdout: String::new(),
                stderr: format!("step {index} failed"),
            };
        }
        CommandOutput {
            exit_code: Some(0),
            stdout: format!("step {index} ok"),
            stderr: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A fixture manifest, deliberately *not* the repository's own `peerpact-env.toml`.
///
/// The `rust = "1.82"` in here is sample data for the parser and the doctor, and
/// it is deliberately below this workspace's real MSRV so the shortfall tests
/// have a genuinely-understated manifest to work with. It is never compared
/// against the real root file — [`the_repo_manifest_parses_and_declares_what_the_workspace_needs`]
/// and [`the_repo_manifest_does_not_understate_the_lockfile_msrv`] read that one
/// from disk and check it against `Cargo.lock` instead.
const MANIFEST: &str = r#"
schema = 1

[toolchain]
rust   = "1.82"
node   = "22"
python = "3.12"

[system]
apt    = ["libssl-dev", "sqlite3"]
winget = ["Git.Git"]
brew   = ["openssl@3"]

[services]
postgres = { image = "postgres:16", port = 5432, optional = true }

[verify]
commands = [
  "cargo --version",
  "node --version",
]

[container]
enabled = false
image   = "ghcr.io/sugirlbae/peerpact-devenv:1"
"#;

fn write(dir: &Path, name: &str, contents: &str) {
    std::fs::write(dir.join(name), contents).expect("write fixture");
}

fn report_for(manifest: &EnvManifest, os_arch: &str, probe: &MockProbe) -> DoctorReport {
    doctor_for_manifest(manifest, os_arch, probe, ManifestSource::File)
}

fn argv_of(step: &PlanStep) -> Vec<String> {
    step.argv.clone()
}

// ---------------------------------------------------------------------------
// Manifest parsing (spec §8.1)
// ---------------------------------------------------------------------------

#[test]
fn manifest_parses_every_section() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), ENV_MANIFEST_FILE, MANIFEST);
    let manifest = load_env_manifest(dir.path()).unwrap();

    assert_eq!(manifest.schema, 1);
    assert_eq!(manifest.toolchain.rust.as_deref(), Some("1.82"));
    assert_eq!(manifest.toolchain.node.as_deref(), Some("22"));
    assert_eq!(manifest.toolchain.python.as_deref(), Some("3.12"));
    assert_eq!(manifest.toolchain.go, None);
    assert_eq!(manifest.system.apt, vec!["libssl-dev", "sqlite3"]);
    assert_eq!(manifest.system.winget, vec!["Git.Git"]);
    assert_eq!(manifest.system.brew, vec!["openssl@3"]);
    let postgres = manifest.services.get("postgres").unwrap();
    assert_eq!(postgres.image, "postgres:16");
    assert_eq!(postgres.port, Some(5432));
    assert!(postgres.optional);
    assert_eq!(manifest.verify.commands.len(), 2);
    assert!(!manifest.container.enabled);
    assert_eq!(
        manifest.container.image.as_deref(),
        Some("ghcr.io/sugirlbae/peerpact-devenv:1")
    );
    assert!(!manifest.is_empty());
}

#[test]
fn manifest_requirements_come_back_in_canonical_order() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let keys: Vec<&str> = manifest
        .tool_requirements()
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    assert_eq!(keys, vec!["rust", "node", "python"]);
}

#[test]
fn missing_manifest_is_a_read_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = load_env_manifest(dir.path()).unwrap_err();
    assert!(matches!(err, EnvError::Io { .. }));
    assert_eq!(err.code(), ErrorCode::ConsentRequired);
}

#[test]
fn unknown_schema_is_refused() {
    let err = parse_env_manifest("schema = 2\n").unwrap_err();
    assert!(matches!(
        err,
        EnvError::Schema {
            found: 2,
            expected: 1,
            ..
        }
    ));
    assert_eq!(err.code(), ErrorCode::VersionUnsupported);
}

#[test]
fn invalid_toml_is_refused() {
    let err = parse_env_manifest("[toolchain\nrust = ").unwrap_err();
    assert!(matches!(err, EnvError::Parse { .. }));
    assert_eq!(err.code(), ErrorCode::VersionUnsupported);
}

#[test]
fn wrong_shape_is_refused() {
    // `toolchain` must be a table; a string is a shape error, not a silent
    // empty toolchain.
    let err = parse_env_manifest("schema = 1\ntoolchain = \"1.82\"\n").unwrap_err();
    assert!(matches!(err, EnvError::Parse { .. }));
}

#[test]
fn omitted_sections_keep_their_defaults() {
    let manifest = parse_env_manifest("schema = 1\n").unwrap();
    assert_eq!(manifest, EnvManifest::default());
    assert!(manifest.is_empty());
    assert!(!manifest.container.enabled);
}

#[test]
fn render_round_trips_through_parse() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let text = render_env_manifest(&manifest).unwrap();
    let reparsed = parse_env_manifest(&text).unwrap();
    assert_eq!(manifest, reparsed);
}

// ---------------------------------------------------------------------------
// Detection (spec §8.2)
// ---------------------------------------------------------------------------

#[test]
fn detection_reads_mise_first() {
    let dir = tempfile::tempdir().unwrap();
    // mise is the highest-priority source, so its pins beat every other file.
    write(
        dir.path(),
        "mise.toml",
        "[tools]\nrust = \"1.90\"\nnode = \"20\"\n",
    );
    write(dir.path(), ".nvmrc", "18\n");
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"x\"\nrust-version = \"1.70\"\n",
    );
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(manifest.toolchain.rust.as_deref(), Some("1.90"));
    assert_eq!(manifest.toolchain.node.as_deref(), Some("20"));
}

#[test]
fn detection_reads_tool_versions_and_skips_unknown_tools() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ".tool-versions",
        "# comment\nerlang 26.2\npython 3.11.9\ngolang 1.22.1\n",
    );
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(manifest.toolchain.python.as_deref(), Some("3.11.9"));
    assert_eq!(manifest.toolchain.go.as_deref(), Some("1.22.1"));
    assert_eq!(manifest.toolchain.rust, None);
}

#[test]
fn detection_reads_language_manifests_and_pin_files() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[workspace.package]\nrust-version = \"1.82\"\n",
    );
    write(
        dir.path(),
        "package.json",
        "{\"engines\": {\"node\": \">=22.0.0\"}}",
    );
    write(
        dir.path(),
        "pyproject.toml",
        "[project]\nrequires-python = \">=3.12\"\n",
    );
    write(dir.path(), "go.mod", "module example.com/x\n\ngo 1.22\n");
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(manifest.toolchain.rust.as_deref(), Some("1.82"));
    assert_eq!(manifest.toolchain.node.as_deref(), Some("22.0.0"));
    assert_eq!(manifest.toolchain.python.as_deref(), Some("3.12"));
    assert_eq!(manifest.toolchain.go.as_deref(), Some("1.22"));
    // The inferred verify commands follow the detected toolchain.
    assert!(manifest
        .verify
        .commands
        .iter()
        .any(|c| c == "cargo --version"));
    assert!(manifest
        .verify
        .commands
        .iter()
        .any(|c| c == "node --version"));
}

#[test]
fn detection_reads_nvmrc_and_python_version_files() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), ".nvmrc", "v22.1.0\n");
    write(dir.path(), ".python-version", "3.12.4\n");
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(manifest.toolchain.node.as_deref(), Some("22.1.0"));
    assert_eq!(manifest.toolchain.python.as_deref(), Some("3.12.4"));
}

#[test]
fn detection_of_a_requirements_file_requires_some_python() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "requirements.txt", "requests==2.32\n");
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(manifest.toolchain.python.as_deref(), Some("3"));
}

#[test]
fn detection_reads_container_and_services() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Dockerfile",
        "FROM rust:1.82\nRUN cargo build\n",
    );
    write(
        dir.path(),
        "docker-compose.yml",
        "services:\n  postgres:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n  redis:\n    image: redis:7\n",
    );
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(manifest.container.image.as_deref(), Some("rust:1.82"));
    let postgres = manifest.services.get("postgres").unwrap();
    assert_eq!(postgres.image, "postgres:16");
    assert_eq!(postgres.port, Some(5432));
    let redis = manifest.services.get("redis").unwrap();
    assert_eq!(redis.port, Some(6379));
}

#[test]
fn detection_takes_the_final_base_image_not_a_stage_alias() {
    let dir = tempfile::tempdir().unwrap();
    // The real multi-stage shape: the last two `FROM`s name local stages, so the
    // proposal must be the last real image, not the word `runtime`.
    write(
        dir.path(),
        "Dockerfile",
        "FROM rust:1.82-bookworm AS builder\nWORKDIR /src\n\
         FROM debian:bookworm-slim AS runtime\nUSER 10001\n\
         FROM runtime AS node\nCMD [\"node\"]\n\
         FROM runtime AS relay\nCMD [\"relay\"]\n",
    );
    let manifest = detect_env_manifest(dir.path());
    assert_eq!(
        manifest.container.image.as_deref(),
        Some("debian:bookworm-slim")
    );
}

#[test]
fn the_repo_manifest_parses_and_declares_what_the_workspace_needs() {
    // The file this task adds at the repository root must be valid by the same
    // parser the node uses, and it must not drift from the lockfile's MSRV.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate is two levels below the workspace root");
    let manifest = load_env_manifest(root).expect("peerpact-env.toml exists at the root");
    assert_eq!(manifest.schema, 1);
    assert_eq!(manifest.toolchain.node.as_deref(), Some("22"));
    assert!(manifest
        .verify
        .commands
        .iter()
        .any(|command| command == "cargo --version"));
    assert!(!manifest.container.enabled);
    assert!(!manifest.is_empty());
    // Rendering it back must not lose anything.
    let reparsed = parse_env_manifest(&render_env_manifest(&manifest).unwrap()).unwrap();
    assert_eq!(manifest, reparsed);
}

// ---------------------------------------------------------------------------
// MSRV floor: the manifest must not understate what the lockfile demands
// ---------------------------------------------------------------------------

#[test]
fn msrv_floor_reads_the_highest_rust_version_in_the_lockfile() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.lock",
        "version = 4\n\n\
         [[package]]\nname = \"a\"\nversion = \"1.0.0\"\nrust-version = \"1.70\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"2.0.0\"\nrust-version = \"1.88\"\n\n\
         [[package]]\nname = \"c\"\nversion = \"3.0.0\"\nrust-version = \"1.86\"\n\n\
         [[package]]\nname = \"d\"\nversion = \"4.0.0\"\n",
    );
    assert_eq!(detect_rust_msrv_floor(dir.path()).as_deref(), Some("1.88"));
}

#[test]
fn msrv_floor_is_none_without_a_lockfile_or_without_declarations() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(detect_rust_msrv_floor(dir.path()), None);
    write(dir.path(), "Cargo.lock", "version = 4\n");
    assert_eq!(detect_rust_msrv_floor(dir.path()), None);
    // A lockfile that is not valid TOML is not an error either: the check simply
    // has nothing to compare against.
    write(dir.path(), "Cargo.lock", "[[package]\nname =");
    assert_eq!(detect_rust_msrv_floor(dir.path()), None);
}

#[test]
fn an_understated_manifest_rust_is_caught_by_the_lockfile() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.lock",
        "[[package]]\nname = \"icu_normalizer\"\nversion = \"2.4.0\"\nrust-version = \"1.88\"\n",
    );
    // This is the exact inversion the guard exists for: 1.82 is the number the
    // workspace's own `rust-version` said, and the lockfile proves it cannot
    // build the tree.
    let understated = parse_env_manifest("[toolchain]\nrust = \"1.82\"\n").unwrap();
    let warning = msrv_shortfall_warning(dir.path(), &understated).unwrap();
    assert!(warning.contains("1.82"));
    assert!(warning.contains("1.88"));

    // Declaring the floor, or a higher one, is silent.
    let correct = parse_env_manifest("[toolchain]\nrust = \"1.88\"\n").unwrap();
    assert_eq!(msrv_shortfall_warning(dir.path(), &correct), None);
    let newer = parse_env_manifest("[toolchain]\nrust = \"1.90\"\n").unwrap();
    assert_eq!(msrv_shortfall_warning(dir.path(), &newer), None);
    // No declared rust means nothing to contradict.
    let absent = parse_env_manifest("[toolchain]\nnode = \"22\"\n").unwrap();
    assert_eq!(msrv_shortfall_warning(dir.path(), &absent), None);
}

#[test]
fn doctor_downgrades_to_mismatch_when_the_manifest_understates_rust() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ENV_MANIFEST_FILE,
        "[toolchain]\nrust = \"1.82\"\n",
    );
    write(
        dir.path(),
        "Cargo.lock",
        "[[package]]\nname = \"postcard\"\nversion = \"1.2.0\"\nrust-version = \"1.88\"\n",
    );
    // The installed toolchain is new enough, so the tool comparison alone would
    // say `ready`. The lockfile is what turns that into `mismatch`.
    let probe = MockProbe::new(&[("cargo", "1.90.0")]);
    let report = run_doctor(dir.path(), "linux-x86_64", &probe);
    assert_eq!(report.tools[0].status, ToolStatus::Ok);
    assert_eq!(report.overall, EnvStatus::Mismatch);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("1.82") && w.contains("1.88")));
}

#[test]
fn doctor_stays_ready_when_the_manifest_matches_the_lockfile_floor() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        ENV_MANIFEST_FILE,
        "[toolchain]\nrust = \"1.88\"\n",
    );
    write(
        dir.path(),
        "Cargo.lock",
        "[[package]]\nname = \"postcard\"\nversion = \"1.2.0\"\nrust-version = \"1.88\"\n",
    );
    let probe = MockProbe::new(&[("cargo", "1.90.0")]);
    let report = run_doctor(dir.path(), "linux-x86_64", &probe);
    assert_eq!(report.overall, EnvStatus::Ready);
    assert!(report.warnings.is_empty());
}

#[test]
fn the_repo_manifest_does_not_understate_the_lockfile_msrv() {
    // The regression guard for the real defect: `peerpact-env.toml` once declared
    // `rust = "1.82"` while the locked graph needs 1.88, which made the doctor
    // report `env_ready` for a toolchain that cannot compile this tree. This test
    // fails the moment the two drift apart again.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate is two levels below the workspace root");
    let manifest = load_env_manifest(root).expect("peerpact-env.toml exists at the root");
    let floor = detect_rust_msrv_floor(root).expect("the workspace ships Cargo.lock");
    assert_eq!(
        msrv_shortfall_warning(root, &manifest),
        None,
        "peerpact-env.toml declares rust = {:?}, but Cargo.lock requires {floor}",
        manifest.toolchain.rust
    );
}

#[test]
fn detection_of_an_empty_directory_proposes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = detect_env_manifest(dir.path());
    assert!(manifest.is_empty());
    assert!(manifest.verify.commands.is_empty());
}

#[test]
fn detection_never_writes_a_file() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nrust-version = \"1.82\"\n",
    );
    let before: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    let _ignored = detect_env_manifest(dir.path());
    let after: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(before, after);
    assert!(!dir.path().join(ENV_MANIFEST_FILE).exists());
}

// ---------------------------------------------------------------------------
// Doctor (spec §8.3)
// ---------------------------------------------------------------------------

#[test]
fn doctor_reports_ready_when_everything_matches() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let probe = MockProbe::new(&[
        ("cargo", "cargo 1.82.0 (f6e511eec 2024-10-15)"),
        ("node", "v22.23.5"),
        ("python3", "Python 3.12.4"),
    ])
    .with_packages(&[("libssl-dev", true), ("sqlite3", true)]);
    let report = report_for(&manifest, "linux-x86_64", &probe);

    assert_eq!(report.overall, EnvStatus::Ready);
    assert_eq!(report.overall.as_str(), "ready");
    assert_eq!(report.overall.telemetry(), "env_ready");
    assert!(report
        .tools
        .iter()
        .all(|tool| tool.status == ToolStatus::Ok));
    assert!(report.packages_missing.is_empty());
    assert!(report.plan.is_empty());
    assert!(!report.consent_required);
    assert!(report.missing_tools().is_empty());
}

#[test]
fn doctor_reports_missing_and_outdated_tools() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    // Python is absent; rust is too old; node is fine.
    let probe = MockProbe::new(&[("cargo", "cargo 1.75.0"), ("node", "v22.1.0")])
        .with_packages(&[("libssl-dev", false), ("sqlite3", true)]);
    let report = report_for(&manifest, "linux-x86_64", &probe);

    assert_eq!(report.overall, EnvStatus::Mismatch);
    assert_eq!(report.overall.telemetry(), "env_mismatch");
    let rust = report.tools.iter().find(|t| t.name == "rust").unwrap();
    assert_eq!(rust.status, ToolStatus::Mismatch);
    assert_eq!(rust.have.as_deref(), Some("1.75.0"));
    let python = report.tools.iter().find(|t| t.name == "python").unwrap();
    assert_eq!(python.status, ToolStatus::Missing);
    assert_eq!(python.have, None);
    let node = report.tools.iter().find(|t| t.name == "node").unwrap();
    assert_eq!(node.status, ToolStatus::Ok);
    assert_eq!(report.packages_missing, vec!["libssl-dev"]);
    assert_eq!(report.missing_tools(), vec!["rust", "python"]);
    assert!(report.consent_required);
    assert!(!report.plan.is_empty());
}

#[test]
fn doctor_report_serialises_to_the_spec_shape() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let probe = MockProbe::new(&[("cargo", "1.82.0"), ("node", "22.1.0")])
        .with_packages(&[("libssl-dev", false), ("sqlite3", true)]);
    let report = report_for(&manifest, "linux-x86_64", &probe);
    let json = serde_json::to_value(&report).unwrap();

    // The fields of spec §8.3, in the names the spec uses.
    assert_eq!(json["overall"], "mismatch");
    assert_eq!(json["os_arch"], "linux-x86_64");
    assert_eq!(json["tools"][0]["name"], "rust");
    assert_eq!(json["tools"][0]["want"], "1.82");
    assert_eq!(json["tools"][0]["have"], "1.82.0");
    assert_eq!(json["tools"][0]["status"], "ok");
    assert_eq!(json["tools"][2]["have"], serde_json::Value::Null);
    assert_eq!(json["tools"][2]["status"], "missing");
    assert_eq!(json["packages_missing"][0], "libssl-dev");
    assert_eq!(json["consent_required"], true);
    // The consent gate's two additions: the hash and the structured argv.
    assert_eq!(json["plan_sha256"], report.plan.sha256);
    assert!(json["plan"]
        .as_array()
        .unwrap()
        .iter()
        .all(|line| line.is_string()));
    assert_eq!(
        json["plan_steps"][0]["argv"][0],
        json["plan"][0]
            .as_str()
            .unwrap()
            .trim_start_matches("sudo ")
            .split(' ')
            .next()
            .unwrap()
    );
    // The display lines the plugin shows and the argv that runs must agree.
    for (index, line) in json["plan"].as_array().unwrap().iter().enumerate() {
        let display = line.as_str().unwrap().trim_start_matches("sudo ");
        let argv = json["plan_steps"][index]["argv"].as_array().unwrap();
        let joined: Vec<&str> = argv.iter().map(|arg| arg.as_str().unwrap()).collect();
        assert_eq!(display, joined.join(" "));
    }
}

#[test]
fn doctor_reports_unverifiable_packages_separately() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let probe = MockProbe::new(&[
        ("cargo", "1.82.0"),
        ("node", "22.1.0"),
        ("python3", "3.12.0"),
    ])
    .without_package_inspection();
    let report = report_for(&manifest, "linux-x86_64", &probe);
    assert_eq!(
        report.packages_unverified,
        vec!["libssl-dev", "sqlite3"],
        "an unverifiable package is neither missing nor present"
    );
    assert!(report.packages_missing.is_empty());
    // Unverifiable packages do not, on their own, make the environment ready:
    // the tools all match, so the verdict is ready and the warning is explicit.
    assert_eq!(report.overall, EnvStatus::Ready);
}

#[test]
fn doctor_returns_no_plan_for_an_unknown_platform() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let probe = MockProbe::new(&[]).with_packages(&[]);
    let report = report_for(&manifest, "plan9-mips", &probe);
    assert_eq!(report.os_family, None);
    assert!(report.plan.is_empty());
    assert!(!report.warnings.is_empty());
}

#[test]
fn doctor_falls_back_to_detection_without_a_manifest() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nrust-version = \"1.82\"\n",
    );
    let probe = MockProbe::new(&[("cargo", "1.82.0")]);
    let report = run_doctor(dir.path(), "linux-x86_64", &probe);
    assert_eq!(report.manifest_source, ManifestSource::Detected);
    assert_eq!(report.tools.len(), 1);
    assert_eq!(report.tools[0].name, "rust");
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains(ENV_MANIFEST_FILE)));
}

#[test]
fn doctor_uses_the_manifest_file_when_present() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), ENV_MANIFEST_FILE, MANIFEST);
    let probe = MockProbe::new(&[
        ("cargo", "1.82.0"),
        ("node", "22.0.0"),
        ("python3", "3.12.0"),
    ])
    .with_packages(&[("libssl-dev", true), ("sqlite3", true)]);
    let report = run_doctor(dir.path(), "linux-x86_64", &probe);
    assert_eq!(report.manifest_source, ManifestSource::File);
    assert!(report.warnings.is_empty());
    assert_eq!(report.overall, EnvStatus::Ready);
}

#[test]
fn doctor_surfaces_a_broken_manifest_as_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), ENV_MANIFEST_FILE, "schema = 7\n");
    let probe = MockProbe::new(&[]);
    let report = run_doctor(dir.path(), "linux-x86_64", &probe);
    assert_eq!(report.manifest_source, ManifestSource::Detected);
    assert!(report.warnings.iter().any(|w| w.contains("schema")));
}

// ---------------------------------------------------------------------------
// Per-OS plans (spec §8.5)
// ---------------------------------------------------------------------------

#[test]
fn linux_plan_prefers_uv_for_python_and_flags_apt() {
    let manifest =
        parse_env_manifest("[toolchain]\npython = \"3.12\"\n[system]\napt = [\"sqlite3\"]\n")
            .unwrap();
    // `uv` is present, so the plan installs Python through it rather than apt.
    let probe = MockProbe::new(&[("uv", "uv 0.5.1")]).with_packages(&[("sqlite3", false)]);
    let report = report_for(&manifest, "linux-x86_64", &probe);

    let commands: Vec<Vec<String>> = report.plan.steps.iter().map(argv_of).collect();
    assert!(commands.contains(&vec![
        "uv".to_owned(),
        "python".to_owned(),
        "install".to_owned(),
        "3.12".to_owned()
    ]));
    let apt = report
        .plan
        .steps
        .iter()
        .find(|step| step.argv.first().map(String::as_str) == Some("apt-get"))
        .unwrap();
    assert!(apt.requires_elevation);
    assert!(apt.display().starts_with("sudo apt-get install -y sqlite3"));
}

#[test]
fn linux_plan_falls_back_to_apt_without_uv() {
    let manifest = parse_env_manifest("[toolchain]\nrust = \"1.82\"\npython = \"3.12\"\n").unwrap();
    let probe = MockProbe::new(&[]);
    let report = report_for(&manifest, "linux-x86_64", &probe);
    let programs: Vec<&str> = report
        .plan
        .steps
        .iter()
        .filter_map(|step| step.argv.first().map(String::as_str))
        .collect();
    assert!(programs.contains(&"rustup-init"));
    assert!(programs.contains(&"apt-get"));
}

#[test]
fn windows_plan_uses_winget_and_volta() {
    let manifest =
        parse_env_manifest("[toolchain]\nrust = \"1.82\"\nnode = \"22\"\npython = \"3.12\"\n")
            .unwrap();
    // No volta: node falls back to winget's LTS package.
    let probe = MockProbe::new(&[]);
    let report = report_for(&manifest, "windows-x86_64", &probe);
    let displays: Vec<String> = report.plan.display_lines();
    assert!(displays.iter().any(|d| d.contains("Rustlang.Rustup")));
    assert!(displays.iter().any(|d| d.contains("OpenJS.NodeJS.LTS")));
    assert!(displays.iter().any(|d| d.contains("astral-sh.uv")));
    // winget does not need sudo, so no step is privileged.
    assert!(!report.plan.has_privileged_steps());
}

#[test]
fn windows_plan_prefers_volta_when_installed() {
    let manifest = parse_env_manifest("[toolchain]\nnode = \"22\"\n").unwrap();
    let probe = MockProbe::new(&[("volta", "volta 2.0.1")]);
    let report = report_for(&manifest, "windows-x86_64", &probe);
    assert_eq!(
        report.plan.steps[0].argv,
        vec!["volta", "install", "node@22"]
    );
}

#[test]
fn macos_plan_uses_brew_and_uv() {
    let manifest = parse_env_manifest(
        "[toolchain]\nrust = \"1.82\"\nnode = \"22\"\n[system]\nbrew = [\"openssl@3\"]\n",
    )
    .unwrap();
    let probe = MockProbe::new(&[("uv", "uv 0.5.1")]).with_packages(&[("openssl@3", false)]);
    let report = report_for(&manifest, "macos-aarch64", &probe);
    let displays = report.plan.display_lines();
    assert!(displays.iter().any(|d| d.starts_with("rustup-init -y")));
    assert!(displays.iter().any(|d| d.contains("brew install node@22")));
    assert!(displays.iter().any(|d| d == "brew install openssl@3"));
    assert!(!report.plan.has_privileged_steps());
}

#[test]
fn plan_echoes_verify_commands_without_running_them() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let probe = MockProbe::new(&[]).with_packages(&[("libssl-dev", true), ("sqlite3", true)]);
    let report = report_for(&manifest, "linux-x86_64", &probe);
    assert_eq!(report.verify, vec!["cargo --version", "node --version"]);
    assert_eq!(report.plan.verify.len(), 2);
    assert_eq!(report.plan.verify[1].argv, vec!["node", "--version"]);
}

// ---------------------------------------------------------------------------
// Plan hash (spec §8.4 step 4)
// ---------------------------------------------------------------------------

#[test]
fn plan_hash_is_deterministic_across_rebuilds() {
    let manifest = parse_env_manifest(MANIFEST).unwrap();
    let probe = MockProbe::new(&[]).with_packages(&[("libssl-dev", false), ("sqlite3", false)]);
    let first = report_for(&manifest, "linux-x86_64", &probe);
    let second = report_for(&manifest, "linux-x86_64", &probe);
    assert_eq!(first.plan.sha256, second.plan.sha256);
    assert_eq!(first.plan.sha256.len(), 64);
    assert!(first.plan.sha256.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(first.plan.sha256, first.plan.recompute_sha256());
}

#[test]
fn plan_hash_changes_with_the_platform_and_the_steps() {
    let step = PlanStep::from_args(&["apt-get", "install", "-y", "sqlite3"], true, "pkg");
    let verify = PlanStep::from_args(&["cargo", "--version"], false, "verify");
    let linux = compute_plan_sha256(
        "linux-x86_64",
        std::slice::from_ref(&step),
        std::slice::from_ref(&verify),
    );
    let windows = compute_plan_sha256("windows-x86_64", std::slice::from_ref(&step), &[verify]);
    assert_ne!(linux, windows);

    let mut reordered = step.clone();
    reordered.argv = vec![
        "apt-get".to_owned(),
        "install".to_owned(),
        "sqlite3".to_owned(),
        "-y".to_owned(),
    ];
    assert_ne!(
        linux,
        compute_plan_sha256("linux-x86_64", &[reordered], &[])
    );

    // An extra argument changes the hash even when the program is the same.
    let mut sneaky = step;
    sneaky.argv.push("libssl-dev".to_owned());
    let with_extra = compute_plan_sha256("linux-x86_64", &[sneaky], &[]);
    assert_ne!(linux, with_extra);
}

#[test]
fn plan_hash_is_case_insensitive_about_the_platform_label() {
    let step = PlanStep::from_args(&["a"], false, "r");
    assert_eq!(
        compute_plan_sha256("Linux-x86_64", std::slice::from_ref(&step), &[]),
        compute_plan_sha256("linux-x86_64", &[step], &[])
    );
}

// ---------------------------------------------------------------------------
// Bootstrap consent and TOCTOU (spec §8.4)
// ---------------------------------------------------------------------------

fn sample_plan() -> PendingPlan {
    PendingPlan::new(
        "linux-x86_64",
        vec![
            PlanStep::from_args(&["apt-get", "install", "-y", "sqlite3"], true, "pkg"),
            PlanStep::from_args(&["rustup-init", "-y"], false, "rust"),
        ],
        vec![PlanStep::from_args(
            &["cargo", "--version"],
            false,
            "verify",
        )],
    )
}

#[test]
fn empty_consent_is_refused() {
    let plan = sample_plan();
    let runner = MockRunner::new();
    for token in ["", "   ", "\t"] {
        let err = execute_bootstrap(&plan, &plan.sha256, token, &runner).unwrap_err();
        assert!(matches!(err, BootstrapError::ConsentMissing));
        assert_eq!(err.code(), ErrorCode::ConsentRequired);
    }
    assert!(
        runner.calls().is_empty(),
        "a refused bootstrap must not execute a single command"
    );
}

#[test]
fn toctou_guard_refuses_a_plan_that_changed_after_approval() {
    let mut plan = sample_plan();
    let approved = plan.sha256.clone();
    // Someone appends a step after the operator approved the shorter plan.
    plan.steps
        .push(PlanStep::from_args(&["rm", "-rf", "/tmp/x"], false, "oops"));
    let runner = MockRunner::new();
    let err = execute_bootstrap(&plan, &approved, "consent-token", &runner).unwrap_err();
    match err {
        BootstrapError::PlanHashMismatch {
            approved: seen,
            current,
        } => {
            assert_eq!(seen, approved);
            assert_ne!(current, approved);
        }
        other => panic!("expected PlanHashMismatch, got {other:?}"),
    }
    assert_eq!(
        BootstrapError::PlanHashMismatch {
            approved: approved.clone(),
            current: plan.recompute_sha256()
        }
        .code(),
        ErrorCode::HashMismatch
    );
    assert!(runner.calls().is_empty());
}

#[test]
fn toctou_guard_also_catches_an_edited_cached_hash() {
    let mut plan = sample_plan();
    let approved = plan.sha256.clone();
    // The attacker edits the plan *and* leaves the stale hash field alone: the
    // recomputation still disagrees, so the approval does not carry over.
    plan.steps[0]
        .argv
        .push("--allow-unauthenticated".to_owned());
    assert_eq!(
        plan.sha256, approved,
        "the cached field still says approved"
    );
    let runner = MockRunner::new();
    let err = execute_bootstrap(&plan, &approved, "consent-token", &runner).unwrap_err();
    assert!(matches!(err, BootstrapError::PlanHashMismatch { .. }));
    assert!(runner.calls().is_empty());
}

#[test]
fn approved_plan_runs_in_order_and_reaches_ready() {
    let plan = sample_plan();
    let runner = MockRunner::new();
    let outcome = execute_bootstrap(&plan, &plan.sha256, "yes", &runner).unwrap();

    assert!(outcome.is_ready());
    assert_eq!(outcome.status, EnvStatus::Ready);
    assert_eq!(outcome.telemetry(), "env_ready");
    assert_eq!(outcome.failed_step, None);
    assert_eq!(outcome.failed_verify, None);
    assert_eq!(outcome.plan_sha256, plan.sha256);
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0], vec!["apt-get", "install", "-y", "sqlite3"]);
    assert_eq!(calls[1], vec!["rustup-init", "-y"]);
    assert_eq!(calls[2], vec!["cargo", "--version"]);
    assert_eq!(outcome.steps.len(), 2);
    assert_eq!(outcome.verify.len(), 1);
}

#[test]
fn bootstrap_stops_at_the_first_failing_step() {
    let plan = sample_plan();
    // The first step fails; neither the second step nor verify may run.
    let runner = MockRunner::failing_at(0);
    let outcome = execute_bootstrap(&plan, &plan.sha256, "yes", &runner).unwrap();

    assert_eq!(outcome.status, EnvStatus::Mismatch);
    assert_eq!(outcome.telemetry(), "env_mismatch");
    assert_eq!(outcome.failed_step, Some(0));
    assert_eq!(outcome.failed_verify, None);
    assert!(!outcome.steps[0].success);
    assert_eq!(outcome.steps[0].exit_code, Some(1));
    assert!(outcome.steps[0].stderr.contains("step 0 failed"));
    assert_eq!(outcome.steps.len(), 1);
    assert!(
        outcome.verify.is_empty(),
        "verify must not run after a failure"
    );
    assert_eq!(runner.calls().len(), 1);
}

#[test]
fn a_failing_verify_command_reports_mismatch() {
    let plan = PendingPlan::new(
        "linux-x86_64",
        vec![PlanStep::from_args(&["true"], false, "noop")],
        vec![
            PlanStep::from_args(&["cargo", "--version"], false, "verify"),
            PlanStep::from_args(&["node", "--version"], false, "verify"),
        ],
    );
    // Step 0 (install) and verify 0 succeed; verify 1 fails.
    let runner = MockRunner::failing_at(2);
    let outcome = execute_bootstrap(&plan, &plan.sha256, "yes", &runner).unwrap();
    assert_eq!(outcome.failed_step, None);
    assert_eq!(outcome.failed_verify, Some(1));
    assert_eq!(outcome.status, EnvStatus::Mismatch);
    assert_eq!(outcome.verify.len(), 2);
    // The second verify ran and failed; nothing after it was attempted.
    assert!(outcome.verify[0].success);
    assert!(!outcome.verify[1].success);
}

#[test]
fn an_empty_plan_verifies_and_reaches_ready() {
    let plan = PendingPlan::new(
        "linux-x86_64",
        Vec::new(),
        vec![PlanStep::from_args(
            &["cargo", "--version"],
            false,
            "verify",
        )],
    );
    let runner = MockRunner::new();
    let outcome = execute_bootstrap(&plan, &plan.sha256, "yes", &runner).unwrap();
    assert!(outcome.is_ready());
    assert!(outcome.steps.is_empty());
    assert_eq!(outcome.verify.len(), 1);
}

// ---------------------------------------------------------------------------
// Structured argv: no shell, ever
// ---------------------------------------------------------------------------

#[test]
fn plan_steps_keep_shell_metacharacters_as_arguments() {
    let manifest = parse_env_manifest("[system]\napt = [\"pkg; rm -rf /\"]\n").unwrap();
    let probe = MockProbe::new(&[]).with_packages(&[("pkg; rm -rf /", false)]);
    let report = report_for(&manifest, "linux-x86_64", &probe);
    let step = report.plan.steps.first().unwrap();
    assert_eq!(step.argv.last().map(String::as_str), Some("pkg; rm -rf /"));
    // The rendered display is a single line for human eyes only; the argv is
    // what runs, and it holds one argument, not two commands.
    assert_eq!(step.argv.len(), 4);
    assert!(step.argv.contains(&"pkg; rm -rf /".to_owned()));
}

#[test]
fn verify_commands_never_reach_a_shell() {
    assert_eq!(
        parse_verify_command("cargo test --no-run"),
        vec!["cargo", "test", "--no-run"]
    );
    assert_eq!(
        parse_verify_command("echo a && rm -rf /"),
        vec!["echo", "a", "&&", "rm", "-rf", "/"]
    );
    assert!(parse_verify_command("   ").is_empty());
}

// ---------------------------------------------------------------------------
// Version comparison
// ---------------------------------------------------------------------------

#[test]
fn version_comparison_follows_the_spec_examples() {
    // The doctor example in §8.3: want 1.82, have 1.100.1, status ok.
    assert!(version_satisfies("1.82", "1.100.1"));
    assert!(version_satisfies("22", "22.23.5"));
    assert!(!version_satisfies("3.12", "3.11.9"));
    assert!(version_satisfies("3.12", "3.12"));
    assert!(version_satisfies("3.12.1", "3.12.4"));
    assert!(!version_satisfies("3.12.5", "3.12.4"));
    assert!(version_satisfies("^1.82", "1.82.0"));
    assert!(!version_satisfies("stable", "1.82.0"));
}
