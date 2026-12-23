//! Declarative cross-OS environment doctor and consent-gated bootstrap (spec §8).
//!
//! The point of this module is the sentence the spec opens §8 with: machine A has
//! Python, the project syncs to machine B which does not, and B must be able to
//! reach a working environment from the repository alone. Three rules make that
//! safe rather than magical:
//!
//! 1. **Declare, do not guess.** [`load_env_manifest`] reads `<root>/peerpact-env.toml`
//!    verbatim. [`detect_env_manifest`] is the fallback when there is no file, and
//!    it only *proposes*: it reads `mise.toml`, `Cargo.toml`, `package.json` and
//!    friends, and it never writes a single byte.
//! 2. **The doctor proposes, the operator consents.** [`run_doctor`] compares the
//!    declared toolchain with what is installed and produces a [`PendingPlan`]
//!    whose commands have *not* run. Nothing executes until
//!    [`execute_bootstrap`] is called with a consent token and the exact
//!    SHA-256 of the plan the operator was shown.
//! 3. **Nothing goes through a shell.** Both the probe and the runner take
//!    structured `argv`, so a version string containing `; rm -rf ~` is one
//!    argument to `--version`, not a second command. There is no `sh -c` here
//!    and no string concatenation into a command line.
//!
//! The TOCTOU guard is the SHA-256: if the plan changes between being displayed
//! and being approved — because the filesystem changed, because another agent
//! edited the manifest, or because a caller quietly substituted a step — the
//! hash no longer matches and [`execute_bootstrap`] refuses with
//! [`BootstrapError::PlanHashMismatch`].

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The file a repository uses to declare its environment (spec §8.1).
pub const ENV_MANIFEST_FILE: &str = "peerpact-env.toml";

/// The only `schema` value this build understands.
pub const ENV_SCHEMA: u32 = 1;

/// How much of a command's stdout/stderr is kept for telemetry.
///
/// A failing `apt-get` can print megabytes; the audit trail needs the reason,
/// not the whole transcript.
pub const MAX_CAPTURED_OUTPUT: usize = 8 * 1024;

/// The canonical order tools are reported and planned in.
///
/// Fixed order is what makes [`compute_plan_sha256`] reproducible: two peers
/// looking at the same manifest must produce the same hash on every run.
pub const TOOL_ORDER: [&str; 4] = ["rust", "node", "python", "go"];

/// The domain separator mixed into every plan hash.
const PLAN_HASH_DOMAIN: &[u8] = b"peerpact-env-plan\x1fv1\x1e";

fn no_window_command<S: AsRef<OsStr>>(program: S) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// The `[toolchain]` section: the version each language runtime must satisfy.
///
/// A requirement is a dotted numeric prefix, optionally decorated the way
/// package managers spell it (`"^3.12"`, `">=1.82"`, `"22"`). See
/// [`version_satisfies`] for the comparison rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Toolchain {
    /// Required Rust version, compared against `cargo --version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rust: Option<String>,
    /// Required Node version, compared against `node --version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Required Python version, compared against `python3 --version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub python: Option<String>,
    /// Required Go version, compared against `go version`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go: Option<String>,
}

impl Toolchain {
    /// The requirement declared for `key` (`"rust"`, `"node"`, `"python"` or
    /// `"go"`), or `None` when the manifest does not mention it.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        match key {
            "rust" => self.rust.as_deref(),
            "node" => self.node.as_deref(),
            "python" => self.python.as_deref(),
            "go" => self.go.as_deref(),
            _ => None,
        }
    }

    /// Record `version` for `key` unless a requirement is already present.
    ///
    /// Detection uses this rather than assignment so that the highest-priority
    /// source wins: `mise.toml` is read first and nothing after it may overwrite
    /// what it said.
    pub fn set_if_absent(&mut self, key: &str, version: &str) {
        let version = version.trim();
        if version.is_empty() {
            return;
        }
        let slot = match key {
            "rust" => &mut self.rust,
            "node" => &mut self.node,
            "python" => &mut self.python,
            "go" => &mut self.go,
            _ => return,
        };
        if slot.is_none() {
            *slot = Some(version.to_owned());
        }
    }

    /// Whether every field is `None`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rust.is_none() && self.node.is_none() && self.python.is_none() && self.go.is_none()
    }
}

/// The `[system]` section: OS packages, grouped by the package manager that
/// installs them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemPackages {
    /// Debian/Ubuntu package names.
    pub apt: Vec<String>,
    /// Windows `winget` package identifiers.
    pub winget: Vec<String>,
    /// Homebrew formula names.
    pub brew: Vec<String>,
}

impl SystemPackages {
    /// The package list that applies to `family`.
    #[must_use]
    pub fn for_family(&self, family: OsFamily) -> &[String] {
        match family {
            OsFamily::Linux => &self.apt,
            OsFamily::Windows => &self.winget,
            OsFamily::MacOs => &self.brew,
        }
    }

    /// Whether no package is declared for any platform.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.apt.is_empty() && self.winget.is_empty() && self.brew.is_empty()
    }
}

/// One entry of the `[services]` section (spec §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceSpec {
    /// Container image, e.g. `postgres:16`.
    pub image: String,
    /// Host-visible port, when the service publishes one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Whether the project works without the service running.
    pub optional: bool,
}

impl Default for ServiceSpec {
    fn default() -> Self {
        Self {
            image: String::new(),
            port: None,
            optional: true,
        }
    }
}

/// The `[verify]` section: the commands that define "environment ready".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifySection {
    /// Commands run after a bootstrap, and the definition of `env_ready`
    /// (spec §8.1). Each string is split into `argv` without a shell; see
    /// [`parse_verify_command`].
    pub commands: Vec<String>,
}

/// The `[container]` section: the optional "100% identical" dev container
/// (spec §8.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerSection {
    /// Whether build and test commands run inside the dev container. Off by
    /// default: it requires a working Docker on every machine.
    pub enabled: bool,
    /// Image to run, e.g. `ghcr.io/sugirlbae/peerpact-devenv:1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
}

/// A parsed `peerpact-env.toml` (spec §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvManifest {
    /// Schema version of the file. This build speaks [`ENV_SCHEMA`].
    pub schema: u32,
    /// `[toolchain]`
    pub toolchain: Toolchain,
    /// `[system]`
    pub system: SystemPackages,
    /// `[services]`, keyed by service name and sorted so serialisation is
    /// deterministic.
    pub services: BTreeMap<String, ServiceSpec>,
    /// `[verify]`
    pub verify: VerifySection,
    /// `[container]`
    pub container: ContainerSection,
}

impl Default for EnvManifest {
    fn default() -> Self {
        Self {
            schema: ENV_SCHEMA,
            toolchain: Toolchain::default(),
            system: SystemPackages::default(),
            services: BTreeMap::new(),
            verify: VerifySection::default(),
            container: ContainerSection::default(),
        }
    }
}

impl EnvManifest {
    /// The declared requirements in canonical order, skipping absent tools.
    #[must_use]
    pub fn tool_requirements(&self) -> Vec<(&'static str, &str)> {
        let mut out = Vec::new();
        for key in TOOL_ORDER {
            if let Some(want) = self.toolchain.get(key) {
                out.push((key, want));
            }
        }
        out
    }

    /// Whether the manifest declares no requirements at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.toolchain.is_empty()
            && self.system.is_empty()
            && self.services.is_empty()
            && self.verify.commands.is_empty()
            && !self.container.enabled
    }
}

/// Why a manifest could not be read or parsed.
#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    /// The file exists but could not be read.
    ///
    /// Maps to [`ErrorCode::ConsentRequired`]: an unreadable declarative file is
    /// an operator problem, and the doctor must not silently invent an
    /// environment in its place.
    #[error("cannot read {path}: {source}")]
    Io {
        /// The path that could not be read.
        path: String,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The file is not valid TOML, or does not have the documented shape.
    ///
    /// Maps to [`ErrorCode::VersionUnsupported`].
    #[error("{path} is not valid TOML: {message}")]
    Parse {
        /// The path (or a placeholder) that was parsed.
        path: String,
        /// The parser's message.
        message: String,
    },
    /// The file declares a `schema` this build does not speak.
    ///
    /// Maps to [`ErrorCode::VersionUnsupported`].
    #[error("{path} declares schema {found}, this build speaks {expected}")]
    Schema {
        /// The path (or a placeholder) that was parsed.
        path: String,
        /// The schema found in the file.
        found: i64,
        /// The schema this build speaks.
        expected: u32,
    },
    /// A manifest could not be rendered back to TOML.
    ///
    /// Maps to [`ErrorCode::VersionUnsupported`].
    #[error("cannot render an environment manifest: {message}")]
    Serialize {
        /// The serialiser's message.
        message: String,
    },
}

impl EnvError {
    /// The protocol error code a node reports for this failure.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Io { .. } => ErrorCode::ConsentRequired,
            Self::Parse { .. } | Self::Schema { .. } | Self::Serialize { .. } => {
                ErrorCode::VersionUnsupported
            }
        }
    }
}

/// Read `<root>/peerpact-env.toml`.
///
/// # Errors
///
/// Returns [`EnvError::Io`] when the file is absent or unreadable,
/// [`EnvError::Parse`] when it is not valid TOML, and [`EnvError::Schema`] when
/// it declares a schema this build does not speak. A repository without the
/// file is not an error the caller must tolerate silently — [`run_doctor`] falls
/// back to [`detect_env_manifest`] and records a warning.
pub fn load_env_manifest(root: &Path) -> Result<EnvManifest, EnvError> {
    let path = root.join(ENV_MANIFEST_FILE);
    let text = std::fs::read_to_string(&path).map_err(|source| EnvError::Io {
        path: path.display().to_string(),
        source,
    })?;
    parse_env_manifest_at(&text, &path.display().to_string())
}

/// Parse manifest text, treating the path in error messages as
/// [`ENV_MANIFEST_FILE`].
///
/// # Errors
///
/// Returns [`EnvError::Parse`] or [`EnvError::Schema`] exactly as
/// [`load_env_manifest`] does.
pub fn parse_env_manifest(text: &str) -> Result<EnvManifest, EnvError> {
    parse_env_manifest_at(text, ENV_MANIFEST_FILE)
}

fn parse_env_manifest_at(text: &str, label: &str) -> Result<EnvManifest, EnvError> {
    let parsed: toml::Value = toml::from_str(text).map_err(|e| EnvError::Parse {
        path: label.to_owned(),
        message: e.to_string(),
    })?;
    if let Some(schema) = parsed.get("schema").and_then(toml::Value::as_integer) {
        if schema != i64::from(ENV_SCHEMA) {
            return Err(EnvError::Schema {
                path: label.to_owned(),
                found: schema,
                expected: ENV_SCHEMA,
            });
        }
    }
    parsed
        .try_into::<EnvManifest>()
        .map_err(|e| EnvError::Parse {
            path: label.to_owned(),
            message: e.to_string(),
        })
}

/// Render a manifest back to TOML, for the "here is what I detected" proposal of
/// spec §8.2.
///
/// This is the only way a detected manifest reaches disk, and it does so through
/// the operator's editor: the function returns a string and writes nothing.
///
/// # Errors
///
/// Returns [`EnvError::Serialize`] if the value cannot be represented as TOML.
pub fn render_env_manifest(manifest: &EnvManifest) -> Result<String, EnvError> {
    toml::to_string(manifest).map_err(|e| EnvError::Serialize {
        message: e.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Detection (spec §8.2) — read-only, never writes
// ---------------------------------------------------------------------------

/// Infer a manifest from the files a repository already has (spec §8.2).
///
/// Priority is the spec's: `mise.toml` and `.tool-versions` win over everything,
/// then the language manifests, then the pin files, then the container files.
/// The second argument to every requirement is the source, never a guess: a
/// version is only recorded when a file actually names one.
///
/// The function opens files for reading and nothing else. It does not create,
/// truncate or rewrite any path under `root`.
#[must_use]
pub fn detect_env_manifest(root: &Path) -> EnvManifest {
    let mut manifest = EnvManifest::default();

    // 1. mise / .tool-versions: highest priority, "take as written".
    if let Some(value) = read_toml(&root.join("mise.toml")) {
        if let Some(tools) = value.get("tools").and_then(toml::Value::as_table) {
            for (name, entry) in tools {
                if let Some(key) = canonical_tool_key(name) {
                    if let Some(version) = toml_version_string(entry) {
                        manifest.toolchain.set_if_absent(key, &version);
                    }
                }
            }
        }
    }
    if let Some(text) = read_text(&root.join(".tool-versions")) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let (Some(name), Some(version)) = (fields.next(), fields.next()) else {
                continue;
            };
            if let Some(key) = canonical_tool_key(name) {
                manifest.toolchain.set_if_absent(key, version);
            }
        }
    }

    // 2. Language manifests.
    if let Some(value) = read_toml(&root.join("rust-toolchain.toml")) {
        if let Some(channel) = value
            .get("toolchain")
            .and_then(|t| t.get("channel"))
            .and_then(toml::Value::as_str)
        {
            // "stable"/"nightly" name a channel, not a version: ignore.
            if let Some(version) = extract_version(channel) {
                manifest.toolchain.set_if_absent("rust", &version);
            }
        }
    }
    if let Some(value) = read_toml(&root.join("Cargo.toml")) {
        let rust_version = value
            .get("workspace")
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("rust-version"))
            .or_else(|| value.get("package").and_then(|p| p.get("rust-version")))
            .and_then(toml::Value::as_str);
        if let Some(rust_version) = rust_version {
            manifest.toolchain.set_if_absent("rust", rust_version);
        }
    }
    if let Some(value) = read_json(&root.join("package.json")) {
        let node = value
            .get("engines")
            .and_then(|e| e.get("node"))
            .and_then(serde_json::Value::as_str);
        if let Some(node) = node {
            if let Some(version) = extract_version(node) {
                manifest.toolchain.set_if_absent("node", &version);
            }
        }
    }
    if let Some(value) = read_toml(&root.join("pyproject.toml")) {
        let python = value
            .get("project")
            .and_then(|p| p.get("requires-python"))
            .or_else(|| {
                value
                    .get("tool")
                    .and_then(|t| t.get("poetry"))
                    .and_then(|p| p.get("dependencies"))
                    .and_then(|d| d.get("python"))
            })
            .and_then(toml::Value::as_str);
        if let Some(python) = python {
            if let Some(version) = extract_version(python) {
                manifest.toolchain.set_if_absent("python", &version);
            }
        }
    }
    if let Some(text) = read_text(&root.join(".nvmrc")) {
        if let Some(version) = extract_version(text.trim()) {
            manifest.toolchain.set_if_absent("node", &version);
        }
    }
    if let Some(text) = read_text(&root.join(".python-version")) {
        if let Some(version) = extract_version(text.trim()) {
            manifest.toolchain.set_if_absent("python", &version);
        }
    }
    if read_text(&root.join("requirements.txt")).is_some() {
        // A requirements file proves Python is needed but names no version, so
        // the requirement is "some Python 3" rather than an invented pin.
        manifest.toolchain.set_if_absent("python", "3");
    }
    if let Some(text) = read_text(&root.join("go.mod")) {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("go ") {
                if let Some(version) = extract_version(rest) {
                    manifest.toolchain.set_if_absent("go", &version);
                }
                break;
            }
        }
    }

    // 3. Container / services.
    if let Some(text) = read_text(&root.join("Dockerfile")) {
        if let Some(image) = dockerfile_image(&text) {
            manifest.container.image = Some(image);
        }
    }
    for compose in ["docker-compose.yml", "docker-compose.yaml", "compose.yaml"] {
        if let Some(text) = read_text(&root.join(compose)) {
            manifest.services = compose_services(&text);
            break;
        }
    }

    // 4. Verification commands follow from what was detected.
    manifest.verify.commands = inferred_verify_commands(&manifest);
    manifest
}

/// Map a tool name as written in `mise.toml` / `.tool-versions` to the key this
/// module uses, or `None` for a tool the manifest cannot express.
#[must_use]
fn canonical_tool_key(name: &str) -> Option<&'static str> {
    match name.trim() {
        "rust" | "rustc" => Some("rust"),
        "node" | "nodejs" | "node-js" => Some("node"),
        "python" | "python3" => Some("python"),
        "go" | "golang" => Some("go"),
        _ => None,
    }
}

/// The version a `mise.toml` `[tools]` entry names.
///
/// `mise` accepts a bare string, a table with a `version` key, or an array whose
/// first element is the version. Anything else — a path to a plugin, a `latest`
/// selector — names no version and is skipped.
fn toml_version_string(value: &toml::Value) -> Option<String> {
    match value {
        toml::Value::String(text) => extract_version(text).or_else(|| {
            let text = text.trim();
            if text.is_empty() {
                None
            } else {
                Some(text.to_owned())
            }
        }),
        toml::Value::Table(table) => table
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_owned),
        toml::Value::Array(items) => items.iter().find_map(toml::Value::as_str).and_then(|item| {
            let item = item.trim();
            if item.is_empty() {
                None
            } else {
                Some(item.to_owned())
            }
        }),
        _ => None,
    }
}

fn read_text(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn read_toml(path: &Path) -> Option<toml::Value> {
    let text = read_text(path)?;
    toml::from_str(&text).ok()
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    let text = read_text(path)?;
    serde_json::from_str(&text).ok()
}

/// The image a `Dockerfile` builds its final stage from.
///
/// Multi-stage files name earlier stages in `FROM` ("FROM runtime AS relay"), so
/// a target that matches a stage alias is skipped: proposing `runtime` as an
/// image would send the operator to a nonexistent registry tag. Platform flags
/// (`--platform=$BUILDPLATFORM`) are skipped for the same reason — they are not
/// the image.
fn dockerfile_image(text: &str) -> Option<String> {
    let mut stages: Vec<String> = Vec::new();
    let mut image = None;
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("FROM ") else {
            continue;
        };
        let mut fields = rest.split_whitespace().filter(|f| !f.starts_with('-'));
        let Some(candidate) = fields.next() else {
            continue;
        };
        let alias = rest
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|pair| pair[0].eq_ignore_ascii_case("as"))
            .map(|pair| pair[1].to_owned());
        let is_local_stage = stages.iter().any(|stage| stage == candidate);
        if !is_local_stage && !candidate.eq_ignore_ascii_case("scratch") {
            image = Some(candidate.to_owned());
        }
        stages.push(alias.unwrap_or_else(|| candidate.to_owned()));
    }
    image
}

/// A tolerant scan of the `services:` block of a compose file.
///
/// The project has no YAML dependency and this is a proposal generator, not a
/// compose parser: it recognises the two-level shape compose files actually use
/// and stops at the first indentation it does not understand. Failure yields an
/// empty map, never an error and never a guess.
fn compose_services(text: &str) -> BTreeMap<String, ServiceSpec> {
    let mut services: BTreeMap<String, ServiceSpec> = BTreeMap::new();
    let mut in_services = false;
    let mut child_indent: Option<usize> = None;
    let mut current: Option<String> = None;
    let mut reading_ports = false;

    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ').count();

        if !in_services {
            if trimmed == "services:" {
                in_services = true;
                child_indent = None;
                current = None;
            }
            continue;
        }
        if indent == 0 {
            // A new top-level key ends the block.
            in_services = false;
            current = None;
            continue;
        }
        let base = match child_indent {
            Some(base) => base,
            None => {
                child_indent = Some(indent);
                indent
            }
        };
        if indent < base {
            in_services = false;
            current = None;
            continue;
        }
        if indent == base {
            let Some(name) = trimmed.strip_suffix(':') else {
                continue;
            };
            let name = name.trim().trim_matches(['"', '\'']);
            if name.is_empty() {
                continue;
            }
            services.insert(name.to_owned(), ServiceSpec::default());
            current = Some(name.to_owned());
            reading_ports = false;
            continue;
        }
        let Some(name) = current.as_ref() else {
            continue;
        };
        if let Some(image) = trimmed.strip_prefix("image:") {
            let image = image.trim().trim_matches(['"', '\'']);
            if let Some(spec) = services.get_mut(name) {
                spec.image = image.to_owned();
                if spec.port.is_none() {
                    spec.port = default_service_port(image);
                }
            }
            reading_ports = false;
        } else if trimmed.starts_with("ports:") {
            reading_ports = true;
        } else if reading_ports {
            let Some(entry) = trimmed.strip_prefix('-') else {
                reading_ports = false;
                continue;
            };
            let entry = entry.trim().trim_matches(['"', '\'']);
            let numbers: Vec<u16> = entry
                .split(':')
                .filter_map(|part| part.trim().parse::<u16>().ok())
                .collect();
            if let Some(spec) = services.get_mut(name) {
                if let Some(port) = numbers.last() {
                    spec.port = Some(*port);
                }
            }
        }
    }

    // A service with no image is a build-only service this proposal cannot
    // describe; leaving it out is honest, keeping a half-filled entry is not.
    services.retain(|_, spec| !spec.image.is_empty());
    services
}

/// The conventional port for the services this project is likely to meet.
fn default_service_port(image: &str) -> Option<u16> {
    let image = image.to_ascii_lowercase();
    let port = if image.contains("postgres") {
        5432
    } else if image.contains("redis") {
        6379
    } else if image.contains("mysql") || image.contains("mariadb") {
        3306
    } else if image.contains("mongo") {
        27_017
    } else if image.contains("minio") {
        9000
    } else {
        return None;
    };
    Some(port)
}

/// The `[verify]` commands implied by a detected toolchain.
fn inferred_verify_commands(manifest: &EnvManifest) -> Vec<String> {
    let mut commands = Vec::new();
    for (key, _) in manifest.tool_requirements() {
        let command = match key {
            "rust" => "cargo --version",
            "node" => "node --version",
            "python" => {
                if cfg!(windows) {
                    "python --version"
                } else {
                    "python3 --version"
                }
            }
            "go" => "go version",
            _ => continue,
        };
        commands.push(command.to_owned());
    }
    commands
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

/// Reduce a requirement string to its first numeric clause.
///
/// `">=3.12,<4"`, `"^3.12"` and `"3.12"` all become `"3.12"`; `"lts/*"` becomes
/// the empty string and is treated as unsatisfiable.
#[must_use]
fn normalize_requirement(raw: &str) -> String {
    let first = raw
        .split([',', ' '])
        .find(|part| part.chars().any(|c| c.is_ascii_digit()))
        .unwrap_or("");
    let stripped = first.trim_start_matches(['>', '<', '=', '~', '^', 'v', 'V', '*', ' ']);
    let mut out = String::new();
    for c in stripped.chars() {
        if c.is_ascii_digit() || c == '.' {
            out.push(c);
        } else {
            break;
        }
    }
    out.trim_end_matches('.').to_owned()
}

/// The numeric components of a version string, stopping at the first part that
/// is not a number (`"1.82.0-rc1"` → `[1, 82, 0]`).
#[must_use]
fn numeric_parts(version: &str) -> Option<Vec<u64>> {
    let version = version.trim().trim_start_matches(['v', 'V']);
    let mut parts = Vec::new();
    for part in version.split('.') {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        parts.push(digits.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Whether an installed version satisfies a declared requirement.
///
/// The rule is "at least this release line", which is what the spec's examples
/// mean: `want = "22"` accepts `have = "22.23.5"`, and `want = "3.12"` rejects
/// `"3.11.9"`. The first component where the two differ decides, so `"1.82"`
/// accepts `"1.100.1"` (as in the spec's doctor example) and rejects `"1.81.4"`.
/// A requirement that names no number is never satisfied.
#[must_use]
pub fn version_satisfies(want: &str, have: &str) -> bool {
    let want = normalize_requirement(want);
    let (Some(want_parts), Some(have_parts)) = (numeric_parts(&want), numeric_parts(have)) else {
        return false;
    };
    for (index, want_part) in want_parts.iter().enumerate() {
        let have_part = have_parts.get(index).copied().unwrap_or(0);
        if have_part != *want_part {
            return have_part > *want_part;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// MSRV floor (the repository telling the manifest it understated itself)
// ---------------------------------------------------------------------------

/// The highest `rust-version` this tree declares for its own Rust code.
///
/// A manifest can *understate* the Rust requirement — most easily by copying a
/// number that described an older checkout. When that happens
/// [`version_satisfies`] happily accepts the lower number and the doctor reports
/// `env_ready` for a toolchain that cannot build the tree, which inverts the
/// whole point of the gate.
///
/// Two sources are consulted and the higher one wins, because neither alone is
/// sufficient on a real workspace:
///
/// 1. `<root>/Cargo.toml` — `[workspace.package] rust-version`, `[package]
///    rust-version`, and the same key in every `members` entry. This is where a
///    workspace actually states its floor: Cargo **does not** write
///    `rust-version` into `Cargo.lock`, so a detector that only read the
///    lockfile found nothing on every real repository and the guard was inert.
/// 2. `<root>/Cargo.lock`, per package. Current Cargo emits no such field, but
///    older and third-party lockfiles do, and honouring it costs one parse when
///    it is absent.
///
/// A repository that declares nothing yields `None` rather than an error: a
/// library crate, or a fresh checkout before the first build, is a legitimate
/// state with no floor to compare against.
#[must_use]
pub fn detect_rust_msrv_floor(root: &Path) -> Option<String> {
    /// `version_satisfies(want, have)` answers "is `have` at least `want`", so a
    /// floor is raised by whichever declaration sorts highest.
    fn raise(floor: &mut Option<(Vec<u64>, String)>, declared: &str) {
        let Some(parts) = numeric_parts(declared) else {
            return;
        };
        let better = match floor {
            None => true,
            Some((current, _)) => parts > *current,
        };
        if better {
            *floor = Some((parts, declared.to_owned()));
        }
    }

    /// `rust-version` inside a top-level section of a manifest.
    fn declared_rust_version<'a>(manifest: &'a toml::Value, section: &str) -> Option<&'a str> {
        manifest
            .get(section)
            .and_then(|value| value.get("rust-version"))
            .and_then(toml::Value::as_str)
    }

    let mut floor: Option<(Vec<u64>, String)> = None;

    if let Some(manifest) = read_toml(&root.join("Cargo.toml")) {
        let own = [
            manifest
                .get("workspace")
                .and_then(|value| value.get("package"))
                .and_then(|value| value.get("rust-version"))
                .and_then(toml::Value::as_str),
            declared_rust_version(&manifest, "package"),
        ];
        for declared in own.into_iter().flatten() {
            raise(&mut floor, declared);
        }

        let members = manifest
            .get("workspace")
            .and_then(|value| value.get("members"))
            .and_then(toml::Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for member in members.iter().filter_map(toml::Value::as_str) {
            let Some(member_manifest) = read_toml(&root.join(member).join("Cargo.toml")) else {
                continue;
            };
            if let Some(declared) = declared_rust_version(&member_manifest, "package") {
                raise(&mut floor, declared);
            }
        }
    }

    let packages = read_toml(&root.join("Cargo.lock")).and_then(|lockfile| {
        lockfile
            .get("package")
            .and_then(toml::Value::as_array)
            .map(|packages| {
                packages
                    .iter()
                    .filter_map(|package| package.get("rust-version"))
                    .filter_map(toml::Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
    });
    for declared in packages.into_iter().flatten() {
        raise(&mut floor, &declared);
    }

    floor.map(|(_, declared)| declared)
}

/// Check a manifest's declared `rust` against the lockfile floor.
///
/// Returns the warning to show the operator when the manifest understates the
/// requirement, and `None` when the two agree or when there is nothing to compare
/// against. Split out from [`run_doctor`] so the node can apply the same check to
/// a manifest it is holding in memory.
#[must_use]
pub fn msrv_shortfall_warning(root: &Path, manifest: &EnvManifest) -> Option<String> {
    let declared = manifest.toolchain.rust.as_deref()?;
    let floor = detect_rust_msrv_floor(root)?;
    // `version_satisfies(want, have)` answers "is `have` at least `want`", so the
    // floor is the requirement and the manifest's number is what must meet it.
    // Passing the two the other way round made the guard return `None` in exactly
    // the case it exists to catch — an understated manifest passed silently.
    if version_satisfies(&floor, declared) {
        return None;
    }
    Some(format!(
        "{ENV_MANIFEST_FILE} declares rust = {declared:?} but the tree requires {floor}: \
         the doctor would otherwise report env_ready for a toolchain that cannot build it"
    ))
}

/// The first version-looking token in a `--version` line.
///
/// Handles the four shapes this project's toolchain actually prints:
/// `cargo 1.82.0 (…)`, `v22.23.5`, `Python 3.12.4` and
/// `go version go1.22.1 linux/amd64` — plus the range syntax package manifests
/// use, where `">=22.0.0"` means 22.0.0 and `"lts/*"` means nothing.
#[must_use]
pub fn extract_version(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let token = token.trim_matches(['(', ')', ',', ';', '"', '\'']);
        let token = token.strip_prefix("go").unwrap_or(token);
        let token = token.trim_start_matches(['^', '~', '>', '<', '=', '*', 'v', 'V']);
        if !token.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let mut version = String::new();
        for c in token.chars() {
            if c.is_ascii_digit() || c == '.' {
                version.push(c);
            } else {
                break;
            }
        }
        let version = version.trim_end_matches('.').to_owned();
        if !version.is_empty() {
            return Some(version);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------

/// The host OS family a plan is generated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    /// Debian, Ubuntu and friends: `apt-get`, `uv`, `rustup`.
    Linux,
    /// Windows: `winget`, `volta`.
    Windows,
    /// macOS: `brew`, `uv`.
    #[serde(rename = "macos")]
    MacOs,
}

impl OsFamily {
    /// Classify an `os_arch` label such as `"linux-x86_64"`, `"windows-x86_64"`
    /// or `"macos-aarch64"`.
    #[must_use]
    pub fn detect(os_arch: &str) -> Option<Self> {
        let label = os_arch.trim().to_ascii_lowercase();
        if label.starts_with("linux") {
            Some(Self::Linux)
        } else if label.starts_with("windows") || label.starts_with("win") {
            Some(Self::Windows)
        } else if label.starts_with("macos")
            || label.starts_with("darwin")
            || label.starts_with("osx")
            || label.starts_with("mac")
        {
            Some(Self::MacOs)
        } else {
            None
        }
    }

    /// The stable wire name for this family.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
        }
    }
}

/// The current machine's `os-arch` label, e.g. `"linux-x86_64"`.
#[must_use]
pub fn host_os_arch() -> String {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "unknown"
    };
    format!("{os}-{}", std::env::consts::ARCH)
}

/// Reads the installed version of a tool.
///
/// Implementations must not run a shell: a probe is a program name and a single
/// `--version` argument, never a command line.
pub trait ToolProbe: Send + Sync {
    /// The raw `--version` output of `binary`, or `None` when it is not
    /// installed.
    fn probe_version(&self, binary: &str) -> Option<String>;

    /// Whether a system package is installed.
    ///
    /// `None` means "cannot tell", which the doctor reports separately so an
    /// unverifiable package is never silently declared missing or present.
    fn package_installed(&self, _family: OsFamily, _package: &str) -> Option<bool> {
        None
    }
}

/// The real probe: runs `<binary> --version` with no shell and no inherited
/// stdin.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsToolProbe;

impl OsToolProbe {
    /// A probe for the current machine.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ToolProbe for OsToolProbe {
    fn probe_version(&self, binary: &str) -> Option<String> {
        if binary.trim().is_empty() || binary.contains(|c: char| c.is_whitespace()) {
            return None;
        }
        let output = no_window_command(binary)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()?;
        // Some tools print their version on stderr; both are searched, stdout
        // first because that is where the toolchain normally writes it.
        let stdout = String::from_utf8_lossy(&output.stdout);
        if let Some(version) = extract_version(&stdout) {
            return Some(version);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        extract_version(&stderr)
    }

    fn package_installed(&self, family: OsFamily, package: &str) -> Option<bool> {
        if package.trim().is_empty() || package.contains(|c: char| c.is_whitespace()) {
            return None;
        }
        let args: Vec<&str> = match family {
            OsFamily::Linux => vec!["-s", package],
            OsFamily::MacOs => vec!["list", package],
            OsFamily::Windows => vec!["list", "-e", "--id", package],
        };
        let program = match family {
            OsFamily::Linux => "dpkg",
            OsFamily::MacOs => "brew",
            OsFamily::Windows => "winget",
        };
        let output = no_window_command(program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()?;
        if !output.status.success() {
            return Some(false);
        }
        // `winget list` succeeds for a project with no matching package and
        // says so in the text; the two package managers that matter here report
        // absence through the exit code alone.
        let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
        Some(!stdout.contains("no installed package found"))
    }
}

// ---------------------------------------------------------------------------
// Doctor
// ---------------------------------------------------------------------------

/// Whether a tool satisfies its requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    /// Installed and new enough.
    Ok,
    /// Installed but older than required.
    Mismatch,
    /// Not installed at all.
    Missing,
}

impl ToolStatus {
    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Mismatch => "mismatch",
            Self::Missing => "missing",
        }
    }
}

/// The overall verdict of a doctor run (spec §8.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvStatus {
    /// Every requirement is met and no package is missing.
    Ready,
    /// Something has to be installed or upgraded.
    Mismatch,
}

impl EnvStatus {
    /// The value of the report's `overall` field (spec §8.3).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Mismatch => "mismatch",
        }
    }

    /// The telemetry event name for this status (spec §8.7).
    #[must_use]
    pub const fn telemetry(self) -> &'static str {
        match self {
            Self::Ready => "env_ready",
            Self::Mismatch => "env_mismatch",
        }
    }
}

/// One tool's row in the doctor report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolReport {
    /// Tool key: `"rust"`, `"node"`, `"python"` or `"go"`.
    pub name: String,
    /// The declared requirement.
    pub want: String,
    /// The installed version, or `None` when the tool is absent.
    pub have: Option<String>,
    /// The verdict.
    pub status: ToolStatus,
}

impl ToolReport {
    /// Whether this row forces a mismatch.
    #[must_use]
    pub fn needs_action(&self) -> bool {
        self.status != ToolStatus::Ok
    }
}

/// Where the manifest a report was built from came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestSource {
    /// Read from `<root>/peerpact-env.toml`.
    File,
    /// Inferred from the repository, because the file is absent or unreadable.
    Detected,
}

/// One step of a plan: a program and its arguments, never a shell string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    /// Program followed by its arguments, executed as
    /// `Command::new(&argv[0]).args(&argv[1..])`.
    pub argv: Vec<String>,
    /// Whether the command changes the machine and needs administrator rights.
    pub requires_elevation: bool,
    /// Why the step exists, shown to the operator alongside the command.
    pub reason: String,
}

impl PlanStep {
    /// Build a step from a program and arguments.
    #[must_use]
    pub fn new(argv: Vec<String>, requires_elevation: bool, reason: impl Into<String>) -> Self {
        Self {
            argv,
            requires_elevation,
            reason: reason.into(),
        }
    }

    /// Build a step from string slices.
    #[must_use]
    pub fn from_args(argv: &[&str], requires_elevation: bool, reason: impl Into<String>) -> Self {
        Self {
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
            requires_elevation,
            reason: reason.into(),
        }
    }

    /// The command line to display to the operator, verbatim apart from a
    /// leading `sudo ` on elevated steps.
    ///
    /// This is what the consent prompt must show; it is never what gets
    /// executed.
    #[must_use]
    pub fn display(&self) -> String {
        let command = self.argv.join(" ");
        if self.requires_elevation {
            format!("sudo {command}")
        } else {
            command
        }
    }

    /// Whether this step would change the system.
    #[must_use]
    pub fn is_privileged(&self) -> bool {
        self.requires_elevation
    }
}

/// A plan the operator has not approved yet (spec §8.3 `plan`, §8.4).
///
/// Nothing here has run. The only function that executes a step is
/// [`execute_bootstrap`], and it demands the hash of this exact plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPlan {
    /// The `os-arch` label the commands were generated for.
    pub os_arch: String,
    /// Install commands, in execution order.
    pub steps: Vec<PlanStep>,
    /// Commands that must succeed afterwards to call the environment ready.
    pub verify: Vec<PlanStep>,
    /// Canonical SHA-256 over [`PendingPlan::os_arch`], [`PendingPlan::steps`]
    /// and [`PendingPlan::verify`].
    pub sha256: String,
}

impl PendingPlan {
    /// Build a plan and compute its hash.
    #[must_use]
    pub fn new(os_arch: impl Into<String>, steps: Vec<PlanStep>, verify: Vec<PlanStep>) -> Self {
        let os_arch = os_arch.into();
        let sha256 = compute_plan_sha256(&os_arch, &steps, &verify);
        Self {
            os_arch,
            steps,
            verify,
            sha256,
        }
    }

    /// Recompute the hash from the current contents.
    ///
    /// [`execute_bootstrap`] uses this rather than trusting [`PendingPlan::sha256`]
    /// so that a step edited after the plan was built cannot ride on the old
    /// approval.
    #[must_use]
    pub fn recompute_sha256(&self) -> String {
        compute_plan_sha256(&self.os_arch, &self.steps, &self.verify)
    }

    /// The install commands as displayed to the operator.
    #[must_use]
    pub fn display_lines(&self) -> Vec<String> {
        self.steps.iter().map(PlanStep::display).collect()
    }

    /// Whether any step needs administrator rights.
    #[must_use]
    pub fn has_privileged_steps(&self) -> bool {
        self.steps.iter().any(PlanStep::is_privileged)
    }

    /// Whether there is nothing to install.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

/// The structured report [`run_doctor`] returns (spec §8.3).
///
/// The JSON shape is the spec's, with two additions the consent gate needs: the
/// plan hash of §8.4 and the structured steps behind the displayed lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// `ready` or `mismatch`.
    pub overall: EnvStatus,
    /// The platform label the plan was generated for.
    pub os_arch: String,
    /// The platform family, `None` when [`OsFamily::detect`] could not classify
    /// the label (and no OS-specific plan can be generated).
    pub os_family: Option<OsFamily>,
    /// One row per declared tool.
    pub tools: Vec<ToolReport>,
    /// Declared system packages confirmed absent.
    pub packages_missing: Vec<String>,
    /// Declared system packages the probe could not verify.
    pub packages_unverified: Vec<String>,
    /// The `[verify]` commands, echoed for display. The doctor does not run
    /// them; only [`execute_bootstrap`] does.
    pub verify: Vec<String>,
    /// The proposal. Not executed.
    pub plan: PendingPlan,
    /// Whether consent is needed, i.e. whether the plan has any step.
    pub consent_required: bool,
    /// Where the manifest came from.
    pub manifest_source: ManifestSource,
    /// Problems worth telling the operator about, such as a manifest that
    /// failed to parse.
    pub warnings: Vec<String>,
}

impl DoctorReport {
    /// The names of the tools that need attention, for telemetry (spec §8.7).
    #[must_use]
    pub fn missing_tools(&self) -> Vec<String> {
        self.tools
            .iter()
            .filter(|tool| tool.needs_action())
            .map(|tool| tool.name.clone())
            .collect()
    }

    /// The plan exactly as the operator must see it (spec §8.4 step 2).
    #[must_use]
    pub fn plan_display(&self) -> Vec<String> {
        self.plan.display_lines()
    }
}

/// The serialised shape of [`DoctorReport`].
///
/// `plan` is the list of display lines the spec shows in §8.3, and
/// `plan_sha256` is the hash §8.4 step 4 quotes; `plan_steps` carries the
/// structured argv behind those lines so the runner never has to parse a
/// display string back into a command. A report is only ever produced by this
/// crate, which is why there is no `Deserialize`.
#[derive(Serialize)]
struct ReportWire<'a> {
    overall: EnvStatus,
    os_arch: &'a str,
    os_family: Option<OsFamily>,
    tools: &'a [ToolReport],
    packages_missing: &'a [String],
    packages_unverified: &'a [String],
    verify: &'a [String],
    plan: Vec<String>,
    plan_sha256: &'a str,
    plan_steps: &'a [PlanStep],
    consent_required: bool,
    manifest_source: ManifestSource,
    warnings: &'a [String],
}

impl Serialize for DoctorReport {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        ReportWire {
            overall: self.overall,
            os_arch: &self.os_arch,
            os_family: self.os_family,
            tools: &self.tools,
            packages_missing: &self.packages_missing,
            packages_unverified: &self.packages_unverified,
            verify: &self.verify,
            plan: self.plan.display_lines(),
            plan_sha256: &self.plan.sha256,
            plan_steps: &self.plan.steps,
            consent_required: self.consent_required,
            manifest_source: self.manifest_source,
            warnings: &self.warnings,
        }
        .serialize(serializer)
    }
}

/// Compute the canonical SHA-256 a consent prompt quotes.
///
/// The covered bytes are the platform label plus every step's program,
/// arguments, elevation flag and reason, each terminated by a separator that
/// cannot appear in an argument. The reason is included deliberately: it is part
/// of what the operator reads, so changing the explanation must invalidate the
/// approval just like changing the command.
#[must_use]
pub fn compute_plan_sha256(os_arch: &str, steps: &[PlanStep], verify: &[PlanStep]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PLAN_HASH_DOMAIN);
    hasher.update(os_arch.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\x1e");
    for step in steps {
        hash_step(&mut hasher, b"step", step);
    }
    for step in verify {
        hash_step(&mut hasher, b"verify", step);
    }
    hex::encode(hasher.finalize())
}

fn hash_step(hasher: &mut Sha256, kind: &[u8], step: &PlanStep) {
    hasher.update(kind);
    hasher.update(if step.requires_elevation {
        b"\x1f1"
    } else {
        b"\x1f0"
    });
    for arg in &step.argv {
        hasher.update(b"\x1f");
        hasher.update(arg.as_bytes());
    }
    hasher.update(b"\x1fR");
    hasher.update(step.reason.as_bytes());
    hasher.update(b"\x1e");
}

/// Split a `[verify].commands` entry into `argv`.
///
/// The split is on ASCII whitespace and nothing else: quotes are not
/// interpreted and no shell is involved, so a verify command is a program plus
/// plain arguments. A string with no tokens yields an empty vector, which
/// callers skip.
#[must_use]
pub fn parse_verify_command(command: &str) -> Vec<String> {
    command
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>()
}

/// Run the doctor against the manifest in `root`, falling back to detection.
///
/// This is the entry point the node calls for `peerpact_env_doctor`. It never
/// executes an install command and never writes a file.
///
/// Beyond comparing tools to requirements, it cross-checks the manifest's own
/// `rust` against the tree's declared MSRV floor (see [`msrv_shortfall_warning`]).
/// A manifest that understates the requirement is how a doctor reports
/// `env_ready` on a toolchain that cannot compile the tree, so that case is
/// recorded as a mismatch rather than left to chance.
#[must_use]
pub fn run_doctor(root: &Path, os_arch: &str, probe: &dyn ToolProbe) -> DoctorReport {
    let (manifest, mut report) = match load_env_manifest(root) {
        Ok(manifest) => {
            let report = doctor_for_manifest(&manifest, os_arch, probe, ManifestSource::File);
            (manifest, report)
        }
        Err(err) => {
            let manifest = detect_env_manifest(root);
            let mut report =
                doctor_for_manifest(&manifest, os_arch, probe, ManifestSource::Detected);
            report.warnings.push(format!(
                "{ENV_MANIFEST_FILE} was not used ({err}); the plan below is inferred from the repository"
            ));
            (manifest, report)
        }
    };
    if let Some(warning) = msrv_shortfall_warning(root, &manifest) {
        report.warnings.push(warning);
        report.overall = EnvStatus::Mismatch;
    }
    report
}

/// Run the doctor against an already-parsed manifest.
///
/// The node uses this when it holds a manifest the operator edited in memory, or
/// one it read itself and wants reported as [`ManifestSource::File`]. It skips
/// the filesystem entirely.
#[must_use]
pub fn doctor_for_manifest(
    manifest: &EnvManifest,
    os_arch: &str,
    probe: &dyn ToolProbe,
    source: ManifestSource,
) -> DoctorReport {
    let family = OsFamily::detect(os_arch);
    let mut tools = Vec::new();
    let mut steps = Vec::new();
    let mut warnings = Vec::new();

    for (key, want) in manifest.tool_requirements() {
        let Some(spec) = tool_spec(key) else {
            continue;
        };
        let have = probe_tool(probe, &spec);
        let status = match have.as_deref() {
            None => ToolStatus::Missing,
            Some(installed) if version_satisfies(want, installed) => ToolStatus::Ok,
            Some(_) => ToolStatus::Mismatch,
        };
        if status != ToolStatus::Ok {
            if let Some(family) = family {
                let reason = match &have {
                    Some(installed) => {
                        format!("{key} {want} required, {installed} installed")
                    }
                    None => format!("{key} {want} required, not installed"),
                };
                steps.extend(tool_install_steps(key, want, family, probe, &reason));
            } else {
                warnings.push(format!(
                    "unknown platform {os_arch:?}: no install plan can be generated for {key}"
                ));
            }
        }
        tools.push(ToolReport {
            name: key.to_owned(),
            want: want.to_owned(),
            have,
            status,
        });
    }

    let mut packages_missing = Vec::new();
    let mut packages_unverified = Vec::new();
    if let Some(family) = family {
        for package in manifest.system.for_family(family) {
            match probe.package_installed(family, package) {
                Some(true) => {}
                Some(false) => packages_missing.push(package.clone()),
                None => packages_unverified.push(package.clone()),
            }
        }
        if !packages_missing.is_empty() {
            steps.extend(system_install_steps(
                family,
                &packages_missing,
                "declared system package is not installed",
            ));
        }
    } else if !manifest.system.is_empty() {
        warnings.push(format!(
            "unknown platform {os_arch:?}: system packages were not checked"
        ));
    }

    let verify: Vec<PlanStep> = manifest
        .verify
        .commands
        .iter()
        .map(|command| parse_verify_command(command))
        .filter(|argv| !argv.is_empty())
        .map(|argv| PlanStep::new(argv, false, "verify"))
        .collect();

    let overall = if tools.iter().all(|tool| !tool.needs_action()) && packages_missing.is_empty() {
        EnvStatus::Ready
    } else {
        EnvStatus::Mismatch
    };
    let consent_required = !steps.is_empty();
    let plan = PendingPlan::new(os_arch, steps, verify);

    DoctorReport {
        overall,
        os_arch: os_arch.to_owned(),
        os_family: family,
        tools,
        packages_missing,
        packages_unverified,
        verify: manifest.verify.commands.clone(),
        plan,
        consent_required,
        manifest_source: source,
        warnings,
    }
}

/// The probe binaries and fallback verify command for a tool key.
#[derive(Debug, Clone, Copy)]
struct ToolSpec {
    key: &'static str,
    binaries: &'static [&'static str],
}

const TOOL_SPECS: [ToolSpec; 4] = [
    ToolSpec {
        key: "rust",
        binaries: &["cargo"],
    },
    ToolSpec {
        key: "node",
        binaries: &["node"],
    },
    ToolSpec {
        key: "python",
        binaries: &["python3", "python"],
    },
    ToolSpec {
        key: "go",
        binaries: &["go"],
    },
];

fn tool_spec(key: &str) -> Option<ToolSpec> {
    TOOL_SPECS.iter().copied().find(|spec| spec.key == key)
}

/// Probe a tool through the first of its binaries that answers.
fn probe_tool(probe: &dyn ToolProbe, spec: &ToolSpec) -> Option<String> {
    for binary in spec.binaries {
        let Some(raw) = probe.probe_version(binary) else {
            continue;
        };
        if let Some(version) = extract_version(&raw) {
            return Some(version);
        }
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            // The tool exists but its output has no number: report what it said
            // so the mismatch is explainable rather than looking absent.
            return Some(trimmed.to_owned());
        }
    }
    None
}

/// The install steps for one tool on one platform (spec §8.5).
///
/// `uv`, `volta` and `rustup` are preferred because they need no administrator
/// rights and leave the system Python and Node alone; the package manager is the
/// fallback, and those steps are flagged [`PlanStep::requires_elevation`].
fn tool_install_steps(
    key: &str,
    want: &str,
    family: OsFamily,
    probe: &dyn ToolProbe,
    reason: &str,
) -> Vec<PlanStep> {
    let mut steps = Vec::new();
    match (family, key) {
        (OsFamily::Linux, "rust") | (OsFamily::MacOs, "rust") => {
            steps.push(PlanStep::from_args(&["rustup-init", "-y"], false, reason));
        }
        (OsFamily::Windows, "rust") => {
            steps.push(PlanStep::from_args(
                &[
                    "winget",
                    "install",
                    "-e",
                    "--id",
                    "Rustlang.Rustup",
                    "--accept-source-agreements",
                    "--accept-package-agreements",
                ],
                false,
                reason,
            ));
        }
        (OsFamily::Linux, "node") => {
            if probe.probe_version("volta").is_some() {
                let spec = format!("node@{want}");
                steps.push(PlanStep::from_args(
                    &["volta", "install", spec.as_str()],
                    false,
                    reason,
                ));
            } else {
                // NodeSource is the documented alternative; `apt-get` alone is
                // the one that needs no network script.
                steps.push(PlanStep::from_args(
                    &["apt-get", "install", "-y", "nodejs", "npm"],
                    true,
                    reason,
                ));
            }
        }
        (OsFamily::Windows, "node") => {
            if probe.probe_version("volta").is_some() {
                let spec = format!("node@{want}");
                steps.push(PlanStep::from_args(
                    &["volta", "install", spec.as_str()],
                    false,
                    reason,
                ));
            } else {
                steps.push(PlanStep::from_args(
                    &[
                        "winget",
                        "install",
                        "-e",
                        "--id",
                        "OpenJS.NodeJS.LTS",
                        "--accept-source-agreements",
                        "--accept-package-agreements",
                    ],
                    false,
                    reason,
                ));
            }
        }
        (OsFamily::MacOs, "node") => {
            let formula = format!("node@{want}");
            steps.push(PlanStep::from_args(
                &["brew", "install", formula.as_str()],
                false,
                reason,
            ));
        }
        (_, "python") => {
            if probe.probe_version("uv").is_some() {
                steps.push(PlanStep::from_args(
                    &["uv", "python", "install", want],
                    false,
                    reason,
                ));
            } else {
                match family {
                    OsFamily::Linux => steps.push(PlanStep::from_args(
                        &["apt-get", "install", "-y", "python3", "python3-venv"],
                        true,
                        reason,
                    )),
                    OsFamily::MacOs => {
                        let formula = format!("python@{want}");
                        steps.push(PlanStep::from_args(
                            &["brew", "install", formula.as_str()],
                            false,
                            reason,
                        ));
                    }
                    OsFamily::Windows => {
                        steps.push(PlanStep::from_args(
                            &[
                                "winget",
                                "install",
                                "-e",
                                "--id",
                                "astral-sh.uv",
                                "--accept-source-agreements",
                                "--accept-package-agreements",
                            ],
                            false,
                            reason,
                        ));
                        steps.push(PlanStep::from_args(
                            &["uv", "python", "install", want],
                            false,
                            reason,
                        ));
                    }
                }
            }
        }
        (OsFamily::Linux, "go") => steps.push(PlanStep::from_args(
            &["apt-get", "install", "-y", "golang-go"],
            true,
            reason,
        )),
        (OsFamily::Windows, "go") => steps.push(PlanStep::from_args(
            &[
                "winget",
                "install",
                "-e",
                "--id",
                "GoLang.Go",
                "--accept-source-agreements",
                "--accept-package-agreements",
            ],
            false,
            reason,
        )),
        (OsFamily::MacOs, "go") => {
            steps.push(PlanStep::from_args(
                &["brew", "install", "go"],
                false,
                reason,
            ));
        }
        _ => {}
    }
    steps
}

/// The step that installs a platform's declared system packages.
fn system_install_steps(family: OsFamily, packages: &[String], reason: &str) -> Vec<PlanStep> {
    match family {
        OsFamily::Linux => {
            let mut argv = vec!["apt-get".to_owned(), "install".to_owned(), "-y".to_owned()];
            argv.extend(packages.iter().cloned());
            vec![PlanStep::new(argv, true, reason.to_owned())]
        }
        OsFamily::MacOs => {
            let mut argv = vec!["brew".to_owned(), "install".to_owned()];
            argv.extend(packages.iter().cloned());
            vec![PlanStep::new(argv, false, reason.to_owned())]
        }
        OsFamily::Windows => packages
            .iter()
            .map(|package| {
                PlanStep::from_args(
                    &[
                        "winget",
                        "install",
                        "-e",
                        "--accept-source-agreements",
                        "--accept-package-agreements",
                        "--id",
                        package,
                    ],
                    false,
                    reason,
                )
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

/// What a command runner observed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    /// Process exit code, `None` when the process could not be started or was
    /// killed by a signal.
    pub exit_code: Option<i32>,
    /// Captured stdout, truncated to [`MAX_CAPTURED_OUTPUT`].
    pub stdout: String,
    /// Captured stderr, truncated to [`MAX_CAPTURED_OUTPUT`].
    pub stderr: String,
}

impl CommandOutput {
    /// Whether the command succeeded, i.e. exited with status 0.
    #[must_use]
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// Executes a step's `argv`.
///
/// Implementations must run the vector as a program and its arguments. Joining
/// it into a shell string would let an argument become a second command, which
/// is exactly what this module exists to prevent.
pub trait CommandRunner: Send + Sync {
    /// Run `argv`; `requires_elevation` tells the runner whether the step was
    /// flagged as changing the system.
    fn run(&self, argv: &[String], requires_elevation: bool) -> CommandOutput;
}

/// How [`OsCommandRunner`] handles steps flagged as needing administrator
/// rights.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ElevationMode {
    /// Run the step as the current user. A privileged step will usually fail,
    /// which surfaces as `failed_step` and tells the operator to run it
    /// themselves.
    #[default]
    Never,
    /// Prefix a flagged step with `sudo` (still as separate arguments, never
    /// through a shell).
    Sudo,
}

/// The real command runner.
#[derive(Debug, Clone, Default)]
pub struct OsCommandRunner {
    /// Working directory for every step; bootstrap steps that touch the
    /// repository need it.
    pub cwd: Option<PathBuf>,
    /// Elevation policy for flagged steps.
    pub elevation: ElevationMode,
}

impl OsCommandRunner {
    /// A runner with no working directory and [`ElevationMode::Never`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A runner that executes every step in `cwd`.
    #[must_use]
    pub fn in_dir(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: Some(cwd.into()),
            elevation: ElevationMode::Never,
        }
    }

    /// Choose what to do with steps flagged as needing elevation.
    #[must_use]
    pub fn with_elevation(mut self, elevation: ElevationMode) -> Self {
        self.elevation = elevation;
        self
    }
}

impl CommandRunner for OsCommandRunner {
    fn run(&self, argv: &[String], requires_elevation: bool) -> CommandOutput {
        let Some((program, args)) = argv.split_first() else {
            return CommandOutput {
                exit_code: None,
                stdout: String::new(),
                stderr: "empty argv: there is no program to run".to_owned(),
            };
        };
        let mut command = if requires_elevation && self.elevation == ElevationMode::Sudo {
            let mut elevated = no_window_command("sudo");
            elevated.arg(program).args(args);
            elevated
        } else {
            let mut direct = no_window_command(program);
            direct.args(args);
            direct
        };
        if let Some(cwd) = &self.cwd {
            command.current_dir(cwd);
        }
        match command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(output) => CommandOutput {
                exit_code: output.status.code(),
                stdout: truncate_output(&output.stdout),
                stderr: truncate_output(&output.stderr),
            },
            Err(err) => CommandOutput {
                exit_code: None,
                stdout: String::new(),
                stderr: err.to_string(),
            },
        }
    }
}

fn truncate_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= MAX_CAPTURED_OUTPUT {
        return text.into_owned();
    }
    let mut end = MAX_CAPTURED_OUTPUT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[..end].to_owned();
    out.push_str("\n[truncated]");
    out
}

/// What one step of a bootstrap did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    /// The program and arguments that were run.
    pub argv: Vec<String>,
    /// Whether the step was flagged as needing administrator rights.
    pub requires_elevation: bool,
    /// Process exit code, `None` when it could not be started.
    pub exit_code: Option<i32>,
    /// Whether the step succeeded.
    pub success: bool,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
}

impl StepResult {
    fn from_output(argv: &[String], requires_elevation: bool, output: CommandOutput) -> Self {
        Self {
            argv: argv.to_vec(),
            requires_elevation,
            exit_code: output.exit_code,
            success: output.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        }
    }
}

/// The result of a bootstrap (spec §8.4 step 5, §8.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapOutcome {
    /// `ready` only when every install step and every verify command succeeded.
    pub status: EnvStatus,
    /// The plan hash the run was approved against.
    pub plan_sha256: String,
    /// The install steps that were attempted, in order.
    pub steps: Vec<StepResult>,
    /// The verify commands that were attempted, in order.
    pub verify: Vec<StepResult>,
    /// Index into [`BootstrapOutcome::steps`] of the first failure.
    pub failed_step: Option<usize>,
    /// Index into [`BootstrapOutcome::verify`] of the first verify failure.
    pub failed_verify: Option<usize>,
}

impl BootstrapOutcome {
    /// Whether the environment is ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.status == EnvStatus::Ready
    }

    /// The telemetry event name for this outcome (spec §8.7).
    #[must_use]
    pub fn telemetry(&self) -> &'static str {
        self.status.telemetry()
    }
}

/// Why a bootstrap was refused before it ran anything.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// No consent token was supplied.
    ///
    /// Maps to [`ErrorCode::ConsentRequired`]: the spec's step §8.4 requires the
    /// operator to answer in chat before a plan runs.
    #[error("consent is required: show the plan and ask the operator before bootstrapping")]
    ConsentMissing,
    /// The plan being run is not the plan that was approved.
    ///
    /// Maps to [`ErrorCode::HashMismatch`]: the operator approved
    /// `approved`, but the plan in hand hashes to `current`.
    #[error("plan hash mismatch: approved {approved}, current plan is {current}")]
    PlanHashMismatch {
        /// The hash the operator approved.
        approved: String,
        /// The hash of the plan about to run.
        current: String,
    },
}

impl BootstrapError {
    /// The protocol error code a node reports for this refusal.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::ConsentMissing => ErrorCode::ConsentRequired,
            Self::PlanHashMismatch { .. } => ErrorCode::HashMismatch,
        }
    }
}

/// Execute an approved plan (spec §8.4).
///
/// Three guards run before anything is executed:
///
/// 1. `consent_token` must be non-empty.
/// 2. The plan's recomputed hash must equal `plan_sha256` — the TOCTOU guard.
/// 3. If the plan carries a hash of its own, it must agree too, so a step edited
///    in place cannot keep the old approval.
///
/// Execution then stops at the first non-zero exit code and reports its index in
/// [`BootstrapOutcome::failed_step`]. The `[verify]` commands run only when every
/// install step succeeded, and the outcome is [`EnvStatus::Ready`] only when
/// they too all succeed.
///
/// # Errors
///
/// Returns [`BootstrapError::ConsentMissing`] for an empty consent token and
/// [`BootstrapError::PlanHashMismatch`] when the plan does not match the approved
/// hash. A command that fails is not an error of this function: it is a
/// successful run that reports `env_mismatch` and `failed_step`.
pub fn execute_bootstrap(
    plan: &PendingPlan,
    plan_sha256: &str,
    consent_token: &str,
    runner: &dyn CommandRunner,
) -> Result<BootstrapOutcome, BootstrapError> {
    if consent_token.trim().is_empty() {
        return Err(BootstrapError::ConsentMissing);
    }
    let approved = plan_sha256.trim();
    let current = plan.recompute_sha256();
    if !approved.eq_ignore_ascii_case(&current) {
        return Err(BootstrapError::PlanHashMismatch {
            approved: approved.to_owned(),
            current,
        });
    }
    if !plan.sha256.is_empty() && !plan.sha256.eq_ignore_ascii_case(&current) {
        return Err(BootstrapError::PlanHashMismatch {
            approved: plan.sha256.clone(),
            current,
        });
    }

    let mut steps = Vec::with_capacity(plan.steps.len());
    let mut failed_step = None;
    for (index, step) in plan.steps.iter().enumerate() {
        let output = runner.run(&step.argv, step.requires_elevation);
        let success = output.success();
        steps.push(StepResult::from_output(
            &step.argv,
            step.requires_elevation,
            output,
        ));
        if !success {
            failed_step = Some(index);
            break;
        }
    }

    let mut verify = Vec::with_capacity(plan.verify.len());
    let mut failed_verify = None;
    if failed_step.is_none() {
        for (index, step) in plan.verify.iter().enumerate() {
            let output = runner.run(&step.argv, false);
            let success = output.success();
            verify.push(StepResult::from_output(&step.argv, false, output));
            if !success {
                failed_verify = Some(index);
                break;
            }
        }
    }

    let status = if failed_step.is_none() && failed_verify.is_none() {
        EnvStatus::Ready
    } else {
        EnvStatus::Mismatch
    };

    Ok(BootstrapOutcome {
        status,
        plan_sha256: current,
        steps,
        verify,
        failed_step,
        failed_verify,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn version_requirement_is_at_least_the_declared_line() {
        assert!(version_satisfies("22", "22.23.5"));
        assert!(version_satisfies("1.82", "1.82.0"));
        assert!(version_satisfies("1.82", "1.100.1"));
        assert!(version_satisfies("^3.12", "3.12.4"));
        assert!(version_satisfies(">=3.12,<4", "3.12.1"));
        assert!(!version_satisfies("3.12", "3.11.9"));
        assert!(!version_satisfies("1.82", "1.81.4"));
        assert!(!version_satisfies("1.82.1", "1.82.0"));
        assert!(!version_satisfies("lts/*", "22.1.0"));
    }

    #[test]
    fn version_extraction_handles_real_tool_output() {
        assert_eq!(
            extract_version("cargo 1.82.0 (f6e511eec 2024-10-15)").as_deref(),
            Some("1.82.0")
        );
        assert_eq!(extract_version("v22.23.5").as_deref(), Some("22.23.5"));
        assert_eq!(extract_version("Python 3.12.4").as_deref(), Some("3.12.4"));
        assert_eq!(
            extract_version("go version go1.22.1 linux/amd64").as_deref(),
            Some("1.22.1")
        );
        assert_eq!(extract_version("no digits here"), None);
    }

    #[test]
    fn os_family_classifies_common_labels() {
        assert_eq!(OsFamily::detect("linux-x86_64"), Some(OsFamily::Linux));
        assert_eq!(OsFamily::detect("windows-x86_64"), Some(OsFamily::Windows));
        assert_eq!(OsFamily::detect("macos-aarch64"), Some(OsFamily::MacOs));
        assert_eq!(OsFamily::detect("darwin-arm64"), Some(OsFamily::MacOs));
        assert_eq!(OsFamily::detect("plan9-mips"), None);
    }

    #[test]
    fn plan_hash_ignores_nothing_it_displays() {
        let step = PlanStep::from_args(&["apt-get", "install", "-y", "sqlite3"], true, "pkg");
        let verify = PlanStep::from_args(&["cargo", "--version"], false, "verify");
        let base = compute_plan_sha256("linux-x86_64", std::slice::from_ref(&step), &[verify]);

        let mut renamed = step.clone();
        renamed.reason = "something else".to_owned();
        let changed = compute_plan_sha256("linux-x86_64", &[renamed], &[]);
        assert_ne!(base, changed);

        let mut elevated = step.clone();
        elevated.requires_elevation = false;
        assert_ne!(base, compute_plan_sha256("linux-x86_64", &[elevated], &[]));

        // The same content on another platform is a different plan.
        assert_ne!(base, compute_plan_sha256("windows-x86_64", &[step], &[]));
    }

    #[test]
    fn verify_commands_split_without_a_shell() {
        assert_eq!(
            parse_verify_command("cargo test --no-run"),
            vec!["cargo", "test", "--no-run"]
        );
        assert!(parse_verify_command("   ").is_empty());
        // Quotes are literal characters, not grouping.
        assert_eq!(
            parse_verify_command("echo \"a b\""),
            vec!["echo", "\"a", "b\""]
        );
    }
}
