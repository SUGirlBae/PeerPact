//! Version checking, Keep-a-Changelog Markdown parsing, and cached remote manifest lookup.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Current node crate version compiled from `Cargo.toml`.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default TTL for cached version check responses (`300_000 ms` = 5 minutes).
pub const VERSION_CACHE_TTL_MS: i64 = 300_000;

/// Current on-disk schema for an installer-provided staged update manifest.
pub const STAGED_UPDATE_SCHEMA_VERSION: u32 = 1;

const STAGED_UPDATE_DIRECTORY: &str = "staged-update";
const STAGED_UPDATE_MANIFEST: &str = "manifest.json";
const STAGED_QUARANTINE_DIRECTORY: &str = ".peerpact-update-private";
const MAX_STAGED_MANIFEST_BYTES: u64 = 64 * 1024;
static STAGED_QUARANTINE_SEQUENCE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Default GitHub Releases API endpoint for PeerPact updates.
pub const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://api.github.com/repos/SUGirlBae/PeerPact/releases/latest";

/// Default GitHub Releases list API endpoint probed when `/releases/latest` returns 404.
pub const DEFAULT_GITHUB_RELEASES_URL: &str =
    "https://api.github.com/repos/SUGirlBae/PeerPact/releases?per_page=10";

/// Default raw `Cargo.toml` URL on `main` used when no GitHub Releases exist yet.
pub const DEFAULT_RAW_CARGO_URL: &str =
    "https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/Cargo.toml";

/// Default raw `CHANGELOG.md` URL on `main` used when no GitHub Releases exist yet.
pub const DEFAULT_RAW_CHANGELOG_URL: &str =
    "https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/CHANGELOG.md";

/// Default GitHub Releases web URL returned alongside `github-main` fallback reports.
pub const DEFAULT_GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/SUGirlBae/PeerPact/releases";

/// One subsection (e.g. `Added`, `Changed`, `Fixed`) inside a [`ChangelogRelease`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogSection {
    /// Section heading without `###` prefix.
    pub heading: String,
    /// Bullet items under this heading.
    pub items: Vec<String>,
}

/// One parsed release block from a Keep-a-Changelog `CHANGELOG.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogRelease {
    /// Release version string (e.g. `"0.1.0"` or `"Unreleased"`).
    pub version: String,
    /// Optional release date string (e.g. `"2026-12-13"`).
    #[serde(default)]
    pub date: Option<String>,
    /// Categorized bullet sections within this release.
    #[serde(default)]
    pub sections: Vec<ChangelogSection>,
}

/// Complete response payload returned by `GET /v1/version` and `POST /v1/version/check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionCheckReport {
    /// Currently running `peerpact-node` version.
    pub current_version: String,
    /// Latest available version reported by the remote manifest, if reachable.
    pub latest_version: Option<String>,
    /// `true` when `latest_version > current_version`.
    pub has_update: bool,
    /// `true` when update checks ran offline or remote lookup failed softly.
    pub offline: bool,
    /// Release notes URL for `latest_version`, if known.
    pub release_url: Option<String>,
    /// Publication timestamp string from the manifest, if present.
    pub published_at: Option<String>,
    /// Source of this check (`"manifest"`, `"github"`, `"offline"`, or `"cache"`).
    pub source: String,
    /// Parsed release notes from the remote manifest (falls back to `local_changelog`).
    pub changelog: Vec<ChangelogRelease>,
    /// Parsed release notes from the local `CHANGELOG.md`.
    pub local_changelog: Vec<ChangelogRelease>,
    /// Timestamp when this report was generated (epoch ms).
    pub checked_at_ms: i64,
    /// Non-fatal diagnostic message if remote lookup failed.
    pub error: Option<String>,
    /// Snapshot of the node's workload-drain update coordinator.
    #[serde(default)]
    pub update_coordinator: UpdateSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseIdentifier {
    Numeric(String),
    AlphaNumeric(String),
}

impl Ord for PrereleaseIdentifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseIdentifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemverKey {
    major: u64,
    minor: u64,
    patch: u64,
    pre_release: Vec<PrereleaseIdentifier>,
}

impl Ord for SemverKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| {
                self.pre_release
                    .is_empty()
                    .cmp(&other.pre_release.is_empty())
            })
            .then_with(|| self.pre_release.cmp(&other.pre_release))
    }
}

impl PartialOrd for SemverKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse a semantic version string (`v0.2.0`, `0.2.0-rc.1`, `1.0`) into comparable components.
#[must_use]
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    parse_semver_key(raw).map(|k| (k.major, k.minor, k.patch))
}

fn parse_prerelease(raw: &str) -> Option<Vec<PrereleaseIdentifier>> {
    raw.split('.')
        .map(|identifier| {
            if identifier.is_empty()
                || !identifier
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            if identifier.bytes().all(|b| b.is_ascii_digit()) {
                if identifier.len() > 1 && identifier.starts_with('0') {
                    return None;
                }
                Some(PrereleaseIdentifier::Numeric(identifier.to_owned()))
            } else {
                Some(PrereleaseIdentifier::AlphaNumeric(identifier.to_owned()))
            }
        })
        .collect()
}

fn parse_semver_key(raw: &str) -> Option<SemverKey> {
    let trimmed = raw
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre_release) = match without_build.split_once('-') {
        Some((c, pre)) => (c, parse_prerelease(pre)?),
        None => (without_build, Vec::new()),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.trim().parse::<u64>().ok()?;
    let minor = parts
        .next()
        .map_or(Some(0), |s| s.trim().parse::<u64>().ok())?;
    let patch = parts
        .next()
        .map_or(Some(0), |s| s.trim().parse::<u64>().ok())?;
    if parts.next().is_some() {
        return None;
    }
    Some(SemverKey {
        major,
        minor,
        patch,
        pre_release,
    })
}

/// Return `true` when `latest` parses as a strictly newer semantic version than `current`.
#[must_use]
pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver_key(latest), parse_semver_key(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// Parse Keep-a-Changelog Markdown into structured [`ChangelogRelease`] blocks.
#[must_use]
pub fn parse_changelog(markdown: &str) -> Vec<ChangelogRelease> {
    let mut releases: Vec<ChangelogRelease> = Vec::new();
    let mut current_release: Option<ChangelogRelease> = None;
    let mut current_section: Option<ChangelogSection> = None;

    let flush_section = |rel: &mut Option<ChangelogRelease>, sec: &mut Option<ChangelogSection>| {
        if let Some(s) = sec.take() {
            if !s.items.is_empty() {
                if let Some(r) = rel.as_mut() {
                    r.sections.push(s);
                }
            }
        }
    };

    let flush_release = |rels: &mut Vec<ChangelogRelease>,
                         rel: &mut Option<ChangelogRelease>,
                         sec: &mut Option<ChangelogSection>| {
        flush_section(rel, sec);
        if let Some(r) = rel.take() {
            rels.push(r);
        }
    };

    for raw_line in markdown.lines() {
        let line = raw_line.trim();
        if let Some(heading) = line.strip_prefix("## ") {
            flush_release(&mut releases, &mut current_release, &mut current_section);
            let (ver_part, date_part) = match heading.split_once(" - ") {
                Some((v, d)) => (
                    v.trim(),
                    Some(d.trim().to_owned()).filter(|s| !s.is_empty()),
                ),
                None => (heading.trim(), None),
            };
            let version = ver_part
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_owned();
            if !version.is_empty() {
                current_release = Some(ChangelogRelease {
                    version,
                    date: date_part,
                    sections: Vec::new(),
                });
            }
            continue;
        }

        if current_release.is_none() {
            continue;
        }

        if let Some(sec_heading) = line.strip_prefix("### ") {
            flush_section(&mut current_release, &mut current_section);
            let heading = sec_heading.trim().to_owned();
            if !heading.is_empty() {
                current_section = Some(ChangelogSection {
                    heading,
                    items: Vec::new(),
                });
            }
            continue;
        }

        if let Some(item) = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let sec = current_section.get_or_insert_with(|| ChangelogSection {
                heading: "Notes".to_owned(),
                items: Vec::new(),
            });
            sec.items.push(item.to_owned());
        }
    }

    flush_release(&mut releases, &mut current_release, &mut current_section);
    releases
}

fn resolve_changelog_path(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        return p.is_file().then_some(p);
    }
    let candidates = [
        PathBuf::from("CHANGELOG.md"),
        PathBuf::from("../CHANGELOG.md"),
        PathBuf::from("../../CHANGELOG.md"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().take(4) {
            let candidate = ancestor.join("CHANGELOG.md");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_local_changelog_sync(explicit_path: Option<&str>) -> Vec<ChangelogRelease> {
    let Some(path) = resolve_changelog_path(explicit_path) else {
        return Vec::new();
    };
    read_changelog_file(&path)
}

fn read_changelog_file(path: &Path) -> Vec<ChangelogRelease> {
    match std::fs::read_to_string(path) {
        Ok(content) => parse_changelog(&content),
        Err(_) => Vec::new(),
    }
}

/// Extract `[workspace.package]` `version = "..."` from `Cargo.toml` without a full TOML parser.
#[must_use]
pub fn parse_workspace_package_version(cargo_toml: &str) -> Option<String> {
    let mut in_workspace_package = false;
    for raw_line in cargo_toml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let section = trimmed.split('#').next().unwrap_or(trimmed).trim();
            in_workspace_package = section == "[workspace.package]";
            continue;
        }
        if !in_workspace_package {
            continue;
        }
        let Some((key, rest)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim() != "version" {
            continue;
        }
        let val = rest.trim();
        if let Some(quoted) = val.strip_prefix('"') {
            if let Some((ver, _)) = quoted.split_once('"') {
                let ver = ver.trim();
                if !ver.is_empty() {
                    return Some(ver.to_owned());
                }
            }
        } else if let Some(quoted) = val.strip_prefix('\'') {
            if let Some((ver, _)) = quoted.split_once('\'') {
                let ver = ver.trim();
                if !ver.is_empty() {
                    return Some(ver.to_owned());
                }
            }
        }
    }
    None
}

/// Remote endpoints queried during update checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateEndpoints {
    /// Primary release manifest URL (defaults to [`DEFAULT_UPDATE_MANIFEST_URL`]).
    pub manifest_url: String,
    /// GitHub releases list fallback URL (defaults to [`DEFAULT_GITHUB_RELEASES_URL`]).
    pub releases_list_url: String,
    /// Raw `Cargo.toml` fallback URL (defaults to [`DEFAULT_RAW_CARGO_URL`]).
    pub raw_cargo_url: String,
    /// Raw `CHANGELOG.md` fallback URL (defaults to [`DEFAULT_RAW_CHANGELOG_URL`]).
    pub raw_changelog_url: String,
}

impl Default for UpdateEndpoints {
    fn default() -> Self {
        Self {
            manifest_url: DEFAULT_UPDATE_MANIFEST_URL.to_owned(),
            releases_list_url: DEFAULT_GITHUB_RELEASES_URL.to_owned(),
            raw_cargo_url: DEFAULT_RAW_CARGO_URL.to_owned(),
            raw_changelog_url: DEFAULT_RAW_CHANGELOG_URL.to_owned(),
        }
    }
}

impl UpdateEndpoints {
    /// Construct custom remote update endpoints (primarily for offline mock HTTP tests).
    #[must_use]
    pub fn new(
        manifest_url: impl Into<String>,
        releases_list_url: impl Into<String>,
        raw_cargo_url: impl Into<String>,
        raw_changelog_url: impl Into<String>,
    ) -> Self {
        Self {
            manifest_url: manifest_url.into(),
            releases_list_url: releases_list_url.into(),
            raw_cargo_url: raw_cargo_url.into(),
            raw_changelog_url: raw_changelog_url.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    endpoints: UpdateEndpoints,
    allow_github_fallback: bool,
    offline: bool,
    changelog_path: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedVersionCheck {
    key: CacheKey,
    report: VersionCheckReport,
}

#[derive(Debug, Deserialize)]
struct CustomManifest {
    #[serde(default)]
    latest_version: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    release_url: Option<String>,
    #[serde(default)]
    changelog_md: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseManifest {
    #[serde(default)]
    tag_name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

fn select_github_release(
    releases: Vec<GithubReleaseManifest>,
    current_version: &str,
) -> Option<GithubReleaseManifest> {
    let allow_prerelease = current_version.contains('-');
    releases
        .into_iter()
        .filter_map(|rel| {
            if rel.draft || (rel.prerelease && !allow_prerelease) {
                return None;
            }
            let key = parse_semver_key(rel.tag_name.as_deref()?)?;
            Some((rel, key))
        })
        .max_by(|(_, left), (_, right)| left.cmp(right))
        .map(|(rel, _)| rel)
}

/// Thread-safe cached update & changelog checker owned by [`crate::tools::Node`].
#[derive(Debug, Default)]
pub struct VersionChecker {
    cache: tokio::sync::Mutex<Option<CachedVersionCheck>>,
    coordinator: std::sync::Arc<UpdateCoordinator>,
    endpoints: std::sync::Mutex<Option<UpdateEndpoints>>,
}

impl VersionChecker {
    /// Create a fresh [`VersionChecker`] with an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`VersionChecker`] configured with explicit remote endpoints.
    #[must_use]
    pub fn with_endpoints(endpoints: UpdateEndpoints) -> Self {
        Self {
            cache: tokio::sync::Mutex::new(None),
            coordinator: std::sync::Arc::new(UpdateCoordinator::new()),
            endpoints: std::sync::Mutex::new(Some(endpoints)),
        }
    }

    /// Override (or clear) remote endpoints at runtime (primarily for loopback HTTP tests).
    pub fn set_endpoints(&self, endpoints: Option<UpdateEndpoints>) {
        let mut guard = match self.endpoints.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = endpoints;
    }

    /// Return the workload-drain [`UpdateCoordinator`] shared with this checker.
    #[must_use]
    pub fn coordinator(&self) -> &std::sync::Arc<UpdateCoordinator> {
        &self.coordinator
    }

    /// Check current vs. latest version and load local/remote changelogs.
    ///
    /// Uses a 300-second cache unless `force` is `true` or environment overrides
    /// (`PEERPACT_UPDATE_MANIFEST_URL`, `PEERPACT_UPDATE_OFFLINE`,
    /// `PEERPACT_CHANGELOG_PATH`) changed. Network failures degrade softly to
    /// `offline: true` without returning an error and are cached for `VERSION_CACHE_TTL_MS`
    /// when `force` is `false`.
    pub async fn check(&self, force: bool) -> VersionCheckReport {
        let changelog_path = std::env::var("PEERPACT_CHANGELOG_PATH")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let offline_env = std::env::var("PEERPACT_UPDATE_OFFLINE")
            .ok()
            .is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            });
        let configured_endpoints = match self.endpoints.lock() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        let env_manifest_url = std::env::var("PEERPACT_UPDATE_MANIFEST_URL")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let (endpoints, allow_github_fallback) = match env_manifest_url {
            Some(url) => {
                let is_default = url == DEFAULT_UPDATE_MANIFEST_URL;
                let mut ep = configured_endpoints.unwrap_or_default();
                ep.manifest_url = url;
                (ep, is_default)
            }
            None => (configured_endpoints.unwrap_or_default(), true),
        };

        let key = CacheKey {
            endpoints: endpoints.clone(),
            allow_github_fallback,
            offline: offline_env,
            changelog_path: changelog_path.clone(),
        };

        let now = peerpact_store::now_ms();
        let update_coordinator = self.coordinator.snapshot();
        if !force {
            let guard = self.cache.lock().await;
            if let Some(ref cached) = *guard {
                if cached.key == key
                    && now.saturating_sub(cached.report.checked_at_ms) < VERSION_CACHE_TTL_MS
                {
                    let mut out = cached.report.clone();
                    if out.source != "offline" {
                        out.source = "cache".to_owned();
                    }
                    out.update_coordinator = update_coordinator;
                    return out;
                }
            }
        }

        let cp_clone = changelog_path.clone();
        let local_changelog =
            tokio::task::spawn_blocking(move || load_local_changelog_sync(cp_clone.as_deref()))
                .await
                .unwrap_or_default();

        if offline_env {
            let report = VersionCheckReport {
                current_version: CURRENT_VERSION.to_owned(),
                latest_version: None,
                has_update: false,
                offline: true,
                release_url: None,
                published_at: None,
                source: "offline".to_owned(),
                changelog: local_changelog.clone(),
                local_changelog,
                checked_at_ms: now,
                error: None,
                update_coordinator,
            };
            let mut guard = self.cache.lock().await;
            *guard = Some(CachedVersionCheck {
                key,
                report: report.clone(),
            });
            return report;
        }

        match fetch_remote_manifest_with_endpoints(&endpoints, allow_github_fallback).await {
            Ok((latest_raw, release_url, published_at, changelog_md, source)) => {
                let normalized_latest = latest_raw
                    .trim()
                    .trim_start_matches('v')
                    .trim_start_matches('V')
                    .trim()
                    .to_owned();
                let latest_opt = (!normalized_latest.is_empty()).then_some(normalized_latest);
                let has_update = latest_opt
                    .as_deref()
                    .is_some_and(|v| is_newer_version(v, CURRENT_VERSION));
                let remote_changelog = changelog_md
                    .as_deref()
                    .map(parse_changelog)
                    .filter(|list| !list.is_empty())
                    .unwrap_or_else(|| local_changelog.clone());

                let report = VersionCheckReport {
                    current_version: CURRENT_VERSION.to_owned(),
                    latest_version: latest_opt,
                    has_update,
                    offline: false,
                    release_url,
                    published_at,
                    source,
                    changelog: remote_changelog,
                    local_changelog,
                    checked_at_ms: peerpact_store::now_ms(),
                    error: None,
                    update_coordinator,
                };
                let mut guard = self.cache.lock().await;
                *guard = Some(CachedVersionCheck {
                    key,
                    report: report.clone(),
                });
                report
            }
            Err(err_msg) => {
                let report = VersionCheckReport {
                    current_version: CURRENT_VERSION.to_owned(),
                    latest_version: None,
                    has_update: false,
                    offline: true,
                    release_url: None,
                    published_at: None,
                    source: "offline".to_owned(),
                    changelog: local_changelog.clone(),
                    local_changelog,
                    checked_at_ms: peerpact_store::now_ms(),
                    error: Some(err_msg),
                    update_coordinator,
                };
                let mut guard = self.cache.lock().await;
                *guard = Some(CachedVersionCheck {
                    key,
                    report: report.clone(),
                });
                report
            }
        }
    }
}

/// State of an update awaiting application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PendingUpdateState {
    /// No active tasks, leases, or outbound events remain; apply may proceed.
    ReadyToApply,
    /// Work is still active, so defer replacement until all counters drain.
    QueuedUntilIdle,
}

/// One update candidate coordinated with active node workloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    /// Version requested for installation.
    pub version: String,
    /// Whether the update is safe to apply now.
    pub state: PendingUpdateState,
}

/// Snapshot of pending update and workload-drain counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSnapshot {
    /// Update candidate, if one has been queued.
    pub pending_update: Option<PendingUpdate>,
    /// Number of currently executing tasks.
    pub active_tasks: usize,
    /// Number of active mutation leases.
    pub active_leases: usize,
    /// Number of outbound events awaiting delivery.
    pub outbox_pending: usize,
    /// Whether an executable swap is currently excluding new workload submission.
    #[serde(default)]
    pub applying: bool,
}

/// Outcome of attempting to apply a staged daemon binary via [`UpdateCoordinator::apply_staged_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyStagedOutcome {
    /// No verified staged binary or matching pending update is ready.
    NoReadyUpdate,
    /// A verified staged binary exists, but node workloads have not drained yet.
    QueuedUntilIdle(UpdateSnapshot),
    /// The staged binary replaced the current executable; the prior binary was preserved.
    Applied {
        /// Version that was applied.
        version: String,
        /// Path to the `.old` backup executable.
        backup_path: PathBuf,
        /// Updated coordinator snapshot after clearing the pending update.
        snapshot: UpdateSnapshot,
    },
}

/// Installer-provided description of one staged daemon executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUpdateManifest {
    /// On-disk schema version; only [`STAGED_UPDATE_SCHEMA_VERSION`] is accepted.
    #[serde(alias = "schemaVersion")]
    pub schema_version: u32,
    /// Semantic version of the staged executable.
    pub version: String,
    /// Executable filename directly inside `staged-update` (path separators are forbidden).
    pub binary: String,
    /// Expected SHA-256 digest of `binary`, encoded as 64 hexadecimal characters.
    pub sha256: String,
}

/// A staged executable whose manifest, containment, file type, and digest were verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredStagedUpdate {
    /// Normalized semantic version from the manifest.
    pub version: String,
    /// Verified path to the staged executable.
    pub binary_path: PathBuf,
    /// Lowercase expected SHA-256, revalidated again immediately before applying.
    pub sha256: String,
}

#[derive(Debug, Clone)]
struct StagedBinary {
    version: String,
    current: Option<PathBuf>,
    staged: PathBuf,
    sha256: Option<String>,
    source: Option<PathBuf>,
    manifest: Option<PathBuf>,
}

#[derive(Debug, Default)]
struct CoordinatorInner {
    snapshot: UpdateSnapshot,
    staged: Option<StagedBinary>,
    admitted_work: usize,
}

/// Task-safe update queue that makes an update ready only after all work drains.
#[derive(Debug, Default)]
pub struct UpdateCoordinator {
    inner: std::sync::Mutex<CoordinatorInner>,
    applying: std::sync::atomic::AtomicBool,
}

/// RAII admission for one workload; update application cannot start until this guard drops.
#[derive(Debug)]
pub struct UpdateWorkloadGuard<'a> {
    coordinator: &'a UpdateCoordinator,
}

impl UpdateCoordinator {
    /// Create an empty update coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue `version`, immediately marking it ready if the node is idle.
    pub fn queue_update(&self, version: impl Into<String>) -> UpdateSnapshot {
        let version = version.into();
        let mut inner = self.lock_inner();
        let idle = is_idle(&inner);
        inner.staged = None;
        inner.snapshot.pending_update = Some(PendingUpdate {
            version,
            state: if idle {
                PendingUpdateState::ReadyToApply
            } else {
                PendingUpdateState::QueuedUntilIdle
            },
        });
        inner.snapshot.clone()
    }

    /// Register a locally staged binary candidate for `version` alongside workload tracking.
    pub fn stage_update(
        &self,
        version: impl Into<String>,
        current: Option<PathBuf>,
        staged: PathBuf,
    ) -> UpdateSnapshot {
        let version = version.into();
        let mut inner = self.lock_inner();
        let idle = is_idle(&inner);
        inner.staged = Some(StagedBinary {
            version: version.clone(),
            current,
            staged,
            sha256: None,
            source: None,
            manifest: None,
        });
        inner.snapshot.pending_update = Some(PendingUpdate {
            version,
            state: if idle {
                PendingUpdateState::ReadyToApply
            } else {
                PendingUpdateState::QueuedUntilIdle
            },
        });
        inner.snapshot.clone()
    }

    /// Discover, verify, and register the installer-provided staged update under `data_dir`.
    ///
    /// Passing `None` for `current` preserves a matching candidate's existing override;
    /// otherwise application resolves the running executable with `current_exe`.
    ///
    /// # Errors
    /// Returns an error for malformed, unsafe, or hash-mismatched staging data.
    pub fn stage_update_from_disk(
        &self,
        data_dir: &Path,
        current: Option<PathBuf>,
    ) -> std::io::Result<Option<UpdateSnapshot>> {
        let Some(discovered) = discover_staged_update(data_dir)? else {
            return Ok(None);
        };
        let existing = {
            let inner = self.lock_inner();
            inner.staged.clone().filter(|existing| {
                existing.version == discovered.version
                    && existing.source.as_ref() == Some(&discovered.binary_path)
                    && existing.sha256.as_ref() == Some(&discovered.sha256)
            })
        };
        let (staged, current) = if let Some(existing) = existing {
            let current = current.or(existing.current);
            match verify_staged_binary(&existing.staged, &discovered.sha256) {
                Ok(()) => (existing.staged, current),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::InvalidData | std::io::ErrorKind::NotFound
                    ) =>
                {
                    match std::fs::remove_file(&existing.staged) {
                        Ok(()) => {}
                        Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => {}
                        Err(cleanup) => {
                            tracing::warn!(
                                path = %existing.staged.display(),
                                error = %cleanup,
                                "could not remove stale private update candidate"
                            );
                        }
                    }
                    (quarantine_staged_binary(data_dir, &discovered)?, current)
                }
                Err(error) => return Err(error),
            }
        } else {
            (quarantine_staged_binary(data_dir, &discovered)?, current)
        };
        let mut inner = self.lock_inner();
        let idle = is_idle(&inner);
        inner.staged = Some(StagedBinary {
            version: discovered.version.clone(),
            current,
            staged,
            sha256: Some(discovered.sha256),
            source: Some(discovered.binary_path),
            manifest: Some(
                data_dir
                    .join(STAGED_UPDATE_DIRECTORY)
                    .join(STAGED_UPDATE_MANIFEST),
            ),
        });
        inner.snapshot.pending_update = Some(PendingUpdate {
            version: discovered.version,
            state: if idle {
                PendingUpdateState::ReadyToApply
            } else {
                PendingUpdateState::QueuedUntilIdle
            },
        });
        Ok(Some(inner.snapshot.clone()))
    }

    /// Return whether an executable swap is currently excluding new work.
    #[must_use]
    pub fn is_applying(&self) -> bool {
        self.applying.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Fast check for status displays. Use [`Self::try_begin_workload`] for atomic admission.
    #[must_use]
    pub fn workload_submission_allowed(&self) -> bool {
        !self.is_applying()
    }

    /// Atomically admit one workload or block/reject behind an in-progress update.
    ///
    /// The returned guard registers activity before any producer writes to the store.
    /// Keep it alive until the write completes; apply cannot pass its final idle check
    /// while the guard is alive. Waiting on the coordinator lock gates admission until
    /// an already-applying swap has finished.
    pub fn try_begin_workload(&self) -> Option<UpdateWorkloadGuard<'_>> {
        let mut inner = self.lock_inner();
        if self.is_applying() {
            return None;
        }
        inner.admitted_work = inner.admitted_work.checked_add(1)?;
        if let Some(pending) = inner.snapshot.pending_update.as_mut() {
            pending.state = PendingUpdateState::QueuedUntilIdle;
        }
        Some(UpdateWorkloadGuard { coordinator: self })
    }

    /// Return `true` when all tracked workload counters are zero.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        let inner = self.lock_inner();
        is_idle(&inner)
    }

    /// Replace active workload counters and transition a queued update as needed.
    pub fn update_activity(
        &self,
        active_tasks: usize,
        active_leases: usize,
        outbox_pending: usize,
    ) -> UpdateSnapshot {
        let mut inner = self.lock_inner();
        inner.snapshot.active_tasks = active_tasks;
        inner.snapshot.active_leases = active_leases;
        inner.snapshot.outbox_pending = outbox_pending;
        let idle = is_idle(&inner);
        if let Some(pending) = inner.snapshot.pending_update.as_mut() {
            pending.state = if idle {
                PendingUpdateState::ReadyToApply
            } else {
                PendingUpdateState::QueuedUntilIdle
            };
        }
        inner.snapshot.clone()
    }

    /// Return a consistent snapshot of update and workload state.
    #[must_use]
    pub fn snapshot(&self) -> UpdateSnapshot {
        self.lock_inner().snapshot.clone()
    }

    /// Verify that a staged regular non-symlink binary is present and apply it when idle.
    ///
    /// # Errors
    /// Returns an `io::Error` if resolving the current executable or swapping files fails.
    pub fn apply_staged_update(
        &self,
        requested_version: Option<&str>,
    ) -> std::io::Result<ApplyStagedOutcome> {
        self.apply_staged_update_with(requested_version, || Ok(()))
    }

    fn apply_staged_update_with<F>(
        &self,
        requested_version: Option<&str>,
        before_swap: F,
    ) -> std::io::Result<ApplyStagedOutcome>
    where
        F: FnOnce() -> std::io::Result<()>,
    {
        let mut inner = self.lock_inner();
        let (Some(pending), Some(staged)) =
            (inner.snapshot.pending_update.clone(), inner.staged.clone())
        else {
            return Ok(ApplyStagedOutcome::NoReadyUpdate);
        };
        if staged.version != pending.version
            || requested_version.is_some_and(|v| v.trim() != pending.version)
        {
            return Ok(ApplyStagedOutcome::NoReadyUpdate);
        }
        let Ok(meta) = std::fs::symlink_metadata(&staged.staged) else {
            return Ok(ApplyStagedOutcome::NoReadyUpdate);
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
            return Ok(ApplyStagedOutcome::NoReadyUpdate);
        }
        if !is_idle(&inner) {
            if let Some(pending_mut) = inner.snapshot.pending_update.as_mut() {
                pending_mut.state = PendingUpdateState::QueuedUntilIdle;
            }
            return Ok(ApplyStagedOutcome::QueuedUntilIdle(inner.snapshot.clone()));
        }
        let current = match staged.current {
            Some(ref path) => path.clone(),
            None => std::env::current_exe()?,
        };
        self.applying
            .store(true, std::sync::atomic::Ordering::Release);
        inner.snapshot.applying = true;
        if let Err(error) = before_swap() {
            inner.snapshot.applying = false;
            self.applying
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(error);
        }
        if let Some(expected_sha256) = staged.sha256.as_deref() {
            if let Err(error) = verify_staged_binary(&staged.staged, expected_sha256) {
                inner.snapshot.applying = false;
                self.applying
                    .store(false, std::sync::atomic::Ordering::Release);
                return Err(error);
            }
        }
        let swap_result = swap_executable_with_old(&current, &staged.staged);
        inner.snapshot.applying = false;
        self.applying
            .store(false, std::sync::atomic::Ordering::Release);
        let backup_path = swap_result?;
        inner.snapshot.pending_update = None;
        inner.staged = None;
        cleanup_consumed_staged_sources(&staged);
        Ok(ApplyStagedOutcome::Applied {
            version: pending.version,
            backup_path,
            snapshot: inner.snapshot.clone(),
        })
    }

    /// Install an already verified, locally staged binary for `version`.
    ///
    /// The caller supplies trusted paths and refreshes activity before calling.
    /// The lock covers both the final drain check and the swap. A changed or
    /// busy candidate returns `None`; on success the backup path is returned.
    ///
    /// # Errors
    /// Returns the swap error without consuming the pending update.
    pub fn apply_ready_update(
        &self,
        version: &str,
        current: &Path,
        staged: &Path,
    ) -> std::io::Result<Option<PathBuf>> {
        let mut inner = self.lock_inner();
        if !is_idle(&inner)
            || !inner
                .snapshot
                .pending_update
                .as_ref()
                .is_some_and(|pending| {
                    pending.state == PendingUpdateState::ReadyToApply && pending.version == version
                })
        {
            return Ok(None);
        }
        self.applying
            .store(true, std::sync::atomic::Ordering::Release);
        inner.snapshot.applying = true;
        let swap_result = swap_executable_with_old(current, staged);
        inner.snapshot.applying = false;
        self.applying
            .store(false, std::sync::atomic::Ordering::Release);
        let old = swap_result?;
        inner.snapshot.pending_update = None;
        inner.staged = None;
        Ok(Some(old))
    }

    /// Take and clear a ready update; queued updates remain untouched.
    /// Prefer [`Self::apply_ready_update`] for a local binary swap.
    pub fn take_ready_update(&self) -> Option<PendingUpdate> {
        let mut inner = self.lock_inner();
        if !is_idle(&inner) {
            if let Some(pending) = inner.snapshot.pending_update.as_mut() {
                pending.state = PendingUpdateState::QueuedUntilIdle;
            }
            return None;
        }
        if inner
            .snapshot
            .pending_update
            .as_ref()
            .is_some_and(|pending| pending.state == PendingUpdateState::ReadyToApply)
        {
            inner.staged = None;
            inner.snapshot.pending_update.take()
        } else {
            None
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, CoordinatorInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl Drop for UpdateWorkloadGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.coordinator.lock_inner();
        inner.admitted_work = inner.admitted_work.saturating_sub(1);
        if is_idle(&inner) {
            if let Some(pending) = inner.snapshot.pending_update.as_mut() {
                pending.state = PendingUpdateState::ReadyToApply;
            }
        }
    }
}

fn invalid_staged_update(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

fn regular_non_symlink_file(
    path: &Path,
    require_nonempty: bool,
) -> std::io::Result<std::fs::Metadata> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid_staged_update(format!(
            "staged update requires a regular non-symlink file: {}",
            path.display()
        )));
    }
    if require_nonempty && metadata.len() == 0 {
        return Err(invalid_staged_update("staged executable must not be empty"));
    }
    Ok(metadata)
}

fn read_staged_manifest(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let metadata = regular_non_symlink_file(path, false)?;
    if metadata.len() > MAX_STAGED_MANIFEST_BYTES {
        return Err(invalid_staged_update(
            "staged update manifest exceeds 64 KiB",
        ));
    }
    let file = std::fs::File::open(path)?;
    let opened_metadata = file.metadata()?;
    if !opened_metadata.is_file() || opened_metadata.len() > MAX_STAGED_MANIFEST_BYTES {
        return Err(invalid_staged_update("invalid staged update manifest file"));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened_metadata.len()).unwrap_or(0));
    file.take(MAX_STAGED_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STAGED_MANIFEST_BYTES {
        return Err(invalid_staged_update(
            "staged update manifest exceeds 64 KiB",
        ));
    }
    Ok(bytes)
}

fn verify_staged_binary(path: &Path, expected_sha256: &str) -> std::io::Result<()> {
    use sha2::Digest as _;
    use std::io::Read as _;
    let metadata = regular_non_symlink_file(path, true)?;
    let mut file = std::fs::File::open(path)?;
    let opened_metadata = file.metadata()?;
    if !opened_metadata.is_file() || opened_metadata.len() == 0 {
        return Err(invalid_staged_update("invalid staged executable file"));
    }
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let final_metadata = regular_non_symlink_file(path, true)?;
    if final_metadata.len() != metadata.len() {
        return Err(invalid_staged_update(
            "staged executable changed while its digest was being verified",
        ));
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected_sha256 {
        return Err(invalid_staged_update(format!(
            "staged executable SHA-256 mismatch: expected {expected_sha256}, got {actual}"
        )));
    }
    Ok(())
}

fn cleanup_consumed_staged_sources(staged: &StagedBinary) {
    for path in [&staged.source, &staged.manifest].into_iter().flatten() {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "applied update but could not remove consumed staging metadata"
                );
            }
        }
    }
}

fn failed_quarantine_cleanup(path: &Path, error: std::io::Error) -> std::io::Error {
    match std::fs::remove_file(path) {
        Ok(()) => error,
        Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => error,
        Err(cleanup) => std::io::Error::new(
            error.kind(),
            format!("{error}; removing failed quarantine file also failed: {cleanup}"),
        ),
    }
}

fn quarantine_staged_binary(
    data_dir: &Path,
    discovered: &DiscoveredStagedUpdate,
) -> std::io::Result<PathBuf> {
    let quarantine = data_dir.join(STAGED_QUARANTINE_DIRECTORY);
    match std::fs::symlink_metadata(&quarantine) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(invalid_staged_update(
                "update quarantine must be a regular non-symlink directory",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(&quarantine) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    let quarantine_metadata = std::fs::symlink_metadata(&quarantine)?;
    if quarantine_metadata.file_type().is_symlink() || !quarantine_metadata.is_dir() {
        return Err(invalid_staged_update(
            "update quarantine must remain a regular non-symlink directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&quarantine, std::fs::Permissions::from_mode(0o700))?;
    }

    regular_non_symlink_file(&discovered.binary_path, true)?;
    let mut input = std::fs::File::open(&discovered.binary_path)?;
    if !input.metadata()?.is_file() {
        return Err(invalid_staged_update("invalid staged executable file"));
    }
    for _ in 0..1024 {
        let sequence =
            STAGED_QUARANTINE_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let filename = format!(
            "staged-{}-{}-{sequence}.bin",
            std::process::id(),
            peerpact_store::now_ms()
        );
        let path = quarantine.join(filename);
        let mut output = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let copy_result = std::io::copy(&mut input, &mut output).and_then(|_| output.sync_all());
        drop(output);
        if let Err(error) = copy_result {
            return Err(failed_quarantine_cleanup(&path, error));
        }
        if let Err(error) = verify_staged_binary(&path, &discovered.sha256) {
            return Err(failed_quarantine_cleanup(&path, error));
        }
        return Ok(path);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique update quarantine file",
    ))
}

/// Discover and verify `<data_dir>/staged-update/manifest.json` and its executable.
///
/// The manifest and binary must be regular non-symlink files. `binary` must name a
/// direct child of `staged-update`; absolute paths, traversal, and nested paths are rejected.
/// Returns `Ok(None)` only when the staging directory or manifest is absent.
///
/// # Errors
/// Returns `InvalidData` for an unsafe path, unsupported schema/version, invalid digest,
/// or non-regular staging file, and propagates other filesystem failures.
pub fn discover_staged_update(data_dir: &Path) -> std::io::Result<Option<DiscoveredStagedUpdate>> {
    let staging = data_dir.join(STAGED_UPDATE_DIRECTORY);
    let staging_metadata = match std::fs::symlink_metadata(&staging) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if staging_metadata.file_type().is_symlink() || !staging_metadata.is_dir() {
        return Err(invalid_staged_update(
            "staged-update must be a regular non-symlink directory",
        ));
    }
    let manifest_path = staging.join(STAGED_UPDATE_MANIFEST);
    let manifest_bytes = match read_staged_manifest(&manifest_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let manifest: StagedUpdateManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|error| {
            invalid_staged_update(format!("invalid staged update manifest: {error}"))
        })?;
    if manifest.schema_version != STAGED_UPDATE_SCHEMA_VERSION {
        return Err(invalid_staged_update(format!(
            "unsupported staged update schema version {}",
            manifest.schema_version
        )));
    }
    let version = manifest.version.trim();
    if parse_semver_key(version).is_none() {
        return Err(invalid_staged_update(
            "staged update version is not valid SemVer",
        ));
    }
    let version = version
        .trim_start_matches('v')
        .trim_start_matches('V')
        .trim()
        .to_owned();
    if manifest.binary.is_empty() || manifest.binary.contains('/') || manifest.binary.contains('\\')
    {
        return Err(invalid_staged_update(
            "staged binary must be one direct-child filename without path separators",
        ));
    }
    let mut components = Path::new(&manifest.binary).components();
    let binary_name = match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(name)), None)
            if name == std::ffi::OsStr::new(&manifest.binary) && !manifest.binary.is_empty() =>
        {
            name
        }
        _ => {
            return Err(invalid_staged_update(
                "staged binary must be one direct-child filename without traversal",
            ))
        }
    };
    let binary_path = staging.join(binary_name);
    regular_non_symlink_file(&binary_path, true)?;
    let canonical_staging = staging.canonicalize()?;
    let canonical_binary = binary_path.canonicalize()?;
    if canonical_binary.parent() != Some(canonical_staging.as_path()) {
        return Err(invalid_staged_update(
            "staged executable escapes the staged-update directory",
        ));
    }
    let expected_sha256 = manifest.sha256.trim().to_ascii_lowercase();
    if expected_sha256.len() != 64
        || !hex::decode(&expected_sha256).is_ok_and(|digest| digest.len() == 32)
    {
        return Err(invalid_staged_update(
            "staged update sha256 must contain exactly 64 hexadecimal characters",
        ));
    }
    verify_staged_binary(&binary_path, &expected_sha256)?;
    Ok(Some(DiscoveredStagedUpdate {
        version,
        binary_path,
        sha256: expected_sha256,
    }))
}

fn is_idle(inner: &CoordinatorInner) -> bool {
    inner.admitted_work == 0
        && inner.snapshot.active_tasks == 0
        && inner.snapshot.active_leases == 0
        && inner.snapshot.outbox_pending == 0
}

fn next_executable_backup_path(current: &Path) -> std::io::Result<PathBuf> {
    let mut old_name = current.as_os_str().to_os_string();
    old_name.push(".old");
    let old = PathBuf::from(old_name);
    match std::fs::symlink_metadata(&old) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing symlink executable backup",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(old),
        Err(error) => return Err(error),
    }

    let timestamp = peerpact_store::now_ms();
    for collision in 0_u32..1024 {
        let mut rotated_name = old.as_os_str().to_os_string();
        rotated_name.push(format!(".{timestamp}"));
        if collision > 0 {
            rotated_name.push(format!(".{collision}"));
        }
        let candidate = PathBuf::from(rotated_name);
        match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing symlink rotated executable backup",
                ));
            }
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique rotated executable backup",
    ))
}

/// Replace a running executable while preserving the prior binary as `.old`.
///
/// Caller must verify the staged release before invoking this helper. Windows
/// moves the running executable aside first and restores it on failure. Unix
/// links the backup and replaces the current name atomically.
///
/// # Errors
///
/// Fails on invalid input or a filesystem error. Existing `.old` backups are
/// preserved and the new backup receives an `.old.<timestamp>` suffix.
pub fn swap_executable_with_old(current: &Path, staged: &Path) -> std::io::Result<PathBuf> {
    use std::fs;
    let current_meta = fs::symlink_metadata(current)?;
    let staged_meta = fs::symlink_metadata(staged)?;
    #[cfg(unix)]
    let same_file = {
        use std::os::unix::fs::MetadataExt;
        current_meta.dev() == staged_meta.dev() && current_meta.ino() == staged_meta.ino()
    };
    #[cfg(not(unix))]
    let same_file = current.canonicalize()? == staged.canonicalize()?;
    if current_meta.file_type().is_symlink()
        || staged_meta.file_type().is_symlink()
        || !current_meta.is_file()
        || !staged_meta.is_file()
        || staged_meta.len() == 0
        || same_file
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "update requires distinct regular non-symlink files and a nonempty staged executable",
        ));
    }
    let old = next_executable_backup_path(current)?;
    #[cfg(unix)]
    fs::hard_link(current, &old)?;
    #[cfg(not(unix))]
    fs::rename(current, &old)?;
    if let Err(install_error) = fs::rename(staged, current) {
        #[cfg(unix)]
        let restored = fs::remove_file(&old);
        #[cfg(not(unix))]
        let restored = fs::rename(&old, current);
        if let Err(restore_error) = restored {
            return Err(std::io::Error::new(
                restore_error.kind(),
                format!(
                    "install staged executable failed ({install_error}); restoring backup failed ({restore_error})"
                ),
            ));
        }
        return Err(install_error);
    }
    Ok(old)
}

/// Fetch remote release metadata using explicit endpoints and optional GitHub fallback.
///
/// # Errors
/// Returns a human-readable diagnostic string when remote resolution fails.
pub async fn fetch_remote_manifest_with_endpoints(
    endpoints: &UpdateEndpoints,
    allow_github_fallback: bool,
) -> Result<
    (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ),
    String,
> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .user_agent(format!("PeerPact/{CURRENT_VERSION}"))
        .build()
        .map_err(|e| format!("http client init failed: {e}"))?;

    let resp = client
        .get(&endpoints.manifest_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("version manifest fetch failed: {e}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND && allow_github_fallback {
        return fetch_github_fallback(&client, endpoints).await;
    }
    if !status.is_success() {
        return Err(format!("version manifest returned HTTP {status}"));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("version manifest read failed: {e}"))?;

    if let Ok(custom) = serde_json::from_str::<CustomManifest>(&body) {
        if let Some(ver) = custom
            .latest_version
            .or(custom.version)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            return Ok((
                ver,
                custom.release_url.filter(|s| !s.trim().is_empty()),
                custom.published_at.filter(|s| !s.trim().is_empty()),
                custom.changelog_md.filter(|s| !s.trim().is_empty()),
                "manifest".to_owned(),
            ));
        }
    }

    if let Ok(gh) = serde_json::from_str::<GithubReleaseManifest>(&body) {
        if !gh.draft {
            if let Some(tag) = gh
                .tag_name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
            {
                return Ok((
                    tag,
                    gh.html_url.filter(|s| !s.trim().is_empty()),
                    gh.published_at.filter(|s| !s.trim().is_empty()),
                    gh.body.filter(|s| !s.trim().is_empty()),
                    "github".to_owned(),
                ));
            }
        }
    }

    Err("version manifest JSON missing latest_version or tag_name".to_owned())
}

async fn fetch_github_fallback(
    client: &reqwest::Client,
    endpoints: &UpdateEndpoints,
) -> Result<
    (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ),
    String,
> {
    let rel_resp = client
        .get(&endpoints.releases_list_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("github releases list fetch failed: {e}"))?;

    let rel_status = rel_resp.status();
    if rel_status.is_success() {
        let rel_body = rel_resp
            .text()
            .await
            .map_err(|e| format!("github releases list read failed: {e}"))?;
        let releases = serde_json::from_str::<Vec<GithubReleaseManifest>>(&rel_body)
            .map_err(|e| format!("github releases list JSON parse failed: {e}"))?;
        if let Some(gh) = select_github_release(releases, CURRENT_VERSION) {
            if let Some(tag) = gh
                .tag_name
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
            {
                return Ok((
                    tag,
                    gh.html_url.filter(|s| !s.trim().is_empty()),
                    gh.published_at.filter(|s| !s.trim().is_empty()),
                    gh.body.filter(|s| !s.trim().is_empty()),
                    "github".to_owned(),
                ));
            }
        }
    } else if rel_status != reqwest::StatusCode::NOT_FOUND {
        return Err(format!("github releases list returned HTTP {rel_status}"));
    }

    let cargo_resp = client
        .get(&endpoints.raw_cargo_url)
        .send()
        .await
        .map_err(|e| format!("raw Cargo.toml fetch failed: {e}"))?;
    let cargo_status = cargo_resp.status();
    if !cargo_status.is_success() {
        return Err(format!("raw Cargo.toml returned HTTP {cargo_status}"));
    }
    let cargo_body = cargo_resp
        .text()
        .await
        .map_err(|e| format!("raw Cargo.toml read failed: {e}"))?;
    let version = parse_workspace_package_version(&cargo_body)
        .ok_or_else(|| "raw Cargo.toml missing [workspace.package] version".to_owned())?;

    let changelog_opt = match client.get(&endpoints.raw_changelog_url).send().await {
        Ok(resp) if resp.status().is_success() => resp
            .text()
            .await
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        _ => None,
    };

    Ok((
        version,
        Some(DEFAULT_GITHUB_RELEASES_PAGE_URL.to_owned()),
        None,
        changelog_opt,
        "github-main".to_owned(),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison_work() {
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert!(is_newer_version("0.2.0", "0.1.0"));
        assert!(is_newer_version("v0.2.0", "0.2.0-rc.1"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
        assert!(!is_newer_version("invalid", "0.1.0"));
    }

    #[test]
    fn semver_prerelease_identifiers_follow_semver_precedence() {
        assert!(is_newer_version("1.0.0-rc.10", "1.0.0-rc.2"));
        assert!(is_newer_version("1.0.0-beta.11", "1.0.0-beta.2"));
        assert!(is_newer_version("1.0.0-rc.1", "1.0.0-beta.11"));
        assert!(is_newer_version("1.0.0-alpha.1", "1.0.0-alpha"));
        assert!(is_newer_version("1.0.0-alpha.beta", "1.0.0-alpha.1"));
        assert!(!is_newer_version("1.0.0-1", "1.0.0-alpha"));
        assert!(!is_newer_version("1.0.0-rc.2", "1.0.0-rc.10"));
        assert!(parse_semver_key("1.0.0-01").is_none());
        assert!(parse_semver_key("1.0.0-alpha..1").is_none());
    }

    #[test]
    fn changelog_parser_extracts_releases_and_sections() {
        let md = "\
# Changelog

## [0.2.0] - 2026-12-13
### Added
- Cloudflare and Tailscale tunnel publishing
- Quick Connect peerpact-auth tab

### Fixed
- Relay watermark persistence

## [0.1.0] - 2026-12-10
- Initial PeerPact release
";
        let releases = parse_changelog(md);
        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].version, "0.2.0");
        assert_eq!(releases[0].date.as_deref(), Some("2026-12-13"));
        assert_eq!(releases[0].sections.len(), 2);
        assert_eq!(releases[0].sections[0].heading, "Added");
        assert_eq!(releases[0].sections[0].items.len(), 2);
        assert_eq!(releases[0].sections[1].heading, "Fixed");
        assert_eq!(releases[1].version, "0.1.0");
        assert_eq!(releases[1].sections[0].heading, "Notes");
        assert_eq!(
            releases[1].sections[0].items,
            vec!["Initial PeerPact release"]
        );
    }

    #[test]
    fn update_waits_for_every_workload_counter_to_drain() {
        let coordinator = UpdateCoordinator::new();
        let queued = coordinator.queue_update("0.2.0");
        assert_eq!(
            queued.pending_update.as_ref().map(|u| &u.state),
            Some(&PendingUpdateState::ReadyToApply)
        );

        let queued = coordinator.update_activity(2, 1, 3);
        assert_eq!(
            queued.pending_update.as_ref().map(|u| &u.state),
            Some(&PendingUpdateState::QueuedUntilIdle)
        );
        assert!(coordinator.take_ready_update().is_none());

        let ready = coordinator.update_activity(0, 0, 0);
        assert_eq!(
            ready.pending_update.as_ref().map(|u| &u.state),
            Some(&PendingUpdateState::ReadyToApply)
        );
        assert_eq!(
            coordinator.take_ready_update().map(|u| u.version),
            Some("0.2.0".to_owned())
        );
        assert!(coordinator.snapshot().pending_update.is_none());
    }

    #[test]
    fn drain_then_swap_rechecks_work_and_retains_failed_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("peerpact-node.exe");
        let staged = dir.path().join("staged.exe");
        let backup = dir.path().join("peerpact-node.exe.old");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&staged, b"next").unwrap();
        let coordinator = UpdateCoordinator::new();
        let apply = || coordinator.apply_ready_update("0.2.0", &current, &staged);
        assert!(apply().unwrap().is_none());
        coordinator.update_activity(1, 1, 1);
        coordinator.queue_update("0.2.0");
        for (tasks, leases, pending) in [(1, 0, 0), (0, 1, 0), (0, 0, 1)] {
            coordinator.update_activity(0, 0, 0);
            coordinator.update_activity(tasks, leases, pending);
            assert!(apply().unwrap().is_none());
            assert_eq!(std::fs::read(&current).unwrap(), b"current");
            assert!(!backup.exists());
        }
        coordinator.update_activity(0, 0, 0);
        assert!(coordinator
            .apply_ready_update("0.1.9", &current, &staged)
            .unwrap()
            .is_none());
        assert_eq!(apply().unwrap(), Some(backup.clone()));
        assert_eq!(std::fs::read(&current).unwrap(), b"next");
        assert_eq!(std::fs::read(&backup).unwrap(), b"current");
        assert!(coordinator.snapshot().pending_update.is_none());
        assert!(apply().unwrap().is_none());
    }

    #[test]
    fn invalid_staging_must_not_replace_the_current_binary() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("peerpact-node.exe");
        let staged = dir.path().join("staged.exe");
        std::fs::write(&current, b"current").unwrap();
        std::fs::create_dir(&staged).unwrap();
        assert!(swap_executable_with_old(&current, &staged).is_err());
        assert_eq!(std::fs::read(&current).unwrap(), b"current");
        assert!(swap_executable_with_old(&current, &current).is_err());
        assert!(!dir.path().join("peerpact-node.exe.old").exists());
    }

    #[test]
    fn executable_swap_preserves_old_binary_and_restores_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("peerpact-node.exe");
        let staged = dir.path().join("staged.exe");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&staged, b"next").unwrap();
        let old = swap_executable_with_old(&current, &staged).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"next");
        assert_eq!(std::fs::read(&old).unwrap(), b"current");

        std::fs::write(&staged, b"third").unwrap();
        let missing_current = dir.path().join("missing.exe");
        assert!(swap_executable_with_old(&missing_current, &staged).is_err());
    }

    #[test]
    fn workspace_package_version_parser_extracts_only_workspace_package() {
        let toml = r#"
[workspace]
members = ["crates/peerpact-node"]

[workspace.package]
# comment
version = "0.2.5" # inline comment
edition = "2021"

[package]
name = "other"
version = "9.9.9"
"#;
        assert_eq!(
            parse_workspace_package_version(toml).as_deref(),
            Some("0.2.5")
        );
        assert_eq!(
            parse_workspace_package_version("[package]\nversion = \"1.0.0\"\n"),
            None
        );
    }

    #[test]
    fn github_release_selector_skips_drafts_and_prereleases_for_stable() {
        let releases = vec![
            GithubReleaseManifest {
                tag_name: Some("v0.3.0-draft".into()),
                html_url: None,
                body: None,
                published_at: None,
                draft: true,
                prerelease: false,
            },
            GithubReleaseManifest {
                tag_name: Some("v0.2.0-rc.1".into()),
                html_url: None,
                body: None,
                published_at: None,
                draft: false,
                prerelease: true,
            },
            GithubReleaseManifest {
                tag_name: Some("v0.1.5".into()),
                html_url: Some("https://example.test/v0.1.5".into()),
                body: None,
                published_at: None,
                draft: false,
                prerelease: false,
            },
        ];
        let stable_pick = select_github_release(releases, "0.1.0").unwrap();
        assert_eq!(stable_pick.tag_name.as_deref(), Some("v0.1.5"));

        let pre_releases = vec![
            GithubReleaseManifest {
                tag_name: Some("v0.3.0-draft".into()),
                html_url: None,
                body: None,
                published_at: None,
                draft: true,
                prerelease: true,
            },
            GithubReleaseManifest {
                tag_name: Some("v0.2.0-rc.1".into()),
                html_url: None,
                body: None,
                published_at: None,
                draft: false,
                prerelease: true,
            },
        ];
        let pre_pick = select_github_release(pre_releases, "0.2.0-alpha.1").unwrap();
        assert_eq!(pre_pick.tag_name.as_deref(), Some("v0.2.0-rc.1"));
    }

    #[test]
    fn staged_update_requires_verified_regular_file_and_idle_workload() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("peerpact-node.exe");
        let staged = dir.path().join("staged.exe");
        std::fs::write(&current, b"current-bin").unwrap();
        std::fs::write(&staged, b"new-bin").unwrap();

        let coordinator = UpdateCoordinator::new();
        coordinator.queue_update("0.2.0");
        assert_eq!(
            coordinator.apply_staged_update(None).unwrap(),
            ApplyStagedOutcome::NoReadyUpdate
        );

        coordinator.update_activity(1, 0, 0);
        coordinator.stage_update("0.2.0", Some(current.clone()), staged.clone());
        assert!(matches!(
            coordinator.apply_staged_update(None).unwrap(),
            ApplyStagedOutcome::QueuedUntilIdle(_)
        ));

        coordinator.update_activity(0, 0, 0);
        assert_eq!(
            coordinator.apply_staged_update(Some("0.9.9")).unwrap(),
            ApplyStagedOutcome::NoReadyUpdate
        );
        match coordinator.apply_staged_update(Some("0.2.0")).unwrap() {
            ApplyStagedOutcome::Applied {
                version,
                backup_path,
                snapshot,
            } => {
                assert_eq!(version, "0.2.0");
                assert!(snapshot.pending_update.is_none());
                assert_eq!(std::fs::read(&current).unwrap(), b"new-bin");
                assert_eq!(std::fs::read(&backup_path).unwrap(), b"current-bin");
            }
            other => panic!("unexpected apply outcome: {other:?}"),
        }
    }

    #[test]
    fn github_release_selector_uses_maximum_eligible_semver() {
        let releases = ["v0.2.0-rc.2", "v0.1.9", "v0.2.0-rc.10", "v0.1.8"]
            .into_iter()
            .map(|tag| GithubReleaseManifest {
                tag_name: Some(tag.to_owned()),
                html_url: None,
                body: None,
                published_at: None,
                draft: false,
                prerelease: true,
            })
            .collect();
        let pick = select_github_release(releases, "0.2.0-alpha.1").unwrap();
        assert_eq!(pick.tag_name.as_deref(), Some("v0.2.0-rc.10"));

        let stable = ["v0.1.5", "v0.2.0", "v0.1.9"]
            .into_iter()
            .map(|tag| GithubReleaseManifest {
                tag_name: Some(tag.to_owned()),
                html_url: None,
                body: None,
                published_at: None,
                draft: false,
                prerelease: false,
            })
            .collect();
        let pick = select_github_release(stable, "0.1.0").unwrap();
        assert_eq!(pick.tag_name.as_deref(), Some("v0.2.0"));
    }

    fn staged_manifest(binary: &str, sha256: String) -> StagedUpdateManifest {
        StagedUpdateManifest {
            schema_version: STAGED_UPDATE_SCHEMA_VERSION,
            version: "0.2.0".to_owned(),
            binary: binary.to_owned(),
            sha256,
        }
    }

    fn write_staged_manifest(staging: &Path, manifest: &StagedUpdateManifest) {
        std::fs::write(
            staging.join("manifest.json"),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn disk_staging_verifies_manifest_hash_and_revalidates_before_apply() {
        use sha2::Digest as _;
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staged-update");
        std::fs::create_dir(&staging).unwrap();
        let binary = staging.join("peerpact-node.exe");
        std::fs::write(&binary, b"new-bin").unwrap();
        let sha256 = hex::encode(sha2::Sha256::digest(b"new-bin"));
        write_staged_manifest(
            &staging,
            &staged_manifest("peerpact-node.exe", sha256.clone()),
        );

        let discovered = discover_staged_update(dir.path()).unwrap().unwrap();
        assert_eq!(discovered.version, "0.2.0");
        assert_eq!(discovered.binary_path, binary);
        assert_eq!(discovered.sha256, sha256);

        let current = dir.path().join("current.exe");
        std::fs::write(&current, b"current-bin").unwrap();
        let coordinator = UpdateCoordinator::new();
        assert!(coordinator
            .stage_update_from_disk(dir.path(), Some(current.clone()))
            .unwrap()
            .is_some());
        assert!(coordinator
            .stage_update_from_disk(dir.path(), None)
            .unwrap()
            .is_some());
        let quarantined = coordinator
            .lock_inner()
            .staged
            .as_ref()
            .unwrap()
            .staged
            .clone();
        assert_ne!(quarantined, binary);
        let error = coordinator
            .apply_staged_update_with(None, || {
                std::fs::write(&quarantined, b"tampered")?;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&current).unwrap(), b"current-bin");
        assert!(!coordinator.is_applying());
        assert!(coordinator.workload_submission_allowed());
        assert!(coordinator
            .stage_update_from_disk(dir.path(), None)
            .unwrap()
            .is_some());
        assert!(matches!(
            coordinator.apply_staged_update(None).unwrap(),
            ApplyStagedOutcome::Applied { .. }
        ));
        assert_eq!(std::fs::read(&current).unwrap(), b"new-bin");
    }

    #[test]
    fn disk_staging_rejects_traversal_and_hash_mismatch() {
        use sha2::Digest as _;
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staged-update");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("peerpact-node.exe"), b"new-bin").unwrap();
        let sha256 = hex::encode(sha2::Sha256::digest(b"new-bin"));
        for binary in ["../outside.exe", "..\\outside.exe", "/tmp/outside.exe"] {
            write_staged_manifest(&staging, &staged_manifest(binary, sha256.clone()));
            assert_eq!(
                discover_staged_update(dir.path()).unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
        write_staged_manifest(
            &staging,
            &staged_manifest("peerpact-node.exe", "0".repeat(64)),
        );
        assert_eq!(
            discover_staged_update(dir.path()).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert!(discover_staged_update(&dir.path().join("missing"))
            .unwrap()
            .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn disk_staging_and_backup_rotation_refuse_symlinks() {
        use sha2::Digest as _;
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let staging = dir.path().join("staged-update");
        std::fs::create_dir(&staging).unwrap();
        let outside_binary = dir.path().join("outside.exe");
        std::fs::write(&outside_binary, b"new-bin").unwrap();
        let outside_manifest = dir.path().join("outside.json");
        let sha256 = hex::encode(sha2::Sha256::digest(b"new-bin"));
        let manifest = staged_manifest("peerpact-node.exe", sha256);
        std::fs::write(&outside_manifest, serde_json::to_vec(&manifest).unwrap()).unwrap();
        symlink(&outside_manifest, staging.join("manifest.json")).unwrap();
        assert_eq!(
            discover_staged_update(dir.path()).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        std::fs::remove_file(staging.join("manifest.json")).unwrap();
        write_staged_manifest(&staging, &manifest);
        symlink(&outside_binary, staging.join("peerpact-node.exe")).unwrap();
        assert_eq!(
            discover_staged_update(dir.path()).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );

        let current = dir.path().join("current.exe");
        let staged = dir.path().join("staged.exe");
        let old = dir.path().join("current.exe.old");
        let victim = dir.path().join("victim.exe");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&staged, b"next").unwrap();
        std::fs::write(&victim, b"victim").unwrap();
        symlink(&victim, &old).unwrap();
        assert!(swap_executable_with_old(&current, &staged).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert_eq!(std::fs::read(&current).unwrap(), b"current");
    }

    #[test]
    fn second_update_rotates_existing_old_backup() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("peerpact-node.exe");
        let staged = dir.path().join("staged.exe");
        std::fs::write(&current, b"first").unwrap();
        std::fs::write(&staged, b"second").unwrap();
        let first_backup = swap_executable_with_old(&current, &staged).unwrap();
        std::fs::write(&staged, b"third").unwrap();
        let second_backup = swap_executable_with_old(&current, &staged).unwrap();
        assert_ne!(first_backup, second_backup);
        assert!(second_backup
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("peerpact-node.exe.old."));
        assert_eq!(std::fs::read(&current).unwrap(), b"third");
        assert_eq!(std::fs::read(&first_backup).unwrap(), b"first");
        assert_eq!(std::fs::read(&second_backup).unwrap(), b"second");
    }

    #[test]
    fn applying_barrier_rejects_work_and_always_releases() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("current.exe");
        let staged = dir.path().join("staged.exe");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&staged, b"next").unwrap();
        let coordinator = Arc::new(UpdateCoordinator::new());
        coordinator.stage_update("0.2.0", Some(current.clone()), staged.clone());
        let observed = Arc::new(AtomicBool::new(false));
        let observed_in_swap = Arc::clone(&observed);
        let coordinator_in_swap = Arc::clone(&coordinator);
        let outcome = coordinator
            .apply_staged_update_with(None, || {
                observed_in_swap.store(
                    coordinator_in_swap.is_applying()
                        && !coordinator_in_swap.workload_submission_allowed(),
                    Ordering::SeqCst,
                );
                Ok(())
            })
            .unwrap();
        assert!(matches!(outcome, ApplyStagedOutcome::Applied { .. }));
        assert!(observed.load(Ordering::SeqCst));
        assert!(!coordinator.is_applying());
        assert!(coordinator.workload_submission_allowed());

        std::fs::write(&staged, b"third").unwrap();
        coordinator.stage_update("0.3.0", Some(current.clone()), staged);
        assert!(coordinator
            .apply_staged_update_with(None, || {
                Err(std::io::Error::other("injected swap failure"))
            })
            .is_err());
        assert!(!coordinator.is_applying());
        assert!(coordinator.workload_submission_allowed());
        assert!(coordinator.snapshot().pending_update.is_some());
    }

    #[test]
    fn workload_admission_is_atomic_and_waits_for_swap_completion() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("current.exe");
        let staged = dir.path().join("staged.exe");
        std::fs::write(&current, b"current").unwrap();
        std::fs::write(&staged, b"next").unwrap();
        let coordinator = Arc::new(UpdateCoordinator::new());
        let admission = coordinator.try_begin_workload().unwrap();
        coordinator.stage_update("0.2.0", Some(current.clone()), staged.clone());
        assert!(matches!(
            coordinator.apply_staged_update(None).unwrap(),
            ApplyStagedOutcome::QueuedUntilIdle(_)
        ));
        assert_eq!(std::fs::read(&current).unwrap(), b"current");
        drop(admission);
        assert!(matches!(
            coordinator.apply_staged_update(None).unwrap(),
            ApplyStagedOutcome::Applied { .. }
        ));

        std::fs::write(&staged, b"third").unwrap();
        coordinator.stage_update("0.3.0", Some(current.clone()), staged);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let applying = Arc::clone(&coordinator);
        let apply_thread = std::thread::spawn(move || {
            applying.apply_staged_update_with(None, || {
                entered_tx.send(()).map_err(std::io::Error::other)?;
                release_rx.recv().map_err(std::io::Error::other)?;
                Ok(())
            })
        });
        entered_rx.recv().unwrap();

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (admitted_tx, admitted_rx) = std::sync::mpsc::channel();
        let admitting = Arc::clone(&coordinator);
        let admission_thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let admission = admitting.try_begin_workload();
            let admitted = admission.is_some();
            drop(admission);
            admitted_tx.send(admitted).unwrap();
        });
        started_rx.recv().unwrap();
        let blocked = admitted_rx
            .recv_timeout(std::time::Duration::from_millis(100))
            .is_err();
        release_tx.send(()).unwrap();
        assert!(matches!(
            apply_thread.join().unwrap().unwrap(),
            ApplyStagedOutcome::Applied { .. }
        ));
        admission_thread.join().unwrap();
        assert!(blocked, "admission did not wait for the active swap");
        assert!(admitted_rx.recv().unwrap());
        assert!(coordinator.workload_submission_allowed());
    }
}
