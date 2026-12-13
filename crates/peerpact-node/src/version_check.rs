//! Version checking, Keep-a-Changelog Markdown parsing, and cached remote manifest lookup.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Current node crate version compiled from `Cargo.toml`.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default TTL for cached version check responses (`300_000 ms` = 5 minutes).
pub const VERSION_CACHE_TTL_MS: i64 = 300_000;

/// Default GitHub Releases API endpoint for PeerPact updates.
pub const DEFAULT_UPDATE_MANIFEST_URL: &str =
    "https://api.github.com/repos/SUGirlBae/PeerPact/releases/latest";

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemverKey {
    major: u64,
    minor: u64,
    patch: u64,
    is_stable: bool,
    pre_release: String,
}

impl Ord for SemverKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| self.is_stable.cmp(&other.is_stable))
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
        Some((c, pre)) => (c, pre.trim().to_owned()),
        None => (without_build, String::new()),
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
        is_stable: pre_release.is_empty(),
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    manifest_url: String,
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
}

/// Thread-safe cached update & changelog checker owned by [`crate::tools::Node`].
#[derive(Debug, Default)]
pub struct VersionChecker {
    cache: tokio::sync::Mutex<Option<CachedVersionCheck>>,
}

impl VersionChecker {
    /// Create a fresh [`VersionChecker`] with an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Check current vs. latest version and load local/remote changelogs.
    ///
    /// Uses a 300-second cache unless `force` is `true` or environment overrides
    /// (`PEERPACT_UPDATE_MANIFEST_URL`, `PEERPACT_UPDATE_OFFLINE`,
    /// `PEERPACT_CHANGELOG_PATH`) changed. Network failures degrade softly to
    /// `offline: true` without returning an error.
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
        let manifest_url = std::env::var("PEERPACT_UPDATE_MANIFEST_URL")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_UPDATE_MANIFEST_URL.to_owned());

        let key = CacheKey {
            manifest_url: manifest_url.clone(),
            offline: offline_env,
            changelog_path: changelog_path.clone(),
        };

        let now = peerpact_store::now_ms();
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
            };
            let mut guard = self.cache.lock().await;
            *guard = Some(CachedVersionCheck {
                key,
                report: report.clone(),
            });
            return report;
        }

        match fetch_remote_manifest(&manifest_url).await {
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
                };
                let mut guard = self.cache.lock().await;
                *guard = Some(CachedVersionCheck {
                    key,
                    report: report.clone(),
                });
                report
            }
            Err(err_msg) => VersionCheckReport {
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
            },
        }
    }
}

async fn fetch_remote_manifest(
    url: &str,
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
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("version manifest fetch failed: {e}"))?;

    let status = resp.status();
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

    Err("version manifest JSON missing latest_version or tag_name".to_owned())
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
}
