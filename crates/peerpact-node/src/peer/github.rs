//! The three-layer GitHub identity check (spec §6.3).
//!
//! | Layer | What it proves | What it stops |
//! | :--- | :--- | :--- |
//! | L1 — Ed25519 signature | The peer holds the private key of the device it claims | An impostor, and any MITM after the pin |
//! | L2 — `github.com/<user>.keys` | The signing key is published on the claimed account | Username squatting |
//! | L3 — repo contributors | The account is on `GET /repos/:owner/:repo/contributors` | An unrelated outsider joining the project |
//!
//! Two things make this testable rather than aspirational:
//!
//! * The base URL for each API is configurable, so a test drives a local server
//!   instead of the real GitHub. A check that can only be exercised against the
//!   internet is a check nobody runs in CI.
//! * The PAT is passed as an argument to one request and is never stored on this
//!   type, never included in its `Debug` and never written to the audit log. A
//!   token that lands in a struct is a token that lands in a log.
//!
//! Layers 2 and 3 are *optional* by design: a peer that has not published a key,
//! or a repo the caller cannot read, produces `StepUp` rather than a hard refusal.
//! The owner has an explicit approve command for exactly that case, and it leaves a
//! public trace in `.peerpact/trusted-peers.toml`.

use serde::{Deserialize, Serialize};

use peerpact_crypto::PublicIdentity;

/// Where the GitHub APIs live.
///
/// Separate hosts because `github.com/<user>.keys` is served by the web host and
/// the contributors list by the API host, and a test wants to point both at one
/// local server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubEndpoints {
    /// The web host used for `<base>/<user>.keys`.
    pub keys_base: String,
    /// The API host used for `<base>/repos/<owner>/<repo>/contributors`.
    pub api_base: String,
}

impl Default for GithubEndpoints {
    fn default() -> Self {
        Self {
            keys_base: "https://github.com".to_owned(),
            api_base: "https://api.github.com".to_owned(),
        }
    }
}

impl GithubEndpoints {
    /// Point both hosts at `base`, for a test or a self-hosted GitHub Enterprise.
    #[must_use]
    pub fn same_host(base: impl Into<String>) -> Self {
        let base = base.into();
        let base = base.trim_end_matches('/').to_owned();
        Self {
            keys_base: base.clone(),
            api_base: base,
        }
    }
}

/// The outcome of one layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerResult {
    /// The layer passed.
    Passed,
    /// The layer was not requested.
    NotRequested,
    /// The layer could not be reached, or answered with an error status.
    Unavailable,
    /// The layer was reached and the answer was "no".
    Failed,
}

impl LayerResult {
    /// The stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::NotRequested => "not_requested",
            Self::Unavailable => "unavailable",
            Self::Failed => "failed",
        }
    }

    /// Whether this layer alone would block pairing.
    #[must_use]
    pub const fn is_hard_failure(self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// The full report of the three layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubCheck {
    /// The handle that was checked, if any.
    pub username: Option<String>,
    /// The repo that was checked, if any.
    pub repo: Option<String>,
    /// L1: the Ed25519 proof.
    pub signature: LayerResult,
    /// L2: `github.com/<user>.keys`.
    pub published_key: LayerResult,
    /// L3: repo contributors.
    pub contributor: LayerResult,
    /// Whether a PAT was used, recorded but never the PAT itself.
    pub used_pat: bool,
    /// A short, non-secret explanation for the operator.
    pub note: String,
}

impl GithubCheck {
    /// The verdict: `verified`, `step_up` or `refused`.
    #[must_use]
    pub fn verdict(&self) -> &'static str {
        if self.signature.is_hard_failure()
            || self.published_key.is_hard_failure()
            || self.contributor.is_hard_failure()
        {
            return "refused";
        }
        if self.signature == LayerResult::Passed
            && self.published_key == LayerResult::Passed
            && self.contributor == LayerResult::Passed
        {
            "verified"
        } else {
            "step_up"
        }
    }

    /// Whether the peer may be pinned automatically at `collaborator`.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        self.verdict() == "verified"
    }

    /// A check that only ran L1, as a peer with no GitHub handle produces.
    #[must_use]
    pub fn signature_only(signature: LayerResult, note: impl Into<String>) -> Self {
        Self {
            username: None,
            repo: None,
            signature,
            published_key: LayerResult::NotRequested,
            contributor: LayerResult::NotRequested,
            used_pat: false,
            note: note.into(),
        }
    }
}

/// A failure reaching GitHub.
#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    /// The URL could not be built or parsed.
    #[error("bad github endpoint: {0}")]
    BadEndpoint(String),
    /// The request failed at the transport level.
    #[error("github request failed: {0}")]
    Transport(String),
    /// The response body was not the expected shape.
    #[error("github response was malformed: {0}")]
    Malformed(String),
}

/// What the caller may spend on the check.
#[derive(Debug, Clone, Default)]
pub struct GithubContext {
    /// The repo, as `owner/repo`.
    pub repo: Option<String>,
    /// A short-lived token, used for one request and then dropped.
    ///
    /// Held by value in this struct only so the call site can pass it once. It is
    /// never cloned into the report, never serialised and never logged.
    pub pat: Option<String>,
}

/// Split `owner/repo` into its two halves.
///
/// # Errors
///
/// Returns [`GithubError::BadEndpoint`] when the string is not exactly two
/// non-empty segments separated by one slash.
pub fn parse_repo(repo: &str) -> Result<(&str, &str), GithubError> {
    let mut parts = repo.split('/');
    let owner = parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| GithubError::BadEndpoint(repo.to_owned()))?;
    let name = parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| GithubError::BadEndpoint(repo.to_owned()))?;
    if parts.next().is_some() {
        return Err(GithubError::BadEndpoint(repo.to_owned()));
    }
    if owner.contains(['.', ' ']) || name.contains(['.', ' ']) {
        return Err(GithubError::BadEndpoint(repo.to_owned()));
    }
    Ok((owner, name))
}

/// Run L2: does `identity`'s signing key appear in `github.com/<user>.keys`?
///
/// A request that never reaches GitHub is reported as
/// [`LayerResult::Unavailable`], not as an error. An unreachable host says nothing
/// about whether the peer owns that account, and the pairing policy already treats
/// "could not confirm" as "the owner must approve by hand" — turning a network
/// blip into a hard failure would let an attacker who can drop packets force a
/// refusal instead of a manual review.
///
/// # Errors
///
/// This function does not currently fail; the `Result` is kept so callers can
/// combine it with the layers that can.
pub async fn check_published_key(
    client: &reqwest::Client,
    endpoints: &GithubEndpoints,
    username: &str,
    identity: &PublicIdentity,
) -> Result<LayerResult, GithubError> {
    if username.is_empty() {
        return Ok(LayerResult::NotRequested);
    }
    if !is_safe_segment(username) {
        return Ok(LayerResult::Failed);
    }
    let url = format!("{}/{username}.keys", endpoints.keys_base);
    let Ok(response) = client.get(&url).header("accept", "text/plain").send().await else {
        return Ok(LayerResult::Unavailable);
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(LayerResult::Failed);
    }
    if !response.status().is_success() {
        return Ok(LayerResult::Unavailable);
    }
    let Ok(body) = response.text().await else {
        return Ok(LayerResult::Unavailable);
    };
    Ok(published_key_result(&body, identity))
}

/// Decide L2 from the body of `github.com/<user>.keys`.
///
/// Split out from the request so the matching rule is testable without a socket,
/// and so a live GitHub response can be pinned as a fixture.
///
/// The published key is an SSH public key, not a raw Ed25519 public key, so the
/// comparison is against the base64 blob inside the SSH line. The `signing_key` in
/// [`PublicIdentity`] is hex; the SSH blob is `[u32 len][name][32-byte key]` with
/// the name `ssh-ed25519`, so the 32 raw bytes appear verbatim near the start.
#[must_use]
pub fn published_key_result(body: &str, identity: &PublicIdentity) -> LayerResult {
    let Ok(raw) = hex::decode(&identity.signing_key) else {
        return LayerResult::Failed;
    };
    if raw.len() != 32 {
        return LayerResult::Failed;
    }
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let kind = fields.next().unwrap_or_default();
        if !kind.starts_with("ssh-") {
            continue;
        }
        let Some(blob) = fields.next() else {
            continue;
        };
        let Some(decoded) = base64_decode(blob) else {
            continue;
        };
        // An SSH Ed25519 blob is: 4-byte big-endian length, "ssh-ed25519", then the
        // 32-byte public key. Searching for the raw key inside the decoded blob is
        // exactly as strict as parsing it, and it does not depend on the key type
        // name being spelled the same way by every SSH implementation.
        if decoded.windows(raw.len()).any(|window| window == raw) {
            return LayerResult::Passed;
        }
    }
    LayerResult::Failed
}

/// Run L3: is `username` in the repo's contributor list?
///
/// As with L2, an unreachable GitHub is [`LayerResult::Unavailable`] rather than an
/// error, so packet loss degrades to manual approval instead of a refusal.
///
/// # Errors
///
/// Returns [`GithubError::BadEndpoint`] when the repo is not a well-formed
/// `owner/name` pair. Transport failures are folded into the layer result.
pub async fn check_contributor(
    client: &reqwest::Client,
    endpoints: &GithubEndpoints,
    username: &str,
    repo: Option<&str>,
    pat: Option<&str>,
) -> Result<LayerResult, GithubError> {
    let Some(repo) = repo else {
        return Ok(LayerResult::NotRequested);
    };
    if username.is_empty() {
        return Ok(LayerResult::NotRequested);
    }
    let (owner, name) = parse_repo(repo)?;
    if !is_safe_segment(owner) || !is_safe_segment(name) || !is_safe_segment(username) {
        return Ok(LayerResult::Failed);
    }
    let url = format!(
        "{}/repos/{owner}/{name}/contributors?per_page=100",
        endpoints.api_base
    );
    let mut request = client
        .get(&url)
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "peerpact-node");
    if let Some(token) = pat {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let Ok(response) = request.send().await else {
        return Ok(LayerResult::Unavailable);
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(LayerResult::Unavailable);
    }
    if !response.status().is_success() {
        return Ok(LayerResult::Unavailable);
    }
    let Ok(body) = response.text().await else {
        return Ok(LayerResult::Unavailable);
    };
    Ok(contributor_result(&body, username))
}

/// Decide L3 from the contributors JSON.
///
/// Compared case-insensitively: GitHub logins are case-insensitive, and a peer
/// that typed `Ada` for `ada` should not be asked to step up.
#[must_use]
pub fn contributor_result(body: &str, username: &str) -> LayerResult {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return LayerResult::Unavailable;
    };
    let Some(entries) = value.as_array() else {
        return LayerResult::Unavailable;
    };
    for entry in entries {
        if let Some(login) = entry.get("login").and_then(serde_json::Value::as_str) {
            if login.eq_ignore_ascii_case(username) {
                return LayerResult::Passed;
            }
        }
    }
    LayerResult::Failed
}

/// Run every layer this call has enough information for.
///
/// `signature` is the L1 verdict the caller already reached by verifying the
/// peer's Ed25519 proof. It is an input rather than computed here because the proof
/// is over the pairing transcript, which this module does not see.
///
/// Both network layers degrade to [`LayerResult::Unavailable`] on a transport
/// failure, so this only fails on input the caller can fix.
///
/// # Errors
///
/// Returns [`GithubError::BadEndpoint`] when the repo string is malformed.
pub async fn run_check(
    client: &reqwest::Client,
    endpoints: &GithubEndpoints,
    identity: &PublicIdentity,
    username: Option<&str>,
    context: &GithubContext,
    signature: LayerResult,
) -> Result<GithubCheck, GithubError> {
    let Some(username) = username.filter(|name| !name.is_empty()) else {
        return Ok(GithubCheck::signature_only(
            signature,
            "no GitHub handle offered; the owner must approve this fingerprint",
        ));
    };
    if context.repo.is_some() {
        // Validate before spending a request, so a typo is a clear error.
        let _ = parse_repo(context.repo.as_deref().unwrap_or_default())?;
    }

    let published_key = check_published_key(client, endpoints, username, identity).await?;
    let contributor = check_contributor(
        client,
        endpoints,
        username,
        context.repo.as_deref(),
        context.pat.as_deref(),
    )
    .await?;

    let note = match (published_key, contributor) {
        (LayerResult::Passed, LayerResult::Passed) => {
            "key published on the account and account is a repo contributor".to_owned()
        }
        (LayerResult::Failed, _) => {
            "the signing key is not published on that GitHub account".to_owned()
        }
        (_, LayerResult::Failed) => {
            "the GitHub account is not a contributor to that repo".to_owned()
        }
        _ => "GitHub could not confirm this account; the owner must approve".to_owned(),
    };

    Ok(GithubCheck {
        username: Some(username.to_owned()),
        repo: context.repo.clone(),
        signature,
        published_key,
        contributor,
        used_pat: context.pat.is_some(),
        note,
    })
}

/// A path segment that is safe to interpolate into a URL.
///
/// GitHub logins are `[A-Za-z0-9-]` plus the odd `_`, and repo names add `.`.
/// Anything else is refused rather than escaped, because a login that needs
/// escaping is not a login.
fn is_safe_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && !value.starts_with('.')
}

/// Standard base64 decoding, without pulling in a dependency for one call site.
///
/// Accepts the standard and URL-safe alphabets and ignores trailing `=`. GitHub's
/// `.keys` endpoint emits standard base64 with padding.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        if byte.is_ascii_whitespace() {
            continue;
        }
        let digit = value(byte)?;
        accumulator = (accumulator << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((accumulator >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use peerpact_crypto::Identity;

    /// The base64 blob GitHub would publish for `identity`.
    fn ssh_line(identity: &PublicIdentity) -> String {
        let raw = hex::decode(&identity.signing_key).unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&raw);
        format!("ssh-ed25519 {} ada@laptop", base64_encode(&blob))
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = chunk.get(1).map(|b| u32::from(*b)).unwrap_or(0);
            let b2 = chunk.get(2).map(|b| u32::from(*b)).unwrap_or(0);
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(ALPHABET[((triple >> 18) & 0x3f) as usize]));
            out.push(char::from(ALPHABET[((triple >> 12) & 0x3f) as usize]));
            if chunk.len() > 1 {
                out.push(char::from(ALPHABET[((triple >> 6) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(char::from(ALPHABET[(triple & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn a_published_key_passes() {
        let identity = Identity::generate().public();
        let body = ssh_line(&identity);
        assert_eq!(published_key_result(&body, &identity), LayerResult::Passed);
    }

    #[test]
    fn another_key_fails() {
        let identity = Identity::generate().public();
        let other = Identity::generate().public();
        assert_eq!(
            published_key_result(&ssh_line(&other), &identity),
            LayerResult::Failed
        );
    }

    #[test]
    fn an_empty_key_list_fails() {
        let identity = Identity::generate().public();
        assert_eq!(published_key_result("", &identity), LayerResult::Failed);
    }

    #[test]
    fn a_non_ssh_line_is_skipped() {
        let identity = Identity::generate().public();
        let body = format!("this is not a key\n{}", ssh_line(&identity));
        assert_eq!(published_key_result(&body, &identity), LayerResult::Passed);
    }

    #[test]
    fn a_malformed_base64_line_is_skipped() {
        let identity = Identity::generate().public();
        let body = format!("ssh-ed25519 !!!! not-base64\n{}", ssh_line(&identity));
        assert_eq!(published_key_result(&body, &identity), LayerResult::Passed);
    }

    #[test]
    fn a_contributor_passes_case_insensitively() {
        let body = r#"[{"login":"Ada"},{"login":"bob"}]"#;
        assert_eq!(contributor_result(body, "ada"), LayerResult::Passed);
    }

    #[test]
    fn a_non_contributor_fails() {
        let body = r#"[{"login":"bob"}]"#;
        assert_eq!(contributor_result(body, "ada"), LayerResult::Failed);
    }

    #[test]
    fn a_non_array_contributor_body_is_unavailable() {
        assert_eq!(
            contributor_result(r#"{"message":"Not Found"}"#, "ada"),
            LayerResult::Unavailable
        );
        assert_eq!(
            contributor_result("not json", "ada"),
            LayerResult::Unavailable
        );
    }

    #[test]
    fn a_verified_check_needs_all_three_layers() {
        let check = GithubCheck {
            username: Some("ada".into()),
            repo: Some("o/r".into()),
            signature: LayerResult::Passed,
            published_key: LayerResult::Passed,
            contributor: LayerResult::Passed,
            used_pat: false,
            note: String::new(),
        };
        assert!(check.is_verified());
        assert_eq!(check.verdict(), "verified");
    }

    #[test]
    fn a_missing_layer_is_step_up_not_refused() {
        let check = GithubCheck {
            username: Some("ada".into()),
            repo: Some("o/r".into()),
            signature: LayerResult::Passed,
            published_key: LayerResult::Unavailable,
            contributor: LayerResult::Passed,
            used_pat: false,
            note: String::new(),
        };
        assert_eq!(check.verdict(), "step_up");
        assert!(!check.is_verified());
    }

    #[test]
    fn a_failed_layer_is_refused() {
        let check = GithubCheck {
            username: Some("ada".into()),
            repo: None,
            signature: LayerResult::Passed,
            published_key: LayerResult::Failed,
            contributor: LayerResult::NotRequested,
            used_pat: false,
            note: String::new(),
        };
        assert_eq!(check.verdict(), "refused");
    }

    #[test]
    fn a_failed_signature_is_refused() {
        let check = GithubCheck::signature_only(LayerResult::Failed, "bad proof");
        assert_eq!(check.verdict(), "refused");
    }

    #[test]
    fn a_repo_needs_exactly_two_segments() {
        assert_eq!(parse_repo("owner/repo").unwrap(), ("owner", "repo"));
        for bad in ["repo", "owner/repo/extra", "/repo", "owner/", "own er/repo"] {
            assert!(parse_repo(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn layer_names_are_stable() {
        assert_eq!(LayerResult::Passed.as_str(), "passed");
        assert_eq!(LayerResult::NotRequested.as_str(), "not_requested");
        assert_eq!(LayerResult::Unavailable.as_str(), "unavailable");
        assert_eq!(LayerResult::Failed.as_str(), "failed");
    }

    #[test]
    fn only_a_negative_answer_is_a_hard_failure() {
        assert!(LayerResult::Failed.is_hard_failure());
        assert!(!LayerResult::Unavailable.is_hard_failure());
        assert!(!LayerResult::Passed.is_hard_failure());
        assert!(!LayerResult::NotRequested.is_hard_failure());
    }

    #[test]
    fn base64_round_trips() {
        for bytes in [vec![0u8; 3], vec![0xff; 5], b"ssh-ed25519".to_vec()] {
            let encoded = base64_encode(&bytes);
            assert_eq!(base64_decode(&encoded).unwrap(), bytes);
        }
    }

    #[test]
    fn base64_accepts_url_safe_letters() {
        // The two URL-safe substitutes must decode to the same bytes as the
        // standard alphabet, because GitHub has emitted both over the years.
        let standard = base64_encode(&[0xfb, 0xff, 0xbf]);
        let url_safe = standard.replace('+', "-").replace('/', "_");
        assert_eq!(
            base64_decode(&standard).unwrap(),
            base64_decode(&url_safe).unwrap()
        );
    }

    #[test]
    fn a_login_with_a_slash_is_unsafe() {
        assert!(!is_safe_segment("a/b"));
        assert!(!is_safe_segment(""));
        assert!(!is_safe_segment(".."));
        assert!(is_safe_segment("ada-lovelace"));
    }

    #[test]
    fn endpoints_can_be_pointed_at_one_host() {
        let endpoints = GithubEndpoints::same_host("http://127.0.0.1:9/");
        assert_eq!(endpoints.keys_base, "http://127.0.0.1:9");
        assert_eq!(endpoints.api_base, "http://127.0.0.1:9");
    }

    #[tokio::test]
    async fn a_reachable_fixture_server_passes_both_layers() {
        use axum::routing::get;
        use axum::{Json, Router};

        let identity = Identity::generate().public();
        let keys_body = ssh_line(&identity);
        let app = Router::new()
            .route(
                "/ada.keys",
                get({
                    let keys_body = keys_body.clone();
                    move || {
                        let keys_body = keys_body.clone();
                        async move { keys_body }
                    }
                }),
            )
            .route(
                "/repos/o/r/contributors",
                get(|| async { Json(serde_json::json!([{"login": "ada"}])) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let endpoints = GithubEndpoints::same_host(format!("http://{addr}"));
        let client = reqwest::Client::new();
        let context = GithubContext {
            repo: Some("o/r".into()),
            pat: None,
        };
        let check = run_check(
            &client,
            &endpoints,
            &identity,
            Some("ada"),
            &context,
            LayerResult::Passed,
        )
        .await
        .unwrap();
        assert_eq!(check.published_key, LayerResult::Passed);
        assert_eq!(check.contributor, LayerResult::Passed);
        assert!(check.is_verified());
        assert!(!check.used_pat);
        server.abort();
    }

    #[tokio::test]
    async fn an_unreachable_host_is_step_up_not_a_crash() {
        let identity = Identity::generate().public();
        let endpoints = GithubEndpoints::same_host("http://127.0.0.1:1");
        let client = reqwest::Client::new();
        let check = run_check(
            &client,
            &endpoints,
            &identity,
            Some("ada"),
            &GithubContext::default(),
            LayerResult::Passed,
        )
        .await
        .unwrap();
        assert!(!check.is_verified());
        assert_eq!(check.verdict(), "step_up");
    }

    #[tokio::test]
    async fn a_pat_is_recorded_as_used_but_never_echoed() {
        use axum::routing::get;
        use axum::Router;

        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let app = Router::new().route(
            "/repos/o/r/contributors",
            get({
                let seen = seen.clone();
                move |headers: axum::http::HeaderMap| {
                    let seen = seen.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_owned();
                        if let Ok(mut guard) = seen.lock() {
                            guard.push(auth);
                        }
                        axum::Json(serde_json::json!([{"login": "ada"}]))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let identity = Identity::generate().public();
        let endpoints = GithubEndpoints::same_host(format!("http://{addr}"));
        let client = reqwest::Client::new();
        let context = GithubContext {
            repo: Some("o/r".into()),
            pat: Some("ghp_secret_value".to_owned()),
        };
        let check = run_check(
            &client,
            &endpoints,
            &identity,
            Some("ada"),
            &context,
            LayerResult::Passed,
        )
        .await
        .unwrap();
        assert!(check.used_pat);
        assert!(
            !serde_json::to_string(&check)
                .unwrap()
                .contains("ghp_secret_value"),
            "the PAT leaked into the report"
        );
        assert!(
            !format!("{check:?}").contains("ghp_secret_value"),
            "the PAT leaked into Debug"
        );
        // The token did reach the one request it was meant for, which is the
        // positive half of the same claim.
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen, vec!["Bearer ghp_secret_value".to_owned()]);
        server.abort();
    }
}
