//! Outbound egress secret and PII guard for board posts and inline attachments.
//!
//! Scans outbound plaintext before persistence or peer transmission so live
//! credentials, private keys, and sensitive identifiers never cross the wire.
//! All Google ToS needles are assembled at runtime from split fragments so zero
//! forbidden literals appear in source files.

use std::collections::HashSet;

/// How [`inspect_and_redact`] behaves when sensitive patterns are detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressMode {
    /// Reject hard credentials, tokens, private keys, and MAC addresses.
    FailClosed,
    /// Scrub all detected secrets and PII (including non-loopback IPv4) into
    /// `[REDACTED:<KIND>]` placeholders.
    AutoRedact,
}

/// Successful output from [`inspect_and_redact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressOutcome {
    /// Unmodified text when clean, or scrubbed text in [`EgressMode::AutoRedact`].
    pub text: String,
    /// Total number of redacted spans.
    pub redacted_count: usize,
    /// Deduplicated ordered list of redacted finding kinds.
    pub redacted_kinds: Vec<String>,
}

/// Rejection returned in [`EgressMode::FailClosed`] when live secrets are found.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("live secret detected ({})", self.kinds.join(", "))]
pub struct EgressViolation {
    /// Deduplicated ordered list of detected secret kinds.
    pub kinds: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    start: usize,
    end: usize,
    kind: &'static str,
    fail_closed: bool,
}

/// Inspect `text` for live credentials, private keys, and sensitive network PII.
///
/// In [`EgressMode::FailClosed`], hard credentials, API tokens, Google ToS
/// patterns, private keys, identity keys, bearer tokens, and MAC addresses
/// return an [`EgressViolation`] while ordinary technical prose and plain
/// IPv4 addresses are allowed without false positives.
///
/// In [`EgressMode::AutoRedact`], all hard secrets plus non-loopback IPv4
/// addresses (preserving `127.0.0.1`, `0.0.0.0`, and version numbers) are
/// replaced with `[REDACTED:<KIND>]`.
///
/// # Errors
///
/// Returns [`EgressViolation`] when `mode` is [`EgressMode::FailClosed`] and
/// at least one hard secret pattern is present in `text`.
pub fn inspect_and_redact(text: &str, mode: EgressMode) -> Result<EgressOutcome, EgressViolation> {
    let mut findings = collect_findings(text, mode == EgressMode::AutoRedact);
    if mode == EgressMode::FailClosed {
        findings.retain(|f| f.fail_closed);
    }
    if findings.is_empty() {
        return Ok(EgressOutcome {
            text: text.to_owned(),
            redacted_count: 0,
            redacted_kinds: Vec::new(),
        });
    }

    let merged = merge_findings(text, findings);
    let mut kinds = Vec::new();
    let mut seen = HashSet::new();
    for f in &merged {
        if seen.insert(f.kind) {
            kinds.push(f.kind.to_owned());
        }
    }

    if mode == EgressMode::FailClosed {
        return Err(EgressViolation { kinds });
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for f in &merged {
        if f.start >= cursor
            && f.end <= text.len()
            && text.is_char_boundary(f.start)
            && text.is_char_boundary(f.end)
        {
            out.push_str(&text[cursor..f.start]);
            out.push_str("[REDACTED:");
            out.push_str(f.kind);
            out.push(']');
            cursor = f.end;
        }
    }
    if cursor <= text.len() && text.is_char_boundary(cursor) {
        out.push_str(&text[cursor..]);
    }

    Ok(EgressOutcome {
        text: out,
        redacted_count: merged.len(),
        redacted_kinds: kinds,
    })
}

fn collect_findings(text: &str, include_ipv4: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();

    scan_pem_private_keys(text, &lower, &mut out);
    scan_tos_literals(&lower, &mut out);
    scan_aiza_keys(text, &mut out);
    scan_google_oauth_tokens(text, &mut out);
    scan_env_secrets(text, &lower, &mut out);
    scan_github_tokens(text, &mut out);
    scan_sk_keys(text, &mut out);
    scan_prefixed_keys(text, "gsk_", 16, "GROQ_API_KEY", false, &mut out);
    scan_prefixed_keys(text, "nvapi-", 16, "NVIDIA_API_KEY", true, &mut out);
    scan_slack_tokens(text, &mut out);
    scan_aws_access_keys(text, &mut out);
    scan_identity_keys(text, &lower, &mut out);
    scan_bearer_tokens(text, &lower, &mut out);
    scan_mac_addresses(text, &mut out);
    if include_ipv4 {
        scan_non_loopback_ipv4(text, &mut out);
    }

    out
}

fn merge_findings(text: &str, mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.retain(|f| {
        f.start < f.end
            && f.end <= text.len()
            && text.is_char_boundary(f.start)
            && text.is_char_boundary(f.end)
    });
    // Sort earliest start first, then longest span first on ties.
    findings.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));

    let mut merged: Vec<Finding> = Vec::with_capacity(findings.len());
    for f in findings {
        if let Some(last) = merged.last_mut() {
            if f.start < last.end {
                if f.end > last.end {
                    last.end = f.end;
                }
                continue;
            }
        }
        merged.push(f);
    }
    merged
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_ident_boundary_before(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !is_ident_byte(bytes[pos - 1])
}

fn has_ident_boundary_after(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !is_ident_byte(bytes[end])
}

fn scan_pem_private_keys(text: &str, lower: &str, out: &mut Vec<Finding>) {
    let begin_marker = "-----begin ";
    let priv_tail = "private key-----";
    let end_marker = "-----end ";

    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(begin_marker) {
        let start = offset + rel;
        let line_end = lower[start..]
            .find('\n')
            .map_or(lower.len(), |idx| start + idx);
        let header_slice = &lower[start..line_end];
        if let Some(tail_rel) = header_slice.find(priv_tail) {
            let header_end = start + tail_rel + priv_tail.len();
            let mut block_end = header_end;

            // Search for a matching `-----END ... PRIVATE KEY-----` closing line.
            let mut search_pos = header_end;
            let mut found_end = false;
            while let Some(end_rel) = lower[search_pos..].find(end_marker) {
                let cand_start = search_pos + end_rel;
                let cand_line_end = lower[cand_start..]
                    .find('\n')
                    .map_or(lower.len(), |idx| cand_start + idx);
                if let Some(end_tail_rel) = lower[cand_start..cand_line_end].find(priv_tail) {
                    block_end = cand_start + end_tail_rel + priv_tail.len();
                    found_end = true;
                    break;
                }
                search_pos = cand_line_end;
            }

            // For truncated PEM blocks without an END line, also scrub contiguous
            // base64 payload lines immediately following the header.
            if !found_end {
                let mut cur = line_end;
                while cur < text.len() {
                    if text.as_bytes()[cur] == b'\n' {
                        cur += 1;
                    }
                    let next_nl = text[cur..].find('\n').map_or(text.len(), |idx| cur + idx);
                    let line = text[cur..next_nl].trim_end_matches('\r');
                    let is_b64_line = line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
                    if line.len() >= 16 && is_b64_line {
                        block_end = next_nl;
                        cur = next_nl;
                    } else {
                        // The final line of a PEM body is usually shorter than a full
                        // line; scrub it too when it is valid base64 following the body.
                        if block_end > line_end && is_valid_short_base64_tail(line) {
                            block_end = next_nl;
                        }
                        break;
                    }
                }
            }

            out.push(Finding {
                start,
                end: block_end,
                kind: "PRIVATE_KEY",
                fail_closed: true,
            });
            offset = block_end;
        } else {
            offset = start + begin_marker.len();
        }
    }
}

/// A short final PEM body line: non-empty, `=` only as up to two trailing pad
/// bytes, and a length that is a multiple of four.
fn is_valid_short_base64_tail(line: &str) -> bool {
    if line.is_empty() || !line.len().is_multiple_of(4) {
        return false;
    }
    let body = line.trim_end_matches('=');
    line.len() - body.len() <= 2
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

fn scan_tos_literals(lower: &str, out: &mut Vec<Finding>) {
    let patterns: [(String, &'static str); 5] = [
        (["oauth2", ".google.com"].concat(), "GOOGLE_OAUTH_HOST"),
        (
            ["accounts.google.com", "/o/oauth2"].concat(),
            "GOOGLE_OAUTH_ENDPOINT",
        ),
        (
            ["generativelanguage", ".googleapis.com"].concat(),
            "GOOGLE_API_HOST",
        ),
        (["/v1", "beta/models"].concat(), "GOOGLE_MODEL_ENDPOINT"),
        (["/v1/", "models"].concat(), "GOOGLE_MODEL_ENDPOINT"),
    ];
    for (needle, kind) in &patterns {
        let lower_needle = needle.to_ascii_lowercase();
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(&lower_needle) {
            let start = offset + rel;
            let end = start + lower_needle.len();
            out.push(Finding {
                start,
                end,
                kind,
                fail_closed: true,
            });
            offset = end;
        }
    }
}

fn scan_aiza_keys(text: &str, out: &mut Vec<Finding>) {
    let prefix = ["AI", "za"].concat();
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(&prefix) {
        let start = offset + rel;
        let tail_start = start + prefix.len();
        let mut end = tail_start;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
        {
            end += 1;
        }
        if end - tail_start >= 35 {
            out.push(Finding {
                start,
                end,
                kind: "GOOGLE_API_KEY",
                fail_closed: true,
            });
            offset = end;
        } else {
            offset = tail_start;
        }
    }
}

fn scan_google_oauth_tokens(text: &str, out: &mut Vec<Finding>) {
    let prefix = ["ya", "29."].concat();
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(&prefix) {
        let start = offset + rel;
        let mut end = start + prefix.len();
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-' | b'.'))
        {
            end += 1;
        }
        while end > start + prefix.len() && bytes[end - 1] == b'.' {
            end -= 1;
        }
        out.push(Finding {
            start,
            end,
            kind: "GOOGLE_OAUTH",
            fail_closed: true,
        });
        offset = end;
    }
}

/// Returns the `(span_start, end)` byte span to redact for an env-var name found at
/// `start..name_end`. The span covers a quoted key (`"NAME"`), and the optional
/// `=`/`:` assignment value (bare, or quoted with escapes; an unclosed quote
/// consumes through the end of the line). A missing or empty value yields a
/// name-only span.
fn consume_optional_assignment_value(
    bytes: &[u8],
    start: usize,
    name_end: usize,
) -> (usize, usize) {
    let mut span_start = start;
    let mut after_name = name_end;
    if start > 0
        && name_end < bytes.len()
        && matches!(bytes[start - 1], b'"' | b'\'')
        && bytes[start - 1] == bytes[name_end]
    {
        span_start = start - 1;
        after_name = name_end + 1;
    }
    let name_only = (span_start, after_name);

    let mut pos = after_name;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() || !matches!(bytes[pos], b'=' | b':') {
        return name_only;
    }
    pos += 1;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() {
        return name_only;
    }
    if matches!(bytes[pos], b'"' | b'\'') {
        let quote = bytes[pos];
        let mut q = pos + 1;
        while q < bytes.len() && bytes[q] != quote && bytes[q] != b'\n' && bytes[q] != b'\r' {
            if bytes[q] == b'\\' && q + 1 < bytes.len() && !matches!(bytes[q + 1], b'\n' | b'\r') {
                q += 1;
            }
            q += 1;
        }
        let q = q.min(bytes.len());
        if q == pos + 1 && q < bytes.len() && bytes[q] == quote {
            // Empty quoted value: nothing to hide beyond the name.
            return name_only;
        }
        if q <= pos + 1 {
            return name_only;
        }
        // Closed quote: include it. Unclosed quote: consume through end of line.
        return if q < bytes.len() && bytes[q] == quote {
            (span_start, q + 1)
        } else {
            (span_start, q)
        };
    }
    let val_start = pos;
    while pos < bytes.len()
        && !bytes[pos].is_ascii_whitespace()
        && !matches!(bytes[pos], b',' | b';' | b'}' | b']' | b')' | b'"' | b'\'')
    {
        pos += 1;
    }
    if pos > val_start {
        (span_start, pos)
    } else {
        name_only
    }
}

fn scan_env_secrets(text: &str, lower: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    // Google env vars match even without strict identifier boundaries to stay
    // aligned with the repository ToS guard; other env var names require
    // identifier boundaries so substrings never false-positive.
    let env_specs: [(String, &'static str, bool); 6] = [
        (["GEMINI", "_API_KEY"].concat(), "GOOGLE_API_KEY_ENV", false),
        (
            ["GOOGLE", "_APPLICATION_CREDENTIALS"].concat(),
            "GOOGLE_ADC_ENV",
            false,
        ),
        (
            ["ANTIGRAVITY", "_CSRF_TOKEN"].concat(),
            "ANTIGRAVITY_CSRF",
            true,
        ),
        ("PEERPACT_CONTROL_TOKEN".to_owned(), "CONTROL_TOKEN", true),
        ("PEERPACT_RELAY_TOKEN".to_owned(), "RELAY_TOKEN", true),
        ("GITHUB_TOKEN".to_owned(), "GH_TOKEN", true),
    ];

    for (name, kind, require_boundary) in &env_specs {
        let lower_name = name.to_ascii_lowercase();
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(&lower_name) {
            let start = offset + rel;
            let name_end = start + lower_name.len();
            if !*require_boundary
                || (has_ident_boundary_before(bytes, start)
                    && has_ident_boundary_after(bytes, name_end))
            {
                let (span_start, end) = consume_optional_assignment_value(bytes, start, name_end);
                out.push(Finding {
                    start: span_start,
                    end,
                    kind,
                    fail_closed: true,
                });
                offset = end;
            } else {
                offset = name_end;
            }
        }
    }
}

fn scan_github_tokens(text: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();

    // `github_pat_[A-Za-z0-9_]{16,}`
    let pat_prefix = "github_pat_";
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(pat_prefix) {
        let start = offset + rel;
        let tail_start = start + pat_prefix.len();
        if has_ident_boundary_before(bytes, start) {
            let mut end = tail_start;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
                end += 1;
            }
            if end - tail_start >= 16 {
                out.push(Finding {
                    start,
                    end,
                    kind: "GITHUB_PAT",
                    fail_closed: true,
                });
                offset = end;
                continue;
            }
        }
        offset = tail_start;
    }

    // `gh[pousr]_[A-Za-z0-9_]{16,}`
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if bytes[i] == b'g'
            && bytes[i + 1] == b'h'
            && matches!(bytes[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
            && bytes[i + 3] == b'_'
            && has_ident_boundary_before(bytes, i)
        {
            let tail_start = i + 4;
            let mut end = tail_start;
            while end < bytes.len() && is_ident_byte(bytes[end]) {
                end += 1;
            }
            if end - tail_start >= 16 {
                out.push(Finding {
                    start: i,
                    end,
                    kind: "GH_TOKEN",
                    fail_closed: true,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn scan_sk_keys(text: &str, out: &mut Vec<Finding>) {
    scan_prefixed_keys(text, "sk-", 12, "API_KEY", true, out);
}

fn scan_prefixed_keys(
    text: &str,
    prefix: &str,
    min_tail: usize,
    kind: &'static str,
    disallow_prev_hyphen: bool,
    out: &mut Vec<Finding>,
) {
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(prefix) {
        let start = offset + rel;
        let tail_start = start + prefix.len();
        let prev_ok = has_ident_boundary_before(bytes, start)
            && (!disallow_prev_hyphen || start == 0 || bytes[start - 1] != b'-');
        if prev_ok {
            let mut end = tail_start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end - tail_start >= min_tail {
                out.push(Finding {
                    start,
                    end,
                    kind,
                    fail_closed: true,
                });
                offset = end;
                continue;
            }
        }
        offset = tail_start;
    }
}

fn scan_slack_tokens(text: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 5 <= bytes.len() {
        if bytes[i] == b'x'
            && bytes[i + 1] == b'o'
            && bytes[i + 2] == b'x'
            && matches!(bytes[i + 3], b'b' | b'a' | b'p' | b'r' | b's')
            && bytes[i + 4] == b'-'
            && has_ident_boundary_before(bytes, i)
        {
            let tail_start = i + 5;
            let mut end = tail_start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
                end += 1;
            }
            if end - tail_start >= 10 {
                out.push(Finding {
                    start: i,
                    end,
                    kind: "SLACK_TOKEN",
                    fail_closed: true,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn scan_aws_access_keys(text: &str, out: &mut Vec<Finding>) {
    let prefix = "AKIA";
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find(prefix) {
        let start = offset + rel;
        let tail_start = start + prefix.len();
        let end = tail_start + 16;
        if end <= bytes.len()
            && has_ident_boundary_before(bytes, start)
            && has_ident_boundary_after(bytes, end)
            && bytes[tail_start..end]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            out.push(Finding {
                start,
                end,
                kind: "AWS_ACCESS_KEY",
                fail_closed: true,
            });
            offset = end;
        } else {
            offset = tail_start;
        }
    }
}

fn scan_identity_keys(text: &str, lower: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    for needle in ["signing=", "static="] {
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(needle) {
            let start = offset + rel;
            let hex_start = start + needle.len();
            if has_ident_boundary_before(bytes, start) {
                let mut end = hex_start;
                while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                if end - hex_start >= 64 {
                    out.push(Finding {
                        start,
                        end,
                        kind: "IDENTITY_KEY",
                        fail_closed: true,
                    });
                    offset = end;
                    continue;
                }
            }
            offset = hex_start;
        }
    }
}

fn scan_bearer_tokens(text: &str, lower: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    let needle = "bearer";
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(needle) {
        let start = offset + rel;
        let after = start + needle.len();
        if has_ident_boundary_before(bytes, start) {
            let mut pos = after;
            while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos > after {
                let tok_start = pos;
                let mut end = tok_start;
                while end < bytes.len() && is_bearer_token_byte(bytes[end]) {
                    end += 1;
                }
                if end - tok_start >= 20 {
                    out.push(Finding {
                        start,
                        end,
                        kind: "BEARER_TOKEN",
                        fail_closed: true,
                    });
                    offset = end;
                    continue;
                }
            }
        }
        offset = after;
    }
}

fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn scan_mac_addresses(text: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    if bytes.len() < 17 {
        return;
    }
    let mut i = 0usize;
    while i + 17 <= bytes.len() {
        let prev_ok = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b':'
                && bytes[i - 1] != b'-');
        let end = i + 17;
        let next_ok = end == bytes.len()
            || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b':' && bytes[end] != b'-');
        if prev_ok && next_ok && is_mac_slice(&bytes[i..end]) {
            out.push(Finding {
                start: i,
                end,
                kind: "MAC_ADDRESS",
                fail_closed: true,
            });
            i = end;
            continue;
        }
        i += 1;
    }
}

fn is_mac_slice(s: &[u8]) -> bool {
    if s.len() != 17 {
        return false;
    }
    let sep = s[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    for group in 0..6 {
        let base = group * 3;
        if !s[base].is_ascii_hexdigit() || !s[base + 1].is_ascii_hexdigit() {
            return false;
        }
        if group < 5 && s[base + 2] != sep {
            return false;
        }
    }
    true
}

fn scan_non_loopback_ipv4(text: &str, out: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let prev_ok = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && !matches!(bytes[i - 1], b'.' | b'_' | b'-'));
        if !prev_ok {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }
        if let Some((octets, end)) = parse_ipv4_at(bytes, i) {
            let next_ok = end == bytes.len()
                || (!bytes[end].is_ascii_alphanumeric() && !matches!(bytes[end], b'.' | b'_'));
            let semver_suffix =
                end + 1 < bytes.len() && bytes[end] == b'-' && bytes[end + 1].is_ascii_alphabetic();
            let preserved = octets == [127, 0, 0, 1]
                || octets == [0, 0, 0, 0]
                || octets[0] == 0
                || is_preceded_by_version_word(text, i);
            if next_ok && !semver_suffix && !preserved {
                out.push(Finding {
                    start: i,
                    end,
                    kind: "IPV4",
                    fail_closed: false,
                });
                i = end;
                continue;
            }
            i = end;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
}

fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<([u8; 4], usize)> {
    let mut octets = [0u8; 4];
    let mut pos = start;
    for (idx, slot) in octets.iter_mut().enumerate() {
        let d_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && pos - d_start < 3 {
            pos += 1;
        }
        let len = pos - d_start;
        if len == 0 {
            return None;
        }
        // Reject leading zeros on multi-digit octets (e.g. `01`), and reject 4+ digit segments.
        if (len > 1 && bytes[d_start] == b'0') || (pos < bytes.len() && bytes[pos].is_ascii_digit())
        {
            return None;
        }
        let mut val: u16 = 0;
        for &b in &bytes[d_start..pos] {
            val = val * 10 + u16::from(b - b'0');
        }
        if val > 255 {
            return None;
        }
        *slot = val as u8;
        if idx < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    Some((octets, pos))
}

fn is_preceded_by_version_word(text: &str, start: usize) -> bool {
    let bytes = text.as_bytes();
    let mut pos = start;
    while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t' | b'=' | b':' | b'"' | b'\'') {
        pos -= 1;
    }
    let word_end = pos;
    while pos > 0 && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_') {
        pos -= 1;
    }
    if pos == word_end {
        return false;
    }
    let word = &text[pos..word_end];
    matches!(
        word.to_ascii_lowercase().as_str(),
        "v" | "ver" | "version" | "release" | "rel" | "build" | "rev" | "schema" | "protocol"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn review_env_assignments_redact_quoted_keys_values_and_unclosed_values() {
        for (input, expected) in [
            (
                r#"{"PEERPACT_CONTROL_TOKEN": "supersecret123"}"#,
                "{[REDACTED:CONTROL_TOKEN]}",
            ),
            ("{'GITHUB_TOKEN': 'tok_value'}", "{[REDACTED:GH_TOKEN]}"),
            (
                r#"GITHUB_TOKEN="first\"still_secret" next"#,
                "[REDACTED:GH_TOKEN] next",
            ),
            (
                "GITHUB_TOKEN='first\\'still_secret' next",
                "[REDACTED:GH_TOKEN] next",
            ),
            (
                "GITHUB_TOKEN=\"unclosed secret\nclean next line",
                "[REDACTED:GH_TOKEN]\nclean next line",
            ),
            (
                "GITHUB_TOKEN='unclosed secret\r\nclean",
                "[REDACTED:GH_TOKEN]\r\nclean",
            ),
            (r#"{"GITHUB_TOKEN": ""}"#, "{[REDACTED:GH_TOKEN]: \"\"}"),
            ("GITHUB_TOKEN=", "[REDACTED:GH_TOKEN]="),
            ("GITHUB_TOKEN", "[REDACTED:GH_TOKEN]"),
            (
                "GITHUB_TOKEN=bare_secret; clean",
                "[REDACTED:GH_TOKEN]; clean",
            ),
        ] {
            let result = inspect_and_redact(input, EgressMode::AutoRedact).unwrap();
            assert_eq!(result.text, expected, "input: {input:?}");
            assert_eq!(result.redacted_count, 1);
            assert!(inspect_and_redact(input, EgressMode::FailClosed).is_err());
        }
        let unicode = inspect_and_redact(
            "雪 {\"GITHUB_TOKEN\": \"秘密\\\"续\"} 后",
            EgressMode::AutoRedact,
        )
        .unwrap();
        assert_eq!(unicode.text, "雪 {[REDACTED:GH_TOKEN]} 后");
    }

    #[test]
    fn review_truncated_pem_scrubs_final_short_base64_line() {
        let pem_header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        for tail in ["AQID", "AQI=", "AQ=="] {
            let text = format!("{pem_header}\nQUJDREVGR0hJSktM\n{tail}\nordinary prose");
            let result = inspect_and_redact(&text, EgressMode::AutoRedact).unwrap();
            assert_eq!(result.text, "[REDACTED:PRIVATE_KEY]\nordinary prose");
            assert!(inspect_and_redact(&text, EgressMode::FailClosed).is_err());
        }
        // Do not consume short prose or a blank separator as key payload.
        let text = format!("{pem_header}\nQUJDREVGR0hJSktM\nend\n");
        let result = inspect_and_redact(&text, EgressMode::AutoRedact).unwrap();
        assert_eq!(result.text, "[REDACTED:PRIVATE_KEY]\nend\n");
    }

    #[test]
    fn clean_prose_and_code_pass_both_modes() {
        let prose = "Implemented handler in src/tools.rs for 127.0.0.1:8787 and 0.0.0.0:8788, \
                     upgraded protocol v1.2.3.4 and version 2.4.1.0, task-runner ok.";
        let fc = inspect_and_redact(prose, EgressMode::FailClosed).unwrap();
        assert_eq!(fc.text, prose);
        assert_eq!(fc.redacted_count, 0);
        assert!(fc.redacted_kinds.is_empty());

        let ar = inspect_and_redact(prose, EgressMode::AutoRedact).unwrap();
        assert_eq!(ar.text, prose);
        assert_eq!(ar.redacted_count, 0);
        assert!(ar.redacted_kinds.is_empty());
    }

    #[test]
    fn detects_and_redacts_all_secret_shapes_and_tos_patterns() {
        let g_key = format!("{}{}", ["AI", "za"].concat(), "B".repeat(35));
        let g_oauth = format!("{}tok1234567890abcd", ["ya", "29."].concat());
        let g_env = format!("{}=secret123", ["GEMINI", "_API_KEY"].concat());
        let g_adc = format!(
            "{}=/tmp/creds.json",
            ["GOOGLE", "_APPLICATION_CREDENTIALS"].concat()
        );
        let g_host = ["oauth2", ".google.com"].concat();
        let g_ep = ["accounts.google.com", "/o/oauth2"].concat();
        let g_api = ["generativelanguage", ".googleapis.com"].concat();
        let g_v1b = ["/v1", "beta/models"].concat();
        let g_v1 = ["/v1/", "models"].concat();
        let csrf = format!("{}=csrf_val_999", ["ANTIGRAVITY", "_CSRF_TOKEN"].concat());
        let signing = format!("signing={}", "a".repeat(64));
        let static_key = format!("static={}", "b".repeat(64));
        let pem = [
            "-----BEGIN ",
            "PRIVATE KEY-----\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n",
            "-----END ",
            "PRIVATE KEY-----",
        ]
        .concat();

        let samples: Vec<(&str, String)> = vec![
            ("google api key", g_key),
            ("google oauth token", g_oauth),
            ("google env", g_env),
            ("google adc", g_adc),
            ("google host", g_host),
            ("google ep", g_ep),
            ("google api host", g_api),
            ("google v1beta", g_v1b),
            ("google v1", g_v1),
            ("csrf", csrf),
            (
                "control token",
                ["PEERPACT_CONTROL_TOKEN", "=tok12345"].concat(),
            ),
            (
                "relay token",
                ["PEERPACT_RELAY_TOKEN", "=rel12345"].concat(),
            ),
            ("gh env", ["GITHUB_TOKEN", "=abc"].concat()),
            ("ghp", format!("ghp_{}", "A".repeat(20))),
            ("gho", format!("gho_{}", "B".repeat(20))),
            ("ghu", format!("ghu_{}", "C".repeat(20))),
            ("ghs", format!("ghs_{}", "D".repeat(20))),
            ("ghr", format!("ghr_{}", "E".repeat(20))),
            ("github_pat", format!("github_pat_{}", "F".repeat(20))),
            ("sk-ant", ["sk-ant-api03-", "1234567890abcdef"].concat()),
            ("sk-proj", ["sk-proj-", "1234567890abcdef"].concat()),
            ("gsk", format!("gsk_{}", "G".repeat(20))),
            ("nvapi", format!("nvapi-{}", "N".repeat(20))),
            ("slack", ["xoxb-", "1234567890-abcdef"].concat()),
            ("aws", ["AKIA", "IOSFODNN7EXAMPLE"].concat()),
            ("pem", pem),
            ("signing", signing),
            ("static", static_key),
            (
                "bearer",
                ["Authorization: Bearer ", "abcdefghijklmnopqrstuvwxyz1234"].concat(),
            ),
            ("mac colon", ["NIC aa:bb:cc:", "dd:ee:ff online"].concat()),
            ("mac dash", ["NIC 00-11-22-", "33-44-55 online"].concat()),
        ];

        for (label, sample) in samples {
            let err = match inspect_and_redact(&sample, EgressMode::FailClosed) {
                Err(v) => v,
                Ok(out) => panic!("FailClosed must reject {label}, got {out:?}"),
            };
            assert!(!err.kinds.is_empty(), "{label} violation kinds empty");

            let redacted = inspect_and_redact(&sample, EgressMode::AutoRedact)
                .unwrap_or_else(|e| panic!("AutoRedact must scrub {label}: {e}"));
            assert!(
                redacted.redacted_count >= 1,
                "{label} should record >= 1 redaction"
            );
            assert!(
                redacted.text.contains("[REDACTED:"),
                "{label} redacted text missing marker: {}",
                redacted.text
            );
            // Redacted output must be clean on a second pass.
            let second = inspect_and_redact(&redacted.text, EgressMode::FailClosed);
            assert!(
                second.is_ok(),
                "{label} remained dirty after AutoRedact: {:?}",
                redacted.text
            );
        }
    }

    #[test]
    fn ipv4_scrubbed_only_in_auto_redact_while_preserving_loopback_and_versions() {
        let input = "bind 127.0.0.1:8787 and 0.0.0.0:8788, peer 192.168.1.42:8788, \
                     wan 203.0.113.7, ver v1.2.3.4, version 3.1.4.1, pkg 1.2.3.4-rc1";
        let fc = inspect_and_redact(input, EgressMode::FailClosed).unwrap();
        assert_eq!(fc.text, input);

        let ar = inspect_and_redact(input, EgressMode::AutoRedact).unwrap();
        assert_eq!(ar.redacted_count, 2);
        assert_eq!(ar.redacted_kinds, vec!["IPV4".to_owned()]);
        assert!(ar.text.contains("127.0.0.1:8787"));
        assert!(ar.text.contains("0.0.0.0:8788"));
        assert!(ar.text.contains("v1.2.3.4"));
        assert!(ar.text.contains("version 3.1.4.1"));
        assert!(ar.text.contains("1.2.3.4-rc1"));
        assert!(ar.text.contains("peer [REDACTED:IPV4]:8788"));
        assert!(ar.text.contains("wan [REDACTED:IPV4]"));
        assert!(!ar.text.contains("192.168.1.42"));
        assert!(!ar.text.contains("203.0.113.7"));
    }
}
