//! Cryptographically signed, project-scoped timed membership records.
//!
//! Pure domain-separated signing and verification primitives; no network or
//! database I/O occurs here.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::identity::{fingerprint_of, Identity, PublicIdentity};

/// Current schema version for [`SignedMembershipRecord`].
pub const MEMBERSHIP_SCHEMA: u32 = 1;

/// Format discriminator for signed project membership records.
pub const MEMBERSHIP_FORMAT_VERSION: &str = "peerpact-project-membership-v1";

/// Domain separator prefixed to canonical payload bytes before Ed25519 signing.
const SIGN_DOMAIN: &[u8] = b"peerpact-project-membership-v1:";

/// Allowed future clock skew when validating `issued_at_ms` (30 seconds).
pub const FUTURE_SKEW_MS: i64 = 30_000;

/// Milliseconds in one 24-hour day.
pub const DAY_MS: i64 = 86_400_000;

/// Maximum duration allowed for custom timed memberships (10 years).
pub const MAX_CUSTOM_TERM_MS: i64 = 3_650 * DAY_MS;

/// Maximum `project_id` byte length.
pub const MAX_PROJECT_ID_LEN: usize = 256;

/// Errors produced when building, parsing, or verifying a [`SignedMembershipRecord`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MembershipError {
    /// Record fields, project ID, or JSON encoding are invalid.
    #[error("invalid membership record: {0}")]
    InvalidFormat(String),
    /// Unsupported schema or format version.
    #[error("unsupported membership record version")]
    UnsupportedVersion,
    /// Signing/static key or fingerprint binding is malformed.
    #[error("invalid membership public key or fingerprint")]
    InvalidKey,
    /// Signature did not verify under the expected signer (authority or subject).
    #[error("membership signature verification failed")]
    SignatureRejected,
    /// Record `authority_pubkey` does not match the project's pinned authority.
    #[error("membership authority mismatch")]
    AuthorityMismatch,
    /// Record `project_id` does not match the expected project.
    #[error("membership project mismatch")]
    ProjectMismatch,
    /// Record was issued unreasonably far in the future.
    #[error("membership record issued in the future")]
    FutureIssuedAt,
    /// Timed membership grant has passed `expires_at_ms`.
    #[error("membership expired at {0}")]
    Expired(i64),
    /// Membership term specification is invalid or out of bounds.
    #[error("invalid membership term: {0}")]
    InvalidTerm(String),
}

/// Supported project-scoped membership lifetime terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MembershipTerm {
    /// 15-day membership term.
    Days15,
    /// 30-day membership term.
    Days30,
    /// 365-day membership term.
    Days365,
    /// Custom positive duration in milliseconds (`1..=MAX_CUSTOM_TERM_MS`).
    CustomMs(i64),
    /// Manual-only / no automatic expiry (`expires_at_ms = None`).
    NoExpiry,
}

impl MembershipTerm {
    /// Parse a textual term (`"15d"`, `"30d"`, `"365d"`, `"no-expiry"`, `"manual"`,
    /// `"none"`, or `"custom:<ms>"` / `"<n>d"` / `"<n>s"`).
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError::InvalidTerm`] if the string is unrecognized or out of bounds.
    pub fn parse(raw: &str) -> Result<Self, MembershipError> {
        let trimmed = raw.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "15d" | "15" => Ok(Self::Days15),
            "30d" | "30" => Ok(Self::Days30),
            "365d" | "365" => Ok(Self::Days365),
            "no-expiry" | "no_expiry" | "manual" | "none" | "never" => Ok(Self::NoExpiry),
            _ => {
                if let Some(ms_str) = trimmed.strip_prefix("custom:") {
                    let ms = ms_str
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| MembershipError::InvalidTerm(raw.to_owned()))?;
                    return Self::custom_ms(ms);
                }
                if let Some(days_str) = trimmed.strip_suffix('d') {
                    let days = days_str
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| MembershipError::InvalidTerm(raw.to_owned()))?;
                    let ms = days
                        .checked_mul(DAY_MS)
                        .ok_or_else(|| MembershipError::InvalidTerm(raw.to_owned()))?;
                    return Self::custom_ms(ms);
                }
                if let Some(secs_str) = trimmed.strip_suffix('s') {
                    let secs = secs_str
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| MembershipError::InvalidTerm(raw.to_owned()))?;
                    let ms = secs
                        .checked_mul(1_000)
                        .ok_or_else(|| MembershipError::InvalidTerm(raw.to_owned()))?;
                    return Self::custom_ms(ms);
                }
                Err(MembershipError::InvalidTerm(raw.to_owned()))
            }
        }
    }

    /// Construct a custom duration in milliseconds, normalizing exact presets.
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError::InvalidTerm`] when `ms <= 0` or `ms > MAX_CUSTOM_TERM_MS`.
    pub fn custom_ms(ms: i64) -> Result<Self, MembershipError> {
        if !(1..=MAX_CUSTOM_TERM_MS).contains(&ms) {
            return Err(MembershipError::InvalidTerm(
                "duration must be between 1 ms and 10 years".to_owned(),
            ));
        }
        Ok(match ms {
            x if x == 15 * DAY_MS => Self::Days15,
            x if x == 30 * DAY_MS => Self::Days30,
            x if x == 365 * DAY_MS => Self::Days365,
            other => Self::CustomMs(other),
        })
    }

    /// Duration in milliseconds, or `None` for manual-only (`NoExpiry`).
    #[must_use]
    pub const fn duration_ms(self) -> Option<i64> {
        match self {
            Self::Days15 => Some(15 * DAY_MS),
            Self::Days30 => Some(30 * DAY_MS),
            Self::Days365 => Some(365 * DAY_MS),
            Self::CustomMs(ms) => Some(ms),
            Self::NoExpiry => None,
        }
    }

    /// Compute `expires_at_ms` relative to `issued_at_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError::InvalidTerm`] if `issued_at_ms <= 0` or addition overflows.
    pub fn expires_at_ms(self, issued_at_ms: i64) -> Result<Option<i64>, MembershipError> {
        if issued_at_ms <= 0 {
            return Err(MembershipError::InvalidTerm(
                "issued_at_ms must be positive".to_owned(),
            ));
        }
        match self.duration_ms() {
            None => Ok(None),
            Some(dur) => {
                if !(1..=MAX_CUSTOM_TERM_MS).contains(&dur) {
                    return Err(MembershipError::InvalidTerm(
                        "duration out of bounds".to_owned(),
                    ));
                }
                let exp = issued_at_ms
                    .checked_add(dur)
                    .ok_or_else(|| MembershipError::InvalidTerm("expiry overflow".to_owned()))?;
                Ok(Some(exp))
            }
        }
    }

    /// Canonical label for status/UI reporting.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Days15 => "15d",
            Self::Days30 => "30d",
            Self::Days365 => "365d",
            Self::CustomMs(_) => "custom",
            Self::NoExpiry => "no-expiry",
        }
    }
}

/// Operation encoded by a [`SignedMembershipRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipOp {
    /// Authority-signed membership grant (or reauthorization at a higher generation).
    Grant,
    /// Authority-signed distributed project-wide ejection tombstone.
    Revoke,
    /// Subject-signed voluntary departure tombstone.
    Leave,
}

impl MembershipOp {
    /// Canonical lowercase string matching `schema_v7.sql` CHECK constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Revoke => "revoke",
            Self::Leave => "leave",
        }
    }

    /// Parse a canonical operation string (`"grant"`, `"revoke"`, `"leave"`).
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError::InvalidFormat`] for any other string.
    pub fn parse(raw: &str) -> Result<Self, MembershipError> {
        match raw.trim() {
            "grant" => Ok(Self::Grant),
            "revoke" => Ok(Self::Revoke),
            "leave" => Ok(Self::Leave),
            other => Err(MembershipError::InvalidFormat(format!(
                "unknown membership op '{other}'"
            ))),
        }
    }
}

/// Project role carried by a [`SignedMembershipRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipRole {
    /// Project owner.
    Owner,
    /// Project collaborator.
    Collaborator,
    /// Read-only observer.
    Observer,
}

impl MembershipRole {
    /// Canonical lowercase string matching `schema_v7.sql` CHECK constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Collaborator => "collaborator",
            Self::Observer => "observer",
        }
    }

    /// Parse a canonical role string (`"owner"`, `"collaborator"`, `"observer"`).
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError::InvalidFormat`] for any other string.
    pub fn parse(raw: &str) -> Result<Self, MembershipError> {
        match raw.trim() {
            "owner" => Ok(Self::Owner),
            "collaborator" => Ok(Self::Collaborator),
            "observer" => Ok(Self::Observer),
            other => Err(MembershipError::InvalidFormat(format!(
                "unknown role '{other}'"
            ))),
        }
    }
}

/// Canonical signed project-scoped membership record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMembershipRecord {
    /// Schema revision (`1`).
    pub schema: u32,
    /// Format discriminator (`"peerpact-project-membership-v1"`).
    pub format_version: String,
    /// Exact project identifier.
    pub project_id: String,
    /// Full subject public identity (signing key, static key, fingerprint).
    pub subject: PublicIdentity,
    /// Lowercase 64-hex Ed25519 verifying key of the project's pinned authority.
    pub authority_pubkey: String,
    /// Strictly monotonic per-`(project_id, subject)` generation (`>= 1`).
    pub generation: u64,
    /// Issuance timestamp (Unix milliseconds).
    pub issued_at_ms: i64,
    /// Optional expiration timestamp (Unix milliseconds). `None` for manual-only or tombstones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    /// Operation (`grant`, `revoke`, or `leave`).
    pub op: MembershipOp,
    /// Project role (`owner`, `collaborator`, or `observer`).
    pub role: MembershipRole,
    /// 128-hex lowercase Ed25519 signature over `SIGN_DOMAIN || canonical_json`.
    pub signature_hex: String,
}

fn append_str(out: &mut Vec<u8>, val: &str) -> Result<(), MembershipError> {
    let len = u32::try_from(val.len())
        .map_err(|_| MembershipError::InvalidFormat("field too large".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(val.as_bytes());
    Ok(())
}

fn validate_project_id(project_id: &str) -> Result<(), MembershipError> {
    if project_id.is_empty()
        || project_id.len() > MAX_PROJECT_ID_LEN
        || project_id.trim() != project_id
        || project_id
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(MembershipError::InvalidFormat(
            "invalid project_id".to_owned(),
        ));
    }
    Ok(())
}

fn decode_lower_hex_32(raw: &str) -> Result<[u8; 32], MembershipError> {
    if raw.len() != 64 || raw.bytes().any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(MembershipError::InvalidKey);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out).map_err(|_| MembershipError::InvalidKey)?;
    Ok(out)
}

/// Parse and strictly validate a 64-char lowercase hex Ed25519 verifying key.
///
/// # Errors
///
/// Returns [`MembershipError::InvalidKey`] if malformed or weak.
pub fn parse_verifying_key_hex(raw: &str) -> Result<VerifyingKey, MembershipError> {
    let bytes = decode_lower_hex_32(raw)?;
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| MembershipError::InvalidKey)?;
    if vk.is_weak() {
        return Err(MembershipError::InvalidKey);
    }
    Ok(vk)
}

/// Validate a [`PublicIdentity`] completely (full signing key, non-zero static key,
/// non-weak verifying key, and matching fingerprint).
///
/// # Errors
///
/// Returns [`MembershipError::InvalidKey`] on any key or fingerprint mismatch.
pub fn validate_public_identity(id: &PublicIdentity) -> Result<VerifyingKey, MembershipError> {
    let vk = parse_verifying_key_hex(&id.signing_key)?;
    let signing_bytes = decode_lower_hex_32(&id.signing_key)?;
    let static_bytes = decode_lower_hex_32(&id.static_key)?;
    if static_bytes == [0u8; 32] {
        return Err(MembershipError::InvalidKey);
    }
    if fingerprint_of(&signing_bytes) != id.fingerprint {
        return Err(MembershipError::InvalidKey);
    }
    Ok(vk)
}

fn verify_strict_sig(
    vk: &VerifyingKey,
    msg: &[u8],
    signature_hex: &str,
) -> Result<(), MembershipError> {
    if signature_hex.len() != 128
        || signature_hex
            .bytes()
            .any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(MembershipError::SignatureRejected);
    }
    let mut raw = [0u8; 64];
    hex::decode_to_slice(signature_hex, &mut raw)
        .map_err(|_| MembershipError::SignatureRejected)?;
    vk.verify_strict(msg, &Signature::from_bytes(&raw))
        .map_err(|_| MembershipError::SignatureRejected)
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

impl SignedMembershipRecord {
    /// Create an authority-signed membership grant (`15d`, `30d`, `365d`, custom, or `no-expiry`).
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError`] if inputs, keys, generation, or term are invalid.
    pub fn create_grant(
        authority: &Identity,
        project_id: impl Into<String>,
        subject: PublicIdentity,
        generation: u64,
        issued_at_ms: i64,
        term: MembershipTerm,
        role: MembershipRole,
    ) -> Result<Self, MembershipError> {
        let project_id = project_id.into();
        let expires_at_ms = term.expires_at_ms(issued_at_ms)?;
        let authority_pubkey = authority.public().signing_key;
        let mut record = Self {
            schema: MEMBERSHIP_SCHEMA,
            format_version: MEMBERSHIP_FORMAT_VERSION.to_owned(),
            project_id,
            subject,
            authority_pubkey,
            generation,
            issued_at_ms,
            expires_at_ms,
            op: MembershipOp::Grant,
            role,
            signature_hex: String::new(),
        };
        record.validate_structure()?;
        let sign_bytes = record.canonical_sign_bytes()?;
        record.signature_hex = hex::encode(authority.sign(&sign_bytes));
        Ok(record)
    }

    /// Create an authority-signed project-wide revocation tombstone.
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError`] if inputs, keys, generation, or timestamp are invalid.
    pub fn create_revoke(
        authority: &Identity,
        project_id: impl Into<String>,
        subject: PublicIdentity,
        generation: u64,
        issued_at_ms: i64,
        role: MembershipRole,
    ) -> Result<Self, MembershipError> {
        let project_id = project_id.into();
        let authority_pubkey = authority.public().signing_key;
        let mut record = Self {
            schema: MEMBERSHIP_SCHEMA,
            format_version: MEMBERSHIP_FORMAT_VERSION.to_owned(),
            project_id,
            subject,
            authority_pubkey,
            generation,
            issued_at_ms,
            expires_at_ms: None,
            op: MembershipOp::Revoke,
            role,
            signature_hex: String::new(),
        };
        record.validate_structure()?;
        let sign_bytes = record.canonical_sign_bytes()?;
        record.signature_hex = hex::encode(authority.sign(&sign_bytes));
        Ok(record)
    }

    /// Create a subject-signed self-leave tombstone for the exact pinned authority & project.
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError`] if inputs, keys, generation, or timestamp are invalid.
    pub fn create_leave(
        subject: &Identity,
        authority_pubkey: impl Into<String>,
        project_id: impl Into<String>,
        generation: u64,
        issued_at_ms: i64,
        role: MembershipRole,
    ) -> Result<Self, MembershipError> {
        let project_id = project_id.into();
        let authority_pubkey = authority_pubkey.into().trim().to_ascii_lowercase();
        let mut record = Self {
            schema: MEMBERSHIP_SCHEMA,
            format_version: MEMBERSHIP_FORMAT_VERSION.to_owned(),
            project_id,
            subject: subject.public(),
            authority_pubkey,
            generation,
            issued_at_ms,
            expires_at_ms: None,
            op: MembershipOp::Leave,
            role,
            signature_hex: String::new(),
        };
        record.validate_structure()?;
        let sign_bytes = record.canonical_sign_bytes()?;
        record.signature_hex = hex::encode(subject.sign(&sign_bytes));
        Ok(record)
    }

    /// Canonical length-prefixed domain-separated payload bytes covered by the
    /// Ed25519 signature (`SIGN_DOMAIN || fields...`).
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError`] if structural validation or encoding fails.
    pub fn canonical_sign_bytes(&self) -> Result<Vec<u8>, MembershipError> {
        let _ = self.validate_structure()?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(SIGN_DOMAIN);
        out.extend_from_slice(&self.schema.to_be_bytes());
        append_str(&mut out, &self.format_version)?;
        append_str(&mut out, &self.project_id)?;
        out.extend_from_slice(self.subject.fingerprint.as_bytes());
        out.extend_from_slice(&decode_lower_hex_32(&self.subject.signing_key)?);
        out.extend_from_slice(&decode_lower_hex_32(&self.subject.static_key)?);
        out.extend_from_slice(&decode_lower_hex_32(&self.authority_pubkey)?);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        match self.expires_at_ms {
            Some(exp) => {
                out.push(1);
                out.extend_from_slice(&exp.to_be_bytes());
            }
            None => out.push(0),
        }
        out.push(match self.op {
            MembershipOp::Grant => 1,
            MembershipOp::Revoke => 2,
            MembershipOp::Leave => 3,
        });
        out.push(match self.role {
            MembershipRole::Owner => 1,
            MembershipRole::Collaborator => 2,
            MembershipRole::Observer => 3,
        });
        Ok(out)
    }

    fn validate_structure(&self) -> Result<(VerifyingKey, VerifyingKey), MembershipError> {
        if self.schema != MEMBERSHIP_SCHEMA || self.format_version != MEMBERSHIP_FORMAT_VERSION {
            return Err(MembershipError::UnsupportedVersion);
        }
        validate_project_id(&self.project_id)?;
        let subject_vk = validate_public_identity(&self.subject)?;
        let authority_vk = parse_verifying_key_hex(&self.authority_pubkey)?;
        if self.generation == 0 || self.generation > i64::MAX as u64 {
            return Err(MembershipError::InvalidFormat(
                "generation must be in 1..=i64::MAX".to_owned(),
            ));
        }
        if self.issued_at_ms <= 0 {
            return Err(MembershipError::InvalidFormat(
                "issued_at_ms must be positive".to_owned(),
            ));
        }
        match self.op {
            MembershipOp::Grant => {
                if let Some(exp) = self.expires_at_ms {
                    if exp <= self.issued_at_ms {
                        return Err(MembershipError::InvalidFormat(
                            "expires_at_ms must be greater than issued_at_ms".to_owned(),
                        ));
                    }
                    let duration = exp.saturating_sub(self.issued_at_ms);
                    if duration > MAX_CUSTOM_TERM_MS {
                        return Err(MembershipError::InvalidTerm(
                            "grant lifetime exceeds maximum bound".to_owned(),
                        ));
                    }
                }
            }
            MembershipOp::Revoke | MembershipOp::Leave => {
                if self.expires_at_ms.is_some() {
                    return Err(MembershipError::InvalidFormat(
                        "revoke and leave tombstones must not carry expires_at_ms".to_owned(),
                    ));
                }
            }
        }
        Ok((subject_vk, authority_vk))
    }

    /// Verify schema, full keys, project scope, pinned authority, Ed25519
    /// signature (`authority` for `grant`/`revoke`, `subject` for `leave`),
    /// and optionally clock skew & expiration against `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError`] on any scope, key, signature, or expiry failure.
    pub fn verify(
        &self,
        expected_project: &str,
        pinned_authority_pubkey: &str,
        now_ms: Option<i64>,
    ) -> Result<(), MembershipError> {
        let (subject_vk, authority_vk) = self.validate_structure()?;
        if self.project_id != expected_project {
            return Err(MembershipError::ProjectMismatch);
        }
        let pinned_norm = pinned_authority_pubkey.trim().to_ascii_lowercase();
        let _pinned_vk = parse_verifying_key_hex(&pinned_norm)?;
        if !ct_eq_hex(&self.authority_pubkey, &pinned_norm) {
            return Err(MembershipError::AuthorityMismatch);
        }
        let msg = self.canonical_sign_bytes()?;
        match self.op {
            MembershipOp::Grant | MembershipOp::Revoke => {
                verify_strict_sig(&authority_vk, &msg, &self.signature_hex)?;
            }
            MembershipOp::Leave => {
                verify_strict_sig(&subject_vk, &msg, &self.signature_hex)?;
            }
        }
        if let Some(now) = now_ms {
            if self.issued_at_ms > now.saturating_add(FUTURE_SKEW_MS) {
                return Err(MembershipError::FutureIssuedAt);
            }
            if self.op == MembershipOp::Grant {
                if let Some(exp) = self.expires_at_ms {
                    if now >= exp {
                        return Err(MembershipError::Expired(exp));
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify cryptographic authenticity and scope WITHOUT checking `now_ms` expiry
    /// (useful when storing/inspecting an already-issued or expired grant or tombstone).
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError`] on structural, scope, key, or signature failure.
    pub fn verify_signature_and_scope(
        &self,
        expected_project: &str,
        pinned_authority_pubkey: &str,
    ) -> Result<(), MembershipError> {
        self.verify(expected_project, pinned_authority_pubkey, None)
    }

    /// Whether this record currently represents an active (non-tombstoned, non-expired)
    /// membership at `now_ms`.
    #[must_use]
    pub fn is_active_at(&self, now_ms: i64) -> bool {
        self.op == MembershipOp::Grant && self.expires_at_ms.is_none_or(|exp| now_ms < exp)
    }

    /// Canonical byte comparison for exact-replay idempotency checks.
    ///
    /// # Errors
    ///
    /// Returns [`MembershipError::InvalidFormat`] if encoding fails.
    pub fn exact_matches(&self, other: &Self) -> Result<bool, MembershipError> {
        Ok(
            self.canonical_sign_bytes()? == other.canonical_sign_bytes()?
                && ct_eq_hex(&self.signature_hex, &other.signature_hex),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn grant_terms_and_signatures_verify_and_expire_at_exact_boundary() {
        let authority = Identity::generate();
        let member = Identity::generate();
        let outsider = Identity::generate();
        let issued = 1_700_000_000_000_i64;
        let auth_pub = authority.public().signing_key;

        for (term, expected_dur) in [
            (MembershipTerm::Days15, Some(15 * DAY_MS)),
            (MembershipTerm::Days30, Some(30 * DAY_MS)),
            (MembershipTerm::Days365, Some(365 * DAY_MS)),
            (MembershipTerm::CustomMs(5_000), Some(5_000)),
            (MembershipTerm::NoExpiry, None),
        ] {
            let rec = SignedMembershipRecord::create_grant(
                &authority,
                "proj-1",
                member.public(),
                1,
                issued,
                term,
                MembershipRole::Collaborator,
            )
            .unwrap();
            assert_eq!(rec.expires_at_ms, expected_dur.map(|d| issued + d));
            rec.verify("proj-1", &auth_pub, Some(issued)).unwrap();
            if let Some(exp) = rec.expires_at_ms {
                rec.verify("proj-1", &auth_pub, Some(exp - 1)).unwrap();
                assert_eq!(
                    rec.verify("proj-1", &auth_pub, Some(exp)),
                    Err(MembershipError::Expired(exp))
                );
            } else {
                rec.verify("proj-1", &auth_pub, Some(issued + 10 * 365 * DAY_MS))
                    .unwrap();
            }
            assert_eq!(
                rec.verify("other-proj", &auth_pub, Some(issued)),
                Err(MembershipError::ProjectMismatch)
            );
            assert_eq!(
                rec.verify("proj-1", &outsider.public().signing_key, Some(issued)),
                Err(MembershipError::AuthorityMismatch)
            );
        }

        // Non-authority cannot sign a grant claiming authority_pubkey.
        let mut forged = SignedMembershipRecord::create_grant(
            &outsider,
            "proj-1",
            member.public(),
            2,
            issued,
            MembershipTerm::Days15,
            MembershipRole::Owner,
        )
        .unwrap();
        forged.authority_pubkey = auth_pub.clone();
        assert_eq!(
            forged.verify("proj-1", &auth_pub, Some(issued)),
            Err(MembershipError::SignatureRejected)
        );
    }

    #[test]
    fn revoke_requires_authority_and_leave_requires_exact_subject() {
        let authority = Identity::generate();
        let member = Identity::generate();
        let other = Identity::generate();
        let issued = 1_700_000_000_000_i64;
        let auth_pub = authority.public().signing_key;

        let revoke = SignedMembershipRecord::create_revoke(
            &authority,
            "proj-1",
            member.public(),
            2,
            issued,
            MembershipRole::Collaborator,
        )
        .unwrap();
        revoke
            .verify("proj-1", &auth_pub, Some(issued + 365 * DAY_MS))
            .unwrap();
        assert!(!revoke.is_active_at(issued));

        // Subject cannot forge a revoke for itself or another peer.
        let mut fake_revoke = SignedMembershipRecord::create_revoke(
            &other,
            "proj-1",
            member.public(),
            3,
            issued,
            MembershipRole::Collaborator,
        )
        .unwrap();
        fake_revoke.authority_pubkey = auth_pub.clone();
        assert_eq!(
            fake_revoke.verify("proj-1", &auth_pub, Some(issued)),
            Err(MembershipError::SignatureRejected)
        );

        // Leave must be signed by the exact subject.
        let leave = SignedMembershipRecord::create_leave(
            &member,
            &auth_pub,
            "proj-1",
            3,
            issued,
            MembershipRole::Collaborator,
        )
        .unwrap();
        leave.verify("proj-1", &auth_pub, Some(issued)).unwrap();
        assert!(!leave.is_active_at(issued));

        let mut spoofed_leave = leave;
        spoofed_leave.subject = other.public();
        assert_eq!(
            spoofed_leave.verify("proj-1", &auth_pub, Some(issued)),
            Err(MembershipError::SignatureRejected)
        );
    }

    #[test]
    fn term_parser_covers_presets_custom_and_no_expiry() {
        assert_eq!(
            MembershipTerm::parse("15d").unwrap(),
            MembershipTerm::Days15
        );
        assert_eq!(
            MembershipTerm::parse("30d").unwrap(),
            MembershipTerm::Days30
        );
        assert_eq!(
            MembershipTerm::parse("365d").unwrap(),
            MembershipTerm::Days365
        );
        assert_eq!(
            MembershipTerm::parse("no-expiry").unwrap(),
            MembershipTerm::NoExpiry
        );
        assert_eq!(
            MembershipTerm::parse("manual").unwrap(),
            MembershipTerm::NoExpiry
        );
        assert_eq!(
            MembershipTerm::parse("custom:5000").unwrap(),
            MembershipTerm::CustomMs(5000)
        );
        assert_eq!(
            MembershipTerm::parse("10s").unwrap(),
            MembershipTerm::CustomMs(10_000)
        );
        assert!(MembershipTerm::parse("0d").is_err());
        assert!(MembershipTerm::parse("custom:0").is_err());
    }
}
