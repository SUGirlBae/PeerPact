//! Open, signed, transitive peer discovery and dynamic role callsigns.
//!
//! Vouchers are self-authenticating but are not an authorization grant. Session
//! installation and all frame authorization remain the responsibility of `Node`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter};

use peerpact_crypto::session::Session;
use peerpact_crypto::{fingerprint_of, Identity, PublicIdentity};
use peerpact_proto::ErrorCode;
use serde::{Deserialize, Serialize};

/// Capability advertised by nodes that understand signed mesh extensions.
pub const PROTO_CAP_V02: &str = "v0.2";
/// Maximum number of vouchers accepted in one profile extension.
pub const MAX_MESH_VOUCHERS: usize = 64;
/// Maximum number of callsign registrations in one project.
pub const MAX_CALLSIGN_REGISTRATIONS: usize = 1_024;
/// Maximum accepted voucher clock skew.
pub const MAX_VOUCHER_CLOCK_SKEW_MS: i64 = 5 * 60 * 1_000;
/// Voucher signing domain separator.
const VOUCHER_SIGN_DOMAIN: &[u8] = b"peerpact-mesh-voucher-v1:";

/// Whether `proto_caps` advertises the v0.2 extension contract.
#[must_use]
pub fn supports_v02(proto_caps: &[String]) -> bool {
    proto_caps
        .iter()
        .any(|cap| cap.trim().eq_ignore_ascii_case(PROTO_CAP_V02))
}

/// The public routing and identity information signed into a mesh voucher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshVoucherClaims {
    /// Human-readable node name.
    pub display_name: String,
    /// Optional dynamic `@role(Agent)` identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_callsign: Option<String>,
    /// Project scope. Matching is exact and case-sensitive.
    pub project_id: String,
    /// Opaque workspace binding hint. Never a local path or trust decision.
    pub workspace_hint: String,
    /// Optional direct `host:port` endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional relay URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Protocol capability strings.
    #[serde(default)]
    pub proto_caps: Vec<String>,
}

/// A self-signed introduction that may safely be gossiped transitively.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerVoucher {
    /// Lowercase eight-hex fingerprint derived from `signing_key`.
    pub fp: String,
    /// Lowercase hex Ed25519 public key.
    pub signing_key: String,
    /// Lowercase hex X25519 public static key.
    pub static_key: String,
    /// Signed public routing and profile claims.
    #[serde(flatten)]
    pub claims: MeshVoucherClaims,
    /// Issuer timestamp in milliseconds since Unix epoch.
    pub ts_ms: i64,
    /// Hex Ed25519 signature over the canonical voucher payload.
    pub ed25519_sig: String,
}

#[derive(Serialize)]
struct CanonicalVoucher<'a> {
    fp: &'a str,
    signing_key: &'a str,
    static_key: &'a str,
    display_name: &'a str,
    role_callsign: Option<&'a str>,
    project_id: &'a str,
    workspace_hint: &'a str,
    endpoint: Option<&'a str>,
    relay_url: Option<&'a str>,
    proto_caps: &'a [String],
    ts_ms: i64,
}

impl MeshPeerVoucher {
    /// Sign a voucher with the node's long-term identity.
    ///
    /// # Errors
    ///
    /// Returns `ConsentRequired` for malformed claims or a malformed callsign.
    pub fn create_signed(
        identity: &Identity,
        claims: MeshVoucherClaims,
        ts_ms: i64,
    ) -> Result<Self, ErrorCode> {
        let public = identity.public();
        let mut voucher = Self {
            fp: public.fingerprint.to_hex(),
            signing_key: public.signing_key,
            static_key: public.static_key,
            claims,
            ts_ms,
            ed25519_sig: String::new(),
        };
        voucher.normalize()?;
        voucher.ed25519_sig = hex::encode(identity.sign(&voucher.signing_bytes()?));
        Ok(voucher)
    }

    /// Verify key encoding, fingerprint binding, claims, freshness, and signature.
    ///
    /// # Errors
    ///
    /// Returns `HashMismatch` for invalid keys or signatures, `ConsentRequired`
    /// for malformed claims, and `VersionUnsupported` for expired/future vouchers.
    pub fn verify(&self, now_ms: i64) -> Result<PublicIdentity, ErrorCode> {
        self.verify_freshness(now_ms, MAX_VOUCHER_CLOCK_SKEW_MS)
    }

    /// Verify with an explicit freshness window (useful for persisted vouchers).
    ///
    /// # Errors
    /// Same contract as [`Self::verify`].
    pub fn verify_freshness(
        &self,
        now_ms: i64,
        max_age_ms: i64,
    ) -> Result<PublicIdentity, ErrorCode> {
        if max_age_ms < 0 || self.ts_ms < 0 {
            return Err(ErrorCode::VersionUnsupported);
        }
        let age = now_ms
            .checked_sub(self.ts_ms)
            .ok_or(ErrorCode::VersionUnsupported)?;
        if !(-max_age_ms..=max_age_ms).contains(&age) {
            return Err(ErrorCode::VersionUnsupported);
        }
        let signing_key = decode_key(&self.signing_key)?;
        let _static_key = decode_key(&self.static_key)?;
        let derived = fingerprint_of(&signing_key).to_hex();
        if !derived.eq_ignore_ascii_case(self.fp.trim()) {
            return Err(ErrorCode::HashMismatch);
        }
        let mut normalized = self.clone();
        normalized.normalize()?;
        let public = PublicIdentity {
            fingerprint: fingerprint_of(&signing_key),
            signing_key: normalized.signing_key.clone(),
            static_key: normalized.static_key.clone(),
        };
        let signature =
            hex::decode(&normalized.ed25519_sig).map_err(|_| ErrorCode::HashMismatch)?;
        public
            .verify(&normalized.signing_bytes()?, &signature)
            .map_err(|_| ErrorCode::HashMismatch)?;
        Ok(public)
    }

    /// Stable domain-separated bytes covered by `ed25519_sig`.
    ///
    /// # Errors
    /// Returns `HashMismatch` if serialization fails.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ErrorCode> {
        let payload = CanonicalVoucher {
            fp: &self.fp,
            signing_key: &self.signing_key,
            static_key: &self.static_key,
            display_name: &self.claims.display_name,
            role_callsign: self.claims.role_callsign.as_deref(),
            project_id: &self.claims.project_id,
            workspace_hint: &self.claims.workspace_hint,
            endpoint: self.claims.endpoint.as_deref(),
            relay_url: self.claims.relay_url.as_deref(),
            proto_caps: &self.claims.proto_caps,
            ts_ms: self.ts_ms,
        };
        let body = serde_json::to_vec(&payload).map_err(|_| ErrorCode::HashMismatch)?;
        let mut out = Vec::with_capacity(VOUCHER_SIGN_DOMAIN.len() + body.len());
        out.extend_from_slice(VOUCHER_SIGN_DOMAIN);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn normalize(&mut self) -> Result<(), ErrorCode> {
        self.fp = clean_required("fp", &self.fp, 8)?.to_ascii_lowercase();
        self.signing_key =
            clean_required("signing_key", &self.signing_key, 64)?.to_ascii_lowercase();
        self.static_key = clean_required("static_key", &self.static_key, 64)?.to_ascii_lowercase();
        self.claims.display_name = clean_required("display_name", &self.claims.display_name, 128)?;
        self.claims.project_id = clean_required("project_id", &self.claims.project_id, 128)?;
        self.claims.workspace_hint =
            clean_required("workspace_hint", &self.claims.workspace_hint, 256)?;
        self.claims.role_callsign = clean_bounded_optional(self.claims.role_callsign.take(), 128)?;
        if let Some(raw) = self.claims.role_callsign.as_deref() {
            let parsed = RoleCallsign::parse(raw)?;
            self.claims.role_callsign = Some(parsed.to_string());
        }
        self.claims.endpoint = clean_bounded_optional(self.claims.endpoint.take(), 512)?;
        self.claims.relay_url = clean_bounded_optional(self.claims.relay_url.take(), 2_048)?;
        if self.claims.proto_caps.len() > 32 {
            return Err(ErrorCode::ConsentRequired);
        }
        self.claims.proto_caps = self
            .claims
            .proto_caps
            .iter()
            .map(|cap| clean_required("proto_cap", cap, 64))
            .collect::<Result<Vec<_>, _>>()?;
        self.claims
            .proto_caps
            .sort_by_key(|cap| cap.to_ascii_lowercase());
        self.claims
            .proto_caps
            .dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        Ok(())
    }
}

fn decode_key(raw: &str) -> Result<[u8; 32], ErrorCode> {
    let decoded = hex::decode(raw).map_err(|_| ErrorCode::HashMismatch)?;
    decoded.try_into().map_err(|_| ErrorCode::HashMismatch)
}

fn clean_required(name: &str, raw: &str, max_chars: usize) -> Result<String, ErrorCode> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || trimmed.chars().any(char::is_control)
    {
        return Err(ErrorCode::ConsentRequired);
    }
    if name == "fp" && (trimmed.len() != 8 || !trimmed.chars().all(|c| c.is_ascii_hexdigit())) {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(trimmed.to_owned())
}

fn clean_bounded_optional(
    raw: Option<String>,
    max_chars: usize,
) -> Result<Option<String>, ErrorCode> {
    let Some(value) = raw else { return Ok(None) };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars || trimmed.chars().any(char::is_control) {
        return Err(ErrorCode::ConsentRequired);
    }
    Ok(Some(trimmed.to_owned()))
}

/// Opaque continuation payload exchanged only between v0.2-capable peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshSessionCapsule {
    /// Capsule schema (`"peerpact-mesh-session-v1"`).
    pub format: String,
    /// Opaque continuation/handoff data. No private keys are permitted here.
    pub payload_json: String,
}

impl MeshSessionCapsule {
    /// Validate the bounded, non-secret capsule envelope.
    ///
    /// # Errors
    /// Returns `ConsentRequired` for an unsupported or oversized capsule.
    pub fn validate(&self) -> Result<(), ErrorCode> {
        if self.format != "peerpact-mesh-session-v1"
            || self.payload_json.len() > 64 * 1_024
            || serde_json::from_str::<serde_json::Value>(&self.payload_json).is_err()
        {
            return Err(ErrorCode::ConsentRequired);
        }
        Ok(())
    }
}

/// An authenticated direct-session installation plan for Wave-2 wiring.
#[derive(Debug)]
pub struct MeshConnectionPlan {
    /// Voucher whose signature and scope were verified.
    pub voucher: MeshPeerVoucher,
    /// Public identity to pin.
    pub peer: PublicIdentity,
    /// Deterministic salted-static E2EE session to install before Hello v2.
    pub session: Session,
}

/// Verify an introduction and derive the direct horizontal E2EE session.
///
/// The caller must enforce kill-switch/revocation policy, install the session with
/// its chosen role (including `observer`), register endpoint/relay routes, and call
/// `Node::initiate_hello_rekey(project_id, fp)` to confirm the direct path.
///
/// # Errors
/// Returns voucher validation errors, `NotPaired` for a self/wrong-scope
/// introduction, or `HashMismatch` when session derivation fails.
pub fn plan_direct_session(
    own: &Identity,
    project_id: &str,
    workspace_hint: &str,
    voucher: &MeshPeerVoucher,
    now_ms: i64,
) -> Result<MeshConnectionPlan, ErrorCode> {
    if !supports_v02(&voucher.claims.proto_caps)
        || voucher.claims.project_id != project_id
        || voucher.claims.workspace_hint != workspace_hint
    {
        return Err(ErrorCode::NotPaired);
    }
    let peer = voucher.verify(now_ms)?;
    if peer.fingerprint == own.fingerprint() {
        return Err(ErrorCode::NotPaired);
    }
    let salt = mesh_session_salt(&own.fingerprint().to_hex(), &voucher.fp);
    let session =
        Session::establish_salted_static(own, &peer, &salt).map_err(|_| ErrorCode::HashMismatch)?;
    Ok(MeshConnectionPlan {
        voucher: voucher.clone(),
        peer,
        session,
    })
}

/// Deterministic, non-secret salt shared by both sides of a mesh introduction.
#[must_use]
pub fn mesh_session_salt(fp_a: &str, fp_b: &str) -> [u8; 32] {
    let a = fp_a.trim().to_ascii_lowercase();
    let b = fp_b.trim().to_ascii_lowercase();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"peerpact-open-mesh-session-v1:");
    if a <= b {
        hasher.update(a.as_bytes());
        hasher.update(b.as_bytes());
    } else {
        hasher.update(b.as_bytes());
        hasher.update(a.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Merge verified same-scope vouchers into a bounded newest-wins gossip set.
///
/// Skip self, out-of-scope and incompatible introductions before verification.
/// Reject stale or invalid vouchers individually so they cannot displace a
/// verified introduction or prevent other peers from being discovered.
///
/// # Errors
/// Returns `VersionUnsupported` when the combined input exceeds
/// [`MAX_MESH_VOUCHERS`] before filtering.
pub fn merge_mesh_gossip(
    own_fp: &str,
    project_id: &str,
    workspace_hint: &str,
    existing: &[MeshPeerVoucher],
    incoming: &[MeshPeerVoucher],
    now_ms: i64,
) -> Result<Vec<MeshPeerVoucher>, ErrorCode> {
    if existing.len().saturating_add(incoming.len()) > MAX_MESH_VOUCHERS {
        return Err(ErrorCode::VersionUnsupported);
    }
    let mut by_fp = BTreeMap::<String, MeshPeerVoucher>::new();
    for voucher in existing.iter().chain(incoming) {
        if voucher.claims.project_id != project_id
            || voucher.claims.workspace_hint != workspace_hint
            || voucher.fp.trim().eq_ignore_ascii_case(own_fp.trim())
            || !supports_v02(&voucher.claims.proto_caps)
        {
            continue;
        }
        let Ok(peer) = voucher.verify(now_ms) else {
            continue;
        };
        let key = peer.fingerprint.to_hex();
        if by_fp
            .get(&key)
            .is_some_and(|previous| previous.ts_ms >= voucher.ts_ms)
        {
            continue;
        }
        by_fp.insert(key, voucher.clone());
    }
    Ok(by_fp.into_values().collect())
}

/// Parsed `@role(Agent)` callsign.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RoleCallsign {
    /// Lowercase role/group name.
    pub role: String,
    /// Case-preserving agent identifier.
    pub agent: String,
}

impl RoleCallsign {
    /// Parse the canonical qualified form `@role(Agent)`.
    ///
    /// # Errors
    /// Returns `ConsentRequired` for an empty, malformed, or ambiguous callsign.
    pub fn parse(raw: &str) -> Result<Self, ErrorCode> {
        let trimmed = raw.trim();
        let body = trimmed
            .strip_prefix('@')
            .ok_or(ErrorCode::ConsentRequired)?;
        let open = body.find('(').ok_or(ErrorCode::ConsentRequired)?;
        if !body.ends_with(')') || body[open + 1..body.len() - 1].contains(['(', ')']) {
            return Err(ErrorCode::ConsentRequired);
        }
        let role = &body[..open];
        let agent = &body[open + 1..body.len() - 1];
        if !valid_role(role) || !valid_agent(agent) {
            return Err(ErrorCode::ConsentRequired);
        }
        Ok(Self {
            role: role.to_ascii_lowercase(),
            agent: agent.to_owned(),
        })
    }

    /// Canonical `@role(Agent)` formatting.
    #[must_use]
    pub fn format(&self) -> String {
        self.to_string()
    }
}

impl Display for RoleCallsign {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "@{}({})", self.role, self.agent)
    }
}

fn valid_role(raw: &str) -> bool {
    !raw.is_empty()
        && raw.chars().count() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && raw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

fn valid_agent(raw: &str) -> bool {
    !raw.is_empty()
        && raw.trim() == raw
        && raw.chars().count() <= 128
        && raw.chars().all(|c| {
            !c.is_control() && !matches!(c, '@' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>')
        })
}

/// One `(project_id, agent_or_subagent_id)` registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleRegistration {
    /// Project scope.
    pub project_id: String,
    /// Qualified callsign.
    pub callsign: RoleCallsign,
    /// Node fingerprint or sub-agent identifier used for routing.
    pub agent_or_subagent_id: String,
}

/// Deterministic project-scoped callsign registry.
#[derive(Debug, Clone, Default)]
pub struct RoleCallsignRegistry {
    entries: BTreeMap<(String, String), RoleRegistration>,
}

impl RoleCallsignRegistry {
    /// Empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace one exact `(project_id, agent_or_subagent_id)` entry.
    ///
    /// # Errors
    /// Returns `ConsentRequired` for invalid identifiers or a duplicate qualified
    /// callsign, and `VersionUnsupported` when the registry is full.
    pub fn register(&mut self, registration: RoleRegistration) -> Result<(), ErrorCode> {
        let project_id = clean_required("project_id", &registration.project_id, 128)?;
        let agent_id = clean_required(
            "agent_or_subagent_id",
            &registration.agent_or_subagent_id,
            256,
        )?;
        if !valid_agent(&agent_id) {
            return Err(ErrorCode::ConsentRequired);
        }
        if self.entries.len() >= MAX_CALLSIGN_REGISTRATIONS
            && !self
                .entries
                .contains_key(&(project_id.clone(), agent_id.clone()))
        {
            return Err(ErrorCode::VersionUnsupported);
        }
        if self.entries.values().any(|existing| {
            existing.project_id == project_id
                && existing.agent_or_subagent_id != agent_id
                && existing.callsign == registration.callsign
        }) {
            return Err(ErrorCode::ConsentRequired);
        }
        self.entries.insert(
            (project_id.clone(), agent_id.clone()),
            RoleRegistration {
                project_id,
                callsign: registration.callsign,
                agent_or_subagent_id: agent_id,
            },
        );
        Ok(())
    }

    /// Remove a registration by its stable routing identifier.
    pub fn unregister(&mut self, project_id: &str, agent_or_subagent_id: &str) -> bool {
        self.entries
            .remove(&(project_id.to_owned(), agent_or_subagent_id.to_owned()))
            .is_some()
    }

    /// Resolve `@role(Agent)`, `@role` (role group), or `@Agent`.
    ///
    /// Matching is ASCII case-insensitive. An unqualified match is returned only
    /// when unambiguous, preventing a role mention from silently selecting an
    /// arbitrary member.
    #[must_use]
    pub fn resolve(&self, project_id: &str, mention: &str) -> Vec<RoleRegistration> {
        let Ok(parsed) = RoleCallsign::parse(mention) else {
            return self.resolve_unqualified(project_id, mention);
        };
        self.entries
            .values()
            .filter(|entry| {
                entry.project_id == project_id
                    && entry.callsign.role == parsed.role
                    && entry.callsign.agent.eq_ignore_ascii_case(&parsed.agent)
            })
            .cloned()
            .collect()
    }

    fn resolve_unqualified(&self, project_id: &str, mention: &str) -> Vec<RoleRegistration> {
        let Some(raw) = mention.trim().strip_prefix('@') else {
            return Vec::new();
        };
        if raw.contains(['(', ')', '@']) {
            return Vec::new();
        }
        let by_role: Vec<_> = self
            .entries
            .values()
            .filter(|entry| {
                entry.project_id == project_id && entry.callsign.role.eq_ignore_ascii_case(raw)
            })
            .cloned()
            .collect();
        if !by_role.is_empty() {
            return by_role;
        }
        let by_agent: Vec<_> = self
            .entries
            .values()
            .filter(|entry| {
                entry.project_id == project_id && entry.callsign.agent.eq_ignore_ascii_case(raw)
            })
            .cloned()
            .collect();
        if by_agent.len() == 1 {
            by_agent
        } else {
            Vec::new()
        }
    }

    /// Stable routing ids matched by a mention.
    #[must_use]
    pub fn resolve_ids(&self, project_id: &str, mention: &str) -> Vec<String> {
        self.resolve(project_id, mention)
            .into_iter()
            .map(|entry| entry.agent_or_subagent_id)
            .collect()
    }

    /// Distinct dynamic role names currently registered in a project.
    #[must_use]
    pub fn roles(&self, project_id: &str) -> BTreeSet<String> {
        self.entries
            .values()
            .filter(|entry| entry.project_id == project_id)
            .map(|entry| entry.callsign.role.clone())
            .collect()
    }
}

/// Convenience constructor for a registration with a parsed callsign.
///
/// # Errors
/// Returns `ConsentRequired` when `raw_callsign` is malformed.
pub fn role_registration(
    project_id: impl Into<String>,
    raw_callsign: &str,
    agent_or_subagent_id: impl Into<String>,
) -> Result<RoleRegistration, ErrorCode> {
    Ok(RoleRegistration {
        project_id: project_id.into(),
        callsign: RoleCallsign::parse(raw_callsign)?,
        agent_or_subagent_id: agent_or_subagent_id.into(),
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::node_profile::load_all_peer_profiles;
    use crate::peer::{sync, PeerFrame};
    use crate::tools::{Node, Ports};
    use peerpact_store::Store;

    const NOW: i64 = 1_000_000;

    fn claims() -> MeshVoucherClaims {
        MeshVoucherClaims {
            display_name: "Peer".into(),
            role_callsign: None,
            project_id: "project".into(),
            workspace_hint: "workspace".into(),
            endpoint: None,
            relay_url: None,
            proto_caps: vec![PROTO_CAP_V02.into()],
        }
    }

    fn signed(identity: &Identity, claims: MeshVoucherClaims, ts_ms: i64) -> MeshPeerVoucher {
        MeshPeerVoucher::create_signed(identity, claims, ts_ms).expect("signed fixture")
    }

    #[test]
    fn mixed_gossip_keeps_only_the_newest_verified_in_scope_voucher() {
        let local = Identity::generate();
        let own_fp = local.fingerprint().to_hex();
        let mut myself = signed(&local, claims(), NOW);
        myself.fp = format!(" {} ", own_fp.to_ascii_uppercase());
        let other = Identity::generate();
        let mut wrong_project = claims();
        wrong_project.project_id = "Project".into();
        let mut wrong_workspace = claims();
        wrong_workspace.workspace_hint = "elsewhere".into();
        let mut legacy = claims();
        legacy.proto_caps = vec!["v0.1".into()];
        let mut irrelevant = signed(&other, wrong_project.clone(), NOW);
        irrelevant.ed25519_sig.clear();

        let peer = Identity::generate();
        let newest = signed(&peer, claims(), NOW);
        let mut tampered = signed(&peer, claims(), NOW + 1);
        tampered.claims.display_name = "Not signed".into();
        assert_eq!(tampered.verify(NOW), Err(ErrorCode::HashMismatch));
        let existing = [
            signed(&peer, claims(), NOW - 1),
            signed(&other, claims(), NOW - 300_001),
        ];
        let incoming = [
            myself,
            irrelevant,
            signed(&other, wrong_project, NOW),
            signed(&other, wrong_workspace, NOW),
            signed(&other, legacy, NOW),
            signed(&other, claims(), NOW + 300_001),
            tampered,
            newest.clone(),
        ];
        assert_eq!(
            merge_mesh_gossip(&own_fp, "project", "workspace", &existing, &incoming, NOW),
            Ok(vec![newest])
        );
    }

    #[test]
    fn gossip_allows_both_skew_boundaries_and_caps_input_before_filtering() {
        let local = Identity::generate();
        let own_fp = local.fingerprint().to_hex();
        let merge = |existing: &[MeshPeerVoucher], incoming: &[MeshPeerVoucher]| {
            merge_mesh_gossip(&own_fp, "project", "workspace", existing, incoming, NOW)
        };
        let peer = Identity::generate();
        for ts in [NOW - 300_000, NOW + 300_000] {
            let voucher = signed(&peer, claims(), ts);
            assert_eq!(
                merge(&[], std::slice::from_ref(&voucher)),
                Ok(vec![voucher])
            );
        }
        let batch = vec![signed(&local, claims(), NOW); 64];
        assert_eq!(merge(&batch[..1], &batch[1..]), Ok(Vec::new()));
        assert_eq!(
            merge(&batch[..1], &batch),
            Err(ErrorCode::VersionUnsupported)
        );
    }

    #[tokio::test]
    async fn unbound_workspace_persists_profile_and_callsign_without_vouchers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&dir.path().join("replica.db"))
            .await
            .expect("store");
        let node = Node::new(
            store,
            Ports::default(),
            "11223344",
            None,
            dir.path().join("blobs"),
        )
        .expect("node");
        assert!(node.workspace_root().is_none());
        let author = "aabbccdd";
        let now = peerpact_store::now_ms();
        let frame = PeerFrame::NodeProfile {
            project_id: "project".into(),
            fingerprint: author.into(),
            ai_model: " model ".into(),
            ai_provider: Some("provider".into()),
            adapter: Some("adapter".into()),
            updated_at_ms: now,
            proto_caps: vec![PROTO_CAP_V02.into()],
            role_callsign: Some("@Reviewer(Ada)".into()),
            mesh_vouchers: vec![signed(&Identity::generate(), claims(), now)],
            session_capsule: None,
        };
        let outcome = sync::apply(&node, author, &frame)
            .await
            .expect("profile update");
        assert_eq!(outcome.written, 1);
        let profiles = load_all_peer_profiles(&node.store)
            .await
            .expect("stored profiles");
        let profile = profiles.get(author).expect("peer profile");
        assert_eq!(profile.ai_model, "model");
        assert_eq!(profile.ai_provider.as_deref(), Some("provider"));
        assert_eq!(profile.adapter.as_deref(), Some("adapter"));
        assert_eq!(profile.role_callsign.as_deref(), Some("@reviewer(Ada)"));
        assert!(profile.mesh_vouchers.is_empty());
    }
}
