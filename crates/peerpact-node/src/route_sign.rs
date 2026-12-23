//! Local-only signing for operator-admitted hosted route updates.
//! This is not an MCP tool or arbitrary signing API.
use ed25519_dalek::{Signature, VerifyingKey};
use peerpact_crypto::Identity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_JSON: usize = 8192;
const MAX_SAFE_JS: u64 = 9_007_199_254_740_991;
const MAX_GRANT_MS: u64 = 86_400_000;
const MAX_TTL_SECS: u64 = 900;

fn invalid() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "hosted route admission refused",
    )
}
fn token(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
fn hex_lower(v: &str, n: usize) -> bool {
    v.len() == n
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn positive(v: u64) -> bool {
    v > 0 && v <= MAX_SAFE_JS
}
fn origin_valid(v: &str) -> bool {
    let Some(host) = v.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && ![
            ".localhost",
            ".local",
            ".localdomain",
            ".internal",
            ".lan",
            ".home.arpa",
            ".onion",
            ".invalid",
            ".test",
            ".example",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Grant {
    schema: u8,
    audience: String,
    node_id: String,
    node_key: String,
    project: String,
    origin: String,
    epoch: u64,
    sequence: u64,
    nonce: String,
    not_before_ms: u64,
    expires_at_ms: u64,
    signature: String,
}
impl Grant {
    fn bytes(&self) -> std::io::Result<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!([
            "peerpact-route-admission-v1",
            self.schema,
            self.audience,
            self.node_id,
            self.node_key,
            self.project,
            self.origin,
            self.epoch,
            self.sequence,
            self.nonce,
            self.not_before_ms,
            self.expires_at_ms
        ]))
        .map_err(std::io::Error::other)
    }
}

/// Locally selected operator trust, scope, and lifetime. Values are operator
/// pins supplied out of band, not inferred from the incoming grant.
#[derive(Debug)]
pub struct RouteSignScope<'a> {
    /// Trusted operator Ed25519 public key (lowercase hex).
    pub operator_key: &'a str,
    /// Explicit operator audience.
    pub audience: &'a str,
    /// Existing local project.
    pub project: &'a str,
    /// Explicit approved HTTPS origin.
    pub origin: &'a str,
    /// Requested update lifetime in seconds, at most 900.
    pub ttl_secs: u64,
}

/// Sign exactly one bounded, operator-signed admission. Output is a public
/// grant/update pair for the operator's authenticated control endpoint. No
/// network request, project creation, route mutation, or private key export.
///
/// # Errors
/// Rejects invalid schema, scope, full key, origin, nonce, signature or expiry.
pub fn sign_route(
    identity: &Identity,
    content: &str,
    scope: RouteSignScope<'_>,
    now: u64,
) -> std::io::Result<serde_json::Value> {
    if content.len() > MAX_JSON
        || !positive(now)
        || scope.ttl_secs == 0
        || scope.ttl_secs > MAX_TTL_SECS
        || !hex_lower(scope.operator_key, 64)
        || !token(scope.audience)
        || !token(scope.project)
        || !origin_valid(scope.origin)
    {
        return Err(invalid());
    }
    let grant: Grant = serde_json::from_str(content).map_err(|_| invalid())?;
    let node_key = identity.public().signing_key;
    let node_id = hex::encode(Sha256::digest(
        format!("peerpact-node-route-v1:{node_key}").as_bytes(),
    ));
    if grant.schema != 1
        || grant.node_key != node_key
        || grant.node_id != node_id
        || grant.audience != scope.audience
        || grant.project != scope.project
        || grant.origin != scope.origin
        || !positive(grant.epoch)
        || !positive(grant.sequence)
        || !hex_lower(&grant.nonce, 32)
        || !positive(grant.not_before_ms)
        || !positive(grant.expires_at_ms)
        || grant.not_before_ms > now
        || grant.expires_at_ms <= now
        || grant.expires_at_ms - grant.not_before_ms > MAX_GRANT_MS
        || !hex_lower(&grant.signature, 128)
    {
        return Err(invalid());
    }
    let operator: [u8; 32] = hex::decode(scope.operator_key)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())?;
    let operator = VerifyingKey::from_bytes(&operator).map_err(|_| invalid())?;
    let signature = Signature::from_slice(&hex::decode(&grant.signature).map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    operator
        .verify_strict(&grant.bytes()?, &signature)
        .map_err(|_| invalid())?;
    let expires = now
        .checked_add(scope.ttl_secs * 1000)
        .ok_or_else(invalid)?
        .min(grant.expires_at_ms);
    let bytes = serde_json::to_vec(&serde_json::json!([
        "peerpact-route-update-v1",
        1,
        grant.audience,
        grant.node_id,
        grant.node_key,
        grant.project,
        grant.origin,
        grant.epoch,
        grant.sequence,
        grant.nonce,
        now,
        expires
    ]))
    .map_err(std::io::Error::other)?;
    let update = serde_json::json!({"schema":1,"audience":grant.audience,"nodeId":grant.node_id,"nodeKey":grant.node_key,
        "project":grant.project,"origin":grant.origin,"epoch":grant.epoch,"sequence":grant.sequence,"nonce":grant.nonce,
        "issuedAtMs":now,"expiresAtMs":expires,"signature":hex::encode(identity.sign(&bytes))});
    Ok(serde_json::json!({"grant":grant,"update":update}))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    const NOW: u64 = 1_800_000_000_000;
    const ORIGIN: &str = "https://relay.example.org";
    fn scope<'a>(key: &'a str) -> RouteSignScope<'a> {
        RouteSignScope {
            operator_key: key,
            audience: "operator",
            project: "project",
            origin: ORIGIN,
            ttl_secs: 300,
        }
    }
    fn fixture() -> (Identity, SigningKey, String, Grant) {
        let identity = Identity::generate();
        let operator = SigningKey::from_bytes(&[3; 32]);
        let key = hex::encode(operator.verifying_key().to_bytes());
        let node_key = identity.public().signing_key;
        let node_id = hex::encode(Sha256::digest(
            format!("peerpact-node-route-v1:{node_key}").as_bytes(),
        ));
        let mut g = Grant {
            schema: 1,
            audience: "operator".into(),
            node_id,
            node_key,
            project: "project".into(),
            origin: ORIGIN.into(),
            epoch: 1,
            sequence: 2,
            nonce: "01".repeat(16),
            not_before_ms: NOW - 1000,
            expires_at_ms: NOW + 600_000,
            signature: String::new(),
        };
        g.signature = hex::encode(operator.sign(&g.bytes().unwrap()).to_bytes());
        (identity, operator, key, g)
    }
    #[test]
    fn valid_grant_produces_canonical_public_update() {
        let (id, _, key, g) = fixture();
        let result =
            sign_route(&id, &serde_json::to_string(&g).unwrap(), scope(&key), NOW).unwrap();
        let update = &result["update"];
        assert_eq!(update["nodeKey"], id.public().signing_key);
        assert_eq!(update["expiresAtMs"], NOW + 300_000);
        let bytes = serde_json::to_vec(&serde_json::json!([
            "peerpact-route-update-v1",
            1,
            g.audience,
            g.node_id,
            g.node_key,
            g.project,
            g.origin,
            g.epoch,
            g.sequence,
            g.nonce,
            NOW,
            NOW + 300_000
        ]))
        .unwrap();
        let signature = hex::decode(update["signature"].as_str().unwrap()).unwrap();
        assert!(id.public().verify(&bytes, &signature).is_ok());
        assert_eq!(result["grant"]["signature"], g.signature);
        assert_eq!(result.as_object().unwrap().len(), 2);
    }
    #[test]
    fn forged_scope_identity_expiry_and_bad_schema_are_refused() {
        let (id, _, key, g) = fixture();
        let raw = serde_json::to_string(&g).unwrap();
        for s in [
            RouteSignScope {
                project: "other",
                ..scope(&key)
            },
            RouteSignScope {
                origin: "https://wrong.example.org",
                ..scope(&key)
            },
            RouteSignScope {
                audience: "wrong",
                ..scope(&key)
            },
            RouteSignScope {
                ttl_secs: 901,
                ..scope(&key)
            },
        ] {
            assert!(sign_route(&id, &raw, s, NOW).is_err());
        }
        assert!(sign_route(&Identity::generate(), &raw, scope(&key), NOW).is_err());
        assert!(sign_route(&id, &raw, scope(&key), NOW + 600_001).is_err());
        let other = hex::encode(SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes());
        assert!(sign_route(&id, &raw, scope(&other), NOW).is_err());
        let mut value = serde_json::to_value(&g).unwrap();
        value["unexpected"] = serde_json::json!(true);
        assert!(sign_route(&id, &value.to_string(), scope(&key), NOW).is_err());
        value.as_object_mut().unwrap().remove("unexpected");
        value["sequence"] = serde_json::json!(3);
        assert!(sign_route(&id, &value.to_string(), scope(&key), NOW).is_err());
    }
    #[test]
    fn ttl_is_bounded_by_signed_grant() {
        let (id, _, key, g) = fixture();
        let result = sign_route(
            &id,
            &serde_json::to_string(&g).unwrap(),
            RouteSignScope {
                ttl_secs: 900,
                ..scope(&key)
            },
            NOW,
        )
        .unwrap();
        assert_eq!(result["update"]["expiresAtMs"], g.expires_at_ms);
    }
}
