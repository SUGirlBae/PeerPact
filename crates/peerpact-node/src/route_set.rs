//! Signed route-set policy. A signed candidate describes reachability, never
//! authorization: a local exact-route policy must independently approve it.
//! The wire extension and dispatch integration are deliberately separate.
use ed25519_dalek::{Signature, VerifyingKey};
use peerpact_crypto::{fingerprint_of, Identity};
use peerpact_proto::ErrorCode;
use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashSet;

const DOMAIN: &[u8] = b"peerpact-route-set-v1:";
const MAX_LIFETIME_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_FUTURE_MS: i64 = 60 * 1000;

/// An exact route candidate. Different relay types require distinct explicit
/// local consent and must not silently fall back to one another.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteCandidate {
    /// Existing explicitly approved direct endpoint.
    Direct {
        /// Exact host and port.
        endpoint: String,
    },
    /// A developer-operated relay, only when enabled locally.
    Hosted {
        /// Exact HTTPS base including any node alias path.
        url: String,
    },
    /// A separately approved self-hosted relay.
    SelfHosted {
        /// Exact HTTPS base.
        url: String,
    },
}

/// Canonical route declaration for one full project-scoped signing identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSetClaims {
    /// Exact project scope.
    pub project_id: String,
    /// Lowercase full Ed25519 public key, not merely its short fingerprint.
    pub signing_key: String,
    /// Derived display fingerprint.
    pub fingerprint: String,
    /// Monotonic epoch controlled by the same pinned key.
    pub epoch: u64,
    /// Monotonic sequence within epoch.
    pub sequence: u64,
    /// Creation time.
    pub issued_ms: i64,
    /// Bounded validity.
    pub expires_ms: i64,
    /// Preferred ordering, at most three distinct routes.
    pub routes: Vec<RouteCandidate>,
}

/// Signature is bound to every field, including ordered candidates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRouteSet {
    /// Canonical claims.
    pub claims: RouteSetClaims,
    /// Hex Ed25519 signature.
    pub signature: String,
}

fn invalid() -> ErrorCode {
    ErrorCode::ConsentRequired
}
fn exact_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl RouteCandidate {
    fn address(&self) -> &str {
        match self {
            Self::Direct { endpoint } => endpoint,
            Self::Hosted { url } | Self::SelfHosted { url } => url,
        }
    }
    fn check(&self) -> bool {
        let value = self.address();
        if value.is_empty()
            || value.len() > 512
            || value
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return false;
        }
        match self {
            Self::Direct { endpoint } => {
                if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
                    return addr.port() > 0 && !addr.ip().is_unspecified();
                }
                let Some((host, port)) = endpoint.rsplit_once(':') else {
                    return false;
                };
                !host.is_empty()
                    && host.len() <= 253
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                    && port.parse::<u16>().is_ok_and(|p| p > 0)
            }
            Self::Hosted { url } | Self::SelfHosted { url } => {
                reqwest::Url::parse(url).is_ok_and(|u| {
                    u.scheme() == "https"
                        && u.host().is_some()
                        && u.username().is_empty()
                        && u.password().is_none()
                        && u.query().is_none()
                        && u.fragment().is_none()
                })
            }
        }
    }
}

impl RouteSetClaims {
    fn validate(&self, now: i64) -> Result<(), ErrorCode> {
        let duration = self
            .expires_ms
            .checked_sub(self.issued_ms)
            .ok_or_else(invalid)?;
        if self.project_id.is_empty()
            || self.project_id.len() > 256
            || self.project_id.bytes().any(|b| b.is_ascii_control())
            || !exact_hex(&self.signing_key, 64)
            || !exact_hex(&self.fingerprint, 8)
            || self.epoch == 0
            || self.sequence == 0
            || self.epoch > i64::MAX as u64
            || self.sequence > i64::MAX as u64
            || self.issued_ms < 0
            || self.issued_ms > now.saturating_add(MAX_FUTURE_MS)
            || self.expires_ms <= now
            || !(1..=MAX_LIFETIME_MS).contains(&duration)
            || self.routes.is_empty()
            || self.routes.len() > 3
        {
            return Err(invalid());
        }
        let mut seen = HashSet::new();
        if self
            .routes
            .iter()
            .any(|r| !r.check() || !seen.insert(r.address()))
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn signing_bytes(&self) -> Result<Vec<u8>, ErrorCode> {
        let mut b = DOMAIN.to_vec();
        b.extend(serde_json::to_vec(self).map_err(|_| invalid())?);
        Ok(b)
    }
}

impl SignedRouteSet {
    /// Create an authenticated route declaration from the existing node identity.
    /// # Errors
    /// Rejects malformed, stale or unbounded route sets.
    pub fn sign(
        identity: &Identity,
        mut claims: RouteSetClaims,
        now: i64,
    ) -> Result<Self, ErrorCode> {
        let public = identity.public();
        claims.signing_key = public.signing_key;
        claims.fingerprint = public.fingerprint.to_hex();
        claims.validate(now)?;
        let signature = hex::encode(identity.sign(&claims.signing_bytes()?));
        Ok(Self { claims, signature })
    }

    /// Verify exact project, full currently pinned key, route limits, validity,
    /// and canonical signature. Short fingerprint alone is never accepted.
    /// # Errors
    /// Malformed or stale set, wrong project, wrong key or invalid signature.
    pub fn verify(&self, project: &str, pinned_key: &[u8; 32], now: i64) -> Result<(), ErrorCode> {
        self.claims.validate(now)?;
        if self.claims.project_id != project
            || self.claims.signing_key != hex::encode(pinned_key)
            || self.claims.fingerprint != fingerprint_of(pinned_key).to_hex()
            || !exact_hex(&self.signature, 128)
        {
            return Err(ErrorCode::HashMismatch);
        }
        let sig: [u8; 64] = hex::decode(&self.signature)
            .map_err(|_| ErrorCode::HashMismatch)?
            .try_into()
            .map_err(|_| ErrorCode::HashMismatch)?;
        VerifyingKey::from_bytes(pinned_key)
            .map_err(|_| ErrorCode::HashMismatch)?
            .verify_strict(&self.claims.signing_bytes()?, &Signature::from_bytes(&sig))
            .map_err(|_| ErrorCode::HashMismatch)
    }
    /// Select only exact previously approved candidates, in signed order.
    /// No network call is initiated; an empty list means no authorized path.
    /// # Errors
    /// Wrong or expired identity scope or invalid signature.
    pub fn approved_plan(
        &self,
        project: &str,
        pinned_key: &[u8; 32],
        now: i64,
        approved: &[RouteCandidate],
    ) -> Result<Vec<RouteCandidate>, ErrorCode> {
        self.verify(project, pinned_key, now)?;
        Ok(self
            .claims
            .routes
            .iter()
            .filter(|r| approved.contains(r))
            .cloned()
            .collect())
    }

    /// Read a durable accepted declaration using the current exact pinned key
    /// and the caller's current locally approved routes. Revoked or expired
    /// declarations cannot become a fallback.
    /// # Errors
    /// Missing pin or declaration, invalid signature/scope, expiry or storage failure.
    pub async fn load_plan(
        store: &Store,
        project: &str,
        pinned_key: &[u8; 32],
        now: i64,
        approved: &[RouteCandidate],
    ) -> Result<Vec<RouteCandidate>, ErrorCode> {
        let k = format!(
            "route-set.v1.{}:{}",
            hex::encode(project.as_bytes()),
            hex::encode(pinned_key)
        );
        let row = sqlx::query("SELECT d.v FROM local_device d WHERE d.k=? AND EXISTS(SELECT 1 FROM peers WHERE project_id=? AND fingerprint=? AND pubkey=? AND trust_state='pinned')")
            .bind(k).bind(project).bind(fingerprint_of(pinned_key).to_hex()).bind(pinned_key.as_slice())
            .fetch_optional(store.pool()).await.map_err(|_|invalid())?.ok_or_else(invalid)?;
        let encoded: String = row.try_get("v").map_err(|_| invalid())?;
        let set: Self = serde_json::from_str(&encoded).map_err(|_| invalid())?;
        set.approved_plan(project, pinned_key, now, approved)
    }

    /// Persist a strictly newer declaration only if a matching full signing key
    /// remains pinned in the exact project at the atomic write. A revocation,
    /// concurrent update, or old epoch cannot overwrite the chosen version.
    /// # Errors
    /// Wrong/stale/untrusted route, concurrent CAS loss, or storage failure.
    pub async fn accept(
        &self,
        store: &Store,
        project: &str,
        pinned_key: &[u8; 32],
        now: i64,
    ) -> Result<(), ErrorCode> {
        self.verify(project, pinned_key, now)?;
        let k = format!(
            "route-set.v1.{}:{}",
            hex::encode(project.as_bytes()),
            hex::encode(pinned_key)
        );
        let old = sqlx::query("SELECT v FROM local_device WHERE k=?")
            .bind(&k)
            .fetch_optional(store.pool())
            .await
            .map_err(|_| invalid())?
            .map(|r| r.try_get::<String, _>("v"))
            .transpose()
            .map_err(|_| invalid())?;
        if let Some(ref old) = old {
            let prev: Self = serde_json::from_str(old).map_err(|_| invalid())?;
            if (self.claims.epoch, self.claims.sequence)
                <= (prev.claims.epoch, prev.claims.sequence)
            {
                return Err(invalid());
            }
        }
        let encoded = serde_json::to_string(self).map_err(|_| invalid())?;
        let result=sqlx::query("INSERT INTO local_device(k,v) SELECT ?,? WHERE EXISTS(SELECT 1 FROM peers WHERE project_id=? AND fingerprint=? AND pubkey=? AND trust_state='pinned') ON CONFLICT(k) DO UPDATE SET v=excluded.v WHERE local_device.v=?")
            .bind(k).bind(encoded).bind(project).bind(&self.claims.fingerprint).bind(pinned_key.as_slice()).bind(old)
            .execute(store.pool()).await.map_err(|_|invalid())?;
        if result.rows_affected() != 1 {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Experimental route metadata exchange, disabled by default.
fn negotiation_enabled() -> bool {
    std::env::var("PEERPACT_SIGNED_ROUTE_SET").is_ok_and(|v| v == "1")
}

// A record is usable only inside its exact live, non-revoked bound session.
// The durable transcript was verified at the user-authorized pairing. Match
// both full signing identities rather than trusting its short storage key.
async fn bound_context(
    node: &crate::Node,
    project: &str,
    peer: &str,
) -> Option<(
    crate::manual_auth::ManualPeerAuthCard,
    crate::manual_auth::ManualPeerAuthCard,
    [u8; 32],
)> {
    if !negotiation_enabled() {
        return None;
    }
    let session = node.live_peer_session_status(peer)?;
    if session.revoked || !session.has_session || session.project_id != project {
        return None;
    }
    let pin: [u8; 32] = hex::decode(&session.identity.signing_key)
        .ok()?
        .try_into()
        .ok()?;
    let canonical = fingerprint_of(&pin).to_hex();
    if !canonical.eq_ignore_ascii_case(peer) {
        return None;
    }
    let raw = node
        .store
        .get_local(&format!("bound_pair.v2.{canonical}"))
        .await
        .ok()??;
    let record: crate::bound_auth::BoundRecord = serde_json::from_str(&raw).ok()?;
    let opening = record.reply.opening().issuer();
    let responder = record.reply.responder();
    let own = node.identity().public();
    let (local, remote) = if opening.signing_key == own.signing_key
        && responder.signing_key == session.identity.signing_key
    {
        (opening, responder)
    } else if responder.signing_key == own.signing_key
        && opening.signing_key == session.identity.signing_key
    {
        (responder, opening)
    } else {
        return None;
    };
    if local.project_id != project || remote.project_id != project {
        return None;
    }
    let pinned: i64=sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE project_id=? AND fingerprint=? AND pubkey=? AND trust_state='pinned'")
        .bind(project).bind(canonical).bind(pin.as_slice()).fetch_one(node.store.pool()).await.ok()?;
    (pinned == 1).then(|| (local.clone(), remote.clone(), pin))
}

fn relay_candidate(url: &str) -> Option<RouteCandidate> {
    let normalized = crate::peer::server::normalise_relay_url(url);
    let parsed = reqwest::Url::parse(&normalized).ok()?;
    let route = if let Some(alias) = parsed.path().strip_prefix("/n/") {
        if !exact_hex(alias, 64) {
            return None;
        }
        RouteCandidate::Hosted { url: normalized }
    } else {
        RouteCandidate::SelfHosted { url: normalized }
    };
    route.check().then_some(route)
}

fn card_routes(card: &crate::manual_auth::ManualPeerAuthCard) -> Vec<RouteCandidate> {
    let mut routes = Vec::new();
    if let Some(endpoint) = &card.peer_endpoint {
        let r = RouteCandidate::Direct {
            endpoint: endpoint.clone(),
        };
        if r.check() {
            routes.push(r);
        }
    }
    if let Some(route) = card.relay_url.as_deref().and_then(relay_candidate) {
        routes.push(route);
    }
    routes
}

fn configured_service_candidate(
    project: &str,
    configured_project: Option<&str>,
    configured_url: Option<&str>,
    own_pin: &[u8; 32],
    target_pin: &[u8; 32],
    hosted_authorized: bool,
) -> Option<RouteCandidate> {
    if configured_project != Some(project) {
        return None;
    }
    let configured = relay_candidate(configured_url?)?;
    match configured {
        RouteCandidate::Hosted { url } => {
            if !hosted_authorized {
                return None;
            }
            let mut parsed = reqwest::Url::parse(&url).ok()?;
            if parsed.path() != format!("/n/{}", hosted_node_alias(own_pin)) {
                return None;
            }
            parsed.set_path(&format!("/n/{}", hosted_node_alias(target_pin)));
            let candidate = RouteCandidate::Hosted {
                url: parsed.to_string(),
            };
            candidate.check().then_some(candidate)
        }
        RouteCandidate::SelfHosted { .. } => Some(configured),
        RouteCandidate::Direct { .. } => None,
    }
}

fn configured_candidate(
    project: &str,
    own_pin: &[u8; 32],
    target_pin: &[u8; 32],
) -> Option<RouteCandidate> {
    let configured_project = std::env::var("PEERPACT_RELAY_PROJECT_ID").ok();
    let configured_url = crate::peer::server::relay_url();
    let hosted_authorized = crate::peer::server::hosted_route_credential_configured();
    configured_service_candidate(
        project,
        configured_project.as_deref(),
        configured_url.as_deref(),
        own_pin,
        target_pin,
        hosted_authorized,
    )
}

fn add_configured(
    mut routes: Vec<RouteCandidate>,
    extra: Option<RouteCandidate>,
) -> Vec<RouteCandidate> {
    if let Some(extra) = extra {
        if !routes.iter().any(|r| r.address() == extra.address()) {
            routes.push(extra);
        }
    }
    routes.sort_by_key(|r| match r {
        RouteCandidate::Direct { .. } => 0,
        RouteCandidate::SelfHosted { .. } => 1,
        RouteCandidate::Hosted { .. } => 2,
    });
    routes.truncate(3);
    routes
}

// No model profile is required. A monotonically persisted local sequence
// prevents same-key replay after daemon restart or a local clock rollback.
pub(crate) async fn local_bound_declaration(
    node: &crate::Node,
    project: &str,
    peer: &str,
) -> Option<SignedRouteSet> {
    let (local, remote, _) = bound_context(node, project, peer).await?;
    let own_pin: [u8; 32] = hex::decode(&local.signing_key).ok()?.try_into().ok()?;
    let configured = configured_candidate(project, &own_pin, &own_pin);
    // Advertise a local card relay only when we have an actual configured
    // receive path: our own configured service, or the shared self-hosted
    // card relay maintained by the existing peer-relay receive task.
    let peer_routes = card_routes(&remote);
    let original: Vec<_> = card_routes(&local)
        .into_iter()
        .filter(|r| match r {
            RouteCandidate::Direct { .. } => true,
            RouteCandidate::Hosted { .. } => configured.as_ref() == Some(r),
            RouteCandidate::SelfHosted { .. } => {
                configured.as_ref() == Some(r) || peer_routes.contains(r)
            }
        })
        .collect();
    let mut routes = add_configured(original, configured);
    if let Some(policy) = crate::project_transport_policy::load_runtime(&node.store, project)
        .await
        .ok()?
    {
        use crate::project_transport_policy::ResolvedPath;
        routes.retain(|r| {
            let path = match r {
                RouteCandidate::Direct { .. } => ResolvedPath::Direct,
                RouteCandidate::Hosted { url } | RouteCandidate::SelfHosted { url } => {
                    ResolvedPath::Relay { local_base: url }
                }
            };
            policy
                .require_path(project, policy.revision(), path)
                .is_ok()
        });
    }
    if routes.is_empty() {
        return None;
    }
    let now = peerpact_store::now_ms();
    let k = format!(
        "route-set.local-seq.v1.{}:{}",
        hex::encode(project.as_bytes()),
        local.signing_key
    );
    let seq:String=sqlx::query_scalar("INSERT INTO local_device(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=CAST(MAX(CAST(local_device.v AS INTEGER)+1, CAST(excluded.v AS INTEGER)) AS TEXT) RETURNING v")
        .bind(k).bind(now.max(1).to_string()).fetch_one(node.store.pool()).await.ok()?;
    SignedRouteSet::sign(
        node.identity(),
        RouteSetClaims {
            project_id: project.into(),
            signing_key: local.signing_key,
            fingerprint: local.fingerprint,
            epoch: 1,
            sequence: seq.parse().ok()?,
            issued_ms: now,
            expires_ms: now.saturating_add(MAX_LIFETIME_MS),
            routes,
        },
        now,
    )
    .ok()
}

pub(crate) async fn accept_from_bound_peer(
    node: &crate::Node,
    project: &str,
    peer: &str,
    route: &SignedRouteSet,
) -> bool {
    let Some((local, remote, pin)) = bound_context(node, project, peer).await else {
        return false;
    };
    let Ok(own_pin) = hex::decode(&local.signing_key).and_then(|v| {
        v.try_into()
            .map_err(|_| hex::FromHexError::InvalidStringLength)
    }) else {
        return false;
    };
    // A remote node may enable a different relay service. Its authenticated
    // declaration is discovery only: accept only when at least one candidate
    // is locally approved, and dispatch always intersects exact local policy.
    // An unapproved candidate can never create a transport or grant trust.
    let approved = add_configured(
        card_routes(&remote),
        configured_candidate(project, &own_pin, &pin),
    );
    let now = peerpact_store::now_ms();
    if !route
        .approved_plan(project, &pin, now, &approved)
        .is_ok_and(|plan| !plan.is_empty())
    {
        return false;
    }
    route.accept(&node.store, project, &pin, now).await.is_ok()
}

pub(crate) async fn offer_after_bound_import(node: &crate::Node, project: &str, peer: &str) {
    let Some(route) = local_bound_declaration(node, project, peer).await else {
        return;
    };
    let k = format!(
        "route-set.offer.v1.{}:{}:{}",
        hex::encode(project.as_bytes()),
        route.claims.signing_key,
        peer
    );
    let Ok(result) = sqlx::query("INSERT OR IGNORE INTO local_device(k,v) VALUES(?, '1')")
        .bind(k)
        .execute(node.store.pool())
        .await
    else {
        return;
    };
    if result.rows_affected() != 1 {
        return;
    }
    let probe = crate::peer::frame::PeerFrame::Probe {
        project_id: project.into(),
        probe_id: format!("route-capability-{}", route.claims.sequence),
        reply_requested: true,
        sent_at_ms: route.claims.issued_ms,
        route_set: Some(route),
    };
    // Enqueue once; normal background outbox flushing owns transport and
    // retries. No agent/model execution or change to auth pairing semantics.
    if let Err(code) = node.enqueue_frame_to(project, peer, &probe).await {
        tracing::debug!(code = code.as_str(), "route capability offer deferred");
    }
}
/// SHA-256 alias derivation shared with the hosted rendezvous protocol.
pub(crate) fn hosted_node_alias(key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        format!("peerpact-node-route-v1:{}", hex::encode(key)).as_bytes(),
    ))
}

pub(crate) struct ScopedDispatch {
    pub(crate) peer_key: [u8; 32],
    pub(crate) routes: Vec<RouteCandidate>,
}

pub(crate) async fn scoped_dispatch_plan(
    store: &Store,
    project: &str,
    peer: &str,
    own_key: &[u8; 32],
    now: i64,
) -> Result<Option<ScopedDispatch>, ErrorCode> {
    if !negotiation_enabled()
        || !std::env::var("PEERPACT_SIGNED_ROUTE_DISPATCH").is_ok_and(|v| v == "1")
    {
        return Ok(None);
    }
    let canonical = peer.trim().to_ascii_lowercase();
    // The durable transcript is authorization provenance; legacy pairs have no
    // record and keep their established path. A mismatching bound record never
    // falls through to the old global short-fingerprint routing cache.
    let Some(raw) = store
        .get_local(&format!("bound_pair.v2.{canonical}"))
        .await
        .map_err(|_| invalid())?
    else {
        return Ok(None);
    };
    let record: crate::bound_auth::BoundRecord =
        serde_json::from_str(&raw).map_err(|_| invalid())?;
    let opening = record.reply.opening().issuer();
    let responder = record.reply.responder();
    let own = hex::encode(own_key);
    let remote = if opening.signing_key == own {
        responder
    } else if responder.signing_key == own {
        opening
    } else {
        return Err(ErrorCode::HashMismatch);
    };
    if remote.project_id != project {
        return Err(ErrorCode::HashMismatch);
    }
    let pin: [u8; 32] = hex::decode(&remote.signing_key)
        .map_err(|_| ErrorCode::HashMismatch)?
        .try_into()
        .map_err(|_| ErrorCode::HashMismatch)?;
    if fingerprint_of(&pin).to_hex() != canonical {
        return Err(ErrorCode::HashMismatch);
    }
    let pinned:i64=sqlx::query_scalar("SELECT COUNT(*) FROM peers WHERE project_id=? AND fingerprint=? AND pubkey=? AND trust_state='pinned'")
        .bind(project).bind(&canonical).bind(pin.as_slice()).fetch_one(store.pool()).await.map_err(|_|invalid())?;
    if pinned != 1 {
        return Err(ErrorCode::PeerRevoked);
    }
    let key = format!(
        "route-set.v1.{}:{}",
        hex::encode(project.as_bytes()),
        hex::encode(pin)
    );
    let Some(raw) = store.get_local(&key).await.map_err(|_| invalid())? else {
        return Ok(None);
    };
    // Read legacy manually editable config only as a DENY/check: a missing or
    // changed value withdraws the original card route. Never adopt an address
    // from the global table or write a new address into it.
    let endpoint = store
        .get_local(&format!("peer_endpoint.{canonical}"))
        .await
        .map_err(|_| invalid())?;
    let relay = store
        .get_local(&format!("peer_relay.{canonical}"))
        .await
        .map_err(|_| invalid())?;
    let original: Vec<_> = card_routes(remote)
        .into_iter()
        .filter(|r| match r {
            RouteCandidate::Direct { endpoint: e } => endpoint.as_ref() == Some(e),
            RouteCandidate::Hosted { url } | RouteCandidate::SelfHosted { url } => {
                relay.as_ref().is_some_and(|v| {
                    crate::peer::server::normalise_relay_url(v)
                        == crate::peer::server::normalise_relay_url(url)
                })
            }
        })
        .collect();
    let approved = add_configured(
        original.clone(),
        configured_candidate(project, own_key, &pin),
    );
    let routes = select_scoped_routes(&raw, project, &pin, now, &approved, &original);
    Ok(Some(ScopedDispatch {
        peer_key: pin,
        routes,
    }))
}

// A stale declaration can only subtract original locally approved paths, not
// grant them. If the persisted declaration is malformed, the previously
// explicit v2 card remains the only authority. This allows a fresh authenticated
// Probe after an extended offline interval without another manual pairing.
fn select_scoped_routes(
    raw: &str,
    project: &str,
    pin: &[u8; 32],
    now: i64,
    approved: &[RouteCandidate],
    original: &[RouteCandidate],
) -> Vec<RouteCandidate> {
    let Ok(set) = serde_json::from_str::<SignedRouteSet>(raw) else {
        return original.to_vec();
    };
    if let Ok(plan) = set.approved_plan(project, pin, now, approved) {
        return plan;
    }
    if set.claims.expires_ms <= now {
        let historical = set.claims.expires_ms.saturating_sub(1);
        if set.verify(project, pin, historical).is_ok() {
            return original
                .iter()
                .filter(|r| set.claims.routes.contains(r))
                .cloned()
                .collect();
        }
    }
    original.to_vec()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    const NOW: i64 = 1_000_000;
    fn set(
        id: &Identity,
        project: &str,
        sequence: u64,
        routes: Vec<RouteCandidate>,
    ) -> SignedRouteSet {
        SignedRouteSet::sign(
            id,
            RouteSetClaims {
                project_id: project.into(),
                signing_key: String::new(),
                fingerprint: String::new(),
                epoch: 1,
                sequence,
                issued_ms: NOW,
                expires_ms: NOW + 1000,
                routes,
            },
            NOW,
        )
        .unwrap()
    }
    fn key(id: &Identity) -> [u8; 32] {
        hex::decode(id.public().signing_key)
            .unwrap()
            .try_into()
            .unwrap()
    }
    fn direct() -> RouteCandidate {
        RouteCandidate::Direct {
            endpoint: "localhost:8788".into(),
        }
    }
    fn hosted() -> RouteCandidate {
        RouteCandidate::Hosted {
            url: "https://relay.example.org/n/example".into(),
        }
    }
    fn self_hosted() -> RouteCandidate {
        RouteCandidate::SelfHosted {
            url: "https://self.example.org".into(),
        }
    }
    #[test]
    fn exact_scoped_approval_no_silent_relay_and_tamper() {
        let id = Identity::generate();
        let s = set(&id, "team", 1, vec![direct(), hosted(), self_hosted()]);
        assert_eq!(
            s.approved_plan("team", &key(&id), NOW, &[direct(), self_hosted()])
                .unwrap(),
            vec![direct(), self_hosted()]
        );
        assert!(s
            .approved_plan("team", &key(&id), NOW, &[])
            .unwrap()
            .is_empty());
        assert!(s.verify("other", &key(&id), NOW).is_err());
        assert!(s.verify("team", &key(&Identity::generate()), NOW).is_err());
        assert!(s.verify("team", &key(&id), NOW + 1000).is_err());
        let mut modified = s;
        modified.claims.routes.swap(0, 1);
        assert!(modified.verify("team", &key(&id), NOW).is_err());
    }
    #[tokio::test]
    async fn persistent_cas_revoke_and_project_isolation() {
        let store = Store::open_in_memory().await.unwrap();
        let id = Identity::generate();
        let pk = key(&id);
        let fp = fingerprint_of(&pk).to_hex();
        for project in ["team", "other"] {
            sqlx::query("INSERT INTO projects(project_id,name,last_seq,created_at,updated_at) VALUES(?,?,0,?,?)")
                .bind(project).bind(project).bind(NOW).bind(NOW).execute(store.pool()).await.unwrap();
        }
        sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES('team',?,'test','test','observer',?,?,'pinned')")
            .bind(&fp).bind(pk.as_slice()).bind(NOW).execute(store.pool()).await.unwrap();
        let first = set(&id, "team", 1, vec![direct()]);
        first.accept(&store, "team", &pk, NOW).await.unwrap();
        assert!(first.accept(&store, "team", &pk, NOW).await.is_err());
        assert_eq!(
            SignedRouteSet::load_plan(&store, "team", &pk, NOW, &[direct()])
                .await
                .unwrap(),
            vec![direct()]
        );
        let newer = set(&id, "team", 2, vec![direct(), hosted()]);
        let (r1, r2) = tokio::join!(
            newer.accept(&store, "team", &pk, NOW),
            newer.accept(&store, "team", &pk, NOW)
        );
        assert_ne!(r1.is_ok(), r2.is_ok());
        assert!(first.accept(&store, "team", &pk, NOW).await.is_err());
        assert!(set(&id, "other", 1, vec![direct()])
            .accept(&store, "other", &pk, NOW)
            .await
            .is_err());
        sqlx::query(
            "UPDATE peers SET trust_state='revoked' WHERE project_id='team' AND fingerprint=?",
        )
        .bind(&fp)
        .execute(store.pool())
        .await
        .unwrap();
        assert!(
            SignedRouteSet::load_plan(&store, "team", &pk, NOW, &[direct()])
                .await
                .is_err()
        );
        assert!(set(&id, "team", 3, vec![direct()])
            .accept(&store, "team", &pk, NOW)
            .await
            .is_err());
    }
    #[test]
    fn rejects_invalid_urls_and_caps() {
        let id = Identity::generate();
        let mut s = set(&id, "team", 1, vec![direct(), hosted()]);
        for value in [
            "http://relay.example.org",
            "https://a:b@relay.example.org",
            "https://relay.example.org/?x=1",
            "https://relay.example.org/#x",
        ] {
            s.claims.routes = vec![RouteCandidate::Hosted { url: value.into() }];
            assert!(s.claims.validate(NOW).is_err());
        }
        s.claims.routes = vec![direct(), direct()];
        assert!(s.claims.validate(NOW).is_err());
        s.claims.routes = vec![
            direct(),
            hosted(),
            self_hosted(),
            RouteCandidate::Direct {
                endpoint: "localhost:42".into(),
            },
        ];
        assert!(s.claims.validate(NOW).is_err());
    }

    #[test]
    fn legacy_probe_ignores_optional_metadata_without_new_frame_type() {
        #[derive(Deserialize)]
        struct LegacyProbe {
            project_id: String,
            probe_id: String,
            reply_requested: bool,
            sent_at_ms: i64,
        }
        let id = Identity::generate();
        let frame = crate::peer::frame::PeerFrame::Probe {
            project_id: "team".into(),
            probe_id: "capability".into(),
            reply_requested: true,
            sent_at_ms: NOW,
            route_set: Some(set(&id, "team", 1, vec![direct()])),
        };
        let encoded = frame.encode().unwrap();
        let legacy: LegacyProbe = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(legacy.project_id, "team");
        assert_eq!(legacy.probe_id, "capability");
        assert!(legacy.reply_requested);
        assert_eq!(legacy.sent_at_ms, NOW);
        let old=br#"{"type":"probe","project_id":"team","probe_id":"legacy","sent_at_ms":1,"reply_requested":true}"#;
        assert!(matches!(
            crate::peer::frame::PeerFrame::decode(old).unwrap(),
            crate::peer::frame::PeerFrame::Probe {
                route_set: None,
                ..
            }
        ));
    }
    #[tokio::test]
    async fn expired_declaration_only_subtracts_and_fresh_probe_recovers() {
        let store = Store::open_in_memory().await.unwrap();
        let id = Identity::generate();
        let pk = key(&id);
        let fp = fingerprint_of(&pk).to_hex();
        sqlx::query("INSERT INTO projects(project_id,name,last_seq,created_at,updated_at) VALUES('team','team',0,?,?)").bind(NOW).bind(NOW).execute(store.pool()).await.unwrap();
        sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES('team',?,'test','test','observer',?,?,'pinned')").bind(fp).bind(pk.as_slice()).bind(NOW).execute(store.pool()).await.unwrap();
        let old = set(&id, "team", 1, vec![direct()]);
        old.accept(&store, "team", &pk, NOW).await.unwrap();
        let raw = serde_json::to_string(&old).unwrap();
        let approved = vec![direct(), hosted()];
        assert!(
            SignedRouteSet::load_plan(&store, "team", &pk, NOW + 1001, &approved)
                .await
                .is_err()
        );
        assert_eq!(
            select_scoped_routes(&raw, "team", &pk, NOW + 1001, &approved, &approved),
            vec![direct()]
        );
        assert!(
            select_scoped_routes(&raw, "team", &pk, NOW + 1001, &[hosted()], &[hosted()])
                .is_empty()
        );
        assert_eq!(
            select_scoped_routes("invalid", "team", &pk, NOW + 1001, &approved, &approved),
            approved
        );
        let mut claims = old.claims.clone();
        claims.sequence = 2;
        claims.issued_ms = NOW + 1001;
        claims.expires_ms = NOW + 2000;
        claims.routes = vec![direct(), hosted()];
        let fresh = SignedRouteSet::sign(&id, claims, NOW + 1001).unwrap();
        fresh.accept(&store, "team", &pk, NOW + 1001).await.unwrap();
        assert_eq!(
            SignedRouteSet::load_plan(&store, "team", &pk, NOW + 1001, &approved)
                .await
                .unwrap(),
            approved
        );
        assert!(old.accept(&store, "team", &pk, NOW + 1001).await.is_err());
    }
    #[test]
    fn configured_third_candidate_requires_exact_service_project_and_identity() {
        let a = key(&Identity::generate());
        let b = key(&Identity::generate());
        let own = format!("https://relay.example.org/n/{}", hosted_node_alias(&a));
        let expected = RouteCandidate::Hosted {
            url: format!("https://relay.example.org/n/{}", hosted_node_alias(&b)),
        };
        let allowed = configured_service_candidate("team", Some("team"), Some(&own), &a, &b, true);
        assert_eq!(allowed, Some(expected.clone()));
        assert!(
            configured_service_candidate("team", Some("other"), Some(&own), &a, &b, true).is_none()
        );
        assert!(
            configured_service_candidate("team", Some("team"), Some(&own), &a, &b, false).is_none()
        );
        assert!(
            configured_service_candidate("team", Some("team"), Some(&own), &b, &a, true).is_none()
        );
        let plan = add_configured(vec![direct(), self_hosted()], allowed);
        assert_eq!(plan, vec![direct(), self_hosted(), expected]);
        let id = Identity::generate();
        let set = set(&id, "team", 1, plan.clone());
        let raw = serde_json::to_string(&set).unwrap();
        assert_eq!(
            select_scoped_routes(
                &raw,
                "team",
                &key(&id),
                NOW,
                &plan,
                &[direct(), self_hosted()]
            ),
            plan
        );
        assert_eq!(
            select_scoped_routes(
                &raw,
                "team",
                &key(&id),
                NOW + 1001,
                &plan,
                &[direct(), self_hosted()]
            ),
            vec![direct(), self_hosted()]
        );
    }
    #[test]
    fn synthetic_8_and_50_full_identity_policy_no_cross_scope() {
        for n in [8, 50] {
            let identities: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
            let sets: Vec<_> = identities
                .iter()
                .map(|id| set(id, "team", 1, vec![direct(), hosted()]))
                .collect();
            let mut checked = 0;
            for i in 0..n {
                for j in 0..n {
                    if i != j {
                        assert!(sets[i].verify("team", &key(&identities[j]), NOW).is_err());
                        assert_eq!(
                            sets[j]
                                .approved_plan("team", &key(&identities[j]), NOW, &[direct()])
                                .unwrap(),
                            vec![direct()]
                        );
                        checked += 1;
                    }
                }
            }
            assert_eq!(checked, n * (n - 1));
        }
    }
}
