//! Explicit *local* per-project deployment policy. This module is a policy and
//! durable configuration primitive, not an active dispatcher. Callers must
//! fence both resolved outbound routes and actual inbound transport provenance;
//! a single send-side check would not implement a server-only project.
//!
//! A route still needs the ordinary full peer pin, pairing, credential and
//! route approval checks. This policy can only deny an already approved route.
//! It cannot authorize a route declaration, change a peer's role, start a
//! relay, or cause an enrolment/connection by itself.

use peerpact_store::Store;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

const PREFIX: &str = "project.transport-policy.v1.";
const MAX_PROJECT_LEN: usize = 256;
const MAX_BASE_LEN: usize = 2048;
const MAX_RECORD_LEN: usize = 4096;

/// Local deployment choice, independent of a peer's advertised capabilities.
///
/// A server refers to the exact local client base URL (for hosted relay
/// products this can include the client's own alias). It is not the
/// recipient's advertised URL. Authentication material is stored separately
/// by the existing relay client; it must not be embedded in this record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeploymentMode {
    /// Direct authenticated peers only. No relay, including embedded ingress.
    P2pOnly,
    /// All messages use the one explicitly configured relay service.
    ServerOnly {
        /// Exact client-side relay base.
        server_base: String,
    },
    /// Direct first, then the one explicitly configured relay service.
    Hybrid {
        /// Exact client-side relay base.
        server_base: String,
    },
}

/// Source/target route as identified by the actual locally approved
/// transport, never by remote frame contents or an operator-supplied label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedPath<'a> {
    /// Direct peer connection.
    Direct,
    /// Authenticated relay client associated with the given actual local base.
    Relay {
        /// Actual local base used by the relay transport.
        local_base: &'a str,
    },
}

/// Versioned local policy. Fields are private: all decisions validate the
/// record even if it was deserialized from storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectTransportPolicy {
    project_id: String,
    revision: u64,
    deployment: DeploymentMode,
}

/// A denied configuration/route decision. Errors intentionally do not contain
/// URLs, project identifiers or credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Invalid project/endpoint/configuration.
    #[error("invalid project transport policy")]
    Invalid,
    /// The project has no local row.
    #[error("unknown project")]
    UnknownProject,
    /// The persisted explicit policy is corrupt. Do not revert to legacy mode.
    #[error("corrupt project transport policy")]
    Corrupt,
    /// Concurrent modification, stale revision or mismatched transport fence.
    #[error("stale project transport policy")]
    Stale,
    /// The chosen path is not allowed by this project's current mode.
    #[error("path not allowed by project transport policy")]
    PathDenied,
    /// Could not verify or persist the local configuration.
    #[error("project transport policy storage unavailable")]
    Storage,
}

fn valid_project(project: &str) -> bool {
    !project.is_empty()
        && project.len() <= MAX_PROJECT_LEN
        && project.trim() == project
        && !project
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
}

// Deliberately strict canonical bases: HTTPS remotely (certificate and
// hostname checks remain the transport's responsibility); HTTP only for a
// numeric local loopback, e.g. an operator-owned SSH forward. Normalisation
// accepts a trailing slash but never alternate credentials, queries,
// fragments, URL-parser reinterpretation, or another node's hosted alias.
fn canonical_server(raw: &str) -> Result<String, PolicyError> {
    if raw.is_empty()
        || raw.len() > MAX_BASE_LEN
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PolicyError::Invalid);
    }
    let url = reqwest::Url::parse(raw).map_err(|_| PolicyError::Invalid)?;
    let (scheme, rest) = raw.split_once("://").ok_or(PolicyError::Invalid)?;
    let authority = rest.split('/').next().ok_or(PolicyError::Invalid)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || authority.contains('@')
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
        || !matches!(scheme, "https" | "http")
        || scheme != url.scheme()
        || url.port_or_known_default() == Some(0)
    {
        return Err(PolicyError::Invalid);
    }
    if scheme == "http" {
        let loopback = url
            .host_str()
            .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(PolicyError::Invalid);
        }
    }
    let canonical = url.as_str().trim_end_matches('/');
    if canonical != raw.trim_end_matches('/') {
        return Err(PolicyError::Invalid);
    }
    Ok(canonical.to_owned())
}

impl DeploymentMode {
    fn canonicalise(self) -> Result<Self, PolicyError> {
        match self {
            Self::P2pOnly => Ok(Self::P2pOnly),
            Self::ServerOnly { server_base } => Ok(Self::ServerOnly {
                server_base: canonical_server(&server_base)?,
            }),
            Self::Hybrid { server_base } => Ok(Self::Hybrid {
                server_base: canonical_server(&server_base)?,
            }),
        }
    }

    /// Configured relay base, if any. Never derive an alternative from peer
    /// metadata or a default environment setting.
    #[must_use]
    pub fn server_base(&self) -> Option<&str> {
        match self {
            Self::P2pOnly => None,
            Self::ServerOnly { server_base } | Self::Hybrid { server_base } => Some(server_base),
        }
    }

    /// Validate a deployment choice before acquiring locks or probing ports.
    ///
    /// # Errors
    /// Returns `Invalid` for a malformed or unsafe `server_base`.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let _canonical = self.clone().canonicalise()?;
        Ok(())
    }
}

impl ProjectTransportPolicy {
    /// Validate an explicit locally selected/project-scoped mode.
    ///
    /// # Errors
    /// Returns `Invalid` for a malformed project, revision or server base.
    pub fn new(
        project_id: &str,
        revision: u64,
        deployment: DeploymentMode,
    ) -> Result<Self, PolicyError> {
        if !valid_project(project_id) || revision == 0 || revision > i64::MAX as u64 {
            return Err(PolicyError::Invalid);
        }
        Ok(Self {
            project_id: project_id.to_owned(),
            revision,
            deployment: deployment.canonicalise()?,
        })
    }

    /// Exact project scope.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Monotonic local revision; used to fence stale prepared work.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Selected deployment.
    #[must_use]
    pub const fn deployment(&self) -> &DeploymentMode {
        &self.deployment
    }

    fn validate(&self) -> Result<(), PolicyError> {
        let validated = Self::new(&self.project_id, self.revision, self.deployment.clone())?;
        if validated != *self {
            return Err(PolicyError::Invalid);
        }
        Ok(())
    }

    /// Check an already independently authenticated/approved path against a
    /// **current** local policy. Invoke for every send attempt, receive, and
    /// relay-registration scope. A stale prepared attempt must not proceed.
    ///
    /// # Errors
    /// Invalid or stale policy, different project, or unapproved path.
    pub fn require_path(
        &self,
        project_id: &str,
        expected_revision: u64,
        path: ResolvedPath<'_>,
    ) -> Result<(), PolicyError> {
        self.validate()?;
        if self.project_id != project_id || self.revision != expected_revision {
            return Err(PolicyError::Stale);
        }
        match path {
            ResolvedPath::Direct
                if !matches!(self.deployment, DeploymentMode::ServerOnly { .. }) =>
            {
                Ok(())
            }
            ResolvedPath::Relay { local_base } => {
                let base = canonical_server(local_base).map_err(|_| PolicyError::PathDenied)?;
                if self.deployment.server_base() == Some(base.as_str()) {
                    Ok(())
                } else {
                    Err(PolicyError::PathDenied)
                }
            }
            ResolvedPath::Direct => Err(PolicyError::PathDenied),
        }
    }
}

fn record_key(project_id: &str) -> Result<String, PolicyError> {
    if !valid_project(project_id) {
        return Err(PolicyError::Invalid);
    }
    Ok(format!("{PREFIX}{}", hex::encode(project_id.as_bytes())))
}

fn parse_stored(raw: &str, project_id: &str) -> Result<ProjectTransportPolicy, PolicyError> {
    if raw.len() > MAX_RECORD_LEN {
        return Err(PolicyError::Corrupt);
    }
    let parsed: ProjectTransportPolicy =
        serde_json::from_str(raw).map_err(|_| PolicyError::Corrupt)?;
    parsed.validate().map_err(|_| PolicyError::Corrupt)?;
    if parsed.project_id() != project_id {
        return Err(PolicyError::Corrupt);
    }
    Ok(parsed)
}

async fn known_project(store: &Store, project_id: &str) -> Result<(), PolicyError> {
    let found: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id=?")
        .bind(project_id)
        .fetch_one(store.pool())
        .await
        .map_err(|_| PolicyError::Storage)?;
    if found != 1 {
        return Err(PolicyError::UnknownProject);
    }
    Ok(())
}

/// Load the exact local policy. `Ok(None)` means an existing legacy project
/// has never explicitly selected a deployment mode. It does not mean that
/// project has selected peer-only or server-only. An error means fail closed;
/// do not treat corrupt/unavailable storage as absent policy.
///
/// # Errors
/// Invalid/unknown project, unreadable or corrupt record.
pub async fn load(
    store: &Store,
    project_id: &str,
) -> Result<Option<ProjectTransportPolicy>, PolicyError> {
    let key = record_key(project_id)?;
    known_project(store, project_id).await?;
    let raw = store
        .get_local(&key)
        .await
        .map_err(|_| PolicyError::Storage)?;
    raw.map(|record| parse_stored(&record, project_id))
        .transpose()
}

/// Read-only lookup of a project's explicit local policy without running
/// migrations or mutating the database.
///
/// # Errors
/// Invalid/unknown project, unreadable or corrupt record.
pub async fn load_read_only(
    db_path: &std::path::Path,
    project_id: &str,
) -> Result<Option<ProjectTransportPolicy>, PolicyError> {
    use sqlx::{sqlite::SqliteConnectOptions, Connection, SqliteConnection};
    let key = record_key(project_id)?;
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true)
        .create_if_missing(false);
    let mut db = SqliteConnection::connect_with(&options)
        .await
        .map_err(|_| PolicyError::Storage)?;
    let result = async {
        let found: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE project_id=?")
            .bind(project_id)
            .fetch_one(&mut db)
            .await
            .map_err(|_| PolicyError::Storage)?;
        if found != 1 {
            return Err(PolicyError::UnknownProject);
        }
        let raw: Option<String> = sqlx::query_scalar("SELECT v FROM local_device WHERE k=?")
            .bind(&key)
            .fetch_optional(&mut db)
            .await
            .map_err(|_| PolicyError::Storage)?;
        raw.map(|record| parse_stored(&record, project_id))
            .transpose()
    }
    .await;
    let _closed = db.close().await;
    result
}

// Network paths may be establishing a legacy pairing before a project row
// exists. Absence of this exact local policy key preserves that preexisting
// behavior; read/corruption errors always fail closed.
pub(crate) async fn load_runtime(
    store: &Store,
    project_id: &str,
) -> Result<Option<ProjectTransportPolicy>, PolicyError> {
    let key = record_key(project_id)?;
    let raw = store
        .get_local(&key)
        .await
        .map_err(|_| PolicyError::Storage)?;
    #[cfg(not(any(unix, windows)))]
    if raw.is_some() {
        return Err(PolicyError::Storage);
    }
    raw.map(|record| parse_stored(&record, project_id))
        .transpose()
}

/// List explicit local project keys for startup isolation of the embedded
/// ingress service. A corrupt policy still denies ingress for its project.
/// Invalid key encoding fails closed instead of allowing a silent bypass.
/// # Errors
/// Storage unavailable or malformed project policy key.
#[doc(hidden)]
pub async fn explicit_project_keys(
    store: &Store,
) -> Result<std::collections::HashSet<String>, PolicyError> {
    let keys: Vec<String> = sqlx::query_scalar("SELECT k FROM local_device WHERE k LIKE ?")
        .bind(format!("{PREFIX}%"))
        .fetch_all(store.pool())
        .await
        .map_err(|_| PolicyError::Storage)?;
    keys.into_iter()
        .map(|key| {
            let suffix = key.strip_prefix(PREFIX).ok_or(PolicyError::Corrupt)?;
            let bytes = hex::decode(suffix).map_err(|_| PolicyError::Corrupt)?;
            let project = String::from_utf8(bytes).map_err(|_| PolicyError::Corrupt)?;
            if record_key(&project)? != key {
                return Err(PolicyError::Corrupt);
            }
            Ok(project)
        })
        .collect()
}

pub(crate) async fn path_allowed(store: &Store, project: &str, path: ResolvedPath<'_>) -> bool {
    match load_runtime(store, project).await {
        Ok(None) => true,
        Ok(Some(policy)) => policy
            .require_path(project, policy.revision(), path)
            .is_ok(),
        Err(_) => false,
    }
}

// The legacy direct endpoint map is keyed by the short fingerprint. An
// explicit direct route therefore requires an existing exact-project pin,
// authentic full key/fingerprint agreement, and no conflicting live pin
// for that short fingerprint anywhere in the local replica. A signed scoped
// route is also subject to this conservative fence. Legacy unset behavior
// is unchanged. Bound the row set and fail closed on storage ambiguity.
pub(crate) async fn direct_peer_pin_safe(store: &Store, project: &str, peer: &str) -> bool {
    let canonical = peer.trim().to_ascii_lowercase();
    if canonical.len() != 8 || !canonical.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(rows) = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT project_id,pubkey FROM peers WHERE LOWER(fingerprint)=? AND trust_state='pinned' LIMIT 65"
    ).bind(&canonical).fetch_all(store.pool()).await else { return false; };
    if rows.len() > 64 {
        return false;
    }
    let Some((_, expected)) = rows.iter().find(|(scope, _)| scope == project) else {
        return false;
    };
    let Ok(full): Result<[u8; 32], _> = expected.as_slice().try_into() else {
        return false;
    };
    if ed25519_dalek::VerifyingKey::from_bytes(&full).is_err()
        || peerpact_crypto::fingerprint_of(&full).to_hex() != canonical
    {
        return false;
    }
    rows.iter().all(|(_, pin)| pin == expected)
}

pub(crate) async fn direct_peer_allowed(store: &Store, project: &str, peer: &str) -> bool {
    match load_runtime(store, project).await {
        Ok(None) => true,
        Ok(Some(policy)) => {
            policy
                .require_path(project, policy.revision(), ResolvedPath::Direct)
                .is_ok()
                && direct_peer_pin_safe(store, project, peer).await
        }
        Err(_) => false,
    }
}

/// Persist an explicitly authorized local mode with compare-and-swap.
///
/// **No inbound call site** is permitted. Caller must quiesce/fence active
/// transport operations before changing the policy, then reconfigure
/// registration/receive tasks from the committed revision. This function
/// does not itself cancel an in-flight request or activate a transport.
/// Unknown expected revision (including concurrent creation) is rejected.
/// Existing legacy policy remains absent until deliberately configured.
///
/// # Errors
/// Invalid selection, unknown project, corrupt record, stale revision or
/// storage failure.
pub async fn replace_after_local_confirmation(
    store: &Store,
    project_id: &str,
    expected_revision: Option<u64>,
    deployment: DeploymentMode,
) -> Result<ProjectTransportPolicy, PolicyError> {
    let key = record_key(project_id)?;
    known_project(store, project_id).await?;
    let raw = store
        .get_local(&key)
        .await
        .map_err(|_| PolicyError::Storage)?;
    let current = raw
        .as_deref()
        .map(|record| parse_stored(record, project_id))
        .transpose()?;
    if current.as_ref().map(ProjectTransportPolicy::revision) != expected_revision {
        return Err(PolicyError::Stale);
    }
    let revision = expected_revision
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(PolicyError::Invalid)?;
    let next = ProjectTransportPolicy::new(project_id, revision, deployment)?;
    let encoded = serde_json::to_string(&next).map_err(|_| PolicyError::Invalid)?;
    if encoded.len() > MAX_RECORD_LEN {
        return Err(PolicyError::Invalid);
    }

    // Both branches are one conditional SQLite mutation: initial insert cannot
    // overwrite another operator's policy; update compares the whole prior
    // value, so a concurrent revision or corrupted record cannot be lost.
    let result = match raw {
        None => {
            sqlx::query(
                "INSERT INTO local_device(k,v) SELECT ?,? WHERE EXISTS (
                    SELECT 1 FROM projects WHERE project_id=?
                 ) ON CONFLICT(k) DO NOTHING",
            )
            .bind(&key)
            .bind(&encoded)
            .bind(project_id)
            .execute(store.pool())
            .await
        }
        Some(prior) => {
            sqlx::query(
                "UPDATE local_device SET v=? WHERE k=? AND v=? AND EXISTS (
                    SELECT 1 FROM projects WHERE project_id=?
                 )",
            )
            .bind(&encoded)
            .bind(&key)
            .bind(&prior)
            .bind(project_id)
            .execute(store.pool())
            .await
        }
    }
    .map_err(|_| PolicyError::Storage)?;
    if result.rows_affected() != 1 {
        return Err(PolicyError::Stale);
    }
    Ok(next)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SERVER: &str = "https://relay.example.com/n/client-a";
    const OTHER_ALIAS: &str = "https://relay.example.com/n/client-b";
    const OTHER_SERVER: &str = "https://other.example.com";

    fn server_only() -> DeploymentMode {
        DeploymentMode::ServerOnly {
            server_base: SERVER.into(),
        }
    }

    fn hybrid() -> DeploymentMode {
        DeploymentMode::Hybrid {
            server_base: SERVER.into(),
        }
    }

    fn relay(url: &str) -> ResolvedPath<'_> {
        ResolvedPath::Relay { local_base: url }
    }

    #[test]
    fn exact_project_and_actual_local_server_only_no_alternates() {
        let p = ProjectTransportPolicy::new("team", 1, server_only()).unwrap();
        assert!(p.require_path("team", 1, relay(SERVER)).is_ok());
        for path in [
            ResolvedPath::Direct,
            relay(OTHER_ALIAS),
            relay(OTHER_SERVER),
        ] {
            assert_eq!(
                p.require_path("team", 1, path),
                Err(PolicyError::PathDenied)
            );
        }
        assert_eq!(
            p.require_path("other", 1, relay(SERVER)),
            Err(PolicyError::Stale)
        );
        assert_eq!(
            p.require_path("team", 2, relay(SERVER)),
            Err(PolicyError::Stale)
        );
    }

    #[test]
    fn p2p_and_hybrid_never_authorize_an_unselected_relay() {
        let p2p = ProjectTransportPolicy::new("team", 1, DeploymentMode::P2pOnly).unwrap();
        assert!(p2p.require_path("team", 1, ResolvedPath::Direct).is_ok());
        assert_eq!(
            p2p.require_path("team", 1, relay(SERVER)),
            Err(PolicyError::PathDenied)
        );
        let h = ProjectTransportPolicy::new("team", 2, hybrid()).unwrap();
        assert!(h.require_path("team", 2, ResolvedPath::Direct).is_ok());
        assert!(h.require_path("team", 2, relay(SERVER)).is_ok());
        assert_eq!(
            h.require_path("team", 2, relay(OTHER_ALIAS)),
            Err(PolicyError::PathDenied)
        );
    }

    #[test]
    fn config_redacts_and_rejects_ambiguous_or_unsafe_bases() {
        for base in [
            "http://public.example.com",
            "http://localhost:18789",
            "https://user:secret@relay.example.com",
            "https://@relay.example.com",
            "https://relay.example.com?a=b",
            "https://relay.example.com/#fragment",
            "https://relay.example.com:0",
            "https://relay.example.com/a/../n/client-a",
            "https://relay.example.com\\n",
            "wss://relay.example.com",
            "https:relay.example.com",
            "https://relay.example.com\n",
        ] {
            assert_eq!(
                ProjectTransportPolicy::new(
                    "team",
                    1,
                    DeploymentMode::ServerOnly {
                        server_base: base.into()
                    }
                ),
                Err(PolicyError::Invalid)
            );
        }
        for base in ["http://127.0.0.1:18789", "http://[::1]:18789", SERVER] {
            let policy = ProjectTransportPolicy::new(
                "team",
                1,
                DeploymentMode::ServerOnly {
                    server_base: format!("{base}/"),
                },
            )
            .unwrap();
            assert_eq!(policy.deployment().server_base(), Some(base));
            assert!(policy.require_path("team", 1, relay(base)).is_ok());
        }
    }

    #[tokio::test]
    async fn explicit_direct_pin_requires_full_key_and_no_ambiguous_short_fingerprint() {
        let store = Store::open_in_memory().await.unwrap();
        let identity = peerpact_crypto::Identity::generate().public();
        let other = peerpact_crypto::Identity::generate().public();
        let fp = identity.fingerprint.to_hex();
        for project in ["p1", "p2"] {
            store.upsert_project(project, project, None).await.unwrap();
            sqlx::query("INSERT INTO peers(project_id,fingerprint,display_name,os_arch,role,pubkey,paired_at,trust_state) VALUES(?,?,?,'test','collaborator',?,0,'pinned')")
                .bind(project).bind(&fp).bind(&fp).bind(hex::decode(&identity.signing_key).unwrap()).execute(store.pool()).await.unwrap();
        }
        assert!(direct_peer_pin_safe(&store, "p1", &fp).await);
        assert!(!direct_peer_pin_safe(&store, "missing", &fp).await);
        sqlx::query("UPDATE peers SET pubkey=? WHERE project_id='p2' AND fingerprint=?")
            .bind(hex::decode(&other.signing_key).unwrap())
            .bind(&fp)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(!direct_peer_pin_safe(&store, "p1", &fp).await);
        sqlx::query(
            "UPDATE peers SET trust_state='revoked' WHERE project_id='p2' AND fingerprint=?",
        )
        .bind(&fp)
        .execute(store.pool())
        .await
        .unwrap();
        assert!(direct_peer_pin_safe(&store, "p1", &fp).await);
        sqlx::query("UPDATE peers SET pubkey=? WHERE project_id='p1' AND fingerprint=?")
            .bind(hex::decode(&other.signing_key).unwrap())
            .bind(&fp)
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            !direct_peer_pin_safe(&store, "p1", &fp).await,
            "exact scope key must itself match fingerprint"
        );
    }

    #[tokio::test]
    async fn scoped_policy_persists_and_cas_rejects_stale_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replica.db");
        let store = Store::open(&path).await.unwrap();
        for id in ["project-a", "project-b"] {
            store.upsert_project(id, id, None).await.unwrap();
        }
        assert_eq!(load(&store, "project-a").await.unwrap(), None);
        assert_eq!(
            replace_after_local_confirmation(&store, "missing", None, server_only()).await,
            Err(PolicyError::UnknownProject)
        );
        let (a, b) = tokio::join!(
            replace_after_local_confirmation(&store, "project-a", None, server_only()),
            replace_after_local_confirmation(&store, "project-a", None, hybrid())
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let first = load(&store, "project-a").await.unwrap().unwrap();
        assert_eq!(first.revision(), 1);
        assert_eq!(load(&store, "project-b").await.unwrap(), None);

        let second =
            replace_after_local_confirmation(&store, "project-a", Some(1), DeploymentMode::P2pOnly)
                .await
                .unwrap();
        assert_eq!(second.revision(), 2);
        assert_eq!(
            replace_after_local_confirmation(&store, "project-a", Some(1), hybrid()).await,
            Err(PolicyError::Stale)
        );
        assert_eq!(
            second.require_path("project-a", 1, relay(SERVER)),
            Err(PolicyError::Stale)
        );
        store.pool().close().await;
        let reopened = Store::open(&path).await.unwrap();
        assert_eq!(load(&reopened, "project-a").await.unwrap(), Some(second));
        assert_eq!(load(&reopened, "project-b").await.unwrap(), None);
    }

    #[tokio::test]
    async fn corrupt_or_wrong_scope_never_looks_like_unconfigured() {
        let store = Store::open_in_memory().await.unwrap();
        store.upsert_project("team", "team", None).await.unwrap();
        let key = record_key("team").unwrap();
        for malformed in [
            "{broken",
            r#"{"project_id":"other","revision":1,"deployment":{"mode":"p2p_only"}}"#,
            r#"{"project_id":"team","revision":0,"deployment":{"mode":"p2p_only"}}"#,
            r#"{"project_id":"team","revision":1,"deployment":{"mode":"server_only","server_base":"http://remote.example.com"}}"#,
        ] {
            store.set_local(&key, malformed).await.unwrap();
            assert_eq!(load(&store, "team").await, Err(PolicyError::Corrupt));
            assert_eq!(
                replace_after_local_confirmation(&store, "team", None, DeploymentMode::P2pOnly)
                    .await,
                Err(PolicyError::Corrupt)
            );
        }
    }
}
