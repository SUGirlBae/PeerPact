//! Explicit POSIX hosted relay renewal manager. The client keeps a private
//! durable pending token before submitting the signed rotation. This module
//! never writes node/provider/account secrets to the replica DB or logs.
use ed25519_dalek::{Signer, SigningKey};
use peerpact_transport::wire::{ManagedBearer, RelayHttpWsTransport};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_STATE: u64 = 16384;
const HEADER: &[u8] = b"PEERPACT-HOSTED-RENEWAL-V1";
const ACCESS_MS: u64 = 86400000;
const HORIZON_MS: u64 = 90 * ACCESS_MS;
const MARGIN_MS: u64 = ACCESS_MS / 2;
const PROOF_MS: u64 = 300000;
const STATE: &str = "credential.v1";
const LOCK: &str = "credential.lock";

fn error() -> io::Error {
    io::Error::other("hosted renewal state unavailable")
}
fn now() -> u64 {
    u64::try_from(peerpact_store::now_ms()).unwrap_or(0)
}
fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn digest(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"peerpact-native-node-bearer-v1:");
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}
fn fresh() -> String {
    hex::encode(peerpact_crypto::Identity::generate().signing_secret_bytes())
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    base_url: String,
    project: String,
    alias: String,
    audience: String,
    key: String,
    peer: String,
    epoch: u32,
    initial_expires: u64,
    renewable_until: u64,
}
impl Scope {
    pub(crate) fn configured(
        base_url: &str,
        project: &str,
        peer: &str,
        signing: &SigningKey,
    ) -> Option<Self> {
        let url = reqwest::Url::parse(base_url).ok()?;
        let alias = url.path().strip_prefix("/n/")?;
        let key = hex::encode(signing.verifying_key().to_bytes());
        let mut h = Sha256::new();
        h.update(b"peerpact-node-route-v1:");
        h.update(key.as_bytes());
        if alias != hex::encode(h.finalize())
            || peer
                != peerpact_crypto::fingerprint_of(&signing.verifying_key().to_bytes()).to_string()
        {
            return None;
        }
        let audience = std::env::var("PEERPACT_RELAY_RENEWAL_AUDIENCE").ok()?;
        let epoch = std::env::var("PEERPACT_RELAY_RENEWAL_EPOCH")
            .ok()?
            .parse()
            .ok()?;
        let initial_expires = std::env::var("PEERPACT_RELAY_RENEWAL_INITIAL_EXPIRES_MS")
            .ok()?
            .parse()
            .ok()?;
        let renewable_until = std::env::var("PEERPACT_RELAY_RENEWAL_UNTIL_MS")
            .ok()?
            .parse()
            .ok()?;
        let scope = Self {
            base_url: base_url.to_owned(),
            project: project.to_owned(),
            alias: alias.to_owned(),
            audience,
            key,
            peer: peer.to_owned(),
            epoch,
            initial_expires,
            renewable_until,
        };
        scope.valid().then_some(scope)
    }
    fn valid(&self) -> bool {
        let Ok(url) = reqwest::Url::parse(&self.base_url) else {
            return false;
        };
        let host_ok = url.scheme() == "https"
            || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1"));
        host_ok
            && url.path() == format!("/n/{}", self.alias)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && hex64(&self.alias)
            && hex64(&self.audience)
            && hex64(&self.key)
            && self.epoch > 0
            && self.initial_expires > 0
            && self.renewable_until >= self.initial_expires
            && self.renewable_until <= now().saturating_add(HORIZON_MS)
            && !self.project.is_empty()
            && self.project.len() <= 128
            && self
                .project
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    audience: String,
    node_id: String,
    project_id: String,
    peer: String,
    epoch: u32,
    serial: u32,
    ts_ms: u64,
    pubkey_hex: String,
    sig_hex: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    next_digest: Option<String>,
}
impl Proof {
    fn message(&self) -> Option<String> {
        match (&self.nonce, &self.next_digest) {
            (None, None) => Some(
                json!([
                    "peerpact-native-renew-challenge-v1",
                    self.audience,
                    self.node_id,
                    self.project_id,
                    self.peer,
                    self.epoch,
                    self.serial,
                    self.ts_ms
                ])
                .to_string(),
            ),
            (Some(n), Some(d)) if hex64(n) && hex64(d) => Some(
                json!([
                    "peerpact-native-renew-rotate-v1",
                    self.audience,
                    self.node_id,
                    self.project_id,
                    self.peer,
                    self.epoch,
                    self.serial,
                    self.ts_ms,
                    n,
                    d
                ])
                .to_string(),
            ),
            _ => None,
        }
    }
    fn create(
        scope: &Scope,
        signing: &SigningKey,
        serial: u32,
        commitment: Option<(String, String)>,
        timestamp: u64,
    ) -> io::Result<Self> {
        let (nonce, next_digest) = commitment.map_or((None, None), |(n, d)| (Some(n), Some(d)));
        let mut p = Self {
            audience: scope.audience.clone(),
            node_id: scope.alias.clone(),
            project_id: scope.project.clone(),
            peer: scope.peer.clone(),
            epoch: scope.epoch,
            serial,
            ts_ms: timestamp,
            pubkey_hex: scope.key.clone(),
            sig_hex: String::new(),
            nonce,
            next_digest,
        };
        let m = p.message().ok_or_else(error)?;
        p.sig_hex = hex::encode(signing.sign(m.as_bytes()).to_bytes());
        Ok(p)
    }
    fn valid(&self, scope: &Scope, signing: &SigningKey, serial: u32) -> bool {
        self.audience == scope.audience
            && self.node_id == scope.alias
            && self.project_id == scope.project
            && self.peer == scope.peer
            && self.epoch == scope.epoch
            && self.serial == serial
            && self.pubkey_hex == scope.key
            && self
                .message()
                .is_some_and(|m| hex::encode(signing.sign(m.as_bytes()).to_bytes()) == self.sig_hex)
    }
    fn body(&self) -> io::Result<Value> {
        serde_json::to_value(self).map_err(|_| error())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    credential: String,
    proof: Proof,
    challenge_until: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    scope: Scope,
    serial: u32,
    expires: u64,
    current: String,
    pending: Option<Pending>,
}
impl State {
    fn valid(&self, scope: &Scope, signing: &SigningKey) -> bool {
        self.scope == *scope
            && scope.valid()
            && hex64(&self.current)
            && self.expires > 0
            && self.expires <= scope.renewable_until
            && self.pending.as_ref().is_none_or(|p| {
                hex64(&p.credential)
                    && p.credential != self.current
                    && p.proof.valid(scope, signing, self.serial)
                    && p.proof.nonce.as_deref().is_some_and(hex64)
                    && p.proof.next_digest.as_deref() == Some(digest(&p.credential).as_str())
                    && p.challenge_until >= p.proof.ts_ms
                    && p.challenge_until <= scope.renewable_until
            })
    }
}
struct PrivateState {
    directory: PathBuf,
    _lock: File,
    failed: AtomicBool,
}
fn private_regular(path: &Path, uid: u32) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.mode() & 0o077 != 0 || m.nlink() != 1 || m.uid() != uid {
        return Err(error());
    }
    Ok(())
}
impl PrivateState {
    fn open(
        data_dir: &Path,
        scope: &Scope,
        signing: &SigningKey,
        initial: Option<String>,
    ) -> io::Result<(Self, State)> {
        let parent = fs::symlink_metadata(data_dir)?;
        if !parent.is_dir() || parent.mode() & 0o077 != 0 {
            return Err(error());
        }
        let directory = data_dir.join("hosted-renewal-v1");
        if !directory.exists() {
            match DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        let m = fs::symlink_metadata(&directory)?;
        if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != parent.uid() {
            return Err(error());
        }
        File::open(data_dir)?.sync_all()?;
        let lock_path = directory.join(LOCK);
        let state_path = directory.join(STATE);
        if fs::symlink_metadata(&state_path).is_ok()
            && matches!(fs::symlink_metadata(&lock_path),Err(ref e) if e.kind()==io::ErrorKind::NotFound)
        {
            return Err(error());
        }
        if !state_path.exists() && !lock_path.exists() && !initial.as_deref().is_some_and(hex64) {
            return Err(error());
        }
        let (lock, first) = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(f) => (f, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                private_regular(&lock_path, m.uid())?;
                (
                    OpenOptions::new().read(true).write(true).open(&lock_path)?,
                    false,
                )
            }
            Err(e) => return Err(e),
        };
        private_regular(&lock_path, m.uid())?;
        let actual = lock.metadata()?;
        let on_disk = fs::symlink_metadata(&lock_path)?;
        if !actual.is_file() || actual.dev() != on_disk.dev() || actual.ino() != on_disk.ino() {
            return Err(error());
        }
        fs4::FileExt::try_lock(&lock).map_err(io::Error::from)?;
        lock.sync_all()?;
        let storage = Self {
            directory,
            _lock: lock,
            failed: AtomicBool::new(false),
        };
        let state = match fs::symlink_metadata(&state_path) {
            Ok(_) => {
                private_regular(&state_path, m.uid())?;
                let mut bytes = Vec::new();
                File::open(&state_path)?
                    .take(MAX_STATE + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_STATE {
                    return Err(error());
                }
                let mut parts = bytes.splitn(3, |b| *b == b'\n');
                let hdr = parts.next().ok_or_else(error)?;
                let sum = parts.next().ok_or_else(error)?;
                let payload = parts.next().ok_or_else(error)?;
                if hdr != HEADER || blake3::hash(payload).to_hex().as_bytes() != sum {
                    return Err(error());
                }
                serde_json::from_slice(payload).map_err(|_| error())?
            }
            Err(e) if first && e.kind() == io::ErrorKind::NotFound => {
                let current = initial.filter(|s| hex64(s)).ok_or_else(error)?;
                let state = State {
                    scope: scope.clone(),
                    serial: 0,
                    expires: scope.initial_expires,
                    current,
                    pending: None,
                };
                if !state.valid(scope, signing) {
                    return Err(error());
                }
                storage.save(&state)?;
                state
            }
            Err(_) => return Err(error()),
        };
        if !state.valid(scope, signing) {
            return Err(error());
        }
        Ok((storage, state))
    }
    fn save(&self, state: &State) -> io::Result<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(error());
        }
        let result = (|| {
            let payload = serde_json::to_vec(state).map_err(|_| error())?;
            if payload.len() as u64 + 100 > MAX_STATE {
                return Err(error());
            }
            let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
            if file.as_file().metadata()?.mode() & 0o077 != 0 {
                return Err(error());
            }
            file.write_all(HEADER)?;
            file.write_all(b"\n")?;
            file.write_all(blake3::hash(&payload).to_hex().as_bytes())?;
            file.write_all(b"\n")?;
            file.write_all(&payload)?;
            file.as_file().sync_all()?;
            let target = self.directory.join(STATE);
            if fs::symlink_metadata(&target).is_ok() {
                private_regular(&target, fs::symlink_metadata(&self.directory)?.uid())?;
            }
            file.persist(&target).map_err(|_| error())?;
            File::open(&self.directory)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            self.failed.store(true, Ordering::Release);
        }
        result
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeReply {
    ok: bool,
    audience: String,
    status: u16,
    challenge: String,
    challenge_until: u64,
    epoch: u32,
    serial: u32,
    expires: u64,
    renewable_until: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateReply {
    ok: bool,
    audience: String,
    status: u16,
    epoch: u32,
    serial: u32,
    expires: u64,
    renewable_until: u64,
    retry: bool,
}
pub(crate) struct Manager {
    disk: PrivateState,
    state: tokio::sync::Mutex<State>,
    signing: SigningKey,
    source: ManagedBearer,
}
impl Manager {
    pub(crate) fn open(
        data_dir: &Path,
        scope: Scope,
        signing: SigningKey,
        initial: Option<String>,
    ) -> io::Result<Self> {
        let (disk, state) = PrivateState::open(data_dir, &scope, &signing, initial)?;
        let source = ManagedBearer::default();
        // A pending commit is ambiguous: no data calls until reauthenticated.
        if state.pending.is_none() && state.expires > now() {
            source
                .replace(state.current.clone(), state.expires)
                .map_err(|_| error())?;
        }
        Ok(Self {
            disk,
            state: tokio::sync::Mutex::new(state),
            signing,
            source,
        })
    }
    pub(crate) fn source(&self) -> ManagedBearer {
        self.source.clone()
    }
    fn promote(
        &self,
        state: &mut State,
        credential: String,
        serial: u32,
        expires: u64,
    ) -> io::Result<()> {
        let updated = State {
            scope: state.scope.clone(),
            serial,
            expires,
            current: credential,
            pending: None,
        };
        if !updated.valid(&state.scope, &self.signing) {
            return Err(error());
        }
        self.source.clear();
        self.disk.save(&updated)?;
        *state = updated;
        if expires > now() {
            self.source
                .replace(state.current.clone(), expires)
                .map_err(|_| error())?;
        }
        Ok(())
    }
    fn challenge_valid(c: &ChallengeReply, state: &State, serial: u32) -> bool {
        c.ok && c.status == 200
            && c.audience == state.scope.audience
            && c.epoch == state.scope.epoch
            && c.serial == serial
            && hex64(&c.challenge)
            && c.challenge_until > now()
            && c.challenge_until <= state.scope.renewable_until
            && c.renewable_until == state.scope.renewable_until
            && c.expires > 0
            && c.expires <= c.renewable_until
    }
    async fn challenge(
        &self,
        t: &RelayHttpWsTransport,
        state: &State,
        serial: u32,
        credential: &str,
    ) -> io::Result<Option<ChallengeReply>> {
        let proof = Proof::create(&state.scope, &self.signing, serial, None, now())?;
        let (status, body) = t
            .renewal_request("challenge", credential, &proof.body()?)
            .await
            .map_err(|_| error())?;
        if matches!(status, 401 | 409) {
            return Ok(None);
        }
        if status != 200 {
            return Err(error());
        }
        let reply: ChallengeReply =
            serde_json::from_value(body.ok_or_else(error)?).map_err(|_| error())?;
        if !Self::challenge_valid(&reply, state, serial) {
            return Err(error());
        }
        Ok(Some(reply))
    }
    async fn try_rotation(
        &self,
        t: &RelayHttpWsTransport,
        state: &State,
        pending: &Pending,
        credential: &str,
    ) -> io::Result<Option<RotateReply>> {
        let (status, body) = t
            .renewal_request("rotate", credential, &pending.proof.body()?)
            .await
            .map_err(|_| error())?;
        if matches!(status, 401 | 409) {
            return Ok(None);
        }
        if status != 200 {
            return Err(error());
        }
        let r: RotateReply =
            serde_json::from_value(body.ok_or_else(error)?).map_err(|_| error())?;
        let _idempotent = r.retry; // both exact CAS and replay acknowledge the same serial
        if !r.ok
            || r.status != 200
            || r.audience != state.scope.audience
            || r.epoch != state.scope.epoch
            || Some(r.serial) != state.serial.checked_add(1)
            || r.expires == 0
            || r.expires > r.renewable_until
            || r.renewable_until != state.scope.renewable_until
        {
            return Err(error());
        }
        Ok(Some(r))
    }
    async fn recover(&self, t: &RelayHttpWsTransport, state: &mut State) -> io::Result<()> {
        let p = state.pending.clone().ok_or_else(error)?;
        self.source.clear();
        let serial = state.serial.checked_add(1).ok_or_else(error)?;
        let at = now();
        if at < p.proof.ts_ms {
            return Err(error());
        }
        if at - p.proof.ts_ms < PROOF_MS {
            if let Some(r) = self.try_rotation(t, state, &p, &state.current).await? {
                return self.promote(state, p.credential, r.serial, r.expires);
            }
            if let Some(r) = self.try_rotation(t, state, &p, &p.credential).await? {
                return self.promote(state, p.credential, r.serial, r.expires);
            }
        }
        // Grace may have elapsed during offline restart. A signed challenge
        // on the pending token at the next serial proves it was committed.
        // Only a positive signed challenge can choose a generation.
        if let Some(r) = self.challenge(t, state, serial, &p.credential).await? {
            return self.promote(state, p.credential, serial, r.expires);
        }
        if let Some(r) = self
            .challenge(t, state, state.serial, &state.current)
            .await?
        {
            // A late in-flight rotate could still commit while the original
            // challenge exists. Positive old-generation proof alone is not
            // enough to abandon a pending secret. A different server-issued
            // challenge proves the old nonce can no longer commit.
            if p.proof.nonce.as_deref() == Some(r.challenge.as_str()) {
                return Err(error());
            }
            return self.promote(state, state.current.clone(), state.serial, r.expires);
        }
        Err(error())
    }
    /// Called only when opening/reopening the hosted receiver. Existing
    /// lease reconnects give a bounded event cadence, not an idle timer.
    pub(crate) async fn ensure(&self, t: &RelayHttpWsTransport) -> io::Result<()> {
        let mut state = self.state.lock().await;
        if self.disk.failed.load(Ordering::Acquire) || state.scope.renewable_until <= now() {
            self.source.clear();
            return Err(error());
        }
        if state.pending.is_some() {
            return self.recover(t, &mut state).await;
        }
        if state.expires > now().saturating_add(MARGIN_MS) {
            return Ok(());
        }
        let challenge = self
            .challenge(t, &state, state.serial, &state.current)
            .await?;
        let Some(c) = challenge else {
            self.source.clear();
            return Err(error());
        };
        let credential = fresh();
        let proof = Proof::create(
            &state.scope,
            &self.signing,
            state.serial,
            Some((c.challenge, digest(&credential))),
            now(),
        )?;
        let pending = Pending {
            credential,
            proof,
            challenge_until: c.challenge_until,
        };
        let mut updated = state.clone();
        updated.pending = Some(pending);
        if !updated.valid(&state.scope, &self.signing) {
            self.source.clear();
            return Err(error());
        }
        self.source.clear();
        self.disk.save(&updated)?;
        *state = updated;
        self.recover(t, &mut state).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> (tempfile::TempDir, SigningKey, Scope, String) {
        let dir = tempfile::tempdir().expect("private root");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let signing = SigningKey::from_bytes(&[42; 32]);
        let key = hex::encode(signing.verifying_key().to_bytes());
        let mut h = Sha256::new();
        h.update(b"peerpact-node-route-v1:");
        h.update(key.as_bytes());
        let alias = hex::encode(h.finalize());
        let scope = Scope {
            base_url: format!("https://relay.example/n/{alias}"),
            project: "synthetic".into(),
            alias,
            audience: "a".repeat(64),
            peer: peerpact_crypto::fingerprint_of(&signing.verifying_key().to_bytes()).to_string(),
            key,
            epoch: 1,
            initial_expires: now() + 3600000,
            renewable_until: now() + 2 * ACCESS_MS,
        };
        (dir, signing, scope, fresh())
    }
    #[test]
    fn private_pending_state_survives_restart_and_locks_out_second_writer() {
        let (dir, key, scope, token) = fixture();
        let (disk, mut state) = PrivateState::open(dir.path(), &scope, &key, Some(token)).unwrap();
        assert!(PrivateState::open(dir.path(), &scope, &key, None).is_err());
        let new = fresh();
        let p =
            Proof::create(&scope, &key, 0, Some(("b".repeat(64), digest(&new))), now()).unwrap();
        state.pending = Some(Pending {
            credential: new.clone(),
            proof: p,
            challenge_until: now() + 120000,
        });
        disk.save(&state).unwrap();
        assert_eq!(
            fs::metadata(disk.directory.join(STATE)).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&disk.directory).unwrap().mode() & 0o777, 0o700);
        drop(disk);
        let (disk, loaded) = PrivateState::open(dir.path(), &scope, &key, None).unwrap();
        assert!(loaded.pending.as_ref().unwrap().credential == new);
        assert!(loaded.valid(&scope, &key));
        drop(disk);
        let mut different = scope;
        different.audience = "c".repeat(64);
        assert!(PrivateState::open(dir.path(), &different, &key, None).is_err());
    }
    #[test]
    fn malformed_missing_lock_and_unsafe_modes_fail_closed() {
        let (dir, key, scope, token) = fixture();
        assert!(PrivateState::open(dir.path(), &scope, &key, None).is_err());
        let (disk, _) = PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).unwrap();
        let loc = disk.directory.clone();
        drop(disk);
        fs::set_permissions(loc.join(STATE), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
        fs::set_permissions(loc.join(STATE), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(loc.join(STATE), b"corrupt").unwrap();
        assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
        fs::remove_file(loc.join(LOCK)).unwrap();
        assert!(PrivateState::open(dir.path(), &scope, &key, Some(token)).is_err());
        assert!(!loc.join(LOCK).exists());
    }
    #[tokio::test]
    async fn expired_retry_grace_recovers_only_server_confirmed_pending_generation() {
        use axum::{
            extract::State as AxumState,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };
        use std::sync::Arc;
        struct Mock {
            pending: String,
            audience: String,
            epoch: u32,
            horizon: u64,
            expiry: u64,
        }
        async fn challenge(
            AxumState(m): AxumState<Arc<Mock>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> impl IntoResponse {
            if headers.get("authorization").and_then(|x| x.to_str().ok())
                != Some(format!("Bearer {}", m.pending).as_str())
                || body.get("serial").and_then(Value::as_u64) != Some(1)
            {
                return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
            }
            (
                StatusCode::OK,
                Json(
                    json!({"ok":true,"status":200,"audience":m.audience,"challenge":"d".repeat(64),"challenge_until":now()+120000,"epoch":m.epoch,"serial":1,"expires":m.expiry,"renewable_until":m.horizon}),
                ),
            )
        }
        let (dir, key, mut scope, token) = fixture();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        scope.base_url = format!(
            "http://{}/n/{}",
            listener.local_addr().unwrap(),
            scope.alias
        );
        let manager = Manager::open(dir.path(), scope.clone(), key, Some(token)).unwrap();
        let pending_token = fresh();
        {
            let mut state = manager.state.lock().await;
            let p = Proof::create(
                &scope,
                &manager.signing,
                0,
                Some(("c".repeat(64), digest(&pending_token))),
                now() - PROOF_MS - 1000,
            )
            .unwrap();
            state.pending = Some(Pending {
                credential: pending_token.clone(),
                challenge_until: p.ts_ms + 120000,
                proof: p,
            });
            manager.disk.save(&state).unwrap();
        }
        let expiry = now() + ACCESS_MS;
        let mock = Arc::new(Mock {
            pending: pending_token.clone(),
            audience: scope.audience.clone(),
            epoch: scope.epoch,
            horizon: scope.renewable_until,
            expiry,
        });
        let app = Router::new()
            .route("/n/:alias/v1/relay/renew-challenge", post(challenge))
            .with_state(mock);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();
        manager.ensure(&transport).await.unwrap();
        let confirmed = manager.state.lock().await;
        assert_eq!(confirmed.serial, 1);
        assert_eq!(confirmed.expires, expiry);
        assert!(confirmed.pending.is_none());
        assert!(confirmed.current == pending_token);
        task.abort();
    }
}
