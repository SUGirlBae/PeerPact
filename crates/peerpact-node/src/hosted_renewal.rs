//! Explicit hosted relay renewal manager. On POSIX, state is stored in a
//! mode-0600 file; on Windows, state is sealed with DPAPI (`CurrentUser` scope)
//! inside a verified owner-only directory with no plaintext fallback. The client
//! keeps a durable pending token before submitting the signed rotation. This
//! module never writes node/provider/account secrets to the replica DB or logs.
use ed25519_dalek::{Signer, SigningKey};
use peerpact_transport::wire::{ManagedBearer, RelayHttpWsTransport};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::fs::DirBuilder;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const MAX_STATE: u64 = 16384;
#[cfg(unix)]
const HEADER: &[u8] = b"PEERPACT-HOSTED-RENEWAL-V1";
#[cfg(windows)]
const WIN_DPAPI_HEADER: &[u8] = b"PEERPACT-HOSTED-RENEWAL-WIN-DPAPI-V1";
#[cfg(windows)]
const WIN_SHARE_NO_DELETE: u32 = 0x0000_0001 | 0x0000_0002;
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
// Observe the real synchronous I/O entry points only in unit tests. A
// path-scoped trace isolates this fixture from the other renewal tests,
// even when libtest runs them in parallel. The current-thread runtime's
// thread ID makes the check deterministic without timing or sleeps.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod io_trace {
    use std::{
        path::{Path, PathBuf},
        sync::Mutex,
        thread::{self, ThreadId},
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Boundary {
        Open,
        Save,
    }

    struct Trace {
        data_dir: PathBuf,
        test_thread: ThreadId,
        events: Vec<(Boundary, bool)>,
    }

    static ACTIVE: Mutex<Option<Trace>> = Mutex::new(None);

    pub(super) struct Guard;

    impl Guard {
        pub(super) fn start(data_dir: &Path) -> Self {
            let mut active = ACTIVE.lock().unwrap();
            assert!(active.is_none());
            *active = Some(Trace {
                data_dir: data_dir.to_owned(),
                test_thread: thread::current().id(),
                events: Vec::new(),
            });
            Self
        }

        pub(super) fn finish(self) -> Vec<(Boundary, bool)> {
            let events = ACTIVE.lock().unwrap().take().unwrap().events;
            events
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            let _cleared = ACTIVE.lock().unwrap().take();
        }
    }

    pub(super) fn open(data_dir: &Path) {
        if let Some(trace) = ACTIVE.lock().unwrap().as_mut() {
            if trace.data_dir == data_dir {
                trace
                    .events
                    .push((Boundary::Open, thread::current().id() == trace.test_thread));
            }
        }
    }

    pub(super) fn save(directory: &Path) {
        if let Some(trace) = ACTIVE.lock().unwrap().as_mut() {
            if trace.data_dir.join("hosted-renewal-v1") == directory {
                trace
                    .events
                    .push((Boundary::Save, thread::current().id() == trace.test_thread));
            }
        }
    }
}

struct PrivateState {
    directory: PathBuf,
    _lock: File,
    failed: AtomicBool,
    #[cfg(all(windows, test))]
    fail_next_dpapi_protect: AtomicBool,
}
#[cfg(unix)]
fn private_regular(path: &Path, uid: u32) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.mode() & 0o077 != 0 || m.nlink() != 1 || m.uid() != uid {
        return Err(error());
    }
    Ok(())
}
#[cfg(windows)]
fn is_lower_hex(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len().is_multiple_of(2)
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}
#[cfg(unix)]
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
        #[cfg(test)]
        io_trace::save(&self.directory);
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
#[cfg(windows)]
impl PrivateState {
    fn open(
        data_dir: &Path,
        scope: &Scope,
        signing: &SigningKey,
        initial: Option<String>,
    ) -> io::Result<(Self, State)> {
        crate::win_acl::verify_private_dir(data_dir)?;
        let directory = data_dir.join("hosted-renewal-v1");
        match fs::symlink_metadata(&directory) {
            Ok(_) => crate::win_acl::verify_private_dir(&directory)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&directory) {
                Ok(()) => crate::win_acl::harden_private_dir(&directory)?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    crate::win_acl::verify_private_dir(&directory)?;
                }
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
        }
        let lock_path = directory.join(LOCK);
        let state_path = directory.join(STATE);
        let state_meta = fs::symlink_metadata(&state_path);
        let lock_meta = fs::symlink_metadata(&lock_path);
        if state_meta.is_ok()
            && matches!(lock_meta, Err(ref e) if e.kind() == io::ErrorKind::NotFound)
        {
            return Err(error());
        }
        if matches!(state_meta, Err(ref e) if e.kind() == io::ErrorKind::NotFound)
            && matches!(lock_meta, Err(ref e) if e.kind() == io::ErrorKind::NotFound)
            && !initial.as_deref().is_some_and(hex64)
        {
            return Err(error());
        }
        let (lock, first) = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(WIN_SHARE_NO_DELETE)
            .open(&lock_path)
        {
            Ok(f) => {
                crate::win_acl::harden_private_file(&lock_path)?;
                (f, true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                crate::win_acl::verify_private_file(&lock_path)?;
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(WIN_SHARE_NO_DELETE)
                    .open(&lock_path)?;
                crate::win_acl::verify_private_file(&lock_path)?;
                (f, false)
            }
            Err(e) => return Err(e),
        };
        fs4::FileExt::try_lock(&lock).map_err(io::Error::from)?;
        lock.sync_all()?;
        let storage = Self {
            directory,
            _lock: lock,
            failed: AtomicBool::new(false),
            #[cfg(all(windows, test))]
            fail_next_dpapi_protect: AtomicBool::new(false),
        };
        let state = match fs::symlink_metadata(&state_path) {
            Ok(_) => {
                crate::win_acl::verify_private_file(&state_path)?;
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
                let ciphertext_hex = parts.next().ok_or_else(error)?;
                if hdr != WIN_DPAPI_HEADER
                    || blake3::hash(ciphertext_hex).to_hex().as_bytes() != sum
                    || !is_lower_hex(ciphertext_hex)
                {
                    return Err(error());
                }
                let ciphertext = hex::decode(ciphertext_hex).map_err(|_| error())?;
                let payload = crate::win_acl::dpapi_unprotect_hosted_renewal(&ciphertext)
                    .map_err(|_| error())?;
                serde_json::from_slice(&payload).map_err(|_| error())?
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
        #[cfg(test)]
        io_trace::save(&self.directory);
        if self.failed.load(Ordering::Acquire) {
            return Err(error());
        }
        // Perform serialization, DPAPI sealing, and size checks before touching
        // disk so transient DPAPI/pre-persist errors never poison `self.failed`.
        let payload = serde_json::to_vec(state).map_err(|_| error())?;
        #[cfg(test)]
        let ciphertext = if self.fail_next_dpapi_protect.swap(false, Ordering::AcqRel) {
            return Err(error());
        } else {
            crate::win_acl::dpapi_protect_hosted_renewal(&payload).map_err(|_| error())?
        };
        #[cfg(not(test))]
        let ciphertext =
            crate::win_acl::dpapi_protect_hosted_renewal(&payload).map_err(|_| error())?;
        let ciphertext_hex = hex::encode(ciphertext);
        let sum = blake3::hash(ciphertext_hex.as_bytes()).to_hex();
        let envelope_len = (WIN_DPAPI_HEADER.len() as u64)
            .saturating_add(1)
            .saturating_add(sum.as_str().len() as u64)
            .saturating_add(1)
            .saturating_add(ciphertext_hex.len() as u64);
        if envelope_len > MAX_STATE {
            return Err(error());
        }
        let result = (|| {
            let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
            crate::win_acl::harden_private_file(file.path())?;
            file.write_all(WIN_DPAPI_HEADER)?;
            file.write_all(b"\n")?;
            file.write_all(sum.as_bytes())?;
            file.write_all(b"\n")?;
            file.write_all(ciphertext_hex.as_bytes())?;
            file.as_file().sync_all()?;
            let target = self.directory.join(STATE);
            match fs::symlink_metadata(&target) {
                Ok(_) => crate::win_acl::verify_private_file(&target)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            file.persist(&target).map_err(|_| error())?;
            crate::win_acl::verify_private_file(&target)?;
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
    disk: Arc<PrivateState>,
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
        #[cfg(test)]
        io_trace::open(data_dir);
        let (disk, state) = PrivateState::open(data_dir, &scope, &signing, initial)?;
        let source = ManagedBearer::default();
        // A pending commit is ambiguous: no data calls until reauthenticated.
        if state.pending.is_none() && state.expires > now() {
            source
                .replace(state.current.clone(), state.expires)
                .map_err(|_| error())?;
        }
        Ok(Self {
            disk: Arc::new(disk),
            state: tokio::sync::Mutex::new(state),
            signing,
            source,
        })
    }
    pub(crate) async fn open_async(
        data_dir: PathBuf,
        scope: Scope,
        signing: SigningKey,
        initial: Option<String>,
    ) -> io::Result<Self> {
        tokio::task::spawn_blocking(move || Self::open(&data_dir, scope, signing, initial))
            .await
            .map_err(|_| error())?
    }
    async fn save_async(&self, state: State) -> io::Result<()> {
        let disk = Arc::clone(&self.disk);
        tokio::task::spawn_blocking(move || disk.save(&state))
            .await
            .map_err(|_| error())?
    }
    pub(crate) fn source(&self) -> ManagedBearer {
        self.source.clone()
    }
    async fn promote(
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
        self.save_async(updated.clone()).await?;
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
                return self.promote(state, p.credential, r.serial, r.expires).await;
            }
            if let Some(r) = self.try_rotation(t, state, &p, &p.credential).await? {
                return self.promote(state, p.credential, r.serial, r.expires).await;
            }
        }
        // Grace may have elapsed during offline restart. A signed challenge
        // on the pending token at the next serial proves it was committed.
        // Only a positive signed challenge can choose a generation.
        if let Some(r) = self.challenge(t, state, serial, &p.credential).await? {
            return self.promote(state, p.credential, serial, r.expires).await;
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
            return self
                .promote(state, state.current.clone(), state.serial, r.expires)
                .await;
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
        self.save_async(updated.clone()).await?;
        *state = updated;
        self.recover(t, &mut state).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> (tempfile::TempDir, SigningKey, Scope, String) {
        let dir = tempfile::tempdir().expect("private root");
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        #[cfg(windows)]
        crate::win_acl::harden_private_dir(dir.path()).unwrap();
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
    #[cfg(windows)]
    fn icacls_grant_everyone_read(path: &Path) {
        use std::os::windows::process::CommandExt;
        let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let icacls = root.join("System32").join("icacls.exe");
        let status = std::process::Command::new(icacls)
            .creation_flags(0x0800_0000)
            .arg(path)
            .arg("/grant")
            .arg("*S-1-1-0:R")
            .output()
            .unwrap()
            .status;
        assert!(status.success(), "icacls grant failed");
    }
    #[cfg(windows)]
    fn icacls_remove_everyone(path: &Path) {
        use std::os::windows::process::CommandExt;
        let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let icacls = root.join("System32").join("icacls.exe");
        let status = std::process::Command::new(icacls)
            .creation_flags(0x0800_0000)
            .arg(path)
            .arg("/remove")
            .arg("*S-1-1-0")
            .output()
            .unwrap()
            .status;
        assert!(status.success(), "icacls remove failed");
    }
    #[test]
    fn private_pending_state_survives_restart_and_locks_out_second_writer() {
        let (dir, key, scope, token) = fixture();
        let (disk, mut state) =
            PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).unwrap();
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
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(disk.directory.join(STATE)).unwrap().mode() & 0o777,
                0o600
            );
            assert_eq!(fs::metadata(&disk.directory).unwrap().mode() & 0o777, 0o700);
        }
        #[cfg(windows)]
        {
            crate::win_acl::verify_private_dir(&disk.directory).unwrap();
            crate::win_acl::verify_private_file(&disk.directory.join(STATE)).unwrap();
            let raw = fs::read(disk.directory.join(STATE)).unwrap();
            assert!(
                raw.starts_with(b"PEERPACT-HOSTED-RENEWAL-WIN-DPAPI-V1\n"),
                "unexpected DPAPI header"
            );
            let raw_text = std::str::from_utf8(&raw).unwrap();
            assert!(!raw_text.contains(&token), "initial bearer leaked to disk");
            assert!(!raw_text.contains(&new), "pending bearer leaked to disk");
            assert!(
                !raw_text.contains(&scope.audience),
                "audience leaked to disk"
            );
            assert!(!raw_text.contains(&scope.project), "project leaked to disk");
            assert!(
                raw.len() as u64 <= MAX_STATE,
                "envelope size {} exceeds MAX_STATE",
                raw.len()
            );
        }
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
        let (disk, state) =
            PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).unwrap();
        let loc = disk.directory.clone();
        drop(disk);
        #[cfg(unix)]
        {
            fs::set_permissions(loc.join(STATE), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
            fs::set_permissions(loc.join(STATE), fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        {
            icacls_grant_everyone_read(&loc.join(STATE));
            assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
            assert!(crate::win_acl::verify_private_file(&loc.join(STATE)).is_err());
            icacls_remove_everyone(&loc.join(STATE));
            crate::win_acl::harden_private_file(&loc.join(STATE)).unwrap();
            let plaintext = serde_json::to_vec(&state).unwrap();
            let sum = blake3::hash(&plaintext).to_hex();
            let mut unix_envelope = Vec::new();
            unix_envelope.extend_from_slice(b"PEERPACT-HOSTED-RENEWAL-V1\n");
            unix_envelope.extend_from_slice(sum.as_bytes());
            unix_envelope.extend_from_slice(b"\n");
            unix_envelope.extend_from_slice(&plaintext);
            fs::write(loc.join(STATE), &unix_envelope).unwrap();
            crate::win_acl::harden_private_file(&loc.join(STATE)).unwrap();
            assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
            let bad_sum_envelope = format!(
                "PEERPACT-HOSTED-RENEWAL-WIN-DPAPI-V1\n{}\naabb\n",
                "0".repeat(64)
            );
            fs::write(loc.join(STATE), bad_sum_envelope.as_bytes()).unwrap();
            crate::win_acl::harden_private_file(&loc.join(STATE)).unwrap();
            assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
            icacls_grant_everyone_read(&loc);
            assert!(PrivateState::open(dir.path(), &scope, &key, Some(token.clone())).is_err());
            assert!(crate::win_acl::verify_private_dir(&loc).is_err());
            icacls_remove_everyone(&loc);
            crate::win_acl::harden_private_dir(&loc).unwrap();
        }
        let _unused_state = state;
        fs::write(loc.join(STATE), b"corrupt").unwrap();
        #[cfg(windows)]
        crate::win_acl::harden_private_file(&loc.join(STATE)).unwrap();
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
        async fn register(
            AxumState(m): AxumState<Arc<Mock>>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            if headers.get("authorization").and_then(|x| x.to_str().ok())
                != Some(format!("Bearer {}", m.pending).as_str())
            {
                return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
            }
            (StatusCode::OK, Json(json!({"ok":true,"last_watermark":0})))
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
            .route("/n/:alias/v1/relay/register", post(register))
            .with_state(mock);
        let task = tokio::spawn(async move {
            let _serve_res = axum::serve(listener, app).await;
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
        drop(confirmed);
        let authed = transport.with_managed_bearer(manager.source());
        authed.register().await.unwrap();
        task.abort();
    }
    #[tokio::test]
    async fn full_rotation_lost_ack_rollback_and_revoke_lifecycle() {
        use axum::{
            extract::State as AxumState,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Copy)]
        enum Mode {
            NormalRotate,
            GraceRetryCommitted,
            UncommittedSameNonce,
            UncommittedNewNonce,
            Revoke401,
            Revoke409,
        }
        struct ServerState {
            mode: Mode,
            current: String,
            serial: u32,
            challenge: String,
            audience: String,
            epoch: u32,
            horizon: u64,
            expiry: u64,
            register_hits: Vec<String>,
        }
        async fn challenge_h(
            AxumState(st): AxumState<Arc<Mutex<ServerState>>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|x| x.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned);
            let serial = body.get("serial").and_then(Value::as_u64);
            let s = st.lock().unwrap();
            match s.mode {
                Mode::Revoke401 => return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false}))),
                Mode::Revoke409 => return (StatusCode::CONFLICT, Json(json!({"ok":false}))),
                _ => {}
            }
            if auth.as_deref() != Some(s.current.as_str()) || serial != Some(u64::from(s.serial)) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
            }
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "status": 200,
                    "audience": s.audience,
                    "challenge": s.challenge,
                    "challenge_until": now() + 120_000,
                    "epoch": s.epoch,
                    "serial": s.serial,
                    "expires": s.expiry,
                    "renewable_until": s.horizon
                })),
            )
        }
        async fn rotate_h(
            AxumState(st): AxumState<Arc<Mutex<ServerState>>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|x| x.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned);
            let mut s = st.lock().unwrap();
            match s.mode {
                Mode::NormalRotate => {
                    if auth.as_deref() != Some(s.current.as_str()) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
                    }
                    let next_serial = s.serial + 1;
                    s.serial = next_serial;
                    s.expiry = now() + ACCESS_MS;
                    (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "status": 200,
                            "audience": s.audience,
                            "epoch": s.epoch,
                            "serial": next_serial,
                            "expires": s.expiry,
                            "renewable_until": s.horizon,
                            "retry": false
                        })),
                    )
                }
                Mode::GraceRetryCommitted => {
                    let expected_next_serial = s.serial + 1;
                    if body.get("serial").and_then(Value::as_u64) != Some(u64::from(s.serial)) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
                    }
                    // Simulate committed server rejecting old token and acknowledging retry with pending token.
                    if auth.as_deref() == Some(s.current.as_str()) {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
                    }
                    if let Some(tok) = auth {
                        s.current = tok;
                        s.serial = expected_next_serial;
                        s.expiry = now() + ACCESS_MS;
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "status": 200,
                                "audience": s.audience,
                                "epoch": s.epoch,
                                "serial": expected_next_serial,
                                "expires": s.expiry,
                                "renewable_until": s.horizon,
                                "retry": true
                            })),
                        );
                    }
                    (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})))
                }
                Mode::UncommittedSameNonce | Mode::UncommittedNewNonce => {
                    (StatusCode::CONFLICT, Json(json!({"ok":false})))
                }
                Mode::Revoke401 => (StatusCode::UNAUTHORIZED, Json(json!({"ok":false}))),
                Mode::Revoke409 => (StatusCode::CONFLICT, Json(json!({"ok":false}))),
            }
        }
        async fn register_h(
            AxumState(st): AxumState<Arc<Mutex<ServerState>>>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|x| x.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned)
                .unwrap_or_default();
            let mut s = st.lock().unwrap();
            s.register_hits.push(auth);
            (StatusCode::OK, Json(json!({"ok":true,"last_watermark":0})))
        }

        let (dir, key, mut scope, initial_tok) = fixture();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        scope.base_url = format!(
            "http://{}/n/{}",
            listener.local_addr().unwrap(),
            scope.alias
        );
        let shared = Arc::new(Mutex::new(ServerState {
            mode: Mode::NormalRotate,
            current: initial_tok.clone(),
            serial: 0,
            challenge: "b".repeat(64),
            audience: scope.audience.clone(),
            epoch: scope.epoch,
            horizon: scope.renewable_until,
            expiry: scope.initial_expires,
            register_hits: Vec::new(),
        }));
        let app = Router::new()
            .route("/n/:alias/v1/relay/renew-challenge", post(challenge_h))
            .route("/n/:alias/v1/relay/renew-rotate", post(rotate_h))
            .route("/n/:alias/v1/relay/register", post(register_h))
            .with_state(Arc::clone(&shared));
        let task = tokio::spawn(async move {
            let _serve_res = axum::serve(listener, app).await;
        });
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();

        // 1. Rotation 0 -> 1 + source availability + restart persistence.
        let manager = Manager::open(
            dir.path(),
            scope.clone(),
            key.clone(),
            Some(initial_tok.clone()),
        )
        .unwrap();
        manager.ensure(&transport).await.unwrap();
        let rot1 = {
            let s = manager.state.lock().await;
            assert_eq!(s.serial, 1);
            assert!(s.pending.is_none());
            assert_ne!(s.current, initial_tok);
            s.current.clone()
        };
        shared.lock().unwrap().current = rot1.clone();
        let authed = transport.with_managed_bearer(manager.source());
        authed.register().await.unwrap();
        assert_eq!(
            shared.lock().unwrap().register_hits.as_slice(),
            std::slice::from_ref(&rot1)
        );
        drop(authed);
        drop(manager);

        let manager = Manager::open(dir.path(), scope.clone(), key.clone(), None).unwrap();
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();
        {
            let s = manager.state.lock().await;
            assert_eq!(s.serial, 1);
            assert_eq!(s.current, rot1);
        }
        let authed = transport.with_managed_bearer(manager.source());
        authed.register().await.unwrap();
        assert_eq!(shared.lock().unwrap().register_hits.len(), 2);
        assert_eq!(shared.lock().unwrap().register_hits[1], rot1);
        drop(authed);

        // 2. Lost ACK committed (grace retry on pending token).
        let pending_committed = fresh();
        {
            let mut s = manager.state.lock().await;
            let p = Proof::create(
                &scope,
                &manager.signing,
                1,
                Some(("c".repeat(64), digest(&pending_committed))),
                now(),
            )
            .unwrap();
            s.pending = Some(Pending {
                credential: pending_committed.clone(),
                challenge_until: p.ts_ms + 120_000,
                proof: p,
            });
            manager.disk.save(&s).unwrap();
        }
        shared.lock().unwrap().mode = Mode::GraceRetryCommitted;
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();
        manager.ensure(&transport).await.unwrap();
        {
            let s = manager.state.lock().await;
            assert_eq!(s.serial, 2);
            assert!(s.pending.is_none());
            assert_eq!(s.current, pending_committed);
        }
        let authed = transport.with_managed_bearer(manager.source());
        authed.register().await.unwrap();
        assert_eq!(shared.lock().unwrap().register_hits[2], pending_committed);
        drop(authed);

        // 3a. Lost ACK uncommitted with SAME challenge nonce -> MUST fail closed.
        let same_nonce = "e".repeat(64);
        let pending_uncommitted = fresh();
        {
            let mut s = manager.state.lock().await;
            let p = Proof::create(
                &scope,
                &manager.signing,
                2,
                Some((same_nonce.clone(), digest(&pending_uncommitted))),
                now(),
            )
            .unwrap();
            s.pending = Some(Pending {
                credential: pending_uncommitted.clone(),
                challenge_until: p.ts_ms + 120_000,
                proof: p,
            });
            manager.disk.save(&s).unwrap();
        }
        {
            let mut srv = shared.lock().unwrap();
            srv.mode = Mode::UncommittedSameNonce;
            srv.current = pending_committed.clone();
            srv.serial = 2;
            srv.challenge = same_nonce;
        }
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();
        assert!(manager.ensure(&transport).await.is_err());
        assert!(manager.state.lock().await.pending.is_some());
        let authed = transport.with_managed_bearer(manager.source());
        let hits_before = shared.lock().unwrap().register_hits.len();
        assert!(authed.register().await.is_err());
        assert_eq!(shared.lock().unwrap().register_hits.len(), hits_before);
        drop(authed);

        // 3b. Lost ACK uncommitted with DIFFERENT challenge nonce -> clean rollback.
        {
            let mut srv = shared.lock().unwrap();
            srv.mode = Mode::UncommittedNewNonce;
            srv.challenge = "f".repeat(64);
        }
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();
        manager.ensure(&transport).await.unwrap();
        {
            let s = manager.state.lock().await;
            assert_eq!(s.serial, 2);
            assert!(s.pending.is_none());
            assert_eq!(s.current, pending_committed);
        }
        let authed = transport.with_managed_bearer(manager.source());
        authed.register().await.unwrap();
        assert_eq!(
            shared
                .lock()
                .unwrap()
                .register_hits
                .last()
                .map(String::as_str),
            Some(pending_committed.as_str())
        );
        drop(authed);

        // 4. Revoke 401 and 409 both clear ManagedBearer (fail closed).
        for revoke_mode in [Mode::Revoke401, Mode::Revoke409] {
            {
                let mut s = manager.state.lock().await;
                s.expires = now() + 60_000;
                manager.disk.save(&s).unwrap();
                manager
                    .source
                    .replace(s.current.clone(), s.expires)
                    .unwrap();
            }
            shared.lock().unwrap().mode = revoke_mode;
            let transport = RelayHttpWsTransport::new(
                scope.base_url.clone(),
                scope.project.clone(),
                scope.peer.clone(),
                scope.peer.clone(),
            )
            .unwrap();
            assert!(manager.ensure(&transport).await.is_err());
            let authed = transport.with_managed_bearer(manager.source());
            let hits_before = shared.lock().unwrap().register_hits.len();
            assert!(authed.register().await.is_err());
            assert_eq!(shared.lock().unwrap().register_hits.len(), hits_before);
        }
        task.abort();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn transient_dpapi_failure_preserves_pending_and_recovers() {
        use axum::{
            extract::State as AxumState,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };
        use std::sync::{Arc, Mutex};
        struct ServerState {
            current: String,
            expected_next: Option<String>,
            serial: u32,
            audience: String,
            epoch: u32,
            horizon: u64,
            expiry: u64,
        }
        async fn rotate_h(
            AxumState(st): AxumState<Arc<Mutex<ServerState>>>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|x| x.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned);
            let req_serial = body.get("serial").and_then(Value::as_u64);
            let mut s = st.lock().unwrap();
            // First commit on current generation.
            if req_serial == Some(u64::from(s.serial))
                && auth.as_deref() == Some(s.current.as_str())
            {
                if let Some(next_tok) = s.expected_next.take() {
                    let next_serial = s.serial + 1;
                    s.current = next_tok;
                    s.serial = next_serial;
                    s.expiry = now() + ACCESS_MS;
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "status": 200,
                            "audience": s.audience,
                            "epoch": s.epoch,
                            "serial": next_serial,
                            "expires": s.expiry,
                            "renewable_until": s.horizon,
                            "retry": false
                        })),
                    );
                }
            }
            // Idempotent replay on already-committed generation: reject old token,
            // accept committed pending token with retry=true.
            if s.serial > 0
                && req_serial == Some(u64::from(s.serial - 1))
                && auth.as_deref() == Some(s.current.as_str())
            {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "status": 200,
                        "audience": s.audience,
                        "epoch": s.epoch,
                        "serial": s.serial,
                        "expires": s.expiry,
                        "renewable_until": s.horizon,
                        "retry": true
                    })),
                );
            }
            (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})))
        }
        async fn register_h(
            AxumState(st): AxumState<Arc<Mutex<ServerState>>>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|x| x.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned);
            let s = st.lock().unwrap();
            if auth.as_deref() != Some(s.current.as_str()) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"ok":false})));
            }
            (StatusCode::OK, Json(json!({"ok":true,"last_watermark":0})))
        }

        let (dir, key, mut scope, initial_tok) = fixture();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        scope.base_url = format!(
            "http://{}/n/{}",
            listener.local_addr().unwrap(),
            scope.alias
        );
        let shared = Arc::new(Mutex::new(ServerState {
            current: initial_tok.clone(),
            expected_next: None,
            serial: 0,
            audience: scope.audience.clone(),
            epoch: scope.epoch,
            horizon: scope.renewable_until,
            expiry: scope.initial_expires,
        }));
        let app = Router::new()
            .route("/n/:alias/v1/relay/renew-rotate", post(rotate_h))
            .route("/n/:alias/v1/relay/register", post(register_h))
            .with_state(Arc::clone(&shared));
        let task = tokio::spawn(async move {
            let _serve_res = axum::serve(listener, app).await;
        });

        let manager = Manager::open_async(
            dir.path().to_path_buf(),
            scope.clone(),
            key.clone(),
            Some(initial_tok),
        )
        .await
        .unwrap();
        let pending_tok = fresh();
        shared.lock().unwrap().expected_next = Some(pending_tok.clone());
        let state_path = manager.disk.directory.join(STATE);
        {
            let mut s = manager.state.lock().await;
            let p = Proof::create(
                &scope,
                &manager.signing,
                0,
                Some(("c".repeat(64), digest(&pending_tok))),
                now(),
            )
            .unwrap();
            s.pending = Some(Pending {
                credential: pending_tok.clone(),
                challenge_until: p.ts_ms + 120_000,
                proof: p,
            });
            manager.disk.save(&s).unwrap();
        }
        let disk_before = fs::read(&state_path).unwrap();
        manager
            .source
            .replace("0".repeat(64), now() + 60_000)
            .unwrap();
        manager
            .disk
            .fail_next_dpapi_protect
            .store(true, Ordering::Release);

        let mk_transport = || {
            RelayHttpWsTransport::new(
                scope.base_url.clone(),
                scope.project.clone(),
                scope.peer.clone(),
                scope.peer.clone(),
            )
            .unwrap()
        };
        assert!(manager.ensure(&mk_transport()).await.is_err());
        assert!(!manager.disk.failed.load(Ordering::Acquire));
        assert!(manager.state.lock().await.pending.is_some());
        assert_eq!(fs::read(&state_path).unwrap(), disk_before);
        let authed = mk_transport().with_managed_bearer(manager.source());
        assert!(authed.register().await.is_err());
        drop(authed);

        // Retry on the same manager recovers cleanly without poisoning.
        manager.ensure(&mk_transport()).await.unwrap();
        {
            let s = manager.state.lock().await;
            assert_eq!(s.serial, 1);
            assert!(s.pending.is_none());
            assert_eq!(s.current, pending_tok);
        }
        let authed = mk_transport().with_managed_bearer(manager.source());
        authed.register().await.unwrap();
        drop(authed);

        // Second transient failure followed by full restart also preserves pending and recovers.
        let pending_tok_2 = fresh();
        shared.lock().unwrap().expected_next = Some(pending_tok_2.clone());
        {
            let mut s = manager.state.lock().await;
            let p = Proof::create(
                &scope,
                &manager.signing,
                1,
                Some(("d".repeat(64), digest(&pending_tok_2))),
                now(),
            )
            .unwrap();
            s.pending = Some(Pending {
                credential: pending_tok_2.clone(),
                challenge_until: p.ts_ms + 120_000,
                proof: p,
            });
            manager.disk.save(&s).unwrap();
        }
        let disk_before_2 = fs::read(&state_path).unwrap();
        manager
            .disk
            .fail_next_dpapi_protect
            .store(true, Ordering::Release);
        assert!(manager.ensure(&mk_transport()).await.is_err());
        assert_eq!(fs::read(&state_path).unwrap(), disk_before_2);
        drop(manager);

        let reopened = Manager::open_async(dir.path().to_path_buf(), scope.clone(), key, None)
            .await
            .unwrap();
        assert_eq!(
            reopened
                .state
                .lock()
                .await
                .pending
                .as_ref()
                .unwrap()
                .credential,
            pending_tok_2
        );
        reopened.ensure(&mk_transport()).await.unwrap();
        {
            let s = reopened.state.lock().await;
            assert_eq!(s.serial, 2);
            assert!(s.pending.is_none());
            assert_eq!(s.current, pending_tok_2);
        }
        let authed = mk_transport().with_managed_bearer(reopened.source());
        authed.register().await.unwrap();
        task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn open_async_and_ensure_do_not_block_tokio_runtime() {
        use super::io_trace::{Boundary, Guard};
        use axum::{
            extract::State as AxumState, http::StatusCode, response::IntoResponse, routing::post,
            Json, Router,
        };
        use std::sync::{Arc, Mutex};
        struct Srv {
            audience: String,
            epoch: u32,
            horizon: u64,
        }
        async fn challenge_h(AxumState(srv): AxumState<Arc<Mutex<Srv>>>) -> impl IntoResponse {
            let s = srv.lock().unwrap();
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "status": 200,
                    "audience": s.audience,
                    "challenge": "b".repeat(64),
                    "challenge_until": now() + 120_000,
                    "epoch": s.epoch,
                    "serial": 0,
                    "expires": now() + ACCESS_MS,
                    "renewable_until": s.horizon
                })),
            )
        }
        async fn rotate_h(AxumState(srv): AxumState<Arc<Mutex<Srv>>>) -> impl IntoResponse {
            let s = srv.lock().unwrap();
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "status": 200,
                    "audience": s.audience,
                    "epoch": s.epoch,
                    "serial": 1,
                    "expires": now() + ACCESS_MS,
                    "renewable_until": s.horizon,
                    "retry": false
                })),
            )
        }

        let (dir, key, mut scope, initial_tok) = fixture();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        scope.base_url = format!(
            "http://{}/n/{}",
            listener.local_addr().unwrap(),
            scope.alias
        );
        let srv = Arc::new(Mutex::new(Srv {
            audience: scope.audience.clone(),
            epoch: scope.epoch,
            horizon: scope.renewable_until,
        }));
        let app = Router::new()
            .route("/n/:alias/v1/relay/renew-challenge", post(challenge_h))
            .route("/n/:alias/v1/relay/renew-rotate", post(rotate_h))
            .with_state(srv);
        let server_task = tokio::spawn(async move {
            let _serve_res = axum::serve(listener, app).await;
        });

        let trace = Guard::start(dir.path());
        let manager = Manager::open_async(
            dir.path().to_path_buf(),
            scope.clone(),
            key.clone(),
            Some(initial_tok.clone()),
        )
        .await
        .unwrap();
        let transport = RelayHttpWsTransport::new(
            scope.base_url.clone(),
            scope.project.clone(),
            scope.peer.clone(),
            scope.peer.clone(),
        )
        .unwrap();
        manager.ensure(&transport).await.unwrap();
        server_task.abort();
        let rotated = {
            let state = manager.state.lock().await;
            assert_eq!(state.serial, 1);
            assert!(state.pending.is_none());
            assert_ne!(state.current, initial_tok);
            state.current.clone()
        };
        drop(manager);
        let reopened =
            Manager::open_async(dir.path().to_path_buf(), scope.clone(), key.clone(), None)
                .await
                .unwrap();
        {
            let state = reopened.state.lock().await;
            assert_eq!(state.serial, 1);
            assert!(state.pending.is_none());
            assert_eq!(state.current, rotated);
        }
        drop(reopened);
        // Prove initialization, pending and promotion saves, and restart
        // all actually ran at the synchronous boundaries, off the runtime
        // thread. An inline open or save produces a true flag instead.
        assert_eq!(
            trace.finish(),
            vec![
                (Boundary::Open, false),
                (Boundary::Save, false),
                (Boundary::Save, false),
                (Boundary::Save, false),
                (Boundary::Open, false),
            ]
        );

        // Negative control: deliberately execute the actual synchronous entry
        // points inline, on this same current-thread runtime, using only the
        // already-rotated synthetic state. The observer must flag both. This
        // demonstrates sensitivity to replacing either spawn_blocking wrapper
        // with a direct call, without a timing threshold or production mutation.
        let inline_trace = Guard::start(dir.path());
        let inline = Manager::open(dir.path(), scope, key, None).unwrap();
        {
            let state = inline.state.lock().await;
            inline.disk.save(&state).unwrap();
        }
        assert_eq!(
            inline_trace.finish(),
            vec![(Boundary::Open, true), (Boundary::Save, true)]
        );
    }
}
