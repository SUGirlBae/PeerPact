//! Bounded, opt-in durable state for the standalone relay on Unix local disks.
//! Only sealed frames, routing state and public keys are persisted. The file
//! checksum detects accidental corruption, not tampering by a local operator.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::hash::Hash;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use super::{
    fingerprint_from_pubkey, validate_ident, Mailbox, RelayError, RelayInner, MAILBOX_CAPACITY,
};

const MAGIC: &[u8] = b"PEERPACT-RELAY-STATE-V1";
const LIMIT: usize = 64 * 1024 * 1024;
const HEADER_LEN: usize = MAGIC.len() + 1 + 64 + 1;
const STATE_FILE: &str = "state.v1";
const LOCK_FILE: &str = "state.lock";

type Key = (String, String);

#[derive(Serialize)]
struct SnapshotRef<'a> {
    watermarks: Vec<(&'a Key, &'a u64)>,
    mailboxes: Vec<(&'a Key, &'a Mailbox)>,
    delivered: Vec<(&'a Key, &'a u64)>,
    pins: Vec<(&'a Key, &'a [u8; 32])>,
    // Old snapshots contain no field. Non-opted projects retain the old
    // serialized shape so a legacy relay does not silently adopt an archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    archive: Option<&'a crate::archive::ArchiveJournal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    watermarks: Vec<(Key, u64)>,
    mailboxes: Vec<(Key, Mailbox)>,
    delivered: Vec<(Key, u64)>,
    pins: Vec<(Key, [u8; 32])>,
    #[serde(default)]
    archive: Option<crate::archive::ArchiveJournal>,
}

impl<'a> From<&'a RelayInner> for SnapshotRef<'a> {
    fn from(inner: &'a RelayInner) -> Self {
        Self {
            watermarks: inner.watermarks.iter().collect(),
            mailboxes: inner.mailboxes.iter().collect(),
            delivered: inner.delivered_watermarks.iter().collect(),
            pins: inner.pinned_pubkeys.iter().collect(),
            archive: inner.archive.as_ref(),
        }
    }
}

fn unique<K: Eq + Hash, V>(items: Vec<(K, V)>) -> io::Result<HashMap<K, V>> {
    let expected = items.len();
    let map: HashMap<_, _> = items.into_iter().collect();
    if map.len() != expected {
        return Err(invalid("duplicate durable relay state key"));
    }
    Ok(map)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Snapshot {
    fn into_inner(self) -> io::Result<RelayInner> {
        let inner = RelayInner {
            watermarks: unique(self.watermarks)?,
            mailboxes: unique(self.mailboxes)?,
            delivered_watermarks: unique(self.delivered)?,
            pinned_pubkeys: unique(self.pins)?,
            archive: self.archive,
            log: Vec::new(),
        };
        for key in inner.watermarks.keys().chain(inner.mailboxes.keys()) {
            if validate_ident(&key.0).is_err() || validate_ident(&key.1).is_err() {
                return Err(invalid("invalid durable relay identifier"));
            }
        }
        for key in inner
            .delivered_watermarks
            .keys()
            .chain(inner.pinned_pubkeys.keys())
        {
            if !inner.mailboxes.contains_key(key) {
                return Err(invalid("orphan durable mailbox metadata"));
            }
        }
        for (key, pk) in &inner.pinned_pubkeys {
            if fingerprint_from_pubkey(pk) != key.1
                || ed25519_dalek::VerifyingKey::from_bytes(pk).is_err()
            {
                return Err(invalid("invalid durable relay public pin"));
            }
        }
        for (key, mailbox) in &inner.mailboxes {
            let acked = inner.delivered_watermarks.get(key).copied().unwrap_or(0);
            if mailbox.frames.len() > MAILBOX_CAPACITY
                || mailbox.next_delivery_seq.checked_sub(acked) != Some(mailbox.frames.len() as u64)
            {
                return Err(invalid("invalid durable mailbox bounds"));
            }
            for (offset, frame) in mailbox.frames.iter().enumerate() {
                let expected = acked.checked_add(offset as u64 + 1);
                let sender_key = (frame.project_id.clone(), frame.peer.clone());
                if Some(frame.delivery_seq) != expected
                    || frame.project_id != key.0
                    || frame.watermark == 0
                    || inner.watermarks.get(&sender_key).copied().unwrap_or(0) < frame.watermark
                    || frame.is_empty()
                    || blake3::hash(&frame.ciphertext).to_hex().as_str() != frame.ciphertext_hash
                {
                    return Err(invalid("invalid durable mailbox frame"));
                }
            }
        }
        if let Some(archive) = &inner.archive {
            archive.validate_against(&inner)?;
        }
        Ok(inner)
    }
}

/// Limit memory/disk amplification. A rejected capacity mutation writes nothing.
struct BoundedBytes {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::Error::other("durable relay capacity exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct DurableStore {
    directory: PathBuf,
    // Held for the lifetime of all Relay clones; the OS releases it on exit.
    _lock: File,
    unavailable: AtomicBool,
    limit: usize,
}

fn private_regular(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
        return Err(invalid("unsafe durable relay state file"));
    }
    Ok(())
}

impl DurableStore {
    pub(super) fn open(directory: &Path) -> io::Result<(Self, RelayInner)> {
        if !directory.exists() {
            match DirBuilder::new().mode(0o700).create(directory) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(invalid(
                "durable relay state directory must be private (0700) and non-linked",
            ));
        }
        let directory = directory.canonicalize()?;
        // A newly created state directory must itself survive a crash. Sync
        // its parent before accepting any persistent mutation.
        let parent = directory
            .parent()
            .ok_or_else(|| invalid("invalid state directory"))?;
        File::open(parent)?.sync_all()?;
        let lock_path = directory.join(LOCK_FILE);
        let state_path = directory.join(STATE_FILE);
        // A missing lock beside an existing snapshot can mean an operator
        // unlinked an active process's lock. Do not create a second writer.
        if fs::symlink_metadata(&state_path).is_ok()
            && matches!(fs::symlink_metadata(&lock_path), Err(ref err) if err.kind() == io::ErrorKind::NotFound)
        {
            return Err(invalid("durable relay lock missing; refusing to reset"));
        }
        let (lock, first_start) = match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
        {
            Ok(lock) => (lock, true),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                private_regular(&lock_path)?;
                (
                    OpenOptions::new().read(true).write(true).open(&lock_path)?,
                    false,
                )
            }
            Err(err) => return Err(err),
        };
        fs4::FileExt::try_lock(&lock).map_err(io::Error::from)?;
        lock.sync_all()?;
        let store = Self {
            directory,
            _lock: lock,
            unavailable: AtomicBool::new(false),
            limit: LIMIT,
        };
        let inner = match fs::symlink_metadata(&state_path) {
            Ok(_) => {
                private_regular(&state_path)?;
                let mut data = Vec::new();
                File::open(&state_path)?
                    .take(LIMIT as u64 + 1)
                    .read_to_end(&mut data)?;
                Self::decode(&data)?
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound && first_start => {
                let inner = RelayInner::default();
                store
                    .save(&inner)
                    .map_err(|_| io::Error::other("could not initialize durable relay state"))?;
                inner
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(invalid("durable relay state missing; refusing to reset"));
            }
            Err(err) => return Err(err),
        };
        Ok((store, inner))
    }

    fn decode(data: &[u8]) -> io::Result<RelayInner> {
        if data.len() > LIMIT {
            return Err(invalid("durable relay state exceeds size limit"));
        }
        let mut parts = data.splitn(3, |byte| *byte == b'\n');
        if parts.next() != Some(MAGIC) {
            return Err(invalid("unknown durable relay snapshot version"));
        }
        let digest = parts
            .next()
            .ok_or_else(|| invalid("missing durable relay checksum"))?;
        let payload = parts
            .next()
            .ok_or_else(|| invalid("missing durable relay payload"))?;
        if blake3::hash(payload).to_hex().as_bytes() != digest {
            return Err(invalid("durable relay checksum mismatch"));
        }
        let snapshot: Snapshot = serde_json::from_slice(payload)
            .map_err(|_| invalid("invalid durable relay snapshot"))?;
        snapshot.into_inner()
    }

    pub(super) fn check(&self) -> Result<(), RelayError> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(RelayError::StorageUnavailable);
        }
        Ok(())
    }

    pub(super) fn save(&self, inner: &RelayInner) -> Result<(), RelayError> {
        self.check()?;
        let mut output = BoundedBytes {
            bytes: Vec::new(),
            limit: self.limit - HEADER_LEN,
            exceeded: false,
        };
        if serde_json::to_writer(&mut output, &SnapshotRef::from(inner)).is_err() {
            if output.exceeded {
                return Err(RelayError::StorageFull);
            }
            self.unavailable.store(true, Ordering::Release);
            return Err(RelayError::StorageUnavailable);
        }
        if self.replace(&output.bytes).is_err() {
            // A rename followed by failed directory sync is ambiguous: do not
            // acknowledge the mutation or attempt subsequent writes until restart.
            self.unavailable.store(true, Ordering::Release);
            return Err(RelayError::StorageUnavailable);
        }
        Ok(())
    }

    fn replace(&self, payload: &[u8]) -> io::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(&self.directory)?;
        temp.write_all(MAGIC)?;
        temp.write_all(b"\n")?;
        temp.write_all(blake3::hash(payload).to_hex().as_bytes())?;
        temp.write_all(b"\n")?;
        temp.write_all(payload)?;
        temp.as_file().sync_all()?;
        temp.persist(self.directory.join(STATE_FILE))
            .map_err(|err| err.error)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::{Relay, RelayAuthConfig};

    fn auth() -> RelayAuthConfig {
        RelayAuthConfig {
            require_peer_auth: true,
            bearer_token: Some("not-persisted-bearer".into()),
        }
    }

    #[test]
    fn durable_lock_excludes_second_writer_and_reopens_after_drop() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        relay.register_in("p1", "bob").unwrap();
        relay.submit("p1", "alice", "bob", 1, b"opaque").unwrap();
        assert!(Relay::with_persistence(auth(), &dir).is_err());
        let bytes = fs::read(dir.join(STATE_FILE)).unwrap();
        assert!(!bytes
            .windows(b"not-persisted-bearer".len())
            .any(|window| window == b"not-persisted-bearer"));
        drop(relay);
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        assert_eq!(
            relay.drain_in("p1", "bob").unwrap()[0].ciphertext,
            b"opaque"
        );
    }

    #[test]
    fn corrupt_or_missing_snapshot_fails_closed_without_overwrite() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        relay.register_in("p1", "bob").unwrap();
        drop(relay);
        let path = dir.join(STATE_FILE);
        let mut data = fs::read(&path).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        fs::write(&path, &data).unwrap();
        assert!(Relay::with_persistence(auth(), &dir).is_err());
        assert_eq!(fs::read(&path).unwrap(), data);
        fs::remove_file(&path).unwrap();
        assert!(Relay::with_persistence(auth(), &dir).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn checksummed_but_invalid_mailbox_state_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let (store, mut inner) = DurableStore::open(&dir).unwrap();
        inner.mailboxes.insert(
            ("p1".into(), "bob".into()),
            Mailbox {
                frames: Vec::new(),
                next_delivery_seq: 1,
            },
        );
        // The checksum is valid, but one assigned unacknowledged delivery is missing.
        store.save(&inner).unwrap();
        drop(store);
        assert!(Relay::with_persistence(auth(), &dir).is_err());
    }

    #[test]
    fn missing_lock_and_symlinked_state_directory_are_refused() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        let alias = temp.path().join("alias");
        symlink(&dir, &alias).unwrap();
        assert!(Relay::with_persistence(auth(), &alias).is_err());
        drop(relay);
        fs::remove_file(dir.join(LOCK_FILE)).unwrap();
        assert!(Relay::with_persistence(auth(), &dir).is_err());
        assert!(!dir.join(LOCK_FILE).exists());
    }

    #[test]
    fn io_failure_refuses_mutation_and_prevents_further_reads_or_writes() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        relay.register_in("p1", "bob").unwrap();
        relay.submit("p1", "alice", "bob", 1, b"first").unwrap();
        // Simulate an atomic replace failure, without touching other data.
        let path = dir.join(STATE_FILE);
        let backup = dir.join("test-backup");
        fs::rename(&path, &backup).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(
            relay.submit("p1", "alice", "bob", 2, b"second"),
            Err(RelayError::StorageUnavailable)
        );
        assert_eq!(relay.watermark("p1", "alice"), 1);
        assert_eq!(
            relay.ack_in("p1", "bob", 1),
            Err(RelayError::StorageUnavailable)
        );
        assert_eq!(
            relay.drain_in("p1", "bob"),
            Err(RelayError::StorageUnavailable)
        );
        drop(relay);
        fs::remove_dir(&path).unwrap();
        fs::rename(&backup, &path).unwrap();
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        assert_eq!(relay.drain_in("p1", "bob").unwrap().len(), 1);
        assert_eq!(
            relay
                .submit("p1", "alice", "bob", 2, b"second")
                .unwrap()
                .delivery_seq,
            2
        );
    }

    #[test]
    fn durable_capacity_refusal_preserves_state_and_allows_retry_after_ack() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("state");
        let mut relay = Relay::with_persistence(auth(), &dir).unwrap();
        relay.register_in("p1", "bob").unwrap();
        let ciphertext = vec![0xab; 256];
        let first = relay.submit("p1", "alice", "bob", 1, &ciphertext).unwrap();
        let path = dir.join(STATE_FILE);
        let before = fs::read(&path).unwrap();
        // Exercise the same bounded serialization path at a tiny quota so
        // CI does not allocate or rewrite a 64 MiB snapshot hundreds of times.
        std::sync::Arc::get_mut(relay.durable.as_mut().unwrap())
            .unwrap()
            .limit = before.len() + 100;
        assert_eq!(
            relay.submit("p1", "alice", "bob", 2, &ciphertext),
            Err(RelayError::StorageFull)
        );
        assert_eq!(relay.watermark("p1", "alice"), 1);
        assert_eq!(relay.drain_in("p1", "bob").unwrap(), vec![first]);
        assert_eq!(fs::read(&path).unwrap(), before);
        relay.ack_in("p1", "bob", 1).unwrap();
        let accepted = relay.submit("p1", "alice", "bob", 2, &ciphertext).unwrap();
        assert_eq!(accepted.delivery_seq, 2);
        drop(relay);
        let relay = Relay::with_persistence(auth(), &dir).unwrap();
        assert_eq!(relay.drain_in("p1", "bob").unwrap(), vec![accepted]);
    }

    #[test]
    fn bounded_writer_rejects_without_consuming_remaining_space() {
        let mut writer = BoundedBytes {
            bytes: Vec::new(),
            limit: 4,
            exceeded: false,
        };
        writer.write_all(b"ab").unwrap();
        assert!(writer.write_all(b"cde").is_err());
        assert!(writer.exceeded);
        assert_eq!(writer.bytes, b"ab");
    }
}
