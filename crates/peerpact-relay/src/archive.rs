//! Experimental opt-in opaque **transport** retention. This is not a
//! project-event backup or fresh-device restore protocol. Never decrypt,
//! reinterpret, replay or log archived payloads.
use serde::{Deserialize, Serialize};
use std::io;

use crate::{validate_ident, Forwarded, RelayError};

const DAY_MS: u64 = 86_400_000;
const MAX_DAYS: u8 = 30;
const MAX_FRAMES: usize = 4096;
const MAX_BYTES: usize = 4 * 1024 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// One explicitly opted-in transport archive project and bounded retention.
/// Selecting a relay or knowing its shared bearer is not archive consent.
/// The operator must obtain participant consent separately before enabling
/// this experimental profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivePolicy {
    project_id: String,
    retention_days: u8,
    max_frames: usize,
    max_ciphertext_bytes: usize,
}

impl ArchivePolicy {
    /// Construct a bounded one-project retention policy. Raw ciphertext limit
    /// is separate from the existing overall serialized durable snapshot cap.
    ///
    /// # Errors
    /// Invalid project, retention length, or frame/byte bounds.
    pub fn new(
        project_id: &str,
        retention_days: u8,
        max_frames: usize,
        max_ciphertext_bytes: usize,
    ) -> io::Result<Self> {
        if validate_ident(project_id).is_err()
            || !(1..=MAX_DAYS).contains(&retention_days)
            || !(1..=MAX_FRAMES).contains(&max_frames)
            || !(1..=MAX_BYTES).contains(&max_ciphertext_bytes)
        {
            return Err(invalid("invalid opaque archive policy"));
        }
        Ok(Self {
            project_id: project_id.to_owned(),
            retention_days,
            max_frames,
            max_ciphertext_bytes,
        })
    }

    /// The only project eligible for retention.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    #[cfg(any(unix, test))]
    fn validate(&self) -> io::Result<()> {
        Self::new(
            &self.project_id,
            self.retention_days,
            self.max_frames,
            self.max_ciphertext_bytes,
        )
        .map(|_| ())
    }

    fn ttl_ms(&self) -> u64 {
        u64::from(self.retention_days) * DAY_MS
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveRecord {
    recipient: String,
    accepted_at_ms: u64,
    frame: Forwarded,
}

// Never put a frame or endpoint into Debug output of archive state.
impl std::fmt::Debug for ArchiveRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveRecord")
            .field("accepted_at_ms", &self.accepted_at_ms)
            .field("ciphertext_len", &self.frame.ciphertext.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveJournal {
    pub(crate) policy: ArchivePolicy,
    last_clock_ms: u64,
    records: Vec<ArchiveRecord>,
}

impl ArchiveJournal {
    #[cfg(any(unix, test))]
    pub(crate) fn new(policy: ArchivePolicy, now: u64) -> io::Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            last_clock_ms: now,
            records: Vec::new(),
        })
    }

    // Only used after read and validation of the complete durable snapshot.
    #[cfg(unix)]
    pub(crate) fn validate_against(&self, inner: &crate::RelayInner) -> io::Result<()> {
        self.policy.validate()?;
        if self.records.len() > self.policy.max_frames {
            return Err(invalid("archive frame quota violated"));
        }
        let mut sender_ids = std::collections::HashSet::new();
        let mut deliveries = std::collections::HashSet::new();
        let mut content_ids = std::collections::HashSet::new();
        let mut prior_ts = 0;
        let mut bytes = 0usize;
        for record in &self.records {
            let frame = &record.frame;
            let sender = (frame.project_id.clone(), frame.peer.clone());
            let recipient = (frame.project_id.clone(), record.recipient.clone());
            bytes = bytes
                .checked_add(frame.ciphertext.len())
                .ok_or_else(|| invalid("archive byte quota overflow"))?;
            let valid = frame.project_id == self.policy.project_id
                && validate_ident(&record.recipient).is_ok()
                && validate_ident(&frame.peer).is_ok()
                && frame.watermark > 0
                && frame.delivery_seq > 0
                && record.accepted_at_ms >= prior_ts
                && record.accepted_at_ms <= self.last_clock_ms
                && !frame.is_empty()
                && blake3::hash(&frame.ciphertext).to_hex().as_str() == frame.ciphertext_hash
                && inner.pinned_pubkeys.contains_key(&sender)
                && inner.pinned_pubkeys.contains_key(&recipient)
                && inner.watermarks.get(&sender).copied().unwrap_or(0) >= frame.watermark
                && inner
                    .mailboxes
                    .get(&recipient)
                    .is_some_and(|mailbox| mailbox.next_delivery_seq >= frame.delivery_seq)
                && sender_ids.insert((frame.peer.as_str(), frame.watermark))
                && deliveries.insert((record.recipient.as_str(), frame.delivery_seq))
                && content_ids.insert((
                    frame.peer.as_str(),
                    record.recipient.as_str(),
                    frame.ciphertext_hash.as_str(),
                ));
            if !valid || bytes > self.policy.max_ciphertext_bytes {
                return Err(invalid("invalid opaque archive record"));
            }
            prior_ts = record.accepted_at_ms;
        }
        Ok(())
    }

    fn retained(&self, record: &ArchiveRecord, now: u64) -> bool {
        now.saturating_sub(record.accepted_at_ms) < self.policy.ttl_ms()
    }

    // Plan on a clone before committing a mailbox mutation. Invalid clock
    // freezes the archive rather than extending retention or deleting using
    // an ambiguous timestamp. Capacity refusal does not alter original state.
    pub(crate) fn plan_append(
        &self,
        frame: &Forwarded,
        recipient: &str,
        now: u64,
    ) -> Result<Self, RelayError> {
        if now < self.last_clock_ms || frame.project_id != self.policy.project_id {
            return Err(RelayError::StorageUnavailable);
        }
        let mut next = self.clone();
        next.records.retain(|record| self.retained(record, now));
        // A sender may retry the identical sealed payload with a new transport
        // watermark after a lost response. Keep the first archive record,
        // even if the mailbox must carry the retry. This is exact ciphertext
        // dedup, not a claim to know an encrypted logical Board message ID.
        if let Some(existing) = next.records.iter().find(|entry| {
            entry.frame.peer == frame.peer
                && entry.recipient == recipient
                && entry.frame.ciphertext_hash == frame.ciphertext_hash
        }) {
            if existing.frame.ciphertext != frame.ciphertext {
                return Err(RelayError::StorageUnavailable);
            }
            next.last_clock_ms = now;
            return Ok(next);
        }
        let bytes = next
            .records
            .iter()
            .try_fold(frame.ciphertext.len(), |total, entry| {
                total.checked_add(entry.frame.ciphertext.len())
            })
            .ok_or(RelayError::StorageFull)?;
        if next.records.len() >= self.policy.max_frames || bytes > self.policy.max_ciphertext_bytes
        {
            return Err(RelayError::StorageFull);
        }
        next.last_clock_ms = now;
        next.records.push(ArchiveRecord {
            recipient: recipient.to_owned(),
            accepted_at_ms: now,
            frame: frame.clone(),
        });
        Ok(next)
    }

    /// Only returns changed state when an expiry is due; idle maintenance
    /// never re-writes unchanged snapshots. Persist under relay transaction.
    pub(crate) fn plan_prune(&self, now: u64) -> Result<Option<Self>, RelayError> {
        if now < self.last_clock_ms {
            return Err(RelayError::StorageUnavailable);
        }
        // Records are append-only in monotonic server-clock order. Avoid
        // copying an idle archive when nothing has expired.
        if self
            .records
            .first()
            .is_none_or(|record| self.retained(record, now))
        {
            return Ok(None);
        }
        let mut next = self.clone();
        next.records.retain(|record| self.retained(record, now));
        next.last_clock_ms = now;
        Ok(Some(next))
    }

    #[cfg(unix)]
    pub(crate) fn count(&self) -> usize {
        self.records.len()
    }
}

#[cfg(unix)]
pub(crate) mod local_export {
    use super::*;
    use crate::durable::DurableStore;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    // Local filesystem authority is the authority here, not a relay client's
    // bearer or a remote grant. This time/scope/destination fence prevents
    // accidental whole-server export. A local administrator can still read
    // their own private state; this file is not a remote security credential.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Grant {
        operation: String,
        project_id: String,
        state_dir: PathBuf,
        output: PathBuf,
        issued_ms: u64,
        expires_ms: u64,
    }

    #[derive(Serialize)]
    struct Export<'a> {
        format: &'static str,
        exported_at_ms: u64,
        journal: &'a ArchiveJournal,
    }

    const MAX_GRANT_LEN: u64 = 4096;
    const MAX_GRANT_MS: u64 = 60 * 60 * 1000;
    const MAX_EXPORT_BYTES: usize = 12 * 1024 * 1024;

    fn read_grant(path: &Path) -> io::Result<Grant> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.len() > MAX_GRANT_LEN
        {
            return Err(invalid("unsafe local archive grant"));
        }
        let file = File::open(path)?;
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino())
            || !opened.is_file()
            || opened.mode() & 0o077 != 0
            || opened.nlink() != 1
        {
            return Err(invalid("archive grant changed while opening"));
        }
        let mut raw = Vec::new();
        file.take(MAX_GRANT_LEN + 1).read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_GRANT_LEN {
            return Err(invalid("archive grant too large"));
        }
        serde_json::from_slice(&raw).map_err(|_| invalid("invalid local archive grant"))
    }

    pub(crate) fn export(
        state_dir: &Path,
        project: &str,
        grant_file: &Path,
        output: &Path,
        now: u64,
    ) -> io::Result<usize> {
        if !state_dir.is_absolute()
            || !grant_file.is_absolute()
            || !output.is_absolute()
            || validate_ident(project).is_err()
        {
            return Err(invalid("invalid local archive export scope"));
        }
        let grant = read_grant(grant_file)?;
        let duration = grant.expires_ms.saturating_sub(grant.issued_ms);
        if grant.operation != "opaque_transport_archive_export"
            || grant.project_id != project
            || grant.state_dir != state_dir
            || grant.output != output
            || !(1..=MAX_GRANT_MS).contains(&duration)
            || now < grant.issued_ms
            || now >= grant.expires_ms
        {
            return Err(invalid("archive grant scope or time refused"));
        }

        // Require a dedicated canonical private destination outside the state
        // directory itself, and never overwrite an existing file.
        let parent = output
            .parent()
            .ok_or_else(|| invalid("invalid archive output"))?;
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir()
            || meta.mode() & 0o077 != 0
            || parent.canonicalize()? != parent
            || state_dir.canonicalize()? != state_dir
            || output.starts_with(state_dir)
            || fs::symlink_metadata(output).is_ok()
        {
            return Err(invalid("unsafe archive export destination"));
        }
        if !state_dir.join("state.v1").exists() || !state_dir.join("state.lock").exists() {
            return Err(invalid("no existing durable relay state"));
        }
        // The durable state's lifetime lock is exclusive. A running server
        // cannot be exported by this command. No relay or listener is started.
        let (store, mut inner) = DurableStore::open(state_dir)?;
        let archive = inner
            .archive
            .as_ref()
            .ok_or_else(|| invalid("archive disabled"))?;
        if archive.policy.project_id() != project {
            return Err(invalid("archive project mismatch"));
        }
        if let Some(pruned) = archive.plan_prune(now).map_err(io::Error::other)? {
            inner.archive = Some(pruned);
            store.save(&inner).map_err(io::Error::other)?;
        }
        let archive = inner
            .archive
            .as_ref()
            .ok_or_else(|| invalid("archive missing"))?;
        let bytes = serde_json::to_vec(&Export {
            format: "peerpact-opaque-transport-archive-v1",
            exported_at_ms: now,
            journal: archive,
        })
        .map_err(|_| invalid("archive export serialization failed"))?;
        if bytes.len() > MAX_EXPORT_BYTES {
            return Err(invalid("archive export too large"));
        }
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(output).map_err(|error| error.error)?;
        File::open(parent)?.sync_all()?;
        Ok(archive.count())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn frame(seq: u64, bytes: &[u8]) -> Forwarded {
        Forwarded::new(
            "test".into(),
            "alice".into(),
            seq,
            blake3::hash(bytes).to_hex().to_string(),
            bytes.to_vec(),
        )
        .with_delivery_seq(seq)
    }

    #[test]
    fn archive_expiry_and_quota_are_bounded_and_clock_rollback_refused() {
        let original =
            ArchiveJournal::new(ArchivePolicy::new("test", 1, 1, 2).unwrap(), 10).unwrap();
        let accepted = original.plan_append(&frame(1, &[1, 2]), "bob", 20).unwrap();
        assert!(original.records.is_empty());
        assert!(matches!(
            accepted.plan_append(&frame(2, &[3]), "bob", 21),
            Err(RelayError::StorageFull)
        ));
        assert!(matches!(
            accepted.plan_prune(19),
            Err(RelayError::StorageUnavailable)
        ));
        assert!(accepted.plan_prune(20 + DAY_MS - 1).unwrap().is_none());
        let expired = accepted.plan_prune(20 + DAY_MS).unwrap().unwrap();
        assert!(expired.records.is_empty());
        assert_eq!(accepted.records.len(), 1);
        assert_eq!(
            expired
                .plan_append(&frame(2, &[3]), "bob", 20 + DAY_MS)
                .unwrap()
                .records
                .len(),
            1
        );
    }

    #[test]
    fn archive_same_sealed_ciphertext_retry_retains_first_record() {
        let original =
            ArchiveJournal::new(ArchivePolicy::new("test", 1, 1, 2).unwrap(), 10).unwrap();
        let first = original.plan_append(&frame(1, &[8, 9]), "bob", 20).unwrap();
        let retried = first.plan_append(&frame(2, &[8, 9]), "bob", 21).unwrap();
        assert_eq!(retried.records.len(), 1);
        assert_eq!(retried.records[0].frame.watermark, 1);
        assert_eq!(retried.records[0].accepted_at_ms, 20);
        assert_eq!(retried.last_clock_ms, 21);
        assert!(matches!(
            retried.plan_append(&frame(3, &[8, 9]), "charlie", 22),
            Err(RelayError::StorageFull)
        ));
    }
}
