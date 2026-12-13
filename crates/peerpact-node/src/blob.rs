//! Content-addressed blob storage on disk (spec §7.4).
//!
//! A blob is named by its BLAKE3 hex digest, so two peers that send the same
//! attachment store one copy and a re-send is a no-op. Writes are atomic: the
//! bytes land in a temporary file inside the same directory and are then renamed,
//! so a crash mid-write can never leave a truncated blob under the real hash.

use std::path::{Path, PathBuf};

use peerpact_proto::{chunk_hash, ErrorCode, ProtoError};

/// The on-disk blob store.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    /// Open (or create) a store rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PathEscape`] when the directory cannot be created.
    pub fn open(root: &Path) -> Result<Self, ProtoError> {
        std::fs::create_dir_all(root).map_err(|e| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("cannot create blob root {}: {e}", root.display()),
            )
        })?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// The root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where a digest lives on disk.
    #[must_use]
    pub fn path_for(&self, hash: &str) -> PathBuf {
        self.root.join(hash)
    }

    /// Store `bytes` under their own digest and return it.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when the file cannot be written.
    pub fn put(&self, bytes: &[u8]) -> Result<String, ProtoError> {
        let hash = chunk_hash(bytes);
        let final_path = self.path_for(&hash);
        if final_path.exists() {
            return Ok(hash);
        }
        let tmp = self.root.join(format!(".{hash}.tmp"));
        std::fs::write(&tmp, bytes).map_err(|e| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("cannot write {}: {e}", tmp.display()),
            )
        })?;
        std::fs::rename(&tmp, &final_path).map_err(|e| {
            // Leave the temporary file behind on failure; it is inside the blob
            // root and the next `put` of the same hash overwrites it.
            let _tmp_cleanup_failed = std::fs::remove_file(&tmp).is_err();
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("cannot publish {}: {e}", final_path.display()),
            )
        })?;
        Ok(hash)
    }

    /// Read a blob back and verify it still hashes to its name.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::HashMismatch`] when the blob is absent or corrupt.
    pub fn get(&self, hash: &str) -> Result<Vec<u8>, ProtoError> {
        let path = self.path_for(hash);
        let bytes = std::fs::read(&path).map_err(|e| {
            ProtoError::new(
                ErrorCode::HashMismatch,
                format!("cannot read blob {hash}: {e}"),
            )
        })?;
        let actual = chunk_hash(&bytes);
        if actual != hash {
            return Err(ProtoError::new(
                ErrorCode::HashMismatch,
                format!("blob {hash} now hashes to {actual}"),
            ));
        }
        Ok(bytes)
    }

    /// Whether a blob is present.
    #[must_use]
    pub fn contains(&self, hash: &str) -> bool {
        self.path_for(hash).is_file()
    }

    /// Every blob digest in the store, sorted.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::PathEscape`] when the directory cannot be read.
    pub fn list(&self) -> Result<Vec<String>, ProtoError> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&self.root).map_err(|e| {
            ProtoError::new(
                ErrorCode::PathEscape,
                format!("cannot read {}: {e}", self.root.display()),
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                ProtoError::new(ErrorCode::PathEscape, format!("directory entry: {e}"))
            })?;
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            out.push(name);
        }
        out.sort();
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn put_then_get_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let hash = store.put(b"hello blob").unwrap();
        assert_eq!(hash, chunk_hash(b"hello blob"));
        assert_eq!(store.get(&hash).unwrap(), b"hello blob");
        assert!(store.contains(&hash));
    }

    #[test]
    fn duplicate_put_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let first = store.put(b"same").unwrap();
        let second = store.put(b"same").unwrap();
        assert_eq!(first, second);
        assert_eq!(store.list().unwrap(), vec![first]);
    }

    #[test]
    fn corrupt_blob_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let hash = store.put(b"original").unwrap();
        std::fs::write(store.path_for(&hash), b"tampered").unwrap();
        let err = store.get(&hash).unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn missing_blob_is_a_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let err = store.get("deadbeef").unwrap_err();
        assert_eq!(err.code, ErrorCode::HashMismatch);
    }

    #[test]
    fn temporary_files_are_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        store.put(b"x").unwrap();
        std::fs::write(dir.path().join(".pending.tmp"), b"y").unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
    }
}
