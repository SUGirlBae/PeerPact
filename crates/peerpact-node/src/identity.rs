//! On-disk device identity.
//!
//! The node's identity is an Ed25519 signing key and an X25519 static key. Until
//! now the node generated one, read the fingerprint off it and threw the secrets
//! away, which meant it could never sign anything: a peer could not distinguish it
//! from an impostor claiming the same fingerprint.
//!
//! The file is `identity.key` under the data directory, holding hex-encoded
//! secrets, one per line:
//!
//! ```text
//! version=1
//! signing=<64 hex>
//! static=<64 hex>
//! fingerprint=<8 hex>
//! ```
//!
//! On Unix the file is created with mode `0600` and its directory with `0700`
//! before the secrets are written, so there is no window in which the key is
//! group- or world-readable. The fingerprint is stored as well as derived: it is
//! cheap to recompute, but having it in the file makes a mismatch between the key
//! and the `local_device` record an obvious error instead of a silent re-pin.

use std::path::{Path, PathBuf};

use peerpact_crypto::{Identity, IdentityError};

/// File name under the data directory.
pub const IDENTITY_FILE: &str = "identity.key";

/// The `local_device` key mirroring the fingerprint, kept for back-compatibility
/// with replicas created before the keypair was persisted.
pub const DEVICE_FP_KEY: &str = "device_fp";

/// A failure loading or storing the identity.
#[derive(Debug, thiserror::Error)]
pub enum IdentityFileError {
    /// The directory or file could not be read or written.
    #[error("identity file io: {0}")]
    Io(String),
    /// The file was not in the expected format.
    #[error("identity file is malformed: {0}")]
    Malformed(String),
    /// A key in the file was invalid.
    #[error("identity file holds a bad key: {0}")]
    Key(#[from] IdentityError),
}

/// Where the identity file lives for a given data directory.
#[must_use]
pub fn identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join(IDENTITY_FILE)
}

/// Load the identity at `path`, or generate and save one if it does not exist.
///
/// Returns the identity and its fingerprint hex.
///
/// # Errors
///
/// Returns [`IdentityFileError`] when the file exists but cannot be read, parsed
/// or decrypted into a key. A corrupt identity file is *not* silently replaced: an
/// identity that quietly changes is worse than a node that refuses to start,
/// because every existing pin would silently stop matching.
pub fn load_or_create(path: &Path) -> Result<(Identity, String), IdentityFileError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(IdentityFileError::Io(format!(
                    "identity path is not a regular file: {}",
                    path.display()
                )));
            }
            #[cfg(windows)]
            crate::win_acl::reject_reparse_point(path)
                .map_err(|err| IdentityFileError::Io(format!("identity path: {err}")))?;
            return load(path);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(IdentityFileError::Io(format!(
                "identity path metadata: {err}"
            )));
        }
    }
    let identity = Identity::generate();
    let fingerprint = identity.fingerprint().to_hex();
    save(path, &identity)?;
    Ok((identity, fingerprint))
}

/// Load an identity from `path`.
///
/// # Errors
///
/// Returns [`IdentityFileError::Io`] when the file cannot be read,
/// [`IdentityFileError::Malformed`] when it is not in the documented format, and
/// [`IdentityFileError::Key`] when a key does not decode.
pub fn load(path: &Path) -> Result<(Identity, String), IdentityFileError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(IdentityFileError::Io(format!(
                    "identity path is not a regular file: {}",
                    path.display()
                )));
            }
            #[cfg(windows)]
            crate::win_acl::reject_reparse_point(path)
                .map_err(|err| IdentityFileError::Io(format!("identity path: {err}")))?;
        }
        Err(err) => {
            return Err(IdentityFileError::Io(format!(
                "identity path metadata: {err}"
            )));
        }
    }
    let text = std::fs::read_to_string(path)
        .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
    parse(&text)
}

/// Parse the documented identity format.
///
/// # Errors
///
/// Returns [`IdentityFileError::Malformed`] for a missing field or an
/// unrecognised version, and [`IdentityFileError::Key`] for a bad key.
pub fn parse(text: &str) -> Result<(Identity, String), IdentityFileError> {
    let mut version: Option<&str> = None;
    let mut signing: Option<&str> = None;
    let mut statik: Option<&str> = None;
    let mut fingerprint: Option<&str> = None;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(IdentityFileError::Malformed(format!(
                "line without '=': {line}"
            )));
        };
        let value = value.trim();
        match key.trim() {
            "version" => version = Some(value),
            "signing" => signing = Some(value),
            "static" => statik = Some(value),
            "fingerprint" => fingerprint = Some(value),
            other => {
                return Err(IdentityFileError::Malformed(format!(
                    "unknown field {other}"
                )))
            }
        }
    }

    match version {
        Some("1") => {}
        Some(other) => {
            return Err(IdentityFileError::Malformed(format!(
                "unsupported identity version {other}"
            )))
        }
        None => return Err(IdentityFileError::Malformed("missing version".to_owned())),
    }

    let signing = signing.ok_or_else(|| IdentityFileError::Malformed("missing signing".into()))?;
    let statik = statik.ok_or_else(|| IdentityFileError::Malformed("missing static".into()))?;
    let signing_bytes = hex::decode(signing)
        .map_err(|err| IdentityFileError::Malformed(format!("signing is not hex: {err}")))?;
    let static_bytes = hex::decode(statik)
        .map_err(|err| IdentityFileError::Malformed(format!("static is not hex: {err}")))?;
    let identity = Identity::from_secret_bytes(&signing_bytes, &static_bytes)?;

    // A stored fingerprint that disagrees with the key is a corrupt or swapped
    // file, not a rotated key: rotation would change the fingerprint, not lie
    // about it. Refusing here keeps a pin from silently pointing elsewhere.
    let derived = identity.fingerprint().to_hex();
    if let Some(stored) = fingerprint {
        if !stored.eq_ignore_ascii_case(&derived) {
            return Err(IdentityFileError::Malformed(format!(
                "stored fingerprint {stored} does not match the key's {derived}"
            )));
        }
    }
    Ok((identity, derived))
}

/// Write `identity` to `path`, creating the parent directory with restrictive
/// permissions first.
///
/// # Errors
///
/// Returns [`IdentityFileError::Io`] when the directory or file cannot be written
/// with the required permissions.
pub fn save(path: &Path, identity: &Identity) -> Result<(), IdentityFileError> {
    let Some(parent) = path.parent() else {
        return Err(IdentityFileError::Io(
            "identity path has no parent directory".to_owned(),
        ));
    };
    create_private_dir(parent)?;

    let body = format!(
        "version=1\nsigning={}\nstatic={}\nfingerprint={}\n",
        hex::encode(identity.signing_secret_bytes()),
        hex::encode(identity.static_secret_bytes()),
        identity.fingerprint().to_hex(),
    );

    write_private_file(path, body.as_bytes())
}

/// Create `dir` and every missing parent, mode `0700` on Unix.
fn create_private_dir(dir: &Path) -> Result<(), IdentityFileError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)
        .map_err(|err| IdentityFileError::Io(format!("{}: {err}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::Permissions::from_mode(0o700);
        // Best effort: a directory that is already more restrictive is fine, and
        // the file mode below is the guarantee that actually matters.
        let _narrowed = std::fs::set_permissions(dir, permissions);
    }
    Ok(())
}

/// Write `bytes` to `path`, mode `0600` on Unix.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), IdentityFileError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        // `mode` here is applied at creation, so the secrets are never readable by
        // anyone else even for an instant.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
        file.write_all(bytes)
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
        file.sync_all()
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        let Some(parent) = path.parent() else {
            return Err(IdentityFileError::Io(
                "identity path has no parent directory".to_owned(),
            ));
        };
        crate::win_acl::harden_private_dir(parent)
            .map_err(|err| IdentityFileError::Io(format!("private identity directory: {err}")))?;
        if std::fs::symlink_metadata(path).is_ok() {
            crate::win_acl::reject_reparse_point(path)
                .map_err(|err| IdentityFileError::Io(format!("identity path: {err}")))?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
        file.write_all(bytes)
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
        file.sync_all()
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))?;
        crate::win_acl::harden_private_file(path)
            .map_err(|err| IdentityFileError::Io(format!("private identity ACL: {err}")))?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::write(path, bytes)
            .map_err(|err| IdentityFileError::Io(format!("{}: {err}", path.display())))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_directory_gets_a_generated_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = identity_path(dir.path());
        let (identity, fingerprint) = load_or_create(&path).expect("create");
        assert_eq!(fingerprint.len(), 8);
        assert_eq!(identity.fingerprint().to_hex(), fingerprint);
        assert!(path.exists());
    }

    #[test]
    fn the_second_load_returns_the_same_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = identity_path(dir.path());
        let (first, first_fp) = load_or_create(&path).expect("first");
        let (second, second_fp) = load_or_create(&path).expect("second");
        assert_eq!(first_fp, second_fp);
        assert_eq!(first.public().signing_key, second.public().signing_key);
        assert_eq!(first.public().static_key, second.public().static_key);
    }

    #[test]
    fn a_loaded_identity_can_still_sign() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = identity_path(dir.path());
        let (_identity, _fp) = load_or_create(&path).expect("create");
        let (reloaded, _fp) = load(&path).expect("reload");
        let signature = reloaded.sign(b"proof");
        reloaded
            .public()
            .verify(b"proof", &signature)
            .expect("the persisted key must verify");
    }

    #[test]
    fn the_static_key_is_not_the_signing_key() {
        let identity = Identity::generate();
        assert_ne!(
            identity.signing_secret_bytes(),
            identity.static_secret_bytes()
        );
    }

    #[test]
    fn a_missing_version_is_malformed() {
        let err = parse("signing=00\nstatic=00\n").unwrap_err();
        assert!(matches!(err, IdentityFileError::Malformed(_)));
    }

    #[test]
    fn an_unknown_version_is_malformed() {
        let text = "version=9\nsigning=00\nstatic=00\n";
        assert!(matches!(
            parse(text).unwrap_err(),
            IdentityFileError::Malformed(_)
        ));
    }

    #[test]
    fn a_missing_signing_key_is_malformed() {
        assert!(parse("version=1\nstatic=00\n").is_err());
    }

    #[test]
    fn a_missing_static_key_is_malformed() {
        assert!(parse("version=1\nsigning=00\n").is_err());
    }

    #[test]
    fn non_hex_keys_are_malformed() {
        let text = "version=1\nsigning=zz\nstatic=zz\n";
        assert!(matches!(
            parse(text).unwrap_err(),
            IdentityFileError::Malformed(_)
        ));
    }

    #[test]
    fn a_short_key_is_a_key_error() {
        let text = "version=1\nsigning=00\nstatic=00\n";
        assert!(matches!(
            parse(text).unwrap_err(),
            IdentityFileError::Key(_)
        ));
    }

    #[test]
    fn a_swapped_fingerprint_is_refused() {
        let identity = Identity::generate();
        let body = format!(
            "version=1\nsigning={}\nstatic={}\nfingerprint=00000000\n",
            hex::encode(identity.signing_secret_bytes()),
            hex::encode(identity.static_secret_bytes()),
        );
        let err = parse(&body).unwrap_err();
        assert!(matches!(err, IdentityFileError::Malformed(_)));
        assert!(err.to_string().contains("does not match"));
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let identity = Identity::generate();
        let body = format!(
            "# a comment\n\nversion=1\nsigning={}\nstatic={}\n",
            hex::encode(identity.signing_secret_bytes()),
            hex::encode(identity.static_secret_bytes()),
        );
        let (parsed, _fp) = parse(&body).expect("parse");
        assert_eq!(parsed.fingerprint(), identity.fingerprint());
    }

    #[test]
    fn a_line_without_an_equals_sign_is_malformed() {
        assert!(parse("version=1\nnonsense\n").is_err());
    }

    #[test]
    fn an_unknown_field_is_malformed() {
        assert!(parse("version=1\nmac=aa:bb\n").is_err());
    }

    #[test]
    fn a_corrupt_file_is_not_silently_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = identity_path(dir.path());
        std::fs::write(&path, "garbage\n").expect("write");
        assert!(load_or_create(&path).is_err());
        // The original bytes survive: an identity that silently changes would
        // invalidate every pin.
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "garbage\n");
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = identity_path(dir.path());
        let _ = load_or_create(&path).expect("create");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "identity.key mode is {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("peerpact");
        let path = identity_path(&nested);
        let _ = load_or_create(&path).expect("create");
        let mode = std::fs::metadata(&nested)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "data dir mode is {mode:o}");
    }
}
