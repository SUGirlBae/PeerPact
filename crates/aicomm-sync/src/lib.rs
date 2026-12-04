//! Cross-OS workspace sync: manifests, chunks, path policy and conflict sidecars.
//!
//! This is the crate that has to be right on both Windows and Linux, because the
//! failures it prevents are silent and irreversible:
//!
//! * A path that escapes its binding is a write outside the project. Every path
//!   is validated against the policy of spec §7.5 *before* it is joined to a
//!   root, and the joined result is checked again for containment.
//! * A chunk delivered with the right bytes but the wrong index would reassemble
//!   into a file that hashes to nothing and looks like corruption. [`chunk`]
//!   refuses duplicate and missing indices instead of guessing.
//! * A conflict resolved by overwriting loses a peer's work. The conflict path
//!   writes a sidecar and never touches the original.
//! * Text that differs only in line endings is not a conflict. Everything is
//!   hashed after CRLF → LF normalisation.

#![deny(missing_docs)]

pub mod chunk;
pub mod config;
pub mod conflict;
pub mod manifest;
pub mod path_policy;

pub use chunk::{assemble, assemble_verified, assemble_with_chunk_hashes};
pub use config::{load_config, SecretsPolicy, SyncConfig, SyncSection};
pub use conflict::{list_sidecars, parse_sidecar_name, sidecar_name, write_sidecar};
pub use manifest::{
    build_manifest, build_manifest_with_config, manifest_hash, normalize_eol, Manifest,
    ManifestEntry,
};
pub use path_policy::{
    detect_case_collisions, validate_rel_path, validate_rel_path_with, PathPolicy,
};
