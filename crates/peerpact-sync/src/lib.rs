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
//!
//! [`env`](mod@env) adds the cross-OS environment contract of spec §8: a
//! declarative `peerpact-env.toml`, a detector that only *proposes*, a doctor that
//! never runs what it suggests, and a bootstrap that refuses to run anything
//! without a consent token and the exact SHA-256 of the plan the operator
//! approved.

#![deny(missing_docs)]

pub mod chunk;
pub mod config;
pub mod conflict;
pub mod env;
pub mod manifest;
pub mod path_policy;

pub use chunk::{assemble, assemble_verified, assemble_with_chunk_hashes};
pub use config::{
    load_config, load_peerpact_config, load_peerpact_config_file, parse_peerpact_config,
    validate_config_permissions, validate_unix_mode, ConfigAclHook, PeerPactConfig, RelaySection,
    ResolvedPeerPactConfig, RuntimeConfig, SecretsPolicy, StorageSection, SyncConfig, SyncSection,
    TransportMode, TransportSection, PEERPACT_CONFIG_FILE, PEERPACT_CONFIG_SCHEMA,
};
pub use conflict::{list_sidecars, parse_sidecar_name, sidecar_name, write_sidecar};
pub use env::{
    compute_plan_sha256, detect_env_manifest, detect_rust_msrv_floor, doctor_for_manifest,
    execute_bootstrap, extract_version, host_os_arch, load_env_manifest, msrv_shortfall_warning,
    parse_env_manifest, parse_verify_command, render_env_manifest, run_doctor, version_satisfies,
    BootstrapError, BootstrapOutcome, CommandOutput, CommandRunner, ContainerSection, DoctorReport,
    ElevationMode, EnvError, EnvManifest, EnvStatus, ManifestSource, OsCommandRunner, OsFamily,
    OsToolProbe, PendingPlan, PlanStep, ServiceSpec, StepResult, SystemPackages, ToolProbe,
    ToolReport, ToolStatus, Toolchain, VerifySection, ENV_MANIFEST_FILE, ENV_SCHEMA,
    MAX_CAPTURED_OUTPUT, TOOL_ORDER,
};
pub use manifest::{
    build_manifest, build_manifest_with_config, manifest_hash, normalize_eol, Manifest,
    ManifestEntry,
};
pub use path_policy::{
    detect_case_collisions, is_git_internal_path, is_secret_path, normalize_rel_path,
    validate_rel_path, validate_rel_path_with, PathPolicy,
};
