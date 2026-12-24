//! Versioned `PeerPactConfig` (`schema = 1`), deterministic env-precedence,
//! fail-closed permissions, and sample config validation tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use peerpact_proto::{ErrorCode, ProtoError};
use peerpact_sync::{
    load_peerpact_config, load_peerpact_config_file, parse_peerpact_config,
    validate_config_permissions, validate_unix_mode, ConfigAclHook, PeerPactConfig, RuntimeConfig,
    TransportMode, PEERPACT_CONFIG_FILE,
};

struct RejectingAclHook;

impl ConfigAclHook for RejectingAclHook {
    fn check_acl(&self, path: &Path, _is_dir: bool) -> Result<(), ProtoError> {
        Err(ProtoError::new(
            ErrorCode::ConsentRequired,
            format!(
                "ACL hook rejected over-permissive DACL on {}",
                path.display()
            ),
        ))
    }
}

struct AllowingAclHook;

impl ConfigAclHook for AllowingAclHook {
    fn check_acl(&self, _path: &Path, _is_dir: bool) -> Result<(), ProtoError> {
        Ok(())
    }
}

#[test]
fn valid_peerpact_config_loads_and_defaults_have_no_hardcoded_infra() {
    let defaults = PeerPactConfig::default();
    assert_eq!(defaults.schema, 1);
    assert_eq!(defaults.transport.server_base, None);
    assert_eq!(defaults.relay.public_url, None);
    assert!(!defaults.runtime.kill_switch.unwrap_or(false));

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join(PEERPACT_CONFIG_FILE);
    std::fs::write(
        &cfg_path,
        r#"
schema = 1

[runtime]
log_level = "debug"
mcp_port = 9787

[transport]
mode = "hybrid"
server_base = "https://relay.example.com"

[storage]
outbox_retention_days = 14
acked_pull_retain_rows = 256

[relay]
listen_port = 9788
require_peer_auth = true
"#,
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let loaded = load_peerpact_config(dir.path(), Some(&AllowingAclHook)).unwrap();
    assert_eq!(loaded.runtime.log_level.as_deref(), Some("debug"));
    assert_eq!(loaded.runtime.mcp_port, Some(9787));
    assert_eq!(loaded.transport.mode, TransportMode::Hybrid);
    assert_eq!(
        loaded.transport.server_base.as_deref(),
        Some("https://relay.example.com")
    );
    assert_eq!(loaded.storage.outbox_retention_days, 14);
    assert_eq!(loaded.storage.acked_pull_retain_rows, 256);
    assert_eq!(loaded.relay.listen_port, Some(9788));
}

#[test]
fn deterministic_env_and_runtime_override_precedence() {
    let cfg = parse_peerpact_config(
        r#"
schema = 1

[runtime]
log_level = "warn"
mcp_port = 9100
peer_port = 9101
metrics_port = 9102
maintenance_interval_s = 45
kill_switch = false
ai_model = "file-model"

[transport]
mode = "server_only"
server_base = "https://relay.example.com/"
"#,
    )
    .unwrap();

    // Layer 1: file config beats defaults when env and runtime overrides are absent.
    let from_file = cfg.resolve_with_env(None, |_| None).unwrap();
    assert_eq!(from_file.log_level, "warn");
    assert_eq!(from_file.mcp_port, 9100);
    assert_eq!(from_file.peer_port, 9101);
    assert_eq!(from_file.metrics_port, 9102);
    assert_eq!(from_file.maintenance_interval_s, 45);
    assert!(!from_file.kill_switch);
    assert_eq!(from_file.ai_model.as_deref(), Some("file-model"));
    assert_eq!(
        from_file.server_base.as_deref(),
        Some("https://relay.example.com")
    );

    // Layer 2: PEERPACT_* env overrides file config and defaults.
    let env_map: HashMap<&str, &str> = HashMap::from([
        ("PEERPACT_LOG_LEVEL", "debug"),
        ("PEERPACT_PORT_MCP", "9200"),
        ("PEERPACT_PORT_PEER", "9201"),
        ("PEERPACT_PORT_TUNNEL_INGRESS", "0"),
        ("PEERPACT_KILL_SWITCH", "1"),
        ("PEERPACT_MAINTENANCE_INTERVAL_S", "15"),
        ("PEERPACT_DATA_DIR", "/tmp/pp-env-data"),
        ("PEERPACT_AI_MODEL", "env-model"),
        ("PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE", "true"),
    ]);
    let from_env = cfg
        .resolve_with_env(None, |k| env_map.get(k).map(|v| (*v).to_owned()))
        .unwrap();
    assert_eq!(from_env.log_level, "debug");
    assert_eq!(from_env.mcp_port, 9200);
    assert_eq!(from_env.peer_port, 9201);
    assert_eq!(from_env.metrics_port, 9102); // still from file
    assert_eq!(from_env.tunnel_ingress_port, Some(0));
    assert!(from_env.kill_switch);
    assert_eq!(from_env.maintenance_interval_s, 15);
    assert_eq!(from_env.data_dir, Some(PathBuf::from("/tmp/pp-env-data")));
    assert_eq!(from_env.ai_model.as_deref(), Some("env-model"));
    assert!(from_env.skip_public_probe);

    // Layer 3: explicit RuntimeConfig overrides beat PEERPACT_* env.
    let overrides = RuntimeConfig {
        mcp_port: Some(9300),
        kill_switch: Some(false),
        ..RuntimeConfig::default()
    };
    let from_runtime = cfg
        .resolve_with_env(Some(&overrides), |k| {
            env_map.get(k).map(|v| (*v).to_owned())
        })
        .unwrap();
    assert_eq!(from_runtime.mcp_port, 9300);
    assert!(!from_runtime.kill_switch);
    assert_eq!(from_runtime.log_level, "debug"); // still from env

    // Invalid env fails closed.
    let bad_env = cfg.resolve_with_env(None, |k| {
        (k == "PEERPACT_PORT_MCP").then(|| "not-a-port".to_owned())
    });
    assert_eq!(bad_env.unwrap_err().code, ErrorCode::VersionUnsupported);
}

#[test]
fn unknown_schema_unknown_fields_and_unsafe_urls_fail_closed() {
    for bad in [
        "schema = 2\n",
        "schema = \"1\"\n",
        "schema = 1\nextra_field = true\n",
        "schema = 1\n[runtime]\nunknown_key = 1\n",
        "schema = 1\n[transport]\nmode = \"server_only\"\n",
        "schema = 1\n[transport]\nmode = \"p2p_only\"\nserver_base = \"https://relay.example.com\"\n",
        "schema = 1\n[transport]\nmode = \"hybrid\"\nserver_base = \"http://public.example.com\"\n",
        "schema = 1\n[transport]\nmode = \"hybrid\"\nserver_base = \"https://user:pass@relay.example.com\"\n",
    ] {
        let err = parse_peerpact_config(bad).unwrap_err();
        assert_eq!(err.code, ErrorCode::VersionUnsupported, "input: {bad}");
    }

    // Loopback http:// is permitted for SSH tunnels.
    let loopback = parse_peerpact_config(
        "schema = 1\n[transport]\nmode = \"server_only\"\nserver_base = \"http://127.0.0.1:18788\"\n",
    )
    .unwrap();
    assert_eq!(
        loopback.transport.server_base.as_deref(),
        Some("http://127.0.0.1:18788")
    );
}

#[test]
fn over_permissive_permissions_and_acl_hook_fail_closed() {
    // POSIX mode bit validator runs on all platforms.
    assert!(validate_unix_mode(0o100600, false).is_ok());
    assert!(validate_unix_mode(0o040700, true).is_ok());
    for bad_mode in [0o100644, 0o100640, 0o100660, 0o100604, 0o100777] {
        let err = validate_unix_mode(bad_mode, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConsentRequired);
    }
    for bad_dir_mode in [0o040755, 0o040750, 0o040775] {
        let err = validate_unix_mode(bad_dir_mode, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConsentRequired);
    }

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join(PEERPACT_CONFIG_FILE);
    std::fs::write(&cfg_path, "schema = 1\n").unwrap();

    // Missing explicit file fails closed with ConsentRequired.
    let missing_err =
        load_peerpact_config_file(&dir.path().join("missing.toml"), None).unwrap_err();
    assert_eq!(missing_err.code, ErrorCode::ConsentRequired);

    // Passing a directory where a file is expected fails closed with ConsentRequired.
    let dir_err = validate_config_permissions(dir.path(), false, None).unwrap_err();
    assert_eq!(dir_err.code, ErrorCode::ConsentRequired);

    // Windows/cross-platform ACL hook failure fails closed with ConsentRequired.
    let hook_err = load_peerpact_config(dir.path(), Some(&RejectingAclHook)).unwrap_err();
    assert_eq!(hook_err.code, ErrorCode::ConsentRequired);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let perm_err = load_peerpact_config(dir.path(), None).unwrap_err();
        assert_eq!(perm_err.code, ErrorCode::ConsentRequired);

        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_peerpact_config(dir.path(), None).is_ok());
    }
}

#[test]
fn sample_configs_parse_cleanly_with_no_developer_hosts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    for (name, expected_mode) in [
        ("server-only.toml", TransportMode::ServerOnly),
        ("p2p-only.toml", TransportMode::P2pOnly),
        ("hybrid.toml", TransportMode::Hybrid),
    ] {
        let path = root.join("deploy/samples").join(name);
        let text = std::fs::read_to_string(&path).expect("sample config readable");
        let parsed = parse_peerpact_config(&text).expect("sample config valid");
        assert_eq!(parsed.schema, 1);
        assert_eq!(parsed.transport.mode, expected_mode);
        let resolved = parsed.resolve_with_env(None, |_| None).unwrap();
        assert_eq!(resolved.transport_mode, expected_mode);

        // Ensure placeholder-only: no trycloudflare, no tailscale ts.net, no private/real IPs.
        let lower = text.to_ascii_lowercase();
        assert!(
            !lower.contains("trycloudflare.com"),
            "{name} has tunnel host"
        );
        assert!(!lower.contains(".ts.net"), "{name} has tailscale host");
        assert!(!lower.contains("192.168."), "{name} has RFC1918 IP");
        assert!(!lower.contains("10."), "{name} has RFC1918 IP");
    }
}
