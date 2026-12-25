# PeerPact Configuration & Schema Specification

This document defines PeerPact's unified configuration surfaces, deterministic precedence rules, fail-closed permission checks, and SQLite schema migration history (`v1`–`v7`).

---

## 1. Configuration Surfaces

PeerPact separates workspace sync policy, environment tooling declarations, and node/relay runtime configuration into explicit versioned files:

| File / Store Key | Crate / Owner | Purpose | Schema |
|---|---|---|---|
| `peerpact.toml` (`PeerPactConfig`) | `peerpact-sync::config` (`crates/peerpact-sync/src/config.rs`) | Versioned node runtime, transport mode defaults, storage retention, and relay settings | `schema = 1` (strict: `deny_unknown_fields`) |
| `.peerpact-sync.toml` (`SyncConfig`) | `peerpact-sync::config` | Per-workspace file exclusions, symlink consent, debounce, and secrets policy | `schema = 1` (backward-compatible `#[serde(default)]`) |
| `peerpact-env.toml` (`EnvManifest`) | `peerpact-sync::env` | Declarative toolchain, OS package, optional container, and verify commands | `schema = 1` |
| `local_device["project.transport-policy.v1.<hex>"]` | `peerpact-node::project_transport_policy` | Per-project explicit deployment fence (`p2p_only`, `server_only`, `hybrid`) | `v1` JSON (`deny_unknown_fields`) |
| `local_device["local_node_profile"]` | `peerpact-node::node_profile` | Self-reported AI model, provider, adapter, and protocol capabilities | JSON |

All versioned files ship **zero hard-coded developer hosts, IPs, tunnels, or accounts**.

---

## 2. `PeerPactConfig` (`schema = 1`) Sections

```toml
schema = 1

[runtime]
data_dir = "/path/to/peerpact-state"   # optional; PEERPACT_DATA_DIR / PEERPACT_HOME
workspace = "/path/to/repo"            # optional; PEERPACT_WORKSPACE
log_level = "info"                     # PEERPACT_LOG_LEVEL
mcp_port = 8787                        # PEERPACT_PORT_MCP (loopback only)
peer_port = 8788                       # PEERPACT_PORT_PEER
metrics_port = 8790                    # PEERPACT_PORT_METRICS (loopback only)
tunnel_ingress_port = 8789             # optional; PEERPACT_PORT_TUNNEL_INGRESS
maintenance_interval_s = 30            # PEERPACT_MAINTENANCE_INTERVAL_S
kill_switch = false                    # PEERPACT_KILL_SWITCH

[transport]
mode = "hybrid"                        # "p2p_only" | "server_only" | "hybrid"
server_base = "https://relay.example.com"
direct_tcp_enabled = true
wss_enabled = true
skip_public_probe = false              # PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE

[storage]
outbox_retention_days = 7
acked_pull_retain_rows = 128
# max_blob_storage_bytes = 21474836480

[relay]
listen_port = 8788                     # PEERPACT_PORT_PEER
# state_dir = "/path/to/relay-state"   # PEERPACT_RELAY_STATE_DIR (legacy `serve`, Unix-only)
require_peer_auth = true
public_url = "https://relay.example.com"
```

### Validation & Fail-Closed Rules

- **Unknown schema (`schema != 1`)**: rejected with `ErrorCode::VersionUnsupported`.
- **Unknown fields** inside `PeerPactConfig` (`[runtime]`, `[transport]`, `[storage]`, `[relay]`): rejected with `ErrorCode::VersionUnsupported`.
- **Transport mode invariants**:
  - `mode = "server_only"` **requires** `transport.server_base`.
  - `mode = "p2p_only"` **forbids** `transport.server_base`.
  - `server_base` and `relay.public_url` must be clean `https://` URLs or numeric loopback `http://127.0.0.1:...` / `http://[::1]:...` without embedded credentials, queries, fragments, or control characters.
- **Zero-break compatibility**: `.peerpact-sync.toml` (`SyncConfig`) and `peerpact-env.toml` (`EnvManifest`) retain their existing serde contracts and tests unchanged.

---

## 3. Deterministic Precedence

`PeerPactConfig::resolve_with_env` resolves configuration deterministically in four layers (highest priority first):

1. **Explicit Runtime / CLI Overrides (`RuntimeConfig`)** — flags such as `--data-dir`, `--mcp-port`, `--peer-port`, `--metrics-port`, `--tunnel-ingress-port`.
2. **`PEERPACT_*` Environment Variables** — trimmed; empty values are ignored by `resolve_with_env`; invalid integers/ports/booleans fail closed with `ErrorCode::VersionUnsupported`.
3. **`PeerPactConfig` File (`peerpact.toml`, or explicit `PEERPACT_CONFIG` path)** — validated `schema = 1` file on disk.
4. **Built-in Safe Defaults** — `log_level = "info"`, `mcp_port = 8787`, `peer_port = 8788`, `metrics_port = 8790`, `maintenance_interval_s = 30`, `kill_switch = false`, `mode = "hybrid"`, `outbox_retention_days = 7`, `acked_pull_retain_rows = 128`, `require_peer_auth = true`.

> **Current Runtime Wiring Scope:**
> - `peerpact-node` currently applies **5** resolved `peerpact.toml` fields: `mcp_port`, `peer_port`, `metrics_port` (note: an empty `PEERPACT_PORT_*=""` env var currently bypasses the file value in `main.rs`), `workspace`, and `kill_switch`.
> - Remaining validated `peerpact.toml` fields are **backlog (not yet wired in `peerpact-node`)**: `runtime.data_dir`/`home_dir` (`resolve_data_dir` runs before loading `peerpact.toml`), `runtime.log_level` (`init_tracing` reads `PEERPACT_LOG_LEVEL` directly), `runtime.tunnel_ingress_port`, `runtime.maintenance_interval_s`, `runtime.ai_model`/`ai_provider`/`agent_adapter` (`node_profile` reads env directly), `[transport]`, `[storage]`, and `[relay]`.
> - `peerpact-relay` does **not** read `peerpact.toml` (CLI flags and environment variables only). Durable relay state (`server`, `archive-export`, `PEERPACT_RELAY_STATE_DIR`) is Unix-only (`#[cfg(unix)]`; returns `Unsupported` on non-Unix platforms).

### Primary `PEERPACT_*` Environment Variables

| Variable | Overrides / Role | Default |
|---|---|---|
| `PEERPACT_CONFIG` | Explicit path to `peerpact.toml` (`peerpact-node`) | `<data_dir>/peerpact.toml` |
| `PEERPACT_DATA_DIR`, `PEERPACT_HOME` | `data_dir` (CLI `--data-dir` wins; `peerpact.toml` `data_dir` not yet wired) | `~/.peerpact` (or `%USERPROFILE%\.peerpact`) |
| `PEERPACT_WORKSPACE` | `runtime.workspace` | current directory |
| `PEERPACT_LOG_LEVEL` | Tracing filter (`runtime.log_level` not yet wired in `peerpact-node`) | `info` |
| `PEERPACT_PORT_MCP` | `runtime.mcp_port` | `8787` (`127.0.0.1` only) |
| `PEERPACT_PORT_PEER` | `runtime.peer_port` / `peerpact-relay` listen port | `8788` |
| `PEERPACT_PEER_BIND` | Numeric bind IP for `peerpact-node` direct peer listener | `0.0.0.0` |
| `PEERPACT_PORT_METRICS` | `runtime.metrics_port` | `8790` (`127.0.0.1` only) |
| `PEERPACT_PORT_TUNNEL_INGRESS` | Embedded loopback Peer-Ingress port (`runtime.tunnel_ingress_port` not yet wired) | `8789` (falls back to `:0` if busy) |
| `PEERPACT_MAINTENANCE_INTERVAL_S` | Background maintenance interval (`runtime.maintenance_interval_s` not yet wired) | `30` |
| `PEERPACT_KILL_SWITCH` | `runtime.kill_switch` | `false` |
| `PEERPACT_AI_MODEL`, `PEERPACT_AI_PROVIDER`, `PEERPACT_AGENT_ADAPTER` | Node profile env defaults (`runtime.ai_*` / `agent_adapter` not yet wired) | unset |
| `PEERPACT_RELAY_URL` | Relay base URL (`http(s)://`, or `ws(s)://` normalized to HTTP) | unset |
| `PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE` | Skip external tunnel public health probe | `false` |
| `PEERPACT_PROBE_INTERVAL_S` | Periodic peer reachability probe interval in seconds (`0` disables) | built-in default |
| `PEERPACT_DIRECT_WAKE_ENABLED` | Enable direct-wake integration in `peerpact-node` | unset / disabled |
| `PEERPACT_RELAY_STATE_DIR` | Durable state dir for legacy `peerpact-relay serve` only (Unix-only; `server` requires `--state-dir`) | unset (in-memory) |
| `PEERPACT_CONTROL_TOKEN`, `PEERPACT_RELAY_TOKEN`, `PEERPACT_TUNNEL_INGRESS_TOKEN`, `PEERPACT_CLOUDFLARED_TOKEN` | Sensitive bearer/ingress/tunnel secrets (`server` requires 32–256 visible ASCII bytes in `PEERPACT_RELAY_TOKEN`) | Generated `0600` / env-only |

---

## 4. File & Directory Permission Enforcement (Fail-Closed)

- **Symlinks & NTFS Reparse Points**: Rejected immediately with `ErrorCode::ConsentRequired`.
- **POSIX (`0600` / `0700`)**: `validate_config_permissions` verifies `(mode & 0o077) == 0` for config files (`0600`) and private directories (`0700`). Group/world readable or writable permissions fail closed with `ErrorCode::ConsentRequired`.
- **Windows ACLs & DPAPI**: `ConfigAclHook` integrates with owner-only DACL verification (`win_acl`), rejecting inherited/foreign ACEs or unreadable paths with `ErrorCode::ConsentRequired`.

---

## 5. Legacy Compatibility & SQLite Migrations (`v1`–`v7`)

### Legacy Replica & Unconfigured Project Preservation
- `Store::open` preserves the frozen 13-table `v1` baseline (`local_device.schema_version = "1"`).
- Existing `replica.db` files, device identities (`identity.key`), and legacy projects without an explicit `ProjectTransportPolicy` continue operating without forced reconfiguration.
- `Store::open_with_additive_migrations` applies checksummed additive migrations (`v2`–`v7`) atomically inside `BEGIN IMMEDIATE`.

### Additive Migration Ledger

| Version | Script | Additions |
|---|---|---|
| `v2` | `schema_v2.sql` | `schema_migrations`, `local_domain_events`, `projection_cursors` |
| `v3` | `schema_v3.sql` | `thread_projections`, `turn_projections`, `turn_item_projections`, `provider_session_projections` |
| `v4` | `schema_v4.sql` | `checkpoint_projections`, `worktree_projections` |
| `v5` | `schema_v5.sql` | `direct_wake_grants`, `direct_wake_projections` |
| `v6` | `schema_v6.sql` | Conversation-scoped `conversation_id` separation on direct-wake grants/projections |
| `v7` | `schema_v7.sql` | `idx_outbox_pending` partial index (`WHERE acked_at IS NULL`), `project_memberships`, `membership_watermarks` |

### `v7` Safety Guarantees
- **Downgrade Fail-Closed**: Opening a `v7` database (or any schema version > `CURRENT_ADDITIVE_SCHEMA_VERSION`) on an older binary returns `StoreError::UnsupportedSchemaVersion` rather than ignoring newer tables or corrupting state.
- **Checksum Verification**: Modifying any applied `schema_v2..v7.sql` row returns `StoreError::MigrationChecksumMismatch`.
- **Outbox Pending Scan Fix (`idx_outbox_pending`)**: Partial index `ON outbox (next_attempt_at, created_at) WHERE acked_at IS NULL` eliminates full-table scans on pending-poll and `pending_count()` queries during large artifact transfers.
- **Bounded Acked-`Pull` Compaction**: `Store::enqueue_artifact_pull_to` + `Store::compact_acked_artifact_pulls` reclaim `frame_blob` upon ACK and bound retained acked `Pull` rows while preserving an aggregate `artifact.pull.compaction_receipt` and leaving pending and ordinary board/control rows untouched.
- **Project-Scoped Export / Restore**: `Store::export_project_scope` and `Store::restore_project_scope` produce/consume BLAKE3-verified `ScopedProjectBackup` bundles for one `--project-id`, excluding unrelated projects, private device keys (`identity.key`, `control.token`), `outbox`, `audit_log`, `workspace_bindings`, and `direct_wake_*`.
