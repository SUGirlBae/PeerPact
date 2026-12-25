# Self-Hosting PeerPact (Server-Only, P2P-Only, and Hybrid)

PeerPact requires **no proprietary cloud SDKs, no third-party VPNs, and no external control plane**. You can run PeerPact strictly between your own machines, behind your own HTTPS relay, or in hybrid mode using the sample templates in `deploy/samples/`.

---

## Network Surface Summary

| Port | Bind Scope | Purpose | Public Exposure |
|---|---|---|---|
| `8787` | `127.0.0.1` only | MCP & local REST control API (`control.token` protected) | **Never** expose publicly |
| `8788` | `0.0.0.0` (override via `PEERPACT_PEER_BIND`) for `peerpact-node`; `0.0.0.0` (`serve`) or `127.0.0.1` (`server`) for `peerpact-relay` | Direct length-prefixed TCP peer transport (`peerpact-node`) or plain HTTP/WebSocket relay (`peerpact-relay`) | Optional (firewall / external TLS reverse proxy) |
| `8789` | `127.0.0.1` only | Embedded node Peer-Ingress Relay (`require_peer_auth = true`) | Only if fronted by your own TLS/tunnel |
| `8790` | `127.0.0.1` only | Local `/health` and `/metrics` | **Never** expose publicly |

All frames carried over TCP, WSS, or HTTP relay mailboxes are end-to-end encrypted (`ChaCha20-Poly1305`) and Ed25519-authenticated per peer. Relay servers never see plaintext content.

---

## Mode 1: P2P-Only (Direct Authenticated TCP)

Use P2P-only when peers can reach each other directly on a LAN or via port-forwarded TCP `8788`, and you want zero relay infrastructure.

1. Copy `deploy/samples/p2p-only.toml` to your config location and enforce owner-only permissions:
   ```sh
   chmod 0600 peerpact.toml
   ```
2. Start each node with its private state directory (`0700` on Unix / owner-only ACL on Windows):
   ```sh
   PEERPACT_DATA_DIR="$HOME/.peerpact" peerpact-node serve
   ```
3. Exchange V2 pairing invitations or manual auth cards (`peerpact-node auth export` / `peerpact-node auth import`) with each peer's reachable `HOST:8788` endpoint.
4. Set explicit project transport policy to `p2p_only` (prevents any accidental relay fallback).

---

## Mode 2: Server-Only (Self-Hosted Relay)

Use Server-only when peers sit behind NAT/firewalls or strict corporate networks where only outbound HTTPS/WSS (`443`) is permitted.

### 1. Run `peerpact-relay` Behind TLS Termination
Run `peerpact-relay server` on a **Unix** host for private loopback-only durable state (offline queuing and optional opaque ciphertext backup). Durable relay persistence and opaque archive export are Unix-only (`#[cfg(unix)]`); on Windows and other non-Unix platforms they return `Unsupported`.

```sh
export PEERPACT_PORT_PEER=8788
export PEERPACT_RELAY_TOKEN="replace-with-32-to-256-visible-ascii-bytes"
peerpact-relay server --state-dir /var/lib/peerpact-relay
```

- `--state-dir` must be an explicit, dedicated **absolute** directory path (`PEERPACT_RELAY_STATE_DIR` is read only by legacy `peerpact-relay serve`, not `server`).
- `server` binds numeric loopback only (`127.0.0.1` by default; non-loopback `--bind` is rejected) and requires `PEERPACT_RELAY_TOKEN` (32–256 visible ASCII bytes).

Terminate TLS (`https://relay.example.com`) in front of `127.0.0.1:8788` using Caddy or Nginx, ensuring WebSocket upgrade headers (`Upgrade`, `Connection`) are forwarded for `/v1/relay/ws`. (`peerpact-relay` itself serves plain HTTP/WS; `container/docker-compose.yml` runs a single `peerpact-node` container without a relay or TLS proxy.)

> **Security Note:** Remote `server_base` endpoints must use `https://`. Plain `http://` is permitted only for numeric loopback addresses (`127.0.0.1` / `[::1]`), such as an SSH local port forward (`ssh -N -L 18788:127.0.0.1:8788 user@relay-host`).

### 2. Configure Nodes for Server-Only
Start from `deploy/samples/server-only.toml`, set `transport.server_base = "https://relay.example.com"`, restrict permissions (`chmod 0600`), and configure each project's policy to `server_only`.

### 3. Opaque Server Archive & Node Project Export
- **Relay opaque archive** (Unix-only, operator-confirmed, ciphertext-only; `PEERPACT_RELAY_TOKEN` required for `server`, stopped relay required for `archive-export`):
  `peerpact-relay server --state-dir <ABS_DIR> --archive-project <ID> --confirm-project-archive` and `peerpact-relay archive-export --state-dir <DIR> --project-id <ID> --grant-file <GRANT> --output <PATH>`.
- **Local node project backup/restore** (preserves other projects and excludes private device keys):
  Use `Store::export_project_scope` / `Store::restore_project_scope` (or `peerpact-node project-export --project-id <ID> --out <PATH>` / `peerpact-node project-restore --in <PATH>`, with optional `--state-dir <DIR>`).

---

## Mode 3: Hybrid (Direct Preferred + Self-Hosted Relay Fallback)

Hybrid gives LAN/direct-TCP latency whenever peers can connect directly, while preserving uninterrupted delivery via your self-hosted relay whenever a peer moves behind NAT or restarts.

1. Deploy `peerpact-relay` as in Mode 2.
2. Start from `deploy/samples/hybrid.toml`, setting `transport.mode = "hybrid"` and `transport.server_base = "https://relay.example.com"`.
3. Keep both direct endpoints and the relay base configured. PeerPact maintains a single node identity, single `msg_id` deduplication table, and monotonic channel cursors across route switches.

---

## Troubleshooting & Verification

- **Check config & permissions**: Ensure `peerpact.toml` is `0600` (not a symlink or group/world-readable) and `.peerpact/` is `0700` on POSIX, or owned exclusively by the current user on Windows.
- **Verify relay health**: `curl -fsS https://relay.example.com/health` should return `{"status":"ok","role":"relay","mailboxes":...,"log_lines":...}` (`relay_router` includes live `mailboxes` and `log_lines` counts; `health_router()` returns only `{"status":"ok","role":"relay"}`).
- **Verify local node diagnostics**: `peerpact-node connect doctor --project-id <ID>`.
