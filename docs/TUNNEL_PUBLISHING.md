# External Tunnel Publishing (`cloudflared` & Tailscale)

PeerPact enables peer-to-peer collaboration across NATs without requiring manual router port-forwarding or a separate public relay server by publishing a dedicated, E2EE-authenticated loopback Peer-Ingress Relay through **Cloudflare Tunnel (`cloudflared`)** or **Tailscale (`funnel` / `serve`)**.

This document summarizes the design patterns observed in [`decolua/9router`](https://github.com/decolua/9router) and explains how PeerPact adapts and hardens them to uphold PeerPact's zero-trust and ToS boundaries (`docs/SECURITY.md`).

---

## 1. Reference Patterns from `decolua/9router`

Inspection of `decolua/9router` (`src/lib/tunnel/`) highlighted several practical techniques for zero-friction local-to-public tunnel management:

1. **Unified Provider Manager (`cloudflared` + `tailscale`)**:
   - Presents a single status and lifecycle contract across both Cloudflare Tunnel and Tailscale (`enabled`, `provider`, `publicUrl`, `localPort`, `pid`, `healthy`, `lastError`, `checkedAt`).
2. **Cloudflare Tunnel Modes & Lifecycle**:
   - **Quick Tunnel**: runs `cloudflared tunnel --no-autoupdate --url http://127.0.0.1:<port>` and extracts the ephemeral `https://<slug>.trycloudflare.com` URL from process stderr/stdout.
   - **Named Tunnel**: runs a user-configured Cloudflare Zero Trust Tunnel mapped to a permanent custom hostname (`static_url`).
   - **PID Tracking**: writes `<data_dir>/cloudflared.pid` and reaps stale processes across restarts to prevent orphaned background tunnels.
   - **Static-URL Workaround in `9router`**: `9router` persists a `shortId` and registers dynamic `trycloudflare.com` targets with an external third-party Cloudflare Worker (`abc-tunnel.us`) to obtain a stable URL across restarts.
3. **Tailscale Discovery & Publishing**:
   - Queries `tailscale status --json` to inspect `BackendState`, `Self.DNSName`, and `AuthURL` (when login is required), trims trailing dots from `Self.DNSName` to derive `https://<host>.<tailnet>.ts.net`, and publishes via `tailscale funnel --bg <port>` or `tailscale serve --bg <port>`.
4. **Shared DNS/Health Probes & Watchdog**:
   - Performs health probing against both local and published `/health` endpoints, caches status with a short TTL (`10_000 ms`) so UI polling stays non-blocking, and runs a periodic watchdog (`60_000 ms` interval, `120_000 ms` restart cooldown).

---

## 2. How PeerPact Adapts & Hardens Tunnel Publishing

Unlike an API gateway that forwards unencrypted or bearer-gated HTTP traffic directly to a control port, PeerPact enforces strict surface separation:

| Surface | Default Address | Trust Boundary | External Tunnel Allowed? |
| :--- | :--- | :--- | :--- |
| MCP + Control Plane (`peerpact-node`) | `127.0.0.1:8787` | Local agents + `PeerUI` (`control.token`, `Host`/`Origin` guard) | **NEVER** |
| Direct E2EE Peer TCP (`peerpact-node`) | `0.0.0.0:8788` | Raw `u32`-length-prefixed `SealedFrame` | Optional LAN/TCP; not HTTP |
| Metrics / Health (`peerpact-node`) | `127.0.0.1:8790` | Local diagnostics (`127.0.0.1` only) | **NEVER** |
| **Embedded Peer-Ingress Relay (`peerpact-node`)** | `127.0.0.1:8789` | Loopback HTTP+WS `peerpact_relay::relay_router` (`require_peer_auth: true` + `SealedFrame` E2EE) | **YES — exclusive tunnel target** |

### 2.1 Embedded Loopback Peer-Ingress Relay (`127.0.0.1:8789`)

- `peerpact-node serve` spawns an embedded loopback instance of `peerpact_relay::relay_router` bound strictly to `127.0.0.1`:
  - Controlled by `--tunnel-ingress-port <u16>` or `PEERPACT_PORT_TUNNEL_INGRESS` (passing `0` requests an OS-assigned ephemeral loopback port).
  - When unset, `peerpact-node` attempts `127.0.0.1:8789` and automatically falls back to `127.0.0.1:0` on `AddrInUse` so multiple local/E2E nodes can start concurrently without port collisions. Startup fails only if an explicit non-zero port cannot be bound.
  - The post-bind resolved port is stored in `TunnelManager` and reported in `TunnelStatus.ingress_port`.
- **Relay Authentication & E2EE**:
  - Uses `RelayAuthConfig { require_peer_auth: true, bearer_token: env::var("PEERPACT_TUNNEL_INGRESS_TOKEN").ok().filter(|s| !s.is_empty()) }`.
  - Default `bearer_token` is `None` (decoupled from `PEERPACT_RELAY_TOKEN`) because external peers importing `peerpact-auth` cards do not possess a shared relay secret; every `/v1/relay/{register,submit,drain,ack,ws}` request is authenticated by the peer's Ed25519 signature (`require_peer_auth: true`) and carries ChaCha20-Poly1305 `SealedFrame` ciphertext.
  - Tunnel operators (`cloudflared` / Tailscale) only terminate TLS to `127.0.0.1:<ingress_port>` and never see plaintext `PeerFrame` payloads.
- **Post-Bind Port Guardrail**:
  - `validate_publish_port(resolved_ingress_port, &ports)` rejects `0`, `ports.control` (`8787`), `ports.peer` (`8788`), and `ports.metrics` (`8790`). No tunnel provider can ever be pointed at the MCP/control or metrics ports.

### 2.2 No Third-Party Worker Coupling

PeerPact **does not** call `9router`'s external worker domain (`abc-tunnel.us`) or any centralized URL-shortening service. Permanent or static external URLs are obtained exclusively via:

1. **Cloudflare Named Tunnel** (`mode: "named"` with user-owned `static_url` and token),
2. **Tailscale Funnel / Serve** (deterministic tailnet hostname `https://<node>.<tailnet>.ts.net`), or
3. **Explicit User Override** (`PEERPACT_TUNNEL_STATIC_URL` or request `static_url`, validated as `https://`).

For ad-hoc sessions, Cloudflare `quick` mode (`trycloudflare.com`) directly injects its live `effective_url` into exported `peerpact-auth` cards via `POST /v1/auth/export`.

---

## 3. Provider Lifecycles (`crates/peerpact-node/src/tunnel.rs`)

Because workspace `Cargo.toml` omits `tokio`'s `"process"` feature, `cloudflared` and `tailscale` subprocesses are executed using `std::process::{Command, Child}` inside `tokio::task::spawn_blocking` with a kill-on-drop `ChildGuard`.

### 3.1 Cloudflare Tunnel (`cloudflared`)

- **Quick Mode (`mode: "quick"`)**:
  - Spawns `<cloudflared_bin> tunnel --no-autoupdate --url http://127.0.0.1:<resolved_ingress_port>`.
  - Reads stdout/stderr concurrently for `https://[a-z0-9-]+\.trycloudflare\.com` while polling `try_wait()` so premature non-zero exits surface immediately rather than blocking for a fixed timeout.
- **Named Mode (`mode: "named"`)**:
  - Requires a valid `https://` `static_url` and a tunnel token resolved from: (a) request `token`, (b) `<data_dir>/tunnel/cf_token` (`0600` on Unix), or (c) `PEERPACT_CLOUDFLARED_TOKEN`.
  - Passes the token via the **`TUNNEL_TOKEN` environment variable** (`cloudflared tunnel --no-autoupdate run`) rather than `--token <value>` CLI arguments so process listings (`/proc/<pid>/cmdline` / `ps`) never expose it.
  - Redacts any token substring from captured stdout/stderr, logs, SQLite, and API responses (exposing only `has_token: bool`).
- **PID & Orphan Cleanup**:
  - Persists `<data_dir>/tunnel/cloudflared.pid` containing `{ pid, exe_hint }`. Before reaping a stale PID across daemon restarts, PeerPact verifies that the running process corresponds to `cloudflared` so PID reuse never kills an unrelated process.

### 3.2 Tailscale (`funnel` & `serve`)

- **Capability & Login Check (`GET /v1/tunnel/tailscale-check`)**:
  - Runs `<tailscale_bin> status --json` (and best-effort `<tailscale_bin> funnel status --json`).
  - Reports `installed`, `running`, `logged_in`, `backend_state`, `dns_name`, derived `public_url` (`https://<trimmed Self.DNSName>`), `auth_url` (when authentication is pending), and `funnel_ready`.
- **Enable / Disable**:
  - `POST /v1/tunnel/tailscale-enable` with `tailscale_mode: "funnel" | "serve"` (default `"funnel"` for public internet, `"serve"` for tailnet-only access) validates `BackendState == "Running"` and non-empty `Self.DNSName`, runs `validate_publish_port`, and executes `<tailscale_bin> funnel --bg <resolved_ingress_port>` (or `serve --bg <resolved_ingress_port>`).
  - `POST /v1/tunnel/disable` runs `<tailscale_bin> funnel --bg off` / `funnel reset` (or `serve --bg off` / `serve reset`, best-effort) and resets runtime state.

### 3.3 State Persistence, Caching & Watchdog

- Non-secret configuration (`provider`, `mode`, `tailscale_mode`, `static_url`, `auto_restart`, `enabled`) is persisted in the SQLite `local_device` KV table under key `tunnel.config`.
- Status responses use a `10_000 ms` TTL cache (`checked_at_ms`).
- When `auto_restart` is enabled, a background watchdog checks health every `60_000 ms` with a `120_000 ms` restart cooldown.
- Health probing verifies local `http://127.0.0.1:<ingress_port>/health` and public `<effective_url>/health` (skippable via `PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE=1` in offline/test harnesses).

---

## 4. Dynamic Per-Peer Relay Delivery & One-Sided NAT Fallback

To make a single published tunnel sufficient for bidirectional E2EE communication between two peers (even when the joiner is behind strict NAT with no tunnel of its own):

1. **Always-On `CompositeSink` (`crates/peerpact-node/src/peer/server.rs`)**:
   - `peer::server::spawn()` always installs `CompositeSink` (even when `PEERPACT_RELAY_URL` is unset), holding `DirectTcpSink`, optional default `RelayHttpSink`, SQLite `Store` access (`load_peer_relay(&store, to)`), `local_tunnel_ingress_url`, and a dynamic per-`(relay_url, project_id, to)` `RelayHttpSink` cache.
2. **Self-Subscription & Project Registration**:
   - The embedded tunnel ingress runs a local loopback relay client against `http://127.0.0.1:<resolved_ingress_port>` independently of `PEERPACT_RELAY_URL`, registering `local_fp` for `active_relay_projects()` plus all persisted `projects` rows.
   - `export_peer_auth`, `import_peer_auth`, and project creation/upsert invoke `node.notify_relay_projects()` so newly exchanged `project_id`s are registered immediately before peer frames arrive.
3. **One-Sided NAT Routing**:
   - When Joiner `B` (no public endpoint or tunnel) imports Host `A`'s `peerpact-auth` card containing `relay_url = A_tunnel`, `B` registers and drains `(project_id, B_fp)` against `A_tunnel`.
   - When Host `A` sends to `B` and `load_peer_relay(&store, B_fp)` is `None`, `A`'s `CompositeSink` falls back to `A`'s own active local embedded ingress (`http://127.0.0.1:<resolved_ingress_port>`), enabling full bidirectional E2EE delivery over `A`'s single published tunnel.

---

## 5. Control-Plane & PeerUI Endpoints

All `/v1/tunnel/*` routes are mounted on `127.0.0.1:8787` behind `guard_control_request` (Host -> Origin -> Bearer `control.token` -> Content-Type) and return `mcp::ok(data)` / `mcp::err(code, message)`.

| Node Route | PeerUI Proxy Route | Method | Purpose |
| :--- | :--- | :--- | :--- |
| `/v1/tunnel/status` | `/api/tunnel/status` | `GET` | Return cached/live `TunnelStatus` (`has_token` only, never raw token) |
| `/v1/tunnel/enable` | `/api/actions/tunnel-cloudflare` | `POST` | Start Cloudflare `quick` or `named` tunnel |
| `/v1/tunnel/disable` | `/api/actions/tunnel-disable` | `POST` | Stop active Cloudflare or Tailscale tunnel |
| `/v1/tunnel/tailscale-check` | `/api/tunnel/tailscale-check` | `GET` | Probe Tailscale binary, daemon login state, DNS name, and funnel readiness |
| `/v1/tunnel/tailscale-enable` | `/api/actions/tunnel-tailscale` | `POST` | Enable Tailscale `funnel` or `serve` |
| `/v1/auth/export` | `/api/actions/auth-export` | `POST` | Export `peerpact-auth` card, auto-injecting active tunnel `effective_url` as `relay_url` when omitted |
| `/v1/auth/import` | `/api/actions/auth-import` | `POST` | Verify & import pasted `peerpact-auth` card and attach dynamic relay sink/client |
| `GET /v1/connection/report` | `/api/connection/report` | `GET` | Connectivity diagnostics report (real peer route, RTT/last probe, pending/outbox) |
| `POST /v1/peers/:fp/reconnect` | `/api/actions/peer-reconnect` | `POST` | Explicit peer reconnect (`project_id?`, `timeout_ms?`); real probe ACK only on status 200 |
| `POST /v1/peers/:fp/route` | `/api/actions/peer-route` | `POST` | Scoped signed-URL repair (`endpoint?`/`relay_url?`: absent=unchanged, null=clear, value=set) |

---

## 6. Environment Variables & Test Seams

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PEERPACT_PORT_TUNNEL_INGRESS` | `8789` (or ephemeral fallback) | Loopback bind port for the embedded Peer-Ingress Relay (`0` = OS ephemeral port) |
| `PEERPACT_TUNNEL_INGRESS_TOKEN` | empty (`None`) | Optional shared Bearer token on the embedded ingress relay (decoupled from `PEERPACT_RELAY_TOKEN`) |
| `PEERPACT_CLOUDFLARED_TOKEN` | empty | Cloudflare Zero Trust named-tunnel token fallback |
| `PEERPACT_TUNNEL_STATIC_URL` | empty | Optional user-owned `https://` static URL override |
| `PEERPACT_CLOUDFLARED_BIN` | `cloudflared` lookup | Override `cloudflared` executable path (used by E2E fake binary harnesses) |
| `PEERPACT_TAILSCALE_BIN` | `tailscale` lookup | Override `tailscale` executable path (used by E2E fake binary harnesses) |
| `PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE` | `0` | Set `1` to skip external DNS/HTTPS public `/health` probes in offline/isolated tests |
