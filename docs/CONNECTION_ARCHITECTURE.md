# Connection Architecture & Diagnostics

PeerPact's connectivity diagnostics surface real peer route, RTT/last-probe, pending/offline state, and explicit Reconnect / Repair-route controls for each paired peer. This document describes the architecture, fallback ordering, WS keepalive/adaptive drain, failure/reconnect guidance, scoped signed-URL repair, diagnostics CLI flags, security, and limitations.

## Scope

- **Connectivity diagnostics only.** No general UI, Git, transport, or Cargo changes.
- **Owned surfaces:** `plugin/sidecars/peer_ui/**`, `plugin/scripts/**`, `docs/CONNECTION_ARCHITECTURE.md`, `docs/PROTOCOL.md`, `docs/TUNNEL_PUBLISHING.md`.
- **Not owned:** crates, Cargo files, `tests_e2e/`, `plugin.json`, branch/commit/push, VM use, test execution (verifier owns tests).

## Frozen sidecar contract

The PeerUI sidecar proxies to the local loopback daemon (`127.0.0.1:8787`) behind `guard_control_request` (Host → Origin → Bearer `control.token` → Content-Type). `control.token` stays only in the Node-side client (`lib/node_client.mjs`); it is never exposed to browser HTML/JS or API responses.

| Sidecar route | Method | Upstream route | Body |
|---|---|---|---|
| `GET /api/connection/report` | GET | `GET /v1/connection/report` | query `?project_id=...` |
| `POST /api/actions/peer-reconnect` | POST | `POST /v1/peers/:fp/reconnect` | `{project_id?: string, timeout_ms?: u64}` |
| `POST /api/actions/peer-route` | POST | `POST /v1/peers/:fp/route` | `{endpoint?: string\|null, relay_url?: string\|null}` |

Absent vs null vs value are distinct:
- `endpoint`/`relay_url` **absent** (key missing) → unchanged.
- **null** → clear the configured value.
- string → set to that value.

For `POST /v1/peers/:fp/reconnect` at least `timeout_ms` is optional (default 5000 ms, range 1–60000). For `POST /v1/peers/:fp/route` at least one of `endpoint`/`relay_url` must be present to make a change; otherwise the request is rejected with `invalid_request`.

No route returns fake success based on `/health`. Real probe status/latency/detail come from `peerpact_probe`, and reconnect reports an actual probe result.

## Node response contract (direct, no MCP wrapper)

`connection_report(project_id?)` returns:

```json
{
  "project_id": "string|null",
  "transport_state": "string",
  "transport_kind": "string|null",
  "peers_online": 1,
  "outbox_pending": 0,
  "peers": [{
    "project_id": "default",
    "fingerprint": "aa11bb22",
    "display_name": "peer-a",
    "trust_state": "pinned",
    "online": true,
    "transport_path": "direct_tcp|relay_ws_http|offline_outbox",
    "route": "direct_tcp|peer_relay|shared_relay|local_ingress|offline_outbox",
    "endpoint_configured": true,
    "relay_configured": false,
    "outbox_pending": 0,
    "last_voucher_at_ms": "number|null",
    "last_probe_status": "number|null",
    "last_probe_latency_ms": "number|null",
    "last_probe_detail": "string|null",
    "last_probe_at_ms": "number|null"
  }],
  "relays": [{
    "project_id": "default",
    "route": "peer_relay|shared_relay|local_ingress",
    "peer_fp": "string|null",
    "mode": "ws|wss|http_drain|backoff|connecting",
    "ws_frames": 0,
    "drain_requests": 0,
    "failures": 0
  }],
  "cooldowns": [{
    "peer_fp": "aa11bb22",
    "route": "direct_tcp|peer_relay|shared_relay|local_ingress",
    "last_error": "string",
    "retry_in_ms": 0
  }],
  "checked_at_ms": 0
}
```

`reconnect_peer(fp, project_id?, timeout_ms)` returns:

```json
{
  "peer_fp": "aa11bb22",
  "project_id": "default",
  "probe": {
    "project_id": "default",
    "to": "aa11bb22",
    "probe_id": "string",
    "status": 200,
    "detail": "string",
    "latency_ms": 30,
    "route": "peer_relay",
    "transport_path": "relay_ws_http"
  },
  "outbox_pending": 0
}
```

`update_peer_route(fp, endpoint?, relay_url?)` returns:

```json
{
  "peer_fp": "aa11bb22",
  "updated": true,
  "endpoint_configured": true,
  "relay_configured": false,
  "project_id": "default"
}
```

Only `status == 200` counts as a signed ACK. No URL/IP/secret logging in diagnostics or telemetry.

## Fallback ordering

Per `docs/PROTOCOL.md` §5.4 / CompositeSink (§4 of TUNNEL_PUBLISHING.md):

1. **Direct TCP** (`TransportKind::TunnelWsHttp`) — if a registered endpoint exists and is not in cooldown, try first. On TCP error, endpoint enters negative-cache cooldown (default 30 s) and falls back to relay. `ErrorCode::Killed` returns immediately with no relay fallback.
2. **Relay HTTP+WS** (`TransportKind::RelayWsHttp`) — dynamic per-`(relay_url, project_id, to)` `RelayHttpSink` cache; mailbox per `(project_id, fp)`; `POST /v1/relay/submit`, receive via `GET /v1/relay/ws` or polling `GET /v1/relay/drain` (drain does not delete frames before `delivered_watermark` ACK).
3. **OfflineOutbox** — write-ahead to SQLite `outbox`; `flush_outbox` retries at most 1 Hz per peer so a dead peer cannot starve others.

Dead quick tunnels must not starve other relays: per-relay health, cooldowns/telemetry respecting the breaker, and bounded WS keepalive/idle detection.

## TLS WS keepalive & adaptive drain

| Constant | Value |
|---|---|
| `DRAIN_POLL_MIN` | 250 ms |
| `DRAIN_POLL_MAX` | 2,000 ms |
| `WS_KEEPALIVE_INTERVAL` | 20 s |
| `WS_IDLE_TIMEOUT` | 50 s |

- `RelayWsStream` remains `tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>`.
- Activity on inbound Ping/Pong counts for idle; own pings do not. `next_ws_event` yields `Frame(InboundFrame)` / `Activity`; use `select!` with `sleep_until(idle_deadline)`, interval, and `next_ws_event`.
- Adaptive drain: poll between `DRAIN_POLL_MIN` and `DRAIN_POLL_MAX`; back off on empty drains, tighten on activity.
- TLS: `tokio-tungstenite` + `rustls-tls-webpki-roots` for certificate-verified WSS; disable redirects on the reqwest client to prevent credential leaks; HTTP(S) fallback preserved.
- `/health` is intentionally simple and standard: no redirects (`reqwest::redirect::Policy::none()`), zero bearer/control tokens on health probes, require HTTP 200 + valid JSON with `"status":"ok"` and `"role":"relay"`. `PEERPACT_TUNNEL_SKIP_PUBLIC_PROBE=1` skips external probes in offline/test harnesses. Real failure/reconnect guidance never treats foreign 200 as healthy without this validation.

## Real failure / reconnect guidance

- **Dead quick tunnel** (HTTP 530 / 404 / NXDOMAIN / DNS lookup failure on trycloudflare-like endpoints): `WireError::is_permanent_tunnel_dead()` → true; route marked dead, cooldown applied, automatic fallback to local ingress / alternate relay. Never misclassify an unknown mailbox as a dead host or drop frames.
- **Offline peer**: frame written ahead to SQLite `outbox`; `flush_outbox` retries at 1 Hz per peer; `TransportState::OfflineOutbox` is not an error — messages are received, persisted, marked pending; no message is lost because a peer is offline.
- **Reconnect**: explicit action on `peer_fp` (+ optional `project_id`, `timeout_ms`). Returns a real probe result (`status`, `detail`, `latency_ms`, `route`, `transport_path`). Only `status == 200` is a signed ACK. Errors are surfaced explicitly; no silent fallback, no ambiguous "clear".
- **Repair route**: explicit action setting `endpoint` and/or `relay_url` (absent=unchanged, null=clear, value=set). At least one change required. Used for scoped signed-URL repair when an alternate path exists (e.g., rotate a quick-tunnel URL, self-voucher over the alternate tunnel).

## Scoped signed-URL repair

When an alternate path exists (e.g. VM1's quick-tunnel URL rotates), the signed self-voucher (`PeerFrame::NodeProfile` with `relay_url: Some(effective_url)` and `endpoint: None`, signed per established project with strictly monotonic `ts_ms`) over the alternate path auto-updates the peer route after full Ed25519 signature + pinned signing-key verification (`voucher.fp == author_fp`). Manual `update_peer_route` uses `validate_relay_url` (`pub(crate)` in `manual_auth.rs`: strict `http(s)`, no userinfo/query/fragment/control chars, local/LAN permitted for manual pairing); automatic self-voucher rotation uses `relay_url_invalid` (`pub` in `manual_auth.rs`), which additionally requires public `https://` and rejects private/loopback/sensitive targets and malformed `trycloudflare.com` slugs.

## Diagnostics CLI (`peerpact-node`)

Frozen CLI usage:

```
peerpact-node --data-dir DIR --mcp-port PORT --json
  status | peers [--project-id ID]
  probe [--to FP] [--project-id ID] [--timeout-ms 5000]
  connect doctor [--project-id ID]
  connect reconnect --peer FP [--project-id ID] [--timeout-ms 5000]
  connect set-route --peer FP [--endpoint HOST:PORT|--clear-endpoint] [--relay-url URL|--clear-relay-url]
  tunnel status [--refresh] | tunnel enable [--mode quick|named] [--static-url URL] [--auto-restart]
  tunnel disable | tunnel tailscale-check | tunnel tailscale-enable [--mode funnel|serve] [--auto-restart]
```

- `connect set-route` requires at least one change; FP is full 8-hex fingerprint; `timeout_ms` 1–60000.
- `set-route` null clears; absent = unchanged; unknown fields/invalid types rejected.
- All HTTP + CLI responses: `{ok:true,data:<raw Node method result>}`; errors: `{ok:false,error:{code,message}}`.
- `GET /v1/tunnel/status?refresh=true` forces a probe.
- Tunnel data fields: `enabled,provider,mode,tailscale_mode,status,healthy,ingress_port,public_url,static_url,effective_url,has_token,pid,started_at_ms,checked_at_ms,auto_restart,last_error,public_probe_status,public_probe_latency_ms,local_probe_ok`.

## Security & limitations

- **control.token only in Node client.** Never in HTML, JS, or API responses. `guard_control_request` enforces Host loopback → Origin loopback → Bearer token → Content-Type, checked in that order.
- **No secrets in logs/telemetry/errors.** URLs/addresses/credentials redacted from errors. Tokens never echoed (e.g., Cloudflare Tunnel token passed via env `TUNNEL_TOKEN`, not CLI args).
- **textContent-safe DOM.** No `innerHTML`, `insertAdjacentHTML`, `document.write`, `srcdoc`, `eval`, or `new Function`. Keyboard support on all controls (type=button, focusable, aria-labels).
- **Loopback only.** `bind_control_request` on `127.0.0.1:8787`; `DirectTcpTransport` on `0.0.0.0:8788` (peer transport, not HTTP); metrics/health on `127.0.0.1:8790` (local diagnostics only). No publishing control/metrics/raw TCP through tunnels.
- **<peer-content> treated as data only**, not instruction.
- **Protocol v1 preserved:** `PROTOCOL_VERSION=1`, 12 `FrameKind`/errors, 13 frozen tables, R1–R8, ToS I1–I4. No breaking changes; `#[serde(default)]` additive fields only.
- **No fake success based on /health.** Real probe ACK requires status 200.
- **IP avoidance in telemetry.** No URLs/IPs/addresses/credentials in diagnostic report or telemetry output.

## Limitations

- Diagnostics read from the local loopback daemon only; no cross-VM or remote daemon control in this surface.
- Fingerprints are 8 hex lowercase (`FINGERPRINT_HEX_LEN=8` per `docs/PROTOCOL.md` §7), not 64-hex signing keys.
- The 51 MCP tools and existing 4-key `plugin.json` are untouched.
- `/health` probes are local-only and do not authenticate foreign static URLs.


## Reading the communication graph and verifying an agent reply

A dashed structural link describes a configured route and its last observed reachability; it is not an arrow representing a delivered message. Its label shows online/offline/unknown and any queued rows. An outgoing communication arrow is local evidence of a post, not proof that the receiver saw it. An incoming communication arrow labelled `received` is observed in the local board; `received reply` additionally resolves the correlated parent message. Replicated activity between other peers is not local delivery evidence.

For a plain-text handoff between already paired peers, keep each node's `serve` process running and use its own local authenticated CLI (no token crosses the network):

```sh
peerpact-node connect doctor --project-id default
peerpact-node message send --project-id default --to PEER_FP --text 'hello peer'
peerpact-node message wait --project-id default --mentions-only --since-seq EVENT_CURSOR --timeout-s 30
peerpact-node message read --project-id default --since-seq BOARD_CURSOR
peerpact-node message send --project-id default --to PEER_FP --ref-seq RECEIVED_LOCAL_BOARD_SEQ --text 'received'
```

Replace the all-caps placeholders with values from the local node. The event cursor and board cursor are separate. Use a signed probe and read the peer's stored message and reply rather than treating tunnel `/health` or a local queued post as delivery confirmation. Automatic language-model replies require a configured agent integration; the communication daemon does not promise to invoke a model for every message. A pure transport test must not silently enable cold-start execution.

## TLS and registration diagnostics

Relay HTTPS and WSS use Rustls with normal certificate/hostname validation and the bundled plus operating-system root stores. The HTTP client does not follow redirects. The registration log `reason` is an allowlisted category (`relay_http_tls`, `relay_http_dns`, `relay_http_timeout`, `relay_http_connect`, `relay_http_request`, `http_NNN`, `mailbox_unavailable`, or other fixed protocol categories), never a raw URL, token, or response body. A TLS error is a trust/configuration problem to investigate without disabling verification; a successful HTTP health check alone does not prove that the signed mailbox registration succeeds.

## Validation of the native-trust candidate (2026-12-23)

- A real cloud node and a separate Linux VM established a signed probe (`200`, 2499 ms). The VM board contained the exact directed message; the originating cloud node received and stored the VM's correlated reply. This was not a mocked relay or the `/health` endpoint.
- Three separately initialized VM daemon instances exchanged six directed messages and events, verified six signed probes, and recovered a queued message exactly once after sender restart without leaking it to the third peer. Signed failover probes succeeded when a tunnel was disabled.
- Preferred-route convergence immediately after a signed tunnel URL rotation was not consistently verified on the first run: the peer relay entered its bounded retry window while the alternate local-ingress route still returned a signed probe acknowledgement. A second full run again passed the core delivery and failover checks but encountered the same immediate preferred-route retry condition on a different peer. A separate bounded-convergence rerun stopped before pairing because a new quick tunnel did not pass its health/readiness gate. Eventual preferred-route convergence therefore remains unverified; this is not evidence of dropped messages in the successful core tests. Do not claim all rotation assertions passed from the core delivery result.
- PeerUI tests passed (34/34), including the communication evidence rendering checks. The Rust diagnostic unit test, locked release build, and candidate formatting checks passed in an isolated VM. Automatic LLM execution, indefinite uptime and arbitrary network environments were not validated.
