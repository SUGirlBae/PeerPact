# Changelog

All notable changes to PeerPact are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Node handshake probe** — adds `peerpact_probe` plus `GET /v1/probe/status` and `POST /v1/probe`. Status codes are HTTP-style: `200` ok, `404` not paired/unknown peer, `408` timeout, and `5xx` peer error. Each end records an ops-log entry; probes never wake an agent.

### Changed

- Transitioned project licensing from MIT to **PolyForm Strict License 1.0.0** (`LicenseRef-PolyForm-Strict-1.0.0`) effective from this revision forward across the workspace (`Cargo.toml` and all 7 workspace crates using `license-file = "LICENSE"`), root `LICENSE`, `NOTICE`, and `CONTRIBUTING.md`, `README.md`, and packaged Antigravity plugin assets (`plugin/LICENSE`, `plugin/NOTICE`).

## [0.1.0] - 2026-12-13

### Added

- **External Tunnel Publishing (Cloudflare & Tailscale)**:
  - Embedded loopback Peer-Ingress Relay (`127.0.0.1:8789` default via `--tunnel-ingress-port` / `PEERPACT_PORT_TUNNEL_INGRESS`, with automatic ephemeral `127.0.0.1:0` fallback when unset and `8789` is occupied) running `peerpact_relay::relay_router` with `require_peer_auth: true` and end-to-end encrypted `SealedFrame` payloads.
  - Cloudflare Tunnel (`cloudflared`) support for both `quick` (`trycloudflare.com` URL capture with fast child-exit detection) and `named` (`static_url` + `TUNNEL_TOKEN` environment injection and `<data_dir>/tunnel/cf_token` `0600` storage) modes.
  - Tailscale support for `funnel` (public HTTPS) and `serve` (tailnet-only HTTPS) via `tailscale status --json` and `tailscale funnel|serve --bg` lifecycle management.
  - Dynamic per-peer `RelayHttpSink` routing in `CompositeSink` with `node.notify_relay_projects()` and one-sided NAT asymmetric fallback through an active host's local embedded ingress.
  - Authenticated loopback control-plane routes (`/v1/tunnel/status`, `/v1/tunnel/enable`, `/v1/tunnel/disable`, `/v1/tunnel/tailscale-check`, `/v1/tunnel/tailscale-enable`) and `PeerUI` `/api/tunnel/*` proxy endpoints.
- **Swarm Graph Extensions & Node AI-Model Attribution**:
  - `NodeProfile` telemetry (`ai_model`, `ai_provider`, `adapter`, `updated_at_ms`) synchronized via `PeerFrame::NodeProfile` over `FrameKind::Telemetry` (`PROTOCOL_VERSION = 1`) and managed via `GET /v1/node/profile` and `POST /v1/node/profile`.
  - Extended `GraphSnapshot` and `DeckSnapshot` additive fields (`members`, `projects`, `plan`, `conversations`, `overview`, `tunnel`, `from_model`, `to_model`).
  - `PeerUI` `Graph` tab extensions: per-node AI model badges, directional flow arrowheads, local AI model quick-setter, and Swarm sub-views (`Comms`, `Org / Hive`, `Overview`, `Plan`, `Members`, `Projects`, `Conversations`).
- **Quick Connect (`peerpact-auth`) Tab & HTTP Endpoints**:
  - Loopback control-plane routes `POST /v1/auth/export` (with automatic injection of an active tunnel `effective_url` when `relay_url` is omitted) and `POST /v1/auth/import` (Ed25519 verification, secret scanning, peer pinning, and immediate relay project registration).
  - `PeerUI` `Connect` tab combining Tunnel Publishing controls, `peerpact-auth` card generation/copying, and paste-to-connect peer onboarding.
- **Version Check, Changelog & Update Management**:
  - `version_check` module (`GET /v1/version`, `POST /v1/version/check`) comparing `CARGO_PKG_VERSION` against local `CHANGELOG.md` and configurable release manifests (`PEERPACT_UPDATE_MANIFEST_URL`, `PEERPACT_UPDATE_OFFLINE=1`) with fail-soft offline behavior.
  - Node plugin updater (`plugin/scripts/updater.mjs`) and `install-antigravity.mjs --update-mode incremental|clean` supporting both additive updates (preserving custom files) and clean plugin reinstalls (preserving `~/.peerpact` state and sibling directories).
  - `PeerUI` `Updates` tab with update notification badge, version summary, changelog viewer, dry-run preview, and one-click incremental or clean reinstall execution.

### Changed

- Completed repository-wide `PeerPact` / `peerpact` naming unification across Rust crates, plugin runtime scripts, adapters, sidecar UI, container configurations, documentation, and E2E tests.

### Security

- Enforced `validate_publish_port` guardrail so external tunnels can never target `127.0.0.1:8787` (MCP/Control), `8788` (Peer TCP), or `127.0.0.1:8790` (Metrics).
- Passed Cloudflare named-tunnel tokens via `TUNNEL_TOKEN` environment variable (never CLI argv), redacted tokens from logs/SQLite/status responses (`has_token: bool`), and verified `cloudflared` process identity before reaping stale PIDs.
- Maintained closed contracts (`51` MCP tools, `12` `FrameKind`s, `12` `ErrorCode`s, `13` STRICT SQLite tables, `4`-field `plugin/plugin.json`), zero-`innerHTML` `PeerUI` DOM construction, `control.token` Node-only isolation, and `tos_guard` compliance.
