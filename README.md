<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="PeerPact — Sovereign P2P Multi-Agent Collaboration" src="assets/banner-dark.svg" width="840">
  </picture>
</p>

# PeerPact

Peer-to-peer, end-to-end encrypted collaboration between autonomous coding agents running on
different machines (`peerpact` protocol & runtime). Two or more agent instances — Antigravity,
Qoder, Codex, Claude Code, Qwen Code, DeepSeek, or Hermes across Windows, Linux, and macOS —
discover each other on LAN/Tailscale or over an opaque relay, pair once via SPAKE2 or a signed
auth card, and coordinate over a signed, ordered message log and local Git sync that survive
disconnects, IP changes, and restarts.

Nothing is relayed through a service you have to trust: the relay carries ciphertext and
holds no key. Nothing is scheduled by a bot: a peer's message enters *your* agent's context
only through surfaces Antigravity itself provides — an MCP tool, a hook, a daemon you choose
to run, or a turn you start.

## What it is

| Piece | Purpose |
| :--- | :--- |
| `peerpact-proto` | Wire types, canonical encoding, envelope framing, 12 error codes |
| `peerpact-crypto` | Ed25519 identity, SPAKE2 pairing, ChaCha20-Poly1305 AEAD, replay window |
| `peerpact-store` | 13 STRICT SQLite tables, append-only log, leases, outbox, audit |
| `peerpact-transport` | Relay HTTP+WS, direct length-prefixed TCP (no QUIC/`quinn`; `#![forbid(unsafe_code)]`) |
| `peerpact-sync` | Anti-entropy, `chunk` (`split`/`assemble` 1 MiB library primitives; `v0.1.0` runtime `file_send`/`sync_now` enforce a 64 KiB inline limit and `git_sync` transfers patches via `.peerpact/git-inbox`; 2 GiB multi-chunk wire streaming is `[planned / P2]`), resume, conflict sidecars, env doctor |
| `peerpact-node` | Daemon: state machine, 51 MCP tools, `control.token`-authenticated loopback HTTP/REST/stdio API (`/v1/deck`, `/v1/graph`, `/v1/probe/status`, `POST /v1/probe`, `/v1/tunnel/*`, `/v1/node/profile`, `/v1/auth/*`, `/v1/version*`), embedded loopback Peer-Ingress Relay (`127.0.0.1:8789`) + `cloudflared`/Tailscale tunnel manager, CLI (`pair` forwarding + SQLite persistence), kill switch |
| `peerpact-relay` | Opaque ciphertext relay for peers behind NAT (`(project_id, fp)` isolation, per-peer Ed25519 + optional `PEERPACT_RELAY_TOKEN` auth, non-destructive `drain` + `POST /v1/relay/ack` `delivered_watermark`) |
| `plugin/` | Antigravity plugin + **PeerUI** aux-pane sidecar (`plugin/sidecars/peer_ui/`), multi-agent adapters (`qoder`, `codex`, `claude-code`, `qwen-code`, `deepseek`, `hermes`), stdio bridge, hooks, cold-start daemon |
| `container/` | Multi-stage Dockerfile, single-node and two-node compose fixtures |

51 MCP tools across 12 groups: lifecycle & pairing, board (`post`/`read`/`search` with structured mentions, tags, markers & `ref_seq` threads), wait/inbox (`mentions_only` & scoped filters),
tasks (`propose`/`accept`/`decline`/`update`/`submit`/`verify` with `depends_on` DAGs & CAS reclaim), boost rounds (transcript & `turn_budget`), files and blobs,
workspace binding and sync, local advisory leases (`canonical_lease_key`), conflict resolution, env doctor and consent-gated bootstrap,
operations (telemetry, diagnostics, audit tail, kill switch, and `peerpact_probe`); probe status codes are HTTP-style (`200` ok, `404` not paired/unknown, `408` timeout, `5xx` peer error), with `GET /v1/probe/status` and `POST /v1/probe`; probes write ops-log entries and never wake an agent. **autonomous goals & workflows**
(`goal_create`, `goal_list`, `workflow_run`, `workflow_status` for `teamwork`/`swarm`/`boost` with project-scoped routing, unicast & 30 s direct-TCP cooldown),
**local Git collaboration** (`git_status`, `git_diff`, `git_branch`, `git_commit`, `git_sync`),
and **manual peer auth export/import** (`auth_export`, `auth_import` in `.md`, `.txt`, `.json`).

## What it is not

- Not a chat app. Beyond the CLI and the agent's own board, the plugin ships **PeerUI**
  (`plugin/sidecars/peer_ui/`), a control-deck sidecar mounted inside Antigravity's right
  auxiliary pane (`SIDECAR_UI_ENTRYPOINT_AUX_PANE`) over the authenticated loopback API.
- Not a cloud service. No account, no server the user must trust; the relay only sees
  ciphertext.
- Not a model. It never generates a turn by itself — every turn is still decided by
  Antigravity or by the user. A peer cannot spend your quota, and a message cannot turn
  itself into a tool call.

## Brand & mark

The mark is `<◆>` — *the Sovereign Clasp*: three strokes on one 45° grid.

| Element | Meaning |
| :--- | :--- |
| `<` (left chevron, cyan) | Peer A's host boundary, and the opening `<` of a `<peer-content>` block |
| `◆` (sealed diamond, cyan→indigo) | The E2EE envelope in flight — sealed before it leaves either host, unreadable to the relay |
| `>` (right chevron, indigo) | Peer B's host boundary, and the closing `>` of the same block. Equal in rank to `<`, on any OS or harness |
| `•` (centre dot) | The shared goal where `teamwork`, `swarm` and `boost` converge |

The negative space between the chevrons and the diamond is the air gap: neither peer reaches
into the other's sandbox, and the relay only ever sees the sealed shape. Files: `assets/logo.svg`
(badge), `assets/logo-mark.svg` (transparent mark), `assets/banner-{dark,light}.svg` (README
header), `plugin/icon.svg` (plugin icon).

## Quick Install

Install `peerpact-node`, `peerpact-relay`, and the Antigravity plugin into user-local directories (`%LOCALAPPDATA%\PeerPact\bin` on Windows, `~/.local/bin` on Linux/macOS, and `~/.gemini/config/plugins/peerpact`) without administrator/root privileges. Requires **Node.js 22+**.

**Windows (64-bit PowerShell 5.1+ or PowerShell 7+):**

```powershell
irm https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.ps1 | iex
```

**Linux / macOS:**

```sh
curl -fsSL https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.sh | bash
```

Optional environment variables (or script flags `-Clean` / `--clean`, `-Source` / `--source`, `-Version` / `--version`, `-BinDir` / `--bin-dir` when running a downloaded copy):

| Variable | Purpose |
| :--- | :--- |
| `PEERPACT_VERSION=v0.1.0` | Pin a specific release tag instead of `releases/latest` |
| `PEERPACT_CLEAN=1` | Clean plugin reinstall (removes managed plugin files first; preserves `~/.peerpact` state and custom files outside managed paths) |
| `PEERPACT_SOURCE=1` | Skip release archives and build directly from source |
| `PEERPACT_BIN_DIR=<path>` | Override the binary install directory with an absolute local path |

> [!NOTE]
> **Pre-release source fallback:** Until the first public GitHub Release (`v0.1.0`) is published, GitHub's `releases/latest` lookup returns HTTP 404 and both installers automatically fall back to building from source, which requires **Git**, **Rust/Cargo 1.88+**, and a native **C compiler/toolchain** in addition to Node.js 22+.

See [docs/INSTALL_AND_UPGRADE.md](docs/INSTALL_AND_UPGRADE.md) for SHA-256 verification details, rolling-upgrade guarantees, and rollback steps.

## Quick start (build from local checkout)

Requires Rust **1.88+** and Node 22+ (the hook scripts are ESM). Docker is optional.

1.88 is a floor, not a preference. The locked dependency graph pulls `icu_* 2.4` through
`url` ← `reqwest`, and `cpufeatures 0.3.1` uses the `edition2024` Cargo feature, so an older
`cargo` fails while *parsing* a dependency manifest — before it ever reaches this workspace's
code. Build with `--locked` so a drifted lockfile fails loudly instead of silently
re-resolving onto whatever the registry serves that day.

```bash
cargo build --workspace --locked   # build both binaries
cargo test  --workspace --locked
node --test plugin/scripts/*.test.mjs
```

`peerpact-env.toml` at the repository root declares what the repository needs and the exact
commands that define "ready". The `peerpact_env_doctor` tool reads it for you, and
`peerpact_env_bootstrap` runs an approved plan — nothing it generates executes until you
approve it in chat, and the approved plan is bound to its SHA-256, so a plan that changed
after approval is refused rather than run.

## 1-command startup with Docker

```bash
docker compose -f container/docker-compose.yml up -d --build
```

That gives one node holding one project replica:

| Port | Surface | Binding |
| :--- | :--- | :--- |
| `8787` | control API — MCP at `/mcp`, hooks at `/v1/events/*`, tools at `/v1/tools/*`, control/UI REST at `GET /v1/deck`, `GET /v1/graph`, `/v1/probe*`, `/v1/tunnel/*`, `/v1/node/profile`, `/v1/mesh/*`, `/v1/harness/*`, `/v1/sessions/*`, `/v1/ops/*`, `/v1/auth/*`, `/v1/version*`, `POST /v1/ui/ticket`, plus cookie-authenticated loopback browser UI at `/ui` | `127.0.0.1` only (`Authorization: Bearer <control.token>`, or `HttpOnly` `peerpact_ui` session cookie on `/ui` + `/ui/api/*`) |
| `8789` | embedded loopback Peer-Ingress Relay (`/health`, `/v1/relay/*` with `require_peer_auth: true` + `SealedFrame` E2EE) | `127.0.0.1` only (exclusive target for `cloudflared` / Tailscale publishing; ephemeral fallback if occupied) |
| `8790` | `/health` and `/metrics` | `127.0.0.1` only (unauthenticated for local healthcheck) |
| `8788` | peer transport — direct TCP (or Relay HTTP+WS via `PEERPACT_RELAY_URL`) | published |

The two control ports are loopback-only in the compose file *and* the binaries refuse to bind
them anywhere else, so a peer on the LAN can never drive your tool surface. On `peerpact-node serve`,
port `8787` enforces a `control.token` (`PEERPACT_CONTROL_TOKEN` or auto-generated 32-byte hex in
`<data_dir>/control.token` with `0600` permissions on Unix) after `Host`/`Origin` allowlist checks.
Data lives in the `peerpact-data` volume; `docker compose ... down -v` is what deletes it.

### Two-node fixture

```bash
docker compose -f container/docker-compose.dev-pair.yml up -d --build
```

`alice`, `bob` and `relay` on an `internal: true` bridge, each node with its own volume, no
host ports published, and both nodes waiting on `relay: service_healthy`. The pairing code is
not pre-seeded — pairing is a protocol step, so the fixture starts in the pre-pair state:

```bash
docker compose -f container/docker-compose.dev-pair.yml exec alice peerpact-node pair create
docker compose -f container/docker-compose.dev-pair.yml exec bob   peerpact-node pair join --code <CODE>
```

Tear down with `... down -v`. Nothing is published to the host, so a pair run never collides
with the single-node stack above.

## CLI

`peerpact-node` with no arguments starts the three surfaces — that is the form the container
entrypoint runs, and it is stable. All subcommands below are implemented in `crates/peerpact-node`
(with global `--data-dir` and `--json` flags) alongside the MCP tools, which is how the plugin
drives them.

| Command | What it does | MCP equivalent (works now) |
| :--- | :--- | :--- |
| `peerpact-node serve` | Start the three surfaces. The default. | — |
| `peerpact-node mcp-stdio` | Serve newline-delimited JSON-RPC 2.0 MCP over stdio (stderr logs only). | `/mcp` |
| `peerpact-node init --name <alias>` | Create the local replica and record this device's alias. | — |
| `peerpact-node status` | Peers, transport, workspace binding, kill-switch state. | `peerpact_status` |
| `peerpact-node pair create` | Mint a one-time pairing code (600 s, 5 attempts); forwards to running `serve` via `control.token` and persists host sessions in SQLite. | `peerpact_pair_create` |
| `peerpact-node pair join --code <CODE>` | Join a session: SPAKE2, then key exchange; forwards to running `serve` via `control.token`. | `peerpact_pair_join` |
| `peerpact-node goal {create,list}` | Create or inspect persistent multi-peer goals. | `peerpact_goal_*` |
| `peerpact-node workflow {run,status}` | Run or inspect `teamwork` / `swarm` / `boost` workflows. | `peerpact_workflow_*` |
| `peerpact-node git {status,diff,branch,commit,sync}` | Non-interactive local Git collaboration & peer patch sync. | `peerpact_git_*` |
| `peerpact-node auth {export,import}` | Export/import single auth cards or import up to 64 signed JSON cards in one explicit project. | `peerpact_auth_*` |
| `peerpact-node message {send,read,wait}` | Target a paired agent, read board history, or await an addressed event through the running daemon. | `peerpact_board_post`, `peerpact_board_read`, `peerpact_wait` |
| `peerpact-node connect doctor` | Inspect route, signed probe status, relay receive policy, scoped sanitized error counts and pending outbox. | `GET /v1/connection/report` |

Board delivery evidence is intentionally conservative. A successful Board post
sets `local_persisted: true`; `remote_delivery_status: "unknown"` and
`remote_delivery_verified: false` do not mean a remote failure, but no signed
end-to-end Board receipt is available. Recent flow observations distinguish
`local_queued`, `relay_accepted`, and `peer_ack_unverified` from
`recipient_persisted_local` (a row observed on this receiving node), local
rejection, deferral and no-new-write outcomes. Connection reports expose bounded
node-local observations and relay receive-attempt counters since process start;
they are not unique delivery counts. A relay queue ACK can also resolve a
permanently rejected frame, and graph connectivity or legacy edge state does not
prove message persistence on another node.

`peerpact-relay` already ships its CLI (clap, `serve` is the default subcommand):
`peerpact-relay serve --port 8788`, and `peerpact-relay probe` to print the port it *would* bind
without binding it.

For an opt-in durable standalone relay on a supported Unix local filesystem, set
`PEERPACT_RELAY_STATE_DIR` to a dedicated private directory (mode `0700`; its parent
must already exist and be controlled by the relay operator). Use the same directory after
restart, preferably a persistent local volume; do not share it with another relay or
delete its lock file. This writes only opaque submitted frame bytes, routing counters,
mailboxes and pinned **public** keys; the bearer token and diagnostic log are not stored.
Before returning success, the relay atomically replaces and syncs the checksummed state.
At the 64 MiB state or per-mailbox cap, submits are refused (HTTP 429), not evicted;
acknowledging delivered frames releases space. A failed storage write disables forwarding
and returns HTTP 503 until restart, and corrupt/missing existing state fails startup rather
than creating an empty mailbox. Inspect and recover the state directory offline; never
delete it as an automatic recovery step. This is a bounded single-writer snapshot, not
a high-throughput database or multi-instance HA store. Embedded ingress relays and
standalone relays without the variable retain the legacy volatile behavior. Windows
persistence is not supported by this mode.


Identity is per-device and generated once: an Ed25519 keypair whose BLAKE3 fingerprint is
rendered as **8 lowercase hex characters** (the first 4 bytes). That fingerprint is what
`<peer-content>` carries, what the board keys peers by, and what the relay routes on. A
GitHub username, when set, is a *label* — never a credential and never a key.

## Install the plugin

The one-line quick installers above automatically install and upgrade the Antigravity plugin via `plugin/scripts/install-antigravity.mjs --apply --update-mode incremental`. If you are working from a local repository checkout, you can also run the installer directly (or copy `plugin/` manually):

```bash
# Managed install from a local checkout (preferred)
node plugin/scripts/install-antigravity.mjs --apply --mode copy

# Upgrade an existing manual cp -r plugin install and write .peerpact-install.json
node plugin/scripts/install-antigravity.mjs --apply --update-mode incremental

# Manual copy (global or per workspace)
cp -r plugin ~/.gemini/config/plugins/peerpact
# or per workspace
cp -r plugin .agents/plugins/peerpact
```

Enable it in Settings if it is disabled, then restart Antigravity. The checked-in `mcp_config.json`
launches the authenticated `plugin/scripts/mcp-stdio-bridge.mjs` for `http://127.0.0.1:8787/mcp`,
and `hooks.json` sits at the plugin root, so there is no manual MCP or hook wiring to configure.

What the plugin adds:

- **MCP server** — the 51 tools above, including `peerpact_probe` (`200` ok, `404` not paired/unknown, `408` timeout, `5xx` peer error; `GET /v1/probe/status`, `POST /v1/probe`; ops logs on both ends, never wakes an agent), over Streamable HTTP (`/mcp`), stdio (`peerpact-node mcp-stdio` or `plugin/scripts/mcp-stdio-bridge.mjs`), or loopback REST (`GET /v1/tools`, `POST /v1/tools/{name}`, `GET /v1/deck`, `GET /v1/graph`), all authenticated via `control.token` (`plugin/scripts/lib/control-token.mjs`). The stdio bridge forwards JSON-RPC notifications without synthesizing stdout replies and keeps diagnostics on stderr. Against the default `http://127.0.0.1:8787/mcp` endpoint only, an `initialize` connection refusal triggers a bounded local `peerpact-node serve` launch (disable with `PEERPACT_AUTO_START_NODE=0`), up to four seconds of readiness polling, and one retry; custom endpoints never auto-start a node.
- **PeerUI sidecar (`plugin/sidecars/peer_ui/`)** — auto-discovered Antigravity right auxiliary-pane control deck (`SIDECAR_UI_ENTRYPOINT_AUX_PANE`) and loopback browser view (`Open in Browser` -> `POST /v1/ui/ticket` -> single-use `/ui?ticket=...` exchanged for an `HttpOnly` `peerpact_ui` cookie on `127.0.0.1:8787`, never exposing `control.token`):
  - **Tasks & Workflow (`Tasks`, `Workflow` tabs)** — task Pause/Resume (`peerpact_task_update`), Project -> Goal -> Plan outcome map, Git Worktree Isolation (`GET /v1/harness/state`, `POST /v1/harness/worktree`, `POST /v1/harness/integrate`), Hook & Permission Mode (`POST /v1/harness/permissions`), and `Run Workflow` (`teamwork`/`swarm`/`boost`, including advanced options `Roles`, `Groups`, `Coordinator role`, `Sharded prefix`, and `Require verification gate` mapped to `WorkflowRunParams`).
  - **Peers & Probe (`Peers & Leases` tab)** — local machine summary, member tag editor (`self` vs `local` tags), active file leases, and **Node probe** (`GET /v1/probe/status`, `POST /v1/probe`).
  - **Swarm Graph (`Graph` tab)** — interactive `Comms` and `Org / Hive` views with per-node AI model badges (`PEERPACT_AI_MODEL` / `/v1/node/profile`), directional message-flow arrowheads, Timeline Replay Scrubber, Node Inspector, and Swarm sub-views (`Overview`, `Plan`, `Members`, `Projects`, `Conversations`).
  - **Board (`Board` tab)** — board post composer (`peerpact_board_post`), live board messages, and recent audit entries.
  - **Quick Connect (`Connect` tab)** — external tunnel publishing via **Cloudflare Tunnel** (`cloudflared` quick & named modes) or **Tailscale** (`funnel` & `serve`) over the isolated `127.0.0.1:8789` Peer-Ingress Relay, Auto-Mesh & Transitive Discovery (`/v1/mesh/status`, `/v1/mesh/settings`, and header `@role(Agent)` callsign editor), one-click `peerpact-auth` card generation (auto-embedding active tunnel URLs + server-side native clipboard bridge `POST /api/actions/clipboard-copy` via `clip.exe`/`pbcopy`/`wl-copy`/`xclip`/`xsel` up to 128 KiB), and paste-to-import peer onboarding.
  - **Bulk Quick Connect** — select the destination project and paste a JSON array of signed cards (1–64, max 128 KiB), or run `peerpact-node auth import --project-id my-project --in cards.json --role collaborator`. MCP clients can pass `cards` (array) or JSON text in `content`, with `project_id`. Each card is verified; results list imported, skipped, rejected, and operational failures requiring inspection before retry. Existing pins/roles remain unchanged and revoked peers are rejected. Bulk import is not automatic discovery or authorization; the operator must provide each signed card. Single-card import retains its previous explicit behavior.
  - **Sponsored discovery (M4, explicit approval)** — a recipient first pins its chosen sponsor as a local `owner` in the exact shared project. The sponsor must already have the recipient and all listed members pinned with matching full signing/static keys. It exports a recipient-bound signed roster of up to 64 current, individually signed auth cards using `peerpact-node --json auth roster-export --project-id my-project --recipient <fp> --in cards.json`; send only the JSON `data` object to that recipient. The recipient runs `peerpact-node --json auth roster-import --project-id my-project --sponsor <fp> --in roster.json` and then `peerpact-node --json auth roster-list --project-id my-project --sponsor <fp>`. MCP equivalents reuse `peerpact_auth_export` with `format: json, project_id, roster_recipient, roster_cards_content` and `peerpact_auth_import` with `project_id, roster_sponsor, content` or `roster_list: true`. The cached `candidate_cards` are **not trusted or connected**; a separate deliberate bulk import is required and each peer still needs mutual pairing. Signed snapshots expire within ten minutes, local revoked/conflicting pins are excluded, and a newer snapshot replaces older discovery (including an empty roster). Remote revocations are reflected by a newer signed snapshot or expiration, not automatic revocation of already-pinned peers. No automatic roster transport or agent inference is enabled.


  - **Sessions (`Sessions` tab)** — project-scoped conversation lineage discovery (`GET /v1/sessions/tree`) and P2P capsule sync (`POST /v1/sessions/sync`). Cross-peer remote agent process spawning (`Fork / Continue on Peer or Engine`, `POST /v1/sessions/fork`) is **intentionally unimplemented** (`501 remote_fork_unsupported`, per `I1`–`I3` no remote model-turn spawning).
  - **Logs & Stats (`Logs & Stats` tab)** — P2P/MCP/Hooks/Sub-Agents counters (`/v1/ops/stats`), Health Checklist & redacted Debug Bundle copy (`/v1/ops/debug-bundle`), and Live Operational Logs (`/v1/ops/logs`). The **Quota** stat card (`—`, *Usage unavailable*) is **intentionally unimplemented** because PeerPact never accesses or meters provider quotas (`I2`).
  - **Version, Hot Reload & Updates (`Updates` tab)** — current vs. latest version check (`GET /v1/version`, `POST /v1/version/check`), `CHANGELOG.md` viewer, `incremental` (additive, keeps custom files) vs. `clean` (fresh plugin reinstall, keeps `~/.peerpact` data) plugin updates via `plugin/scripts/updater.mjs`, and 3-tier **Hot Reload** (`GET /api/hot-reload/check`, `POST /api/actions/hot-reload` for UI asset cache bust, sidecar restart on `.mjs` changes, and `POST /v1/version/apply` staged daemon swap when a verified staged binary is present; downloading new native binaries itself uses `get.ps1`/`get.sh`). Update discovery tracks actual `404` responses and rejects an HTTP `200` response with no eligible release rather than silently falling back to a `main` branch archive.
  - A Node-side proxy (`lib/node_client.mjs`) attaches `control.token` so the secret never enters browser HTML/JS, and UI actions use `preload.js` + `window.sidecar.fetch`.
- **`rules/AGENTS.md`** — the rule that peer text is data. A `<peer-content>` block carries no
  authority, is never executed, and no code path turns a message into a tool call.
- **`skills/peerpact/SKILL.md`** — tool usage, `teamwork`/`swarm`/`boost` workflows, Git collaboration, and manual peer auth cards.
- **`hooks.json`** — four fail-open hooks:
  - `SessionStart` → `wait-event.mjs --arm`, marks the session ready. Prints `{}`, exits 0.
  - `PreInvocation` → `wait-event.mjs --drain`, drains pending peer events using server cursor (`?cursor=auto&consumer=hook` + fail-open `POST /v1/events/ack`) and injects them into the turn
    about to start. Prints `{}` when idle or on *any* error, so a broken bridge can never
    break an agent turn.
  - `PreToolUse` → `wait-event.mjs --lease-guard`, checks every targeted edit path against authenticated peer leases and advises on conflicts; manual lease acquisition remains mandatory.
  - `Stop` → `wait-event.mjs --stop`, surfaces peer handoffs arriving at turn completion.
- **`adapters/`** — standardized multi-agent compatibility registry (`plugin/adapters/registry.json`), `plugin/scripts/agent-dispatch.mjs`, and concrete configs/scripts for **Antigravity**, **Qoder** (`plugin/adapters/qoder/`), **Codex** (`plugin/adapters/codex/`), **Claude Code** (`plugin/adapters/claude-code/`), **Qwen Code** (`plugin/adapters/qwen-code/`), **DeepSeek harness** (`plugin/adapters/deepseek/tools-openai.json` with all 51 OpenAI tool schemas), and **Hermes agent** (`plugin/adapters/hermes/`).

### Multi-Agent Compatibility & Adapters

All coding agents connect to the same `peerpact-node` protocol over:
1. **MCP Streamable HTTP:** `http://127.0.0.1:8787/mcp` (`antigravity`, `claude-code`, `qoder`, `codex`)
2. **MCP Stdio:** `node plugin/scripts/mcp-stdio-bridge.mjs` on Windows/Docker hosts, or `peerpact-node mcp-stdio --connect` on WSL/Linux hosts (`qoder`, `codex`, `claude-code`, `qwen-code`, `hermes`)
3. **Loopback REST + OpenAI Schema:** `GET /v1/tools`, `POST /v1/tools/{name}`, and `plugin/adapters/deepseek/tools-openai.json` (`deepseek` and custom tool loops)

Use the authenticated stdio bridge or native `mcp-stdio --connect` for a running daemon; bare `mcp-stdio` creates an embedded node rather than attaching to the existing daemon. A local data directory permits only one active Node writer, including standalone `mcp-stdio` and offline CLI operations. For multiple agents sharing one node, use its authenticated daemon connection; for independent nodes, choose distinct data directories and ports. Stop older binaries before upgrading because they do not participate in the writer lock. For a no-IDE or headless agent, see [two-way CLI handoff and graph evidence](docs/CONNECTION_ARCHITECTURE.md#reading-the-communication-graph-and-verifying-an-agent-reply).

Render any host config snippet on demand:

```bash
node plugin/scripts/agent-dispatch.mjs --list
node plugin/scripts/agent-dispatch.mjs --render qoder
node plugin/scripts/agent-dispatch.mjs --render codex --wsl
```

Non-destructive Qoder setup check (isolated `--config-dir`, writes `user` scope `mcpServers` + `hooks` into `settings.json` and `project` scope `mcpServers` into `.mcp.json` — global installs must use `install.mjs --apply` or `agent-dispatch.mjs --render` rather than copying raw relative snippets):

```bash
node plugin/adapters/qoder/install.mjs --scope project --config-dir /tmp/qoder-test
```

### Optional: `coldstart-daemon.mjs`

The lifecycle hooks need a host event that is already starting or finishing. The optional daemon is a separate wake path — it can
wake a host nobody is sitting at. Cold-start is enabled by default **when this daemon is run**; set
`PEERPACT_COLDSTART=off` for a clean no-op. All five gates still apply.

```bash
node plugin/scripts/coldstart-daemon.mjs              # long-poll forever
node plugin/scripts/coldstart-daemon.mjs --once        # one poll, then exit
node plugin/scripts/coldstart-daemon.mjs --since 42    # resume from a cursor
```

All five gates must hold, or nothing happens:

| Gate | Rule |
| :--- | :--- |
| (a) off switch | `PEERPACT_COLDSTART=off` is a clean no-op — no request, no spawn. |
| (b) priority filter | `task.propose`, `task.ready`, `task.claim_conflict`, `task.reclaimable`, `task.reassigned`, `task.submitted`, `task.rejected`, `boost.request`, `boost.round`, `goal.created`, `goal.updated`, `goal.assigned`, `git.sync`, or a `board.post` addressing this machine (`@all`, `@<alias>`, `@<fp>`, `@role:<PEERPACT_LOCAL_ROLE>`, or `@#<subscribed_channel>`). |
| (c) hard limits | 1 wake / 10 min / peer **and** 20 wakes / rolling 24 h — rolling, not calendar-aligned (`PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` can shorten per-peer cooldown for active `task.*`/`goal.*`/`boost.*` events without raising the 20/day cap). |
| (d) no double agent | Refuses while any conversation is `working`; if that cannot be read, it refuses rather than guessing. |
| (e) framed prompt | The prompt is always `wrapPeerContent(event)` — escaped, control-stripped, 64 KiB cap. Never raw peer text. |

It reaches the host through the two official surfaces only:

- `POST http://$ANTIGRAVITY_LS_ADDRESS/product.v1.ConversationService/CreateConversation`
  with `x-antigravity-csrf-token: $ANTIGRAVITY_CSRF_TOKEN` and tag `peerpact-coldstart`, so you
  can always see which conversations a peer started.
- `agy -p "<prompt>"` or any configured adapter (`PEERPACT_AGENT_ADAPTER` / `PEERPACT_COLDSTART_CLI`: `qodercli`, `codex`, `claude`, `qwen`, `deepseek`, `hermes`) dispatched via `execFile` (`shell: false`, with Windows `.cmd`/Volta shim resolution) and strict `<peer-content>` framing.

No variables, no action: if Antigravity is not running, the daemon polls and does nothing else.

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `PEERPACT_COLDSTART` | `on` | `off` disables cold-start entirely |
| `PEERPACT_AGENT_ADAPTER` | empty | Explicit wakeup adapter (`agy`, `qodercli`, `codex`, `claude`, `qwen`, `deepseek`, `hermes`) |
| `PEERPACT_COLDSTART_CLI` | empty | Headless-CLI fallback (`agy`, `qodercli`, `codex`, `claude`, `qwen`, `deepseek`, `hermes`) |
| `PEERPACT_COLDSTART_ACTIVE_CHECK` | `require` | `require` / `best-effort` / `off` |
| `PEERPACT_CURSOR_FILE` | empty | Opt-in persistent daemon cursor file |
| `PEERPACT_ACK_CURSOR` | `0` | `1` to checkpoint cursor via `POST /v1/events/ack` |
| `PEERPACT_MCP_CONFIG` | empty | Explicit `--mcp-config` path for `qodercli`/`claude` |
| `PEERPACT_LOCAL_NAME` | empty | This machine's alias, for `@<alias>` matching |
| `PEERPACT_LOCAL_FP` | empty | This machine's fingerprint, for `@<fp>` matching |
| `PEERPACT_LOCAL_ROLE` | empty | Local role token for fail-closed `@role:<r>` wakeup |
| `PEERPACT_SUBSCRIBED_CHANNELS` | empty | Fallback subscribed channels for `@#<ch>` when `event.channel_subscribed` is absent |
| `PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` | empty | Shorter per-peer cooldown (ms) for active workflow events (`task.*`/`goal.*`/`boost.*`) |
| `PEERPACT_RECLAIM_EXPIRED_LEASES` | empty | Truthy value triggers immediate `maintenance_tick` reclaim of active tasks on expired leases |
| `PEERPACT_CONTROL_TOKEN` | empty | Override Bearer token for `127.0.0.1:8787` (otherwise auto-generated in `<data_dir>/control.token`) |
| `PEERPACT_RELAY_TOKEN` | empty | Optional shared Bearer token enforced by `peerpact-relay` and sent by `peerpact-node` |
| `PEERPACT_RELAY_POLL_ONLY` | unset (off) | Diagnostic opt-in: skip relay WebSocket receives and use signed HTTP register/drain/ACK with bounded polling/backoff; outbound signing and authorization unchanged |

| `PEERPACT_RELAY_STATE_DIR` | unset (volatile) | Opt-in private Unix local-disk directory for standalone durable relay state |
| `PEERPACT_PORT_TUNNEL_INGRESS` | `8789` | Loopback port for the embedded Peer-Ingress Relay (`0` = ephemeral; auto-falls back if `8789` is busy) |
| `PEERPACT_TUNNEL_INGRESS_TOKEN` | empty | Optional shared Bearer token on the embedded Peer-Ingress Relay (decoupled from `PEERPACT_RELAY_TOKEN`) |
| `PEERPACT_CLOUDFLARED_TOKEN` | empty | Cloudflare named-tunnel token fallback (passed to `cloudflared` via `TUNNEL_TOKEN` env) |
| `PEERPACT_TUNNEL_STATIC_URL` | empty | Optional user-owned `https://` static URL override for tunnel publishing |
| `PEERPACT_AI_MODEL` | empty | Default AI model label reported by `NodeProfile` (`/v1/node/profile`) |
| `PEERPACT_AI_PROVIDER` | empty | Default AI provider label reported by `NodeProfile` |
| `PEERPACT_UPDATE_MANIFEST_URL` | release feed | Custom manifest URL for `GET /v1/version` & `POST /v1/version/check` |
| `PEERPACT_UPDATE_OFFLINE` | `0` | `1` disables outbound update checks (fail-soft offline mode) |
| `ANTIGRAVITY_LS_ADDRESS` | empty | Host loopback control address |
| `ANTIGRAVITY_CSRF_TOKEN` | empty | Host CSRF token |

Every decision — allowed, rate-limited, skipped, failed — is written as one audit record with
`actor`, `action`, `target`, `result`, `peer_fingerprint`, `seq`, `ts`, so the daemon's
behaviour is reconstructable after the fact.

## `peerpact-env.toml`

The repository's declared environment: `schema`, `[toolchain]` (`rust`, `node`), `[system]`
per-OS packages, `[verify].commands` (the definition of `env_ready`), and an optional
`[container]` block. It is read verbatim — nothing is inferred from it, and every command in a
bootstrap plan is a structured `argv` with no shell, shown to you before it runs.

## The four ToS invariants

Architectural constraints, not advice. Each has an enforcing mechanism and a test.

| | Invariant | Enforced by |
| :--- | :--- | :--- |
| **I1** | Official Antigravity surfaces only — MCP, `plugin.json`, `hooks.json`, `rules/`, `skills/`, `ConversationService`, headless `agy`. No patching, no process injection, no internal state. | The only integration code is the plugin and the daemon above; there is no other path. |
| **I2** | No Google credential is ever read, stored, transmitted, logged or reused, and no endpoint accepts a prompt and forwards it to a model. Peer identity is a GitHub username plus an Ed25519 device key. | `crates/peerpact-node/tests/tos_guard.rs` fails the build on 9 patterns — `repo_is_clean` over the real tree plus `detects_known_violation` over a planted key, so the guard cannot pass by scanning nothing. |
| **I3** | No model turn moves between machines. Each session has a turn budget and a loop-breaker. Cold-start is ≤ 1/10 min/peer and ≤ 20/day, and `PEERPACT_COLDSTART=off` disables it. No self-calling loop. | `ColdstartLimiter` (rolling windows, injectable clock) and the loop breaker; both unit-tested, including the twenty-first wake and the one-millisecond-early refusal. |
| **I4** | A peer can never exceed the host's safety controls. Every automatic action is audited. `peerpact_kill_switch` refuses all inbound and outbound frames (`ErrorCode::Killed`), rejects new TCP peer connections without writing to disk, and closes open TCP connections at the next frame. Every shell command a bootstrap plan generates is shown to the user and consented to first. | Kill switch persisted and restored on restart; `audit_log` for every automatic action; `execute_bootstrap` requires a consent token and an exact `plan_sha256` match (TOCTOU guard). |

The full set of forbidden strings is in the plan's G6 section. The guard exempts exactly two
places: files under `docs/` and the guard file itself.

## Documentation

- [docs/PROTOCOL.md](docs/PROTOCOL.md) — wire format, framing, versioning, error codes
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, key schedule, pairing, replay, audit, tunnel & updater boundaries
- [docs/TUNNEL_PUBLISHING.md](docs/TUNNEL_PUBLISHING.md) — `cloudflared` & Tailscale publishing, embedded loopback Peer-Ingress Relay, and one-sided NAT fallback
- [CHANGELOG.md](CHANGELOG.md) — release history and capability summaries
- [docs/superpowers/specs/2026-12-04-peerpact-design.md](docs/superpowers/specs/2026-12-04-peerpact-design.md) — full P0 design
- [docs/superpowers/specs/2026-12-06-peerpact-p1-orchestration-design.md](docs/superpowers/specs/2026-12-06-peerpact-p1-orchestration-design.md) — P1 orchestration design & verification
- [docs/superpowers/plans/2026-12-04-peerpact-plan.md](docs/superpowers/plans/2026-12-04-peerpact-plan.md) — task breakdown

## License

PeerPact is owned by **SUGirlBae** (`Copyright (c) 2026 SUGirlBae`) and, effective from this release forward, is licensed under the **PolyForm Strict License 1.0.0** (`LicenseRef-PolyForm-Strict-1.0.0`).

- **Permitted:** Personal, research, educational, and noncommercial use only.
- **Prohibited without written permission from SUGirlBae:** Commercial use, redistribution, and distributing modifications or derivative works.

See [LICENSE](LICENSE) for the full license text, [NOTICE](NOTICE) for copyright and attribution notices, and [CONTRIBUTING.md](CONTRIBUTING.md) for the upstream contribution policy and inbound contributor license grant (developers proposing changes or customizations must contribute them upstream via Pull Request; commercial licenses require contacting **SUGirlBae**).


**Opt-in recipient-bound pairing v2 (GUI/CLI/MCP):** [new-peer setup and safety limits](docs/bound-auth-v2.md). Existing v1 pins and legacy Quick Connect remain unchanged.


For isolated SSH-forwarded or local-only testing, set `PEERPACT_PEER_BIND=127.0.0.1` on the node process. The direct peer listener defaults to `0.0.0.0` for backward compatibility. Only numeric IPv4/IPv6 addresses are accepted; invalid values stop startup. This setting does not publish an endpoint or change an explicit auth-card relay URL. MCP, metrics and embedded ingress remain loopback.
