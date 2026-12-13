# Project: PeerPact Harness, Member Tags, Swarm Graph & Antigravity Integration

## Architecture

PeerPact is a local-first, cross-machine E2EE collaboration system built on a 7-crate Rust backend (`crates/peerpact-{proto,crypto,store,transport,sync,relay,node}`), an Antigravity plugin (`plugin/`), a `sidecar_sdk` aux-pane UI (`plugin/sidecars/peer_ui/`), and 7 agent host adapters (`plugin/adapters/`).

This initiative upgrades four tightly coordinated layers while preserving all PeerPact security/ToS invariants (`I1`–`I4`, `crates/peerpact-node/tests/tos_guard.rs`) and closed protocol/schema/manifest contracts (`50` MCP tools, `12` `ErrorCode`s, `12` `FrameKind`s, `13` STRICT SQLite tables, `4`-field `plugin/plugin.json`):

1. **Rust Backend (`crates/peerpact-node`)**:
   - **Member Tags**: Stored in `local_device` KV (`member_tags.<project_id>.<fp>`, `local_member_tags.<project_id>`, zero 13-table schema breakage), validated cleanly (`ns:val` / slug format), synchronized peer-to-peer via `PeerFrame::MemberTags` mapped to `FrameKind::Telemetry` (`PROTOCOL_VERSION = 1`), resolved in `@tag:<tag>` board mentions and workflow targeting, and surfaced via `peerpact_peer_list`, `peerpact_status`, `GET /v1/deck`, `GET /v1/graph`, and `POST /v1/members/tags`.
   - **Swarm-like Graph Observability**: Synthesizes local self-node + paired peer nodes, member tags, roles/trust/channels, transport paths (`direct_tcp` / `relay_ws_http` / `offline_outbox` + outbox backlog), goal/workflow/task `depends_on` DAGs, `boost_sessions`, `file_leases`, `git_sync`, `audit_log`, `telemetry_events`, and a privacy-preserving bounded in-memory `FlowEvent` ring buffer into additive `GET /v1/deck` fields and dedicated `GET /v1/graph` behind `guard_control_request` (`127.0.0.1:8787`, Bearer `control.token`). Also resolves `author_name` on `board_messages` and inbound `Event`s.
2. **Plugin Runtime Harness (`plugin/mcp_config.json`, `plugin/hooks.json`, `plugin/scripts/`, `plugin/adapters/`)**:
   - Fixes HTTP `401` on authenticated `peerpact-node serve` by wiring `plugin/mcp_config.json` to stdio transport with `control.token` authentication (`mcp-stdio-bridge.mjs`).
   - Fixes `Stop` hook schema incompatibility (`wait-event.mjs --stop` emitting strict `StopHookResult` `decision`/`reason` only when `!continuationActive` and unacked peer events exist, with missed-message race protection), parses Antigravity stdin JSON across lifecycle hooks, scopes `PreInvocation` cursors per `conversationId`, adds a fail-open `PreToolUse` lease guard on file mutations, and upgrades `coldstart-daemon.mjs` + `agent-dispatch.mjs` for `@tag:` matching and worker-blindspot mitigation.
3. **Research-Backed Harness Skills & Rules (`plugin/skills/`, `plugin/rules/AGENTS.md`)**:
   - Adapts authoritative patterns mined from Antigravity `/teamwork`, `/swarm`, `/boost`, and local gate skills (`delivery-gate`, `santa-method`, `loop-design-check`) into modular progressive-disclosure PeerPact skills (`peerpact` + `references/`, `peerpact-teamwork`, `peerpact-swarm`, `peerpact-boost`) and updated `AGENTS.md` rules with Vietnamese/English bilingual compatibility.
4. **PeerUI Aux-Pane Sidecar (`plugin/sidecars/peer_ui/`)**:
   - Adds structured Member Tag pills (local node + paired peers) and interactive tag management while preserving zero `innerHTML` (`createElement`/`createElementNS` + `textContent`), zero `--vscode-*` CSS vars, and Node-only `control.token`.
   - Adds a new **`Graph`** tab modeled on `swarm_board` (`hive.js`/`app.js`), featuring:
     - **Network & Comms Graph**: Interactive SVG topology of nodes, member tags, transport states, directional comms/task/boost/git edges, `@all` filter, live pulses, and chronological **Replay Timeline Scrubber**.
     - **Organization & Workflow Hive**: Cluster/DAG view by team/tag/channel/goal/workflow with progress indicators, file leases, and click-to-inspect detail drawer.
5. **Native Antigravity Deployment ([installer](file:///D:/AI-Community/plugin/scripts/install-antigravity.mjs))**:
   - Provides owned dry-run/apply/check (`--mode symlink|copy`) installation. Windows copy installation is verified (64 assets, 35 JS/MJS syntax checks, installed hook fail-open smoke); Linux binaries were built for isolated E2E. Live Antigravity UI activation and host binary installation are NOT RUN.

## Code Layout

- `crates/peerpact-proto/` — Wire framing (`12` `FrameKind`s, `12` `ErrorCode`s, `PeerIdentity` location-free invariant, `BoardMessage`, `TaskContract`, `canonical_lease_key`).
- `crates/peerpact-crypto/` — Ed25519/X25519/BLAKE3/ChaCha20-Poly1305/SPAKE2 crypto primitives.
- `crates/peerpact-store/` — `13` STRICT SQLite tables (`schema.sql`, `local_device` KV, `peers`, `messages`, `tasks`, `boost_sessions`, `file_leases`, `outbox`, `telemetry_events`, `audit_log`).
- `crates/peerpact-transport/` — `DirectTcpTransport`, `RelayHttpWsTransport`, `HeartbeatMonitor`, `CircuitBreaker`.
- `crates/peerpact-sync/` — Cross-OS workspace manifest, conflict sidecars, `peerpact-env.toml` bootstrap.
- `crates/peerpact-relay/` — Opaque ciphertext relay binary.
- `crates/peerpact-node/` — `Node` state, `50` MCP tools (`mcp.rs`, `tools.rs`), loopback HTTP `127.0.0.1:8787` & `8790` (`server.rs`), `workflow.rs`, `events.rs`, `peer/{frame,sync,server,pairing,exchange,github}.rs`, and contract/ToS/E2E tests (`tests/`).
- `plugin/` — Antigravity plugin root (`plugin.json` 4 keys, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `skills/`, `scripts/`, `adapters/`, `sidecars/peer_ui/`).
- `docs/` — Architecture, protocol, security specs (top-level `docs/` exempted from `tos_guard.rs`; `.agents/` is NOT exempted).
- Verified native plugin target: [peerpact](file:///C:/Users/Administrator/.gemini/config/plugins/peerpact). WSL E2E uses explicitly configured target-cache binaries and isolated temporary data homes, not a live host binary deployment.

## Feature Inventory

Every feature discovered in Step 0 Survey is assigned a milestone below:

| # | Feature | Description | Milestone | Source |
|---|---------|-------------|-----------|--------|
| F1 | Member Tags Data Model & Persistence | Validated member tags (`ns:val`/slug, `<=16`) for self-node and peers persisted in `local_device` KV (zero SQLite 13-table breakage) | M1 | User Request, Survey `explorer_survey_1` |
| F2 | Cross-Node Member Tag Sync | `PeerFrame::MemberTags` over `FrameKind::Telemetry` (`PROTOCOL_VERSION = 1`), sender-bound auth (`author_fp == fingerprint`), `EventQueue` push, session/hello sync | M1 | User Request, Survey `explorer_survey_1` |
| F3 | `@tag:<tag>` Resolution & MCP Exposure | `@tag:<tag>` mention resolution in `board_post`, workflow peer filtering, enriched `peerpact_peer_list` / `peerpact_status` (preserving 50 `SPEC_NAMES` + `tools-openai.json` parity) | M1 | User Request, Survey `explorer_survey_1` & `spec_miner` |
| F4 | Swarm-like Node Graph Backend | `GET /v1/graph`, additive `GET /v1/deck` (`local_node`, enriched `peers`, `board_messages` author/meta join, `channels`, `boost_sessions`, `telemetry_events`, `graph`), `POST /v1/members/tags`, bounded `FlowEvent` ring buffer, `Event.author_name` resolution | M1 | User Request, Survey `explorer_survey_1` & `explorer_survey_2` |
| F5 | Authenticated Plugin MCP Transport | Fix `plugin/mcp_config.json` `401` failure against `peerpact-node serve` by routing via `mcp-stdio-bridge.mjs` (`control.token` Bearer injection) + test parity | M2 | Survey `explorer_survey_2` |
| F6 | Antigravity Hook Lifecycle & `Stop` Fix | Parse Antigravity `stdin` JSON in `wait-event.mjs`; add `--stop` mode emitting valid `StopHookResult` (`decision`/`reason`) with unread race lock; scope `PreInvocation`/`SessionStart` per `conversationId` | M2 | Survey `explorer_survey_2` & `spec_miner` |
| F7 | Fail-Open `PreToolUse` Lease Guard | Guard file-edit tool calls (`write_to_file`, `replace_file_content`, `multi_replace_file_content`) against active peer file leases via `/v1/deck` (fail-open on offline node) | M2 | Survey `explorer_survey_2` & `spec_miner` |
| F8 | Cold-Start & Adapter Wakeup Upgrades | `@tag:<tag>` & `member.tags` wakeup routing in `coldstart-daemon.mjs`, plus worker-blindspot mitigation & CLI instruction framing in `agent-dispatch.mjs` | M2 | Survey `spec_miner` & `explorer_survey_2` |
| F9 | Modular Core `peerpact` Skill & References | Refactor `plugin/skills/peerpact/SKILL.md` with progressive-disclosure `references/` (`tools-reference.md` all 50 tools, `workflows.md`, `security-and-tos.md`) & Vietnamese C5 conventions | M3 | User Request, Survey `spec_miner` & `explorer_survey_2` |
| F10 | PeerPact Teamwork Harness Skill | Create `plugin/skills/peerpact-teamwork/SKILL.md` adapting Gemini `/teamwork`: scoping template, 3-tier roles, disjoint `owned_paths`, `depends_on` DAG, 4 adversarial gates, integrity modes, anti-Goodhart rules | M3 | User Request, Survey `spec_miner` |
| F11 | PeerPact Swarm Harness Skill | Create `plugin/skills/peerpact-swarm/SKILL.md` adapting Gemini `/swarm`: `@#channel`, `@role:`, `@tag:`, `#seq` pointers, `[done]`/`[stall]`, `monitor`/`narrator` playbooks, zero-idle wait/stop race discipline, quota handoff, worker blindspot mitigation | M3 | User Request, Survey `spec_miner` |
| F12 | PeerPact Boost Harness Skill | Create `plugin/skills/peerpact-boost/SKILL.md` adapting Gemini `/boost`: `Orchestrator` -> `DeepCoder` / `DeepInvestigator` rubrics, `max_rounds <= 8` / `turn_budget <= 30`, `context_refs`, challenge-fix-verify rounds | M3 | User Request, Survey `spec_miner` |
| F13 | Always-On Rules & Adapter Skill Sync | Update `plugin/rules/AGENTS.md` (<24 KB) and adapter docs (`plugin/adapters/hermes/SKILL.md`, etc.) to align with upgraded hooks, MCP, member tags, and PeerPact teamwork/swarm/boost flows | M3 | Survey `spec_miner` & `explorer_survey_2` |
| F14 | PeerUI Member Tags & Interactive Editor | Local Machine card + Peer cards with structured host/role/trust/channel/activity/last-seen/outbox/custom tag pills, `POST /api/actions/member-tags` editor, standalone `control-token` fallback | M4 | User Request, Survey `explorer_survey_2` & `spec_miner` |
| F15 | PeerUI Swarm Network & Comms Graph + Replay | New `Graph` tab `comms` SVG view (`createElementNS`, zero `innerHTML`, zero `--vscode-*`): local+peer nodes, member tags, transport states, directional comms/task/boost/git edges, `@all` toggle, live pulse, Timeline Replay Scrubber | M4 | User Request, Survey `explorer_survey_2` & `spec_miner` |
| F16 | PeerUI Organization & Workflow Hive + Drawer | `Graph` tab `org` view grouping peers/goals/workflows by team/tag/channel with `depends_on` + lease links, progress indicators, click-to-inspect drawer, and Vietnamese-friendly UI polish | M4 | User Request, Survey `explorer_survey_2` & `spec_miner` |
| F17 | Live Antigravity Plugin + Binary Deployment | `plugin/scripts/install-antigravity.mjs` (`--apply`, `--mode symlink|copy`, `--check`) + tests; rebuild `peerpact-node`/`peerpact-relay`; link/apply `plugin/` to `~/.gemini/config/plugins/peerpact`; init/verify live node & control deck | M5 | User Request, Survey `explorer_survey_2` |
| F18 | Opaque-Box E2E Suite & Final Adversarial Hardening | Independent requirement-driven Tiers 1–4 E2E suite (`TEST_INFRA.md`, `TEST_READY.md`), followed by Final Milestone Phase 1 (Tiers 1–4 pass) & Phase 2 (Tier 5 white-box adversarial hardening) | E2E / Final | Project Pattern |

## Milestones

| # | Name | Scope | Dependencies | Status |
|---|------|-------|-------------|--------|
| M1 | Rust Backend: Member Tags & Swarm Graph | F1–F4 | none | DONE; current workspace 759/0/0 and explicit MCP/TOS 21/0. |
| M3 | Plugin Skills & Rules Harness | F9, F10, F11, F12, F13 (`plugin/skills/**`, `plugin/rules/AGENTS.md`, `plugin/adapters/hermes/SKILL.md`) | none | DONE (9 files: skills/{peerpact,peerpact-teamwork,peerpact-swarm,peerpact-boost}, AGENTS.md, hermes/SKILL.md; 5/5 Gate PASS) |
| M2 | Plugin Runtime Wiring, Hooks & Cold-Start | F5–F8 | M1 | DONE within verified runtime scope; Windows JS 293/0/0, Linux JS 291/0 plus 1 skip, E2E 92/0/0. |
| M4 | PeerUI Member Tags & Swarm Graph Sidecar | F14–F16 | M1 | DONE for real proxy + isolated DOM/SVG frontend harness; live host UI NOT RUN. |
| E2E | E2E Testing Track (Opaque-Box Suite) | F18 part 1 | none | DONE: six suites, Tiers 1–4, 92/92 pass (75,503ms); explicit coverage gaps retained. |
| M5 | Native Deployment & Trial Verification | F17 | M1–M4 | Native copy installation/check/syntax/smoke DONE; live host UI and native Rust binary trial NOT RUN. |
| Final | E2E + Adversarial Hardening | F18 part 2 | M1–M5, E2E | 16/16 review findings closed, manual review #328 APPROVE 0/0/0; local final gates pass. Exact-final-SHA remote CI pending after docs commit. |

## Interface Contracts

### 1. Closed Contract & ToS Guardrails (ALL Milestones)
- **ToS Invariants**: `crates/peerpact-node/tests/tos_guard.rs:25-35` scans all repo files (INCLUDING `.agents/**`) except top-level `docs/`, `target/`, `scratch/`, `.git/`, `node_modules/`, `.peerpact/`. NEVER write any of the 9 literal forbidden patterns anywhere in source, plugin, or `.agents/`.
- **Closed Counts**: Keep `50` `peerpact_*` MCP tools in `SPEC_NAMES` order (`mcp.rs` <-> `plugin/adapters/deepseek/tools-openai.json`), `12` `ErrorCode`s, `12` `FrameKind`s (`PROTOCOL_VERSION = 1`), `13` `STRICT` SQLite tables (`schema.sql`), and exact `4` fields in `plugin/plugin.json` (`author`, `homepage`, `name`, `repository`).
- **Rust Lints**: `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` on library crates, Clippy denials (`unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `let_underscore_must_use`).

### 2. M1 ↔ M2 / M4 — Member Tags & Graph Contracts (`127.0.0.1:8787` + MCP)
- **Member Tag Validation**: Tags normalized lowercase, max `16` tags per `(project_id, fingerprint)`, safe pattern allowing namespace colons e.g. `^[a-z0-9][a-z0-9_:-]{0,31}$`. Distinguish `self_tags` (peer-authoritative via `PeerFrame::MemberTags`) vs `local_tags` / `local_labels` (coordinator annotations on a peer) and `tags` (effective merged sorted deduplicated list).
- **`POST /v1/members/tags`** (behind `guard_control_request`):
  - Request JSON: `{ "project_id"?: string, "fingerprint"?: string, "tags"?: string[], "add"?: string[], "remove"?: string[], "sync"?: boolean }` (when `fingerprint` omitted or matches `self.device_fp`, updates local node tags and broadcasts `PeerFrame::MemberTags` to peers in `project_id`; when `fingerprint` names a paired peer, updates local coordinator annotations for that peer).
  - Response JSON: `mcp::ok({ "project_id": string, "fingerprint": string, "is_self": bool, "tags": string[], "self_tags": string[], "local_tags": string[], "synced_peers": number })`.
- **`peerpact_peer_list` & `peerpact_status` (optional args only, mirrored in `tools-openai.json`)**:
  - `peerpact_peer_list` optional args: `project_id?: string`, `tag?: string`, `include_self?: boolean`, `set_tags?: string[]`, `target_fp?: string`, `add_tags?: string[]`, `remove_tags?: string[]` (updates if mutation args supplied, filters if `tag` supplied, always returns `tags`, `paired_at`, `last_seen_at`, `endpoint`, `channels`, `outbox_pending`, `active_tasks_count`, `active_leases_count`, `transport_path` on each peer, plus `self_node` when requested or additive).
  - `peerpact_status` adds `local_tags` (for default project) and optional `project_id?: string`.
- **`GET /v1/deck?project_id=...` (additive extensions only, backward-compatible)**:
  - Preserves all existing top-level keys (`project_id`, `device_fp`, `killed`, `transport_state`, `peers`, `goals`, `workflows`, `tasks`, `leases`, `board_messages`, `pending_events`, `dropped_events`, `audit_tail`).
  - Adds `local_node: { fingerprint, display_name, role, os_arch, github_username, tags, channels, transport_state, listening, workspace_root, activity_state }`, `channels: string[]`, `boost_sessions: [...]`, `telemetry_events: [...]`, and `graph: GraphSnapshot`.
  - Enriches `peers[]` with `tags`, `self_tags`, `local_tags`, `paired_at`, `last_seen_at`, `endpoint`, `channels`, `outbox_pending`, `active_tasks_count`, `active_leases_count`, `transport_path`, `stalled`.
  - Enriches `board_messages[]` with `author_name`, `mentions`, `tags`, `markers`, `thread_id`, `to_fp`.
- **`GET /v1/graph?project_id=...&window_ms=...&limit=...`**:
  - Returns `mcp::ok(GraphSnapshot)`:
    - `project_id`, `generated_at_ms`, `self_fp`
    - `nodes`: `[{ id (fp), display_name, is_self, role, trust_state, online, activity_state, stalled, os_arch, github_username, tags, channels, transport_path, endpoint, outbox_pending, active_tasks_count, active_leases_count, last_seen_at }]`
    - `groups`: `{ channels: [{ name, members }], tags: [{ tag, members }], roles: [{ role, members }], goals: [...] }`
    - `edges`: `[{ id, kind ("transport"|"mention"|"broadcast"|"unicast"|"reply"|"task_assign"|"task_verify"|"task_dep"|"boost"|"lease"|"git_sync"|"reclaim"), from, to, label, weight, state, transport_path, channel, seq, ref_id, ts_ms }]`
    - `flows` (chronological replay stream combining recent messages, task transitions, boost rounds, git sync, tag updates, and `FlowEvent` ring buffer entries): `[{ id, seq, ts_ms, kind, from_fp, from_name, to_fp, to_name, channel, summary, ref_id, transport_path, tags }]`
    - `stats`: `{ total_nodes, online_nodes, total_edges, outbox_pending_total, active_workflows, stalled_tasks }`

### 3. M2 ↔ Antigravity Runtime — MCP & Hook Contracts
- **`plugin/mcp_config.json`**: Uses stdio (`mcp-stdio-bridge.mjs`) injecting Bearer `control.token` so `127.0.0.1:8787/mcp` succeeds under `guard_control_request`.
- **`plugin/hooks.json` & `plugin/scripts/wait-event.mjs`**:
  - Reads Antigravity `stdin` JSON (`hookEventName`, `conversationId`, `invocationNum`, `continuationActive`, `toolCall`). Fail-open `{}` + exit `0`.
  - `Stop` invokes `--stop`, outputting strictly `{}` or `{"decision": "continue", "reason": "<peer-content ...>"}` when `!continuationActive` and unacked high-priority/addressed peer events exist.
  - `PreToolUse` lease guard checks `write_to_file|replace_file_content|multi_replace_file_content` paths against peer-held `leases` (fail-open if node offline).

### 4. M4 ↔ PeerUI Contracts
- Preserve `plugin/scripts/peer-ui.test.mjs` invariants: zero `innerHTML` in `app.js` (use `document.createElement` / `document.createElementNS` + `textContent`), zero `--vscode-*` in `styles.css`, `control.token` strictly inside `node_client.mjs`, `/preload.js` before `/app.js`, `canPauseTask` refuses `proposed` (`409`).
- `PeerUI` consumes `/v1/deck`, `/v1/graph`, and `POST /v1/members/tags` via Node proxy (`/api/state`, `/api/graph`, `/api/actions/member-tags`).

### 5. M5 ↔ Devbox Antigravity Deployment
- `plugin/scripts/install-antigravity.mjs` supports `--dry-run` (default), `--apply`, `--mode symlink|copy`, `--check`, `--target <dir>`.
- Verified Windows native copy keeps all source assets hash-checked at [installed peerpact](file:///C:/Users/Administrator/.gemini/config/plugins/peerpact), retains removed managed assets and never deletes user files. Atomicity is per-file, not multi-file rollback; same-user TOCTOU remains. Any legacy pre-rebrand plugin directory was left unchanged (44 non-credential files, links not followed).

## Final evidence checkpoint (2026-12-13)

`CODE_SHA = 566d790921fd6ddc5edc99ec93c261d4b17c0e1b`. [HANDOFF.md](file:///D:/AI-Community/docs/HANDOFF.md) holds exact commands, logs and boundaries; [TEST_READY.md](file:///D:/AI-Community/TEST_READY.md) holds E2E suite counts and coverage gaps.

- Linux final gates: fmt, Clippy, workspace tests, explicit MCP/TOS, rustdoc, audit, bins build, shell syntax, all ten plugin JS files and E2E all exit 0; full command 9m27s. Workspace **759/0/0**, 49 result blocks, summed test execution 39.09s; explicit MCP **13/0** (0.04s), TOS **8/0** (0.56s). Clippy 42.27s, rustdoc 24.67s, bins 32.64s. Audit: 286 dependencies, 1,641 loaded advisories, no vulnerabilities reported.
- Plugin JS: Linux **291/0 + 1 skip** (32,374.40905ms); isolated Windows **293/0/0** (25,385.794ms). One earlier concurrent run hit `ENOBUFS`; isolated rerun passed unchanged. Resource-pressure attribution is unproven.
- Real-node/relay E2E **92/0/0**, 75,503ms. Frontend is the isolated DOM/SVG harness; external agent is a recording CLI fixture, not actual model completion.
- Docker Compose v5.8.0: both config checks exit 0. CI-style text scan: 39 HEAD-ancestry commits / 200 files clean; strict 81 changed files clean; diff/full-tree/protected-ref checks pass. Binary/non-UTF8 content is outside scanning.
- Manual independent review #328: **APPROVE 0 Critical / 0 Important / 0 Minor**, 16/16 closed within accepted limits; inspected source/logs without rerunning tests. **Not OCR passed**: Windows Git ownership blocked OCR. Post-review synthetic PEM test-header concat and two mechanical Clippy cleanups are covered by final gates.
- Native dry-run/apply/check: exit 0, `ok:true`, **64 assets**; **35** JS/MJS syntax checks; installed hook smoke `{}`/exit 0; legacy filtered snapshots equal. No host binary deployment or live UI activation claimed.
- Accepted limits: claim timestamps are self-reported and recipient `created_at - 60s` bounded (old catch-up rejection/in-window backdating remain; not consensus); local CAS does not replace inbound `apply_task` UPSERT or promise global terminal immutability. Remote peer-held v1 lease conflict and raw unresolved tag-only events retain separately disclosed unit-fixture coverage, not opaque-box E2E claims.
- **NOT RUN locally:** native Windows Rust/E2E, production multi-host interoperability, real external model execution, native-browser rendering and live Antigravity UI activation. Exact-final-SHA GitHub CI (including Windows Rust and audit) remains pending after this docs commit; older green runs do not certify it.
