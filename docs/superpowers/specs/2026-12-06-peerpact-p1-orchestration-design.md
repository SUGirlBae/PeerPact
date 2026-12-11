# PeerPact P1 Orchestration — Architecture & Design Specification

| Field | Value |
| :--- | :--- |
| Date | 2026-12-06 |
| Status | Implemented & Verified (Parts A–M, Gates 1–8 passing) |
| Repo | `https://github.com/SUGirlBae/PeerPact` (`private: true`) |
| Workspace | `d:\PeerPact` (WSL Rust toolchain `--target-dir /root/.cache/peerpact-cargo-target`) |

---

## 1. Scope, Non-Negotiable Constraints & Compatibility

### 1.1 Non-Negotiable Invariants
1. **Crate & Plugin Surface:** Keep all 7 `peerpact-*` crates (`peerpact-proto`, `peerpact-crypto`, `peerpact-store`, `peerpact-transport`, `peerpact-sync`, `peerpact-relay`, `peerpact-node`), binaries (`peerpact-node`, `peerpact-relay`), MCP server key `peerpact`, hooks key `peerpact-events`, skill `peerpact`, and `plugin/plugin.json` at exactly **4 fields**.
2. **Closed 50-Tool Surface:** Keep **exactly 50 `peerpact_*` tools** in `crates/peerpact-node/src/mcp.rs` (`SPEC_NAMES: [&str; 50]` in `crates/peerpact-node/tests/mcp_contract.rs` untouched). New capabilities add **optional arguments only** to existing tools, and all new optional args in `TOOLS` are mirrored identically into `plugin/adapters/deepseek/tools-openai.json` (verified by `tests/agent_adapters.rs`).
3. **Closed 12 Error Codes & 12 Frame Kinds:** `peerpact_proto::ErrorCode::ALL` (12 variants) and `peerpact_proto::FrameKind::ALL` (12 variants) remain closed. Invalid arguments/formats map onto existing protocol codes (`ErrorCode::ConsentRequired`, `ErrorCode::PathConflict`, `ErrorCode::VersionUnsupported`).
4. **Schema Stability:** Keep `crates/peerpact-store/src/schema.sql` at **13 STRICT tables** with `schema_version = "1"`. No `thread_id` SQL column is added to `messages`; thread chains use existing `messages.ref_seq` (`schema.sql`), and local runtime state uses `local_device` (`k`, `v`) (`hook.cursor.*`, `channel_sub.*`, `boost_turns.*`, `local_role.*`, `reclaim_event.*`).
5. **Safety & Security Guards:**
   - Workspace `#![forbid(unsafe_code)]` via `[workspace.lints.rust] unsafe_code = "forbid"` in `Cargo.toml`.
   - `PEERPACT_*` env prefix and `crates/peerpact-node/tests/tos_guard.rs` clean.
   - All P0-1..P0-10 (`tests/p0_hardening.rs`), `tests/two_node_e2e.rs`, and I3 cold-start limits (`PER_PEER_LIMIT = 1/10min`, `PER_DAY_LIMIT = 20/24h`) preserved.
   - Canonical path validation reuses `peerpact_sync::path_policy::{validate_rel_path, normalize_rel_path, is_git_internal_path, is_secret_path}` and `peerpact_proto::canonical_lease_key`.
6. **File & Line Ending Hygiene:** LF line endings across all files (`git diff --check` clean).

---

## 2. Domain-Driven Design (DDD)

### 2.1 Bounded Contexts

1. **Messaging & Threading (`peerpact-node/src/{tools,mcp,peer/frame,peer/sync}.rs`, `peerpact-store`)**
   - Owns board messages, structured mentions (`@all`, `@alias`, `@fp`, `@role:<r>`, `@#<ch>`) extracted server-side in both `board_post` and `apply_board`, validated lowercase tags, structured `BoardMarker`s, `ref_seq` reply chains (projected to `thread_id`), channel subscription/mute preferences (`channel_sub.<project_id>.<channel>`), and project-scoped board search (`kind = 'board'` when `channel` omitted).
2. **Peer Routing & Delivery (`peerpact-node/src/tools.rs`, `peerpact-node/src/peer/server.rs`)**
   - Owns project-scoped session filtering (`established_peers_for`), cross-project sealing isolation (`seal_for` returning `Ok(None)` on mismatch), unicast delivery (`send_frame_to`), project-scoped broadcast (`send_frame`), and `CompositeSink` direct-TCP 30s negative-cache cooldown (dropping `MutexGuard` before `.await`; `ErrorCode::Killed` never falls back to relay).
3. **Autonomous Coordination (`peerpact-node/src/{workflow,tools}.rs`, `peerpact-node/src/peer/sync.rs`)**
   - Owns task DAGs (`SubtaskPlan.depends_on`), local TTL-bounded advisory `file_leases` (a lease is local coordination intent; path intent replicates through `Task.contract_json.owned_paths` and `Goal.subtasks_json[].owned_paths` — no `PeerFrame::Lease`), swarm task broadcast (`PeerFrame::Task` per subtask before `format_swarm_brief`) & convergent claim tie-breaking (`contract_json.claim` `(ts_ms, fp)`), goal/marker isolation, bounded boost rounds + `<project_id>:boost` transcript + `turn_budget` (`boost_turns.<boost_id>`), convergent local CAS auto-reclaim (`workflow::reclaim_stale_task`, unified `contract_json.reclaim`), and `quota_exhausted` coordinator-only redirection/termination (`reclaim.pass >= 3` -> `cancelled`).
4. **Wakeup & Plugin Bridge (`peerpact-node/src/{events,server}.rs`, `plugin/scripts/{wait-event,coldstart-daemon}.mjs`)**
   - Owns the in-memory `EventQueue`, loopback REST cursor endpoints (`GET /v1/events/pending`, `POST /v1/events/ack`), fail-open hook `--drain` checkpointing (`hook.cursor.<consumer>`), and I3-bounded cold-start gating (`PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` subtracted before `tryAcquire`, never raising `PER_DAY_LIMIT`).

### 2.2 Value Objects

| Value Object | Definition & Invariants |
| :--- | :--- |
| `MentionToken` | Structured mention extracted server-side in both `board_post` and `apply_board`: `@all`, `@<alias>`, `@<fp>`, `@role:<r>`, `@#<ch>`. `@role:<r>` joins `peers` (pinned) with `online_sessions()` (plus local role check for self-wakeup); `@#<ch>` queries `channels`; `@<alias>` matches ONLY `local_device['alias']` and manual-auth display names (`record_peer` untouched). Unresolvable tokens resolve to **`[]`** (match nothing). |
| `Tag` | Lowercase ASCII identifier matching `^[a-z0-9_-]{1,32}$`; at most **16** tags per message. Violations fail with `ErrorCode::ConsentRequired` before DB write or frame seal. |
| `BoardMarker` | `{ kind: String, goal_id: Option<String>, task_id: Option<String> }`. Distinguishes machine-readable markers (`done`, `stall`, `swarm_brief`, etc.) from prose. |
| `ThreadRef` | Parent pointer `ref_seq: Option<i64>` persisted in `messages.ref_seq`. Root message has `ref_seq IS NULL`; replies link upward to parent `seq`. `thread_id: Option<String>` maps in queries to the root `seq` of the `ref_seq` subtree (no `thread_id` SQL column). |
| `TaskDag` | Directed graph over `SubtaskPlan` items and `task_propose` calls via `depends_on: Vec<String>`. Must be acyclic and reference valid tasks/subtasks within `project_id`; cycle or missing/self dependency fails with `ErrorCode::PathConflict`. |
| `AdvisoryLease` | `(project_id, rel_path, holder_fp, acquired_at_ms, expires_at_ms, reason)` in `file_leases` (`peerpact_lease_acquire`, `lease_release`, `lease_get`). **A lease is local, TTL-bounded, advisory coordination intent, never cross-node authority; path intent replicates through `Task.contract_json.owned_paths` / `Goal.subtasks_json[].owned_paths`, which already travel** (no `PeerFrame::Lease` wire variant). Defense-in-depth canonicalization: Layer 1 `peerpact_proto::canonical_lease_key` at the `peerpact-store` boundary + Layer 2 `Node`-level writer policy helper (`validate_rel_path` + `is_git_internal_path` + `is_secret_path` + `SyncConfig::is_excluded` + `canonical_lease_key`) + TTL validation in local `lease_acquire`. |

### 2.3 Domain Events

All domain events flow through `EventQueue` (`crates/peerpact-node/src/events.rs`) with monotonic `seq` and `#[serde(default)]` metadata:

| Event `kind` | Trigger | Payload / Metadata |
| :--- | :--- | :--- |
| `task.ready` | A blocking dependency transitions to `verified`, unlocking a `proposed` dependent task whose `depends_on` are all `verified` | `project_id`, `channel_id: "<project_id>:tasks"`, `body` naming ready `task_id`, `mentions` includes `@<assignee_fp>` when assigned |
| `task.claim_conflict` | Two peers concurrently claim the same `task_id` (`accepted` \| `active`) with `contract_json.claim`, and `incoming.fp != existing.fp` | `project_id`, `channel_id: "<project_id>:tasks"`, `body` naming `task_id` and `winner_fp` |
| `task.reclaimable` | `workflow::reclaim_stale_task` CAS-reclaims a stalled task (`active -> proposed` or `cancelled`) OR `quota_exhausted` leaves task unassigned | `project_id`, `channel_id: "<project_id>:tasks"`, JSON body naming `workflow_id`, `task_id`, `dead_owner_fp`, `reclaim_pass` (deduped via `local_device` `reclaim_event.<task_id>.<pass>`) |
| `task.reassigned` | `apply_telemetry("quota_exhausted")` on coordinator (`task.author_fp == node.device_fp`) redirects an unfinished task (`reclaim.pass < 3`) to an online replacement peer | `project_id`, `channel_id: "<project_id>:tasks"`, `mentions` naming `@<replacement_fp>` |
| `boost.round` | Local `boost_round`/`boost_advance_round` or inbound `PeerFrame::Boost` with `state == "active"` (persisted to `messages` under `<project_id>:boost` with `kind = "boost.round"`) | `project_id`, `channel_id: "<project_id>:boost"`, `body: text` |

---

## 3. Software Design Description (SDD)

### 3.0 P0 Precondition Fixes & M6 Preconditions (A1–A5, M6-a..M6-c)

| # | Precondition | Scope |
| :--- | :--- | :--- |
| 1 | **A1** | `board_search` project scope, `kind = 'board'` when `channel` omitted, and `json_valid(body_json)` guard |
| 2 | **A2** | `canonical_lease_key` (`peerpact-proto` + `peerpact-store` boundary) + Layer 2 `Node` policy helper at local lease sites |
| 3 | **A3** | `header.version != PROTOCOL_VERSION` gate in `open_frame` before AEAD decryption |
| 4 | **A4** | `Session::snapshot` / `from_snapshot` `recv_counter` rollback in `open_frame` on verify/decode error |
| 5 | **A5** | `task_transition` CAS (`AND state = ?` on all 4 `UPDATE` arms; `rows_affected() == 0` -> follow-up `SELECT state`: `None` => `NotPaired`, `Some(observed)` => `VersionUnsupported` + retry hint) |
| 6 | **M6-a** | `is_valid_task_transition` `active -> proposed` arm (`peer/sync.rs`, reachable only via `workflow::reclaim_stale_task`; `tools.rs` `task_transition` untouched) |
| 7 | **M6-b** | `CASE`-based `assignee_fp` merge in `apply_task` (`peer/sync.rs`) + `verifier_fp` explanatory comment |
| 8 | **M6-c** | Payload-carrying `proposed` reclaim via `workflow::reclaim_stale_task` |

1. **A1 — Scoped `board_search` (`crates/peerpact-node/src/tools.rs`):**
   - Defaults `project_id` to `"default"`.
   - Binds `WHERE project_id = ? AND body_json LIKE ? ESCAPE '\'` plus optional bound `channel_id` and `author_fp`.
   - When `channel` is omitted, adds `AND kind = 'board'` so `kind = 'boost.round'` rows written in M5 do not pollute default board search.
   - Keeps `%`, `_`, `\` escaping and `limit.clamp(1, 500)`.
   - Filters `tag`, `marker`, `thread_id` with `json_valid(body_json) AND json_extract(...)` / `json_type(...) = 'array'` guards.
2. **A2 — Defense-in-Depth Lease Key Invariant & Writer Policy (Layer 1 + Layer 2):**
   - **Layer 1 (`crates/peerpact-proto/src/lease.rs` + `crates/peerpact-store/src/lib.rs`):**
     - `pub fn canonical_lease_key(raw: &str) -> Result<String, ProtoError>`:
       - Rejects `\` and `:` with **`ErrorCode::PathConflict`**.
       - Rejects empty input, NUL/control chars, leading `/`, any `..` segment, and empty normalized result with **`ErrorCode::PathEscape`**.
       - Collapses `.` and empty `/` segments; trims trailing `.` and `' '` from every segment (`./src/foo.rs.` -> `src/foo.rs`, `.git.../config` -> `.git/config`).
       - Denies any segment equal to `.git` or `.peerpact` (ASCII case-insensitive), or basename equal to `.env` / starting with `.env.` with **`ErrorCode::ConsentRequired`**.
     - Called at entry of `Store::lease_acquire`, `Store::lease_acquire_with_reason`, `Store::lease_release`, and `Store::lease_get`; only the canonical string is bound in SQL and returned in `Lease.rel_path`.
   - **Layer 2 (`peerpact-node`):**
     - `Node`-level helper wrapping `validate_rel_path(&root, raw)` (when `workspace_root()` is `Some`), `strip_prefix(&root)`, `is_git_internal_path || is_secret_path || SyncConfig::is_excluded`, and `peerpact_proto::canonical_lease_key`.
     - Called at all local lease sites: `tools.rs` (`lease_acquire`, `lease_release`) and `workflow.rs` (`swarm_claim_subgoal`). Local TTL bounds (`ttl_s` positive & bounded) are validated in `lease_acquire`.
3. **A3 — Protocol Version Check in `open_frame` (`crates/peerpact-node/src/peer/frame.rs`):**
   - Checks `if frame.header.version != PROTOCOL_VERSION { return Err(ErrorCode::VersionUnsupported); }` **before** `session.open_frame` (zero counter movement).
4. **A4 — Session Snapshot Rollback in `open_frame` (`crates/peerpact-node/src/peer/frame.rs`):**
   - Snapshots `let snap = session.snapshot();` before AEAD decryption.
   - Under a matching `PROTOCOL_VERSION`, if `peer.verify` or `PeerFrame::decode` fails (including unknown `PeerFrame` variants -> `ErrorCode::HashMismatch`), restores `*session = Session::from_snapshot(&snap);` so `recv_counter` never wedges on subsequent valid frames.
5. **A5 — `task_transition` CAS (`crates/peerpact-node/src/tools.rs`):**
   - Adds `AND state = ?` (bound to read `current_state`) to all 4 `UPDATE` arms.
   - When `rows_affected() == 0`, executes follow-up `SELECT state FROM tasks WHERE task_id = ?`:
     - `None` => `mcp::err(ErrorCode::NotPaired, ...)`
     - `Some(observed)` => `mcp::err_with_hint(ErrorCode::VersionUnsupported, ..., "the task changed since this call read it; re-read and retry once")`.

---

### 3.1 Wire Contracts (`PeerFrame`, `BoardMarker`, `Event`)

All new fields carry `#[serde(default)]` (and `skip_serializing_if` where appropriate) so P0 peers without these fields deserialize cleanly and legacy JSON shapes remain valid.

#### `crates/peerpact-node/src/peer/frame.rs`
```rust
/// Structured machine-readable marker attached to a board post.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardMarker {
    /// Marker kind, e.g. `"done"`, `"stall"`, `"swarm_brief"`.
    pub kind: String,
    /// Associated goal identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    /// Associated task identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}
```

- **`PeerFrame::Board` extensions:** `mentions: Vec<String>`, `tags: Vec<String>`, `markers: Vec<BoardMarker>`, `ref_seq: Option<i64>`, `thread_id: Option<String>` (all `#[serde(default, skip_serializing_if = ...)]`). Maps to `FrameKind::Board`.
- **`PeerFrame::Boost` extensions:** `round_index: Option<i64>`, `max_rounds: Option<i64>`, `turn_budget: Option<i64>`, `turns_used: Option<i64>`, `conclusion: Option<String>` (all `#[serde(default, skip_serializing_if = "Option::is_none")]`). Maps to `FrameKind::Boost`.
- **`PeerFrame` Variant Surface:** **No `PeerFrame::Lease` variant.** `PROTOCOL_VERSION` stays `1`, and `PeerFrame::kind()` / `FrameKind` remain at 12 variants.

#### `crates/peerpact-node/src/events.rs`
`Event` adds `#[serde(default, skip_serializing_if = ...)]` fields:
- `mentions: Vec<String>`
- `tags: Vec<String>`
- `ref_seq: Option<i64>`
- `thread_id: Option<String>`
- `channel_subscribed: Option<bool>`

---

### 3.2 Optional Arguments on Existing 50 MCP Tools (`mcp.rs` + `tools-openai.json`)

The 50 tool names and `required` arrays remain unchanged. All new optional arguments in `TOOLS` (`crates/peerpact-node/src/mcp.rs`) are mirrored identically into `plugin/adapters/deepseek/tools-openai.json`:

| Tool | Added Optional Arguments (`ToolArgSpec`) |
| :--- | :--- |
| `peerpact_peer_list` | `project_id: string` (output adds `activity_state: "working" \| "waiting" \| "offline"`) |
| `peerpact_board_post` | `project_id: string`, `channel: string`, `mentions: array`, `tags: array`, `markers: array`, `ref_seq: integer`, `thread_id: string`, `to: string` (unicast target peer fingerprint) |
| `peerpact_board_read` | `project_id: string`, `channel: string`, `since_seq: integer`, `limit: integer`, `seqs: array`, `thread_id: string`, `ref_seq: integer`, `tag: string`, `marker: string` |
| `peerpact_board_search` | `project_id: string`, `channel: string`, `author_fp: string`, `tag: string`, `marker: string`, `thread_id: string`, `limit: integer` |
| `peerpact_channel_list` | `project_id: string` |
| `peerpact_channel_join` | `project_id: string`, `action: string` (`"subscribe"` default \| `"unsubscribe"` \| `"mute"`) |
| `peerpact_wait` | `since_seq: integer`, `timeout_s: integer`, `mentions_only: boolean`, `project_id: string`, `channel: string`, `thread_id: string`, `tags: array`, `kinds: array` |
| `peerpact_inbox` | `since_seq: integer`, `mentions_only: boolean`, `project_id: string`, `channel: string`, `thread_id: string`, `tags: array`, `kinds: array` |
| `peerpact_task_propose` | `project_id: string`, `assigned_to: string`, `verifier_fp: string`, `owned_paths: array`, `acceptance: array`, `depends_on: array`, `unicast: boolean` |
| `peerpact_task_accept` / `decline` / `submit` / `verify` | `project_id: string` |
| `peerpact_task_update` | `project_id: string`, `state: string` (restricted strictly to `{"active", "blocked"}`; `"proposed"` fails with `ErrorCode::ConsentRequired` and other unknown states fail with `ErrorCode::VersionUnsupported`) |
| `peerpact_boost_request` | `project_id: string`, `responder_fp: string`, `max_rounds: integer`, `turn_budget: integer`, `unicast: boolean` |
| `peerpact_boost_round` | `turns_delta: integer` (optional `>= 1`, default `1`), `conclusion: string` |
| `peerpact_boost_conclude` | `conclusion: string` |
| `peerpact_lease_acquire` | `project_id: string`, `ttl_s: integer`, `reason: string` |
| `peerpact_lease_release` | `project_id: string` |

---

### 3.3 Module Designs (M1..M6)

#### M1 — Structured Tag / Mention / Marker / Threading & Scoped Search
1. **Tag Validation:** `tags.len() <= 16`; each tag matches `^[a-z0-9_-]{1,32}$`. Violations fail with `ErrorCode::ConsentRequired` before DB write or frame seal.
2. **Server-Side Mention Extraction & `apply_board` Persistence (`peer/sync.rs`):**
   - Mentions are extracted server-side in both `board_post` and `apply_board`, merging explicit `mentions` and `@...` tokens from `text`.
   - `apply_board` persists merged `mentions`, validated `tags`, `markers`, and `thread_id` into `body_json` and populates `Event.{mentions, tags, ref_seq, thread_id}`.
   - Fail-closed resolution (unresolvable tokens => `[]`, match nothing):
     - `@all`: matches any peer in project.
     - `@<fp>`: matches matching fingerprint.
     - `@<alias>`: matches ONLY `local_device['alias']` and manual-auth display names (`record_peer` untouched).
     - `@role:<r>`: joins `peers` with `online_sessions()` on `project_id` (plus `local_role.<project_id>` / `PEERPACT_LOCAL_ROLE`).
     - `@#<ch>`: queries `channels` (`WHERE project_id = ? AND name = ?`) and local `channel_sub.<project_id>.<ch> == "subscribed"`.
3. **`ref_seq` Chain & `thread_id` Design (No `thread_id` SQL Column):**
   - `messages.ref_seq` stores parent message `seq` (`NULL` for root).
   - `board_post` derives `thread_id` by walking `ref_seq` upward (max 64 hops) to the root `seq`, storing `body_json.thread_id`, `PeerFrame::Board.thread_id`, and `Event.thread_id`.
   - `apply_board` resolves incoming `ref_seq` across any peer's messages in `(project_id, channel_id)` (checking `(project_id, channel_id, author_fp, author_seq)` or existing `(project_id, channel_id, seq)` / `thread_id` root), storing resolved `messages.ref_seq` (or `NULL` if unresolvable) and `body_json.thread_id`.
4. **Scoped `board_read` & `board_search`:**
   - `board_search` enforces A1 (`WHERE project_id = ?`, `AND kind = 'board'` when `channel` omitted) and guards `tag`, `marker`, `thread_id` with `json_valid(body_json)` + `json_type(...) = 'array'`.
   - `board_read` supports `seqs`, `thread_id` (recursive CTE over `messages.ref_seq` OR `body_json.thread_id`), `ref_seq`, `tag`, `marker`.
5. **`channel_join`, Filtered `wait`/`inbox` & `activity_state`:**
   - `channel_join` persists `channel_sub.<project_id>.<channel>` (`"subscribe"` | `"unsubscribe"` | `"mute"`).
   - `wait`/`inbox` strip `"{project_id}:"` when matching bare `channel` and `channel_sub.*`, skip muted channels, honor `mentions_only=true`, and advance a local `scan_seq` cursor in `peerpact_wait` so filtered polling never busy-spins.
   - `peerpact_peer_list` adds `activity_state`: `"offline"`, `"working"`, or `"waiting"`.

#### M2 — Project-Scoped Routing, Unicast & Direct-Route Cooldown
1. **Project Isolation (`tools.rs`):** `Node::established_peers_for(&self, project_id: &str)` filters `SessionState::Established` peers with `session.project_id == project_id`. `Node::seal_for` returns `Ok(None)` when `session.project_id != project_id`. `Node::send_frame` iterates `established_peers_for(project_id)`.
2. **Unicast:** `board_post(to=Some(fp))`, `task_propose(unicast=true)` (requires `assigned_to`), and `boost_request(unicast=true)` (requires `responder_fp`) call `send_frame_to`.
3. **`CompositeSink` Cooldown (`peer/server.rs`):** Maintains per-peer negative-cache cooldowns (`std::sync::Mutex<HashMap<String, tokio::time::Instant>>`, default `30s`; guard always dropped before `.await`). Direct TCP failures enter cooldown and fall back to relay; `ErrorCode::Killed` returns immediately without fallback.

#### M3 — Hook Cursor `--drain` & Multi-Agent Cold-start
1. **`GET /v1/events/pending` (`server.rs`):** Explicit 3-arm cursor match (`(Some(s), _) => s`, `(None, Some("auto")) => cursor_from_store(...)`, `(None, _) => 0`), plus optional `consumer`, `project_id`, `channel`, `mentions_only`, `tag`, `thread_id` filtering (`event_matches_filter`). `NextQuery` (`/v1/events/next`) stays `{ since, timeout }`.
2. **`POST /v1/events/ack` (`server.rs`):** Accepts `{ seq, consumer? }`, executes atomic SQL `MAX` upsert on `local_device` (`hook.cursor.<consumer>` or `"coldstart.cursor"`), and maps `StoreError::Busy` to `429` (`ErrorCode::RateLimited`).
3. **`plugin/scripts/{wait-event,coldstart-daemon}.mjs`:**
   - `wait-event.mjs --drain` omits `since` unless `--since` is given, requests `?cursor=auto&consumer=<consumer>` (default `"hook"`), passes `--mentions-only`/`--channel`/`--consumer`, and issues fail-open `POST /v1/events/ack` `{ seq: maxSeq, consumer }` when events arrive (`HOOK_TIMEOUT_MS = 3_000` preserved).
   - `coldstart-daemon.mjs` adds `'task.ready'`, `'task.claim_conflict'`, `'task.reclaimable'`, `'task.reassigned'` to `PRIORITY_KINDS`; evaluates fail-closed `@role:<r>` (`PEERPACT_LOCAL_ROLE`) and `@#<ch>` (`event.channel_subscribed === true` or `PEERPACT_SUBSCRIBED_CHANNELS`); and applies `PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` to active-workflow wakes without raising `PER_DAY_LIMIT = 20`.

#### M4 — Swarm 2-Node Sync, Local Advisory Lease & Claim Tie-Break
1. **Local Advisory Lease (A2):** `peerpact_lease_acquire` / `lease_release` / `lease_get` remain strictly local, TTL-bounded, and advisory (no `PeerFrame::Lease`).
2. **Swarm Subtask Broadcast & `swarm_claim_subgoal` (`workflow.rs`):**
   - `workflow_run(mode="swarm")` broadcasts `PeerFrame::Task` (`state = "proposed"`) for every subtask before posting `format_swarm_brief` (carrying `@<display_name>`, `mentions`, and `BoardMarker { kind: "swarm_brief", goal_id, task_id: None }`).
   - `swarm_claim_subgoal` upserts the subtask if absent, verifies `depends_on` are all `"verified"`, acquires local advisory leases via the Layer 2 + Layer 1 A2 guards, records `contract_json.claim = { "ts_ms": now, "fp": self.device_fp }`, transitions `proposed -> active` via CAS (`assignee_fp = self.device_fp`, propagating DB errors via `?`), and broadcasts `PeerFrame::Task` + `PeerFrame::Goal`.
3. **Claim Tie-Break in `apply_task` (`peer/sync.rs`):** Checked before `is_valid_task_transition` when both existing and incoming states are in `{"accepted", "active"}` and both carry `contract_json.claim = { "ts_ms", "fp" }`. Smaller `(ts_ms, fp)` wins (`assignee_fp = winner_fp`), emitting `task.claim_conflict` when `incoming.fp != existing.fp`.
4. **Marker Isolation (`collect_board_markers`):** Prefers structured `body_json.markers` matching `goal_id`; skips messages carrying another `goal_id` or `[swarm:<other>]`; ignores negated prose (e.g. `"chưa [done]"`); requires explicit `goal_id` / `[swarm:<goal_id>]` when concurrent swarm goals exist on `(project_id, channel)`.

#### M5 — Boost Multi-Round Sync, Board Transcript & `turn_budget`
1. **`apply_boost` (`peer/sync.rs`):** Validates/clamps `max_rounds` (`1..=8`, default `4`) and `turn_budget` (`1..=30`, default `12`) on `INSERT` and `UPDATE`, preserves `boost_sessions.question`, prevents reopening terminal states (`'concluded'`, `'budget_exhausted'`, `'declined'`), syncs `rounds_used = MAX(...)`, `conclusion = COALESCE(...)`, `boost_turns.<boost_id>` via `MAX`, and writes transcript rows to `messages` (`<project_id>:boost`, `kind = "boost.round"`, deterministic `msg_id`, excluded from default `board_search`).
2. **`boost_round` (`tools.rs`) & `boost_advance_round` (`workflow.rs`):** Reject `turns_delta < 1` (`ErrorCode::ConsentRequired`), enforce `turn_budget` via `boost_turns.<boost_id>` (setting `'budget_exhausted'` + broadcasting `PeerFrame::Boost` + returning `ErrorCode::BudgetExhausted`), write `<project_id>:boost` transcript rows, re-read `boost_sessions.state`, and broadcast updated `PeerFrame::Boost` fields (`state = "concluded"` on final round).

#### M6 — Task DAG, Convergent CAS Reclaim & `quota_exhausted`
1. **Task DAG (`workflow.rs`, `tools.rs`, `peer/sync.rs`):**
   - `SubtaskPlan.depends_on: Vec<String>` resolved across sibling `task_id` / `title` / 0-based index / existing project `task_id` before any DB write; missing/self deps and 3-color DFS cycles fail with `ErrorCode::PathConflict`.
   - `task_propose` enforces project-scoped `depends_on` existence and non-self-reference (`ErrorCode::PathConflict`).
   - `task_accept`, `task_update(state="active")`, `task_submit`, and `swarm_claim_subgoal` block with `ErrorCode::ConsentRequired` + `blocking_deps` if any dep is not `"verified"`. `task_update` allows only `state in {"active", "blocked"}`.
   - Transitioning a task to `"verified"` (via `task_transition` or inbound `apply_task`) emits `task.ready` for unlocked `proposed` dependents.
2. **Preconditions & Convergent CAS Reclaim (`workflow.rs`, `peer/sync.rs`):**
   - `is_valid_task_transition` allows `active -> proposed` strictly for `workflow::reclaim_stale_task` / C4-validated inbound sync (`tools.rs` `task_transition` rejects it).
   - `workflow::reclaim_stale_task` runs CAS `WHERE task_id = ? AND state = 'active' AND assignee_fp = ? AND updated_at = ?`, stores unified `contract_json.reclaim = { "pass", "dead_owner_fp", "reason" }` (setting `state = 'cancelled'` when `pass >= 3`), logs dead owner's last `messages.seq` in `audit_log.detail_json.ref_seq`, broadcasts `PeerFrame::Task`, and deduplicates `task.reclaimable` / `task.reassigned` via `local_device` `reclaim_event.<task_id>.<pass>` (carrying `reclaim_pass`).
   - `maintenance_tick` adds `AND expires_at > ?` to lease renewal, records expired holders before purging expired `file_leases`, and reclaims qualifying active tasks with `"lease_expired"`.
   - `apply_task` validates C4 on `active -> proposed` (`pass == existing_pass + 1`, `dead_owner_fp == existing_assignee`, authorized sender or `lease_expired` with no unexpired local lease / `quota_exhausted`) and treats `proposed -> proposed` with `incoming_pass <= existing_pass` as an idempotent no-op. `assignee_fp` merge preserves `assigned_to` on `None -> proposed` and `quota_exhausted` reassignment while clearing it on `cancelled` and `lease_expired`.
   - `apply_telemetry("quota_exhausted")`: coordinator (`task.author_fp == node.device_fp`) deterministically selects an online replacement peer from `established_peers_for(project_id)` (or cancels at `pass >= 3`) via `reclaim_stale_task_with_event`, emitting `task.reassigned` or `task.reclaimable`; non-author replicas emit `task.reclaimable` locally without mutating `tasks`.

---

## 4. Verification Suite

### 4.1 Rust Acceptance Suite (`crates/peerpact-node/tests/p1_orchestration.rs` — 13 Tests)

| Test | Milestone | Coverage |
| :--- | :--- | :--- |
| `p1_1_structured_mentions_tags_markers_and_thread_ref_seq_roundtrip` | M1 | Server-side mentions, tag limits/format, `BoardMarker`, cross-author `ref_seq` / `thread_id`, P0 legacy JSON compat |
| `p1_2_board_read_by_seqs_thread_and_scoped_board_search` | A1 + M1 | `board_read` filters (`seqs`, `thread_id`, `ref_seq`, `tag`, `marker`), scoped `board_search` + `kind = 'board'` + `json_valid` |
| `p1_3_wait_mentions_only_ignores_chatter_and_wakes_on_direct_or_role_or_channel_mention` | M1 | `channel_join` actions, normalized channel matching, `scan_seq` advance, `@role:<r>` / `@#<ch>` fail-closed resolution, `activity_state` |
| `p1_4_hook_drain_cursor_prevents_duplicate_injection_and_preserves_since_zero` | M3 | `PendingQuery` 3-arm match, `NextQuery` unchanged, atomic SQL `MAX` ack + `StoreError::Busy` -> `429` |
| `p1_5_send_frame_isolates_by_project_id_and_unicast_to_targets_single_peer` | M2 | `established_peers_for`, `seal_for` -> `Ok(None)`, project isolation, unicast routing |
| `p1_6_composite_sink_negative_caches_failed_direct_endpoint_during_cooldown` | M2 | `CompositeSink` 30s cooldown, retry after expiry, `ErrorCode::Killed` bypasses relay fallback |
| `p1_7_swarm_two_node_task_sync_claim_tiebreak_and_distributed_lease` | A2 + M4 | Layer 1 + Layer 2 lease canonicalization/denylist, TTL validation, swarm `PeerFrame::Task` broadcast, `contract_json.claim` tie-break |
| `p1_8_swarm_markers_isolated_per_goal_id_and_ignore_negated_prose` | M4 | Structured `markers` per `goal_id`, concurrent goal isolation, negated prose filter |
| `p1_9_boost_preserves_original_question_tracks_rounds_history_and_turn_budget` | M5 | Question preservation, round/budget sync, `<project_id>:boost` transcript, `turns_delta` validation, `BudgetExhausted` |
| `p1_10_task_dag_depends_on_cycle_rejection_blocking_and_auto_ready_wakeup` | M6 | `depends_on` cycle/missing rejection (`PathConflict`), blocking guards, `task_update` state guard, `task.ready` emission |
| `p1_11_maintenance_auto_reclaims_expired_lease_and_handles_quota_exhausted_redirect` | M6 | `maintenance_tick` lease expiry + reclaim CAS, `contract_json.reclaim`, C4/C5 gates, `quota_exhausted` coordinator redirect & pass-3 cancel |
| `p1_12_unknown_variant_does_not_wedge_recv_counter` | A3 + A4 | Pre-AEAD `PROTOCOL_VERSION` gate and `Session::from_snapshot` `recv_counter` rollback |
| `p1_13_task_transition_rejects_concurrent_conflicting_write` | A5 | `task_transition` CAS conflict (`VersionUnsupported` + retry hint) and deleted task (`NotPaired`) |

### 4.2 JavaScript Suites (`plugin/scripts/`)
- **`plugin/scripts/wait-event.test.mjs`:** `--drain` omitted-`since` `?cursor=auto&consumer=<c>`, `--mentions-only`/`--channel`/`--consumer` args, best-effort fail-open `POST /v1/events/ack`, `parseArgs` key preservation.
- **`plugin/scripts/coldstart-daemon.test.mjs`:** M3 priority kinds (`task.ready`, `task.claim_conflict`, `task.reclaimable`, `task.reassigned`), `@role:<r>` & `@#<ch>` fail-closed wakeup, `PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS`, I3 daily/peer limits.

---

## 5. Verification Gates (Gates 1–8)

```bash
# Gate 1 (WSL Ubuntu-26.04)
cargo fmt --all -- --check
# Gate 2 (WSL Ubuntu-26.04)
cargo clippy --workspace --all-targets --locked --target-dir /root/.cache/peerpact-cargo-target -- -D warnings
# Gate 3 (WSL Ubuntu-26.04 — 628 passed, 0 failed)
cargo test --workspace --locked --target-dir /root/.cache/peerpact-cargo-target
# Gates 4–6 (WSL Ubuntu-26.04 — two_node_e2e 3/3, p0_hardening 11/11, p1_orchestration 13/13)
cargo test -p peerpact-node --test two_node_e2e --test p0_hardening --test p1_orchestration --locked --target-dir /root/.cache/peerpact-cargo-target
```
```powershell
# Gate 7 (Host — 141 passed, 0 failed)
node --test plugin/scripts/*.test.mjs
# Gate 8 (Host — empty output)
git -C d:\PeerPact diff --check
```

---

## 6. Deferred Items to P1.5 / P2
- `tos_guard.rs` F4 hardening.
- 1 Hz `flush_outbox` background retry loop.
- `peerpact-relay` `mailboxes` `(project_id, fp)` composite keying.
- Production caller for `drain()` in `plugin/scripts/wait-event.mjs`.
- `record_peer` display name ingestion/mutations.
- Fixing `verifier_fp` `COALESCE(excluded.verifier_fp, tasks.verifier_fp)` precedence in `apply_task`.
- Chunked frame transfer (`> 64 KiB`).
