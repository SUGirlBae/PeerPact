# PeerPact Tools, Endpoints, Protocol & Environment Reference

Authoritative reference matching `crates/peerpact-node/src/{mcp.rs,tools.rs,server.rs,main.rs}` and `crates/peerpact-proto/src/{lib.rs,error.rs,frame.rs,lease.rs}` plus M1 member-tag & Graph extensions.

## 1. Calling Conventions & Closed Contract Counts

- **Closed Surface Counts (`mcp_contract.rs`, `agent_adapters.rs`):**
  - **51** `peerpact_*` MCP tools in exact `SPEC_NAMES` order (`6 + 5 + 2 + 6 + 3 + 4 + 7 + 2 + 5 + 4 + 5 + 2`), mirrored 1:1 in `plugin/adapters/deepseek/tools-openai.json`.
  - **12** `ErrorCode` variants, **12** `FrameKind` variants (`PROTOCOL_VERSION = 1`), **8** `TelemetryKind` variants, **13** `STRICT` SQLite tables (`schema.sql`), **4**-field `plugin/plugin.json` (`author`, `homepage`, `name`, `repository`).
- **Argument Passing:** Pass **top-level JSON parameters** as canonical. While `Node::call` checks `required` arguments in both top-level fields and nested `args: { ... }`, three handlers bypass `*_arg` helpers and read top-level fields only — **silently ignoring nested `args: { ... }`**: `peerpact_kill_switch` (`engage`, defaults to `true` so nested `{"args":{"engage":false}}` fails to release), `peerpact_task_propose` (`owned_paths`, `acceptance` silently drop to `[]`), and `peerpact_telemetry_report` (`detail` silently drops to `""`). Missing required arguments fail with `error.code = "consent_required"`.
- **Response Envelope:**
  - Success: `{ "ok": true, "data": { ... } }`
  - Failure: `{ "ok": false, "error": { "code": "<12 ErrorCodes>", "message": "...", "hint": "..." } }`
- **Kill-Switch Behavior:** Engaging `peerpact_kill_switch` (`killed: true`) blocks all mutating/network egress tools with `error.code = "killed"`, while read-only inspection and strictly local operations remain callable (`status`, `board_read`, `board_search`, `channel_list`, `inbox`, `blob_list`, `blob_verify`, `workspace_status`, `conflict_list`, `env_doctor`, `diagnostics`, `audit_tail`, `kill_switch`, `goal_list`, `workflow_status`, `git_status`, `git_diff`, `git_branch`, `git_commit`, `git_sync` in `inbox`/`apply` mode, `auth_export`, and `auth_import` when `accept_pair: false`, plus `peer_list` reads and peer-targeted `target_fp` local annotations). Note that `peerpact_wait`, `peerpact_file_fetch`, `peerpact_workspace_bind`, `peerpact_conflict_resolve`, `peerpact_env_bootstrap`, `peerpact_goal_create` (**unconditionally**, even when `dispatch: false`), and `peerpact_peer_list` self-tag mutations (`set_tags`/`add_tags`/`remove_tags` without peer `target_fp`, since `sync` defaults `true`) enforce `kill_switch.guard()`. (`POST /v1/members/tags` with explicit `"sync": false` still updates local self-tags while killed.)

---

## 2. All 51 `peerpact_*` MCP Tools (`SPEC_NAMES` Order)

### Group 1 — Lifecycle & Pairing (6 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 1 | `peerpact_status` | — | `project_id?: string` *(defaults to `"default"` for `local_tags`)* | Allowed | `device_fp`, `project_id`, `local_tags`, `killed`, `transport`, `transport_state`, `peers_online`, `workspace_bound`, `listening`, `dropped_events`, `ports: { mcp, peer, metrics }`, `tools: 50`, `limits: { msg_per_min_per_peer: 30, msg_per_hour_per_project: 600 }` |
| 2 | `peerpact_pair_create` | `project_id` *(strictly required at `Node::call`; `consent_required` if omitted)* | `role?: string` (`"owner"\|"collaborator"\|"observer"`, default `"observer"`) | Blocked | `code` (6 chars, TTL `600s`, max `5` attempts), `code_len`, `project_id`, `expires_at`, `ttl_s`, `max_attempts`, `attempts`, `spake2_share`, `role`, `identity`, `note` |
| 3 | `peerpact_pair_join` | `code` | `project_id?: string` (`"default"`), `github_username?: string`, `repo?: string`, `response?: string` | Blocked | Round 1: `code`, `request`, `state: "awaiting_host_answer"`. Round 2: `fingerprint`, `role`, `trust_state: "pending"`, `proof`, `github` |
| 4 | `peerpact_pair_approve` | `fingerprint`, `role` | `project_id?: string` (`"default"`) | Blocked | `fingerprint`, `role`, `approved: true`, `trusted_peers_file` (writes `.peerpact/trusted-peers.toml` if workspace bound) |
| 5 | `peerpact_pair_revoke` | `fingerprint` | — | Blocked | `fingerprint`, `revoked_rows`, `content_key_rotated: bool` |
| 6 | `peerpact_peer_list` | — | `project_id?: string` *(mutations & `include_self` default to `active_project`)*; `tag?: string`, `include_self?: boolean`, `set_tags?: string[]`, `target_fp?: string`, `add_tags?: string[]`, `remove_tags?: string[]` | Allowed for reads & peer `target_fp` annotations; **Blocked (`killed`)** for self-tag mutations (`sync` defaults `true`) | `peers_online`, `peers: [{ fingerprint, display_name, role, trust_state, os_arch, github_username, project_id, online, activity_state ("working"\|"waiting"\|"offline"), tags, self_tags, local_tags, paired_at, last_seen_at, endpoint, channels, outbox_pending, active_tasks_count, active_leases_count, transport_path, stalled }]`, optional `updated`, optional `self_node` |

### Group 2 — Board & Channels (5 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 7 | `peerpact_board_post` | `text` *(1..=65,536 bytes)* | `project_id?: string` (`"default"`), `channel?: string` (`"general"`), `mentions?: string[]`, `tags?: string[]` (`<=16`, `^[a-z0-9_-]{1,32}$`), `markers?: string[] \| object[]` (`"done"` or `{ kind, goal_id?, task_id? }`), `ref_seq?: integer`, `thread_id?: string`, `to?: string` (unicast fp) | Blocked | `msg_id`, `seq`, `channel`, `project_id`, `mentions` (resolves `@all`, `@<alias>`, `@<fp>`, `@role:<owner\|collaborator\|observer>`, `@tag:<tag>`, `@#<ch>` — `@#<ch>` resolves only when `(project_id, ch)` already exists in `channels`, e.g. via `peerpact_channel_join` or a prior post, otherwise it drops from `mentions`; inline `@<alias>` scan matches ASCII token chars only, so pass aliases with Vietnamese diacritics in `mentions: [...]` or use ASCII aliases/fps), `thread_id` |
| 8 | `peerpact_board_read` | — | `project_id?: string` (`"default"`), `channel?: string` (`"general"`), `since_seq?: integer` (`0`), `limit?: integer` (`1..500`, default `50`), `seqs?: integer[]`, `thread_id?: string`, `ref_seq?: integer`, `tag?: string`, `marker?: string` | Allowed | `channel`, `messages: [{ msg_id, seq, author_fp, kind, body, ref_seq, created_at }]` |
| 9 | `peerpact_board_search` | `query` | `project_id?: string` (`"default"`), `channel?: string`, `author_fp?: string`, `tag?: string`, `marker?: string`, `thread_id?: string`, `limit?: integer` (`1..500`, default `50`) | Allowed | `hits: [{ msg_id, seq, author_fp, body }]` *(defaults to `kind = 'board'` when `channel` omitted so `boost.round` stays isolated)* |
| 10 | `peerpact_channel_list` | — | `project_id?: string` (`"default"`) | Allowed | `channels: string[]` |
| 11 | `peerpact_channel_join` | `channel` | `project_id?: string` (`"default"`), `action?: string` (`"subscribe"` default \| `"unsubscribe"` \| `"mute"`) | Blocked | `channel`, `project_id`, `action`, `subscribed: bool` |

### Group 3 — Wait & Inbox (2 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 12 | `peerpact_wait` | — | `since_seq?: integer` (`0`), `timeout_s?: integer` (`0..240`, default `240`), `mentions_only?: boolean` (`false`), `project_id?: string`, `channel?: string`, `thread_id?: string`, `tags?: string[]`, `kinds?: string[]` | Blocked | `{ event: Event \| null }` *(skips muted channels; advances local `scan_seq` without spinning)* |
| 13 | `peerpact_inbox` | — | `since_seq?: integer` (`0`), `mentions_only?: boolean` (`false`), `project_id?: string`, `channel?: string`, `thread_id?: string`, `tags?: string[]`, `kinds?: string[]` | Allowed | `{ events: Event[], count }` *(non-blocking snapshot of matching events)* |

### Group 4 — Task Delegation (6 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 14 | `peerpact_task_propose` | `title` | `project_id?: string` (`"default"`), `assigned_to?: string`, `verifier_fp?: string`, `owned_paths?: string[]`, `acceptance?: string[]`, `depends_on?: string[]`, `unicast?: boolean` (`false`) | Blocked | `task_id`, `state: "proposed"` *(defaults `verifier_fp` to author only when `verifier_fp` is omitted and `assigned_to != self`; pass `owned_paths` & `acceptance` as top-level params — nested `args` is ignored)* |
| 15 | `peerpact_task_accept` | `task_id` | `project_id?: string` | Blocked | `task_id`, `state: "accepted"` *(blocked with `consent_required` + `blocking_deps` if any `depends_on != "verified"`)* |
| 16 | `peerpact_task_decline` | `task_id`, `reason` | `project_id?: string` | Blocked | `task_id`, `state: "declined"` |
| 17 | `peerpact_task_update` | `task_id` | `project_id?: string`, `state?: string` (`"active"` default \| `"blocked"`; `"proposed"` refused) | Blocked | `task_id`, `state` (`"active"` \| `"blocked"`) |
| 18 | `peerpact_task_submit` | `task_id`, `evidence` | `project_id?: string` | Blocked | `task_id`, `state: "submitted"` *(embeds `evidence` into `contract_json`)* |
| 19 | `peerpact_task_verify` | `task_id` | `project_id?: string` | Blocked | `task_id`, `state: "verified"` *(enforces `verifier_fp != assignee_fp`; emits `task.ready` for unlocked dependents)* |

### Group 5 — Bounded Boost Escalation (3 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 20 | `peerpact_boost_request` | `question` | `project_id?: string` (`"default"`), `responder_fp?: string`, `max_rounds?: integer` (`1..8`, default `4`), `turn_budget?: integer` (`1..30`, default `12`), `unicast?: boolean` (`false`) | Blocked | `boost_id`, `state: "open"`, `max_rounds`, `turn_budget` |
| 21 | `peerpact_boost_round` | `boost_id`, `text` | `turns_delta?: integer` (`>=1`, default `1`), `conclusion?: string` | Blocked | `boost_id`, `advanced: true`, `rounds_used`, `turns_used`, `state`, `conclusion` *(logs `<project_id>:boost` transcript)* |
| 22 | `peerpact_boost_conclude` | `boost_id` | `conclusion?: string` *(required non-empty at runtime)* | Blocked | `boost_id`, `state: "concluded"` |

### Group 6 — Files & Blobs (4 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 23 | `peerpact_file_send` | `rel_path` | — | Blocked | `rel_path`, `blake3`, `size_bytes` *(enforces `INLINE_BLOB_LIMIT = 65_536` bytes; >64 KiB returns `version_unsupported`)* |
| 24 | `peerpact_file_fetch` | `hash` | `rel_path?: string` *(runtime optional; defaults to `hash`)* | Blocked | `hash`, `rel_path`, `size_bytes` *(verifies BLAKE3 + workspace path policy)* |
| 25 | `peerpact_blob_list` | — | — | Allowed | `blobs: string[]` *(sorted BLAKE3 digests)*, `count` |
| 26 | `peerpact_blob_verify` | `hash` | — | Allowed | `hash`, `verified: true`, `size_bytes` |

### Group 7 — Workspace, Leases & Conflicts (7 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 27 | `peerpact_workspace_bind` | `abs_root` | `project_id?: string` (`"default"`) | Blocked | `binding_id`, `abs_root` |
| 28 | `peerpact_workspace_status` | — | — | Allowed | `bound`, `files`, `manifest_hash`, `abs_root` |
| 29 | `peerpact_sync_now` | — | — | Blocked | `bound`, `files`, `manifest_hash`, `abs_root`, `changed_files`, `frames_queued`, `peers_online` *(64 KiB inline limit per changed file)* |
| 30 | `peerpact_lease_acquire` | `rel_path` | `project_id?: string` (`"default"`), `ttl_s?: integer` (`900`), `reason?: string` | Blocked | `rel_path` (`canonical_lease_key`), `holder_fp`, `expires_at` *(returns `lease_held` if held by another peer)* |
| 31 | `peerpact_lease_release` | `rel_path` | `project_id?: string` (`"default"`) | Blocked | `rel_path`, `released: true` |
| 32 | `peerpact_conflict_list` | — | — | Allowed | `conflicts: string[]` (sidecar paths) |
| 33 | `peerpact_conflict_resolve` | `rel_path` | — | Blocked | `rel_path`, `resolved: true` *(validates conflict sidecar marker and deletes sidecar)* |

### Group 8 — Environment Provisioning (2 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 34 | `peerpact_env_doctor` | — | `project_id?: string` (`"default"`) | Allowed | `DoctorReport` (`project_id`, `overall: "ready"\|"mismatch"`, `os_arch`, `os_family`, `tools`, `packages_missing`, `packages_unverified`, `verify`, `plan`, `plan_sha256`, `plan_steps`, `consent_required`, `manifest_source`, `warnings`, `note`) |
| 35 | `peerpact_env_bootstrap` | `plan_sha256`, `consent_token` | `project_id?: string` (`"default"`) | Blocked | `BootstrapOutcome` (`status: "ready"\|"mismatch"`, `ready: bool`, `telemetry`, `plan_sha256`, `steps`, `verify`, `failed_step`, `failed_verify`) |

### Group 9 — Operations (5 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 36 | `peerpact_telemetry_report` | `kind` | `project_id?: string` (`"default"`), `severity?: string` (`"info"` \| `"warn"` \| `"error"` \| `"critical"`), `detail?: object` | Blocked | `kind`, `severity`, `persisted`, `queued: true`, `sent` *(kind MUST be one of the 8 `TelemetryKind`s)* |
| 37 | `peerpact_diagnostics` | — | — | Allowed | `health`, `killed`, `queue_depth`, `dropped_events`, `blobs`, `peers_online`, `transport`, `transport_state`, `transport_history`, `telemetry`, `telemetry_count`, `env_doctor`, `pending_plans`, `limits` |
| 38 | `peerpact_audit_tail` | — | `limit?: integer` (`1..1000`, default `50`) | Allowed | `entries: [{ entry_id, actor, action, target, result, detail, created_at }]` |
| 39 | `peerpact_kill_switch` | — | `engage?: boolean` (`true`) | Allowed | `killed: bool` |
| 40 | `peerpact_probe` | — | `to?: string`, `project_id?: string`, `timeout_ms?: integer` (`5000`) | Allowed | `project_id`, `probes: [{ project_id, to, probe_id, status, detail, latency_ms }]` — HTTP-style `200` ok, `404` not paired/unknown peer, `408` timeout, `5xx` peer error; writes ops-log entries on both ends and never wakes an agent. |
| 40 | `peerpact_probe` | — | `to?: string`, `project_id?: string`, `timeout_ms?: integer` (`5000`) | Allowed | `project_id`, `probes: [{ project_id, to, probe_id, status, detail, latency_ms }]` — status is HTTP-style: `200` ack ok, `404` not paired/unknown peer, `408` timeout, `403` revoked, `429` rate-limited, `409` hash mismatch, `503` killed. Writes one ops-log row per probe (`probe` subsystem) and never enqueues an Event, so no agent is woken. |

### Group 10 — Autonomous Goals & Workflows (4 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 41 | `peerpact_goal_create` | `title` | `project_id?: string` (`"default"`), `description?: string`, `workflow_mode?: string` (`"teamwork"` \| `"swarm"` \| `"boost"`), `parent_goal_id?: string`, `subtasks?: object[]`, `assigned_to?: string`, `dispatch?: boolean` (`false`) | **Blocked** *(unconditional in `workflow::goal_create`, even if `dispatch: false`)* | `GoalRecord`: `goal_id`, `project_id`, `parent_goal_id`, `workflow_mode`, `title`, `description`, `subtasks`, `state: "open"`, `assigned_to`, `author_fp`, `workflow_id`, `created_at`, `updated_at` |
| 42 | `peerpact_goal_list` | — | `project_id?: string`, `state?: string` | Allowed | `goals: GoalRecord[]`, `count` |
| 43 | `peerpact_workflow_run` | `mode`, `goal` | `project_id?: string` (`"default"`), `peers?: string[]`, `owned_paths?: string[]`, `subtasks?: object[]`, `max_rounds?: integer` (`1..8`, default `4`), `turn_budget?: integer` (`1..30`, default `12`), `channel?: string` (`"general"`) | Blocked | `WorkflowStatus`: `workflow_id`, `project_id`, `mode`, `goal_id`, `goal_title`, `state`, `peers`, `channel`, `subtasks`, `leases`, `boost`, `done_markers`, `stall_markers`, `created_at`, `updated_at` |
| 44 | `peerpact_workflow_status` | `workflow_id` | `project_id?: string` | Allowed | `WorkflowStatus` *(coordinator-local only: reads `workflow.<workflow_id>` in the **initiating coordinator's local KV only** and runs `reconcile_workflow`; calling it on any remote worker, monitor, or auditor peer returns `not_paired`, so remote peers must use `peerpact_goal_list` (`subtasks[].assigned_to`, `state`), `GET /v1/deck` (`tasks[].assignee_fp`), and `peerpact_board_read`. Note `WorkflowStatus.subtasks[]` exposes `assigned_to`, NOT `assignee_fp`)* |

### Group 11 — Local Git Collaboration (5 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 45 | `peerpact_git_status` | — | `project_id?: string` | Allowed | `is_repo`, `branch`, `head_oid`, `ahead`, `behind`, `staged`, `unstaged`, `untracked` |
| 46 | `peerpact_git_diff` | — | `staged?: boolean` (`false`), `base_ref?: string`, `head_ref?: string`, `paths?: string[]`, `max_bytes?: integer` (default `262_144`, max `1_048_576`) | Allowed | `diff`, `truncated`, `total_bytes` |
| 47 | `peerpact_git_branch` | `action` (`"list"`\|`"create"`\|`"switch"`\|`"delete"`) | `name?: string`, `start_point?: string`, `force?: boolean` | Allowed | `action`, `current_branch`, `branches: [{ name, current, oid }]` |
| 48 | `peerpact_git_commit` | `message` | `paths?: string[]` (defaults `-u`), `author_name?: string`, `author_email?: string`, `allow_secret_consent?: boolean` | Allowed | `commit_oid`, `branch`, `committed_paths` |
| 49 | `peerpact_git_sync` | — | `project_id?: string` (`active_project`), `mode?: string` (`"push"` default \| `"inbox"` \| `"apply"`), `target_branch?: string` *(`mode: "push"` only; `"apply"` derives `peerpact/peer-<sender_fp>-<frame.branch>`)*, `base_ref?: string`, `to?: string`, `apply_patch?: boolean` (`true`), `bundle_hash?: string` *(required for `"apply"`)* | `push` Blocked; `inbox`/`apply` Allowed | `mode`, `project_id`, `branch`, `head_commit`, `base_commit`, `bundle_hash` *(`"inbox"` sets `null`; obtain from sender `"push"` output, `GET /v1/graph` `ref_id`, BLAKE3 of staged `.peerpact/git-inbox/*.patch`, or `peerpact_blob_list`)*, `patch_bytes`, `inline_patch`, `frames_queued`, `staged_patches`, `applied` *(`v0.1.0` wire reality: only `<= 64 KiB` patches (`inline_patch: true`) deliver over the wire, and `.peerpact/git-inbox/*.patch` stages **only** if receiver has a bound workspace via `peerpact_workspace_bind`; `> 64 KiB` (`inline_patch: false`) stays in sender `node.blobs` while `Chunk`/`ChunkAck` transfer is `[planned / P2]`, so receiver `"apply"` fails `hash_mismatch` — split commits/paths via `peerpact_git_commit(paths)` + `peerpact_git_sync(base_ref)` `<= 64 KiB`, or sync via Git remote / out-of-band patch)* |

### Group 12 — Manual Out-of-Band Peer Auth (2 tools)

| # | Tool Name | Required Args | Optional Args (Type & Default) | Kill-Switch | Key Return Fields (`data`) |
|---:|---|---|---|---|---|
| 50 | `peerpact_auth_export` | `format` (`"md"` \| `"txt"` \| `"json"`) | `project_id?: string` (`active_project`), `path?: string`, `display_name?: string`, `endpoint?: string`, `relay_url?: string`, `github_username?: string`, `include_pair_code?: boolean`, `ttl_secs?: integer` | Allowed | `format`, `card` (`peerpact-peer-auth-v1`), `content`, `path` |
| 51 | `peerpact_auth_import` | — *(requires `content` or `path`)* | `content?: string`, `path?: string`, `format?: string`, `role?: string` (`"observer"` default; `owner\|collaborator\|observer` only), `accept_pair?: boolean` (`false`) | Allowed if `accept_pair: false`; Blocked if `true` | `fingerprint`, `project_id`, `role`, `trust_state: "pinned"`, `display_name`, `peer_endpoint`, `relay_url`, `session_established`, `pair_hello_queued` |

---

## 3. Board Tags vs Member Tags (M1 Contract)

Keep the two tag systems distinct — they serve different scopes and use different validation regexes (**both are strictly ASCII lowercase only**; Vietnamese diacritics such as `nhóm:lõi` fail with `error.code = "consent_required"`, whereas board `text`, `title`, `description`, and `display_name` support full UTF-8 Vietnamese):

| Property | Board Post `tags` (`peerpact_board_post`) | Member Tags (`peerpact_peer_list` / `POST /v1/members/tags`) |
|---|---|---|
| **Purpose** | Classify messages (`["digest", "blocker"]`) for `board_read`/`board_search`/`wait`/`inbox` | Classify peers/nodes (`["gpu:cuda", "team:backend", "role:monitor"]`) for routing & Graph clustering |
| **Regex & Cap** | `^[a-z0-9_-]{1,32}$` (ASCII lowercase only), max `16` tags per message | `^[a-z0-9][a-z0-9_:-]{0,31}$` (normalized ASCII lowercase only), max `16` tags per `(project_id, fingerprint)` |
| **Storage & Sync** | `messages.body_json.tags` (`PeerFrame::Board`) | `local_device` KV (`member_tags.<project_id>.<fp>`, `local_member_tags.<project_id>`), synced via `PeerFrame::MemberTags` -> `FrameKind::Telemetry` |
| **Authority Split** | Message author | **`self_tags`** (peer-authoritative via `PeerFrame::MemberTags`) vs **`local_tags`** (local coordinator annotations on a peer) vs **`tags`** (effective merged sorted deduplicated list) |
| **Board Mention** | Filtered via `tag: "..."` | Mentioned via **`@tag:<tag>`** in `peerpact_board_post`, `peerpact_wait`, and `peerpact_inbox` (live M1); `coldstart-daemon.mjs` also matches `@tag:` from effective local/deck tags |

---

## 4. Loopback HTTP Endpoints (`127.0.0.1`)

### Control Surface (`127.0.0.1:8787`, guarded by `control.token`)

Middleware `guard_control_request` validates in order: `Host` loopback (`403 forbidden_host`) -> `Origin` `http://loopback` if present (`403 forbidden_origin`) -> `Authorization: Bearer <control.token>` via BLAKE3 constant-time comparison (`401 missing_control_token` / `403 invalid_control_token`) -> `POST Content-Type: application/json` (`415 unsupported_media_type`).

| Method & Path | Consumer | Purpose |
|---|---|---|
| `POST /mcp` | Authenticated `mcp-stdio-bridge.mjs` (all checked-in MCP host configs), or `peerpact-node mcp-stdio --connect http://127.0.0.1:8787/mcp` | Streamable HTTP JSON-RPC 2.0 MCP endpoint; bare `mcp-stdio` starts a separate embedded node |
| `POST /v1/events/arm` | `wait-event.mjs --arm` | Mark session hook ready |
| `GET /v1/events/pending` | `wait-event.mjs --drain` / `--stop` | Read unacked events (`?since=N` or `?cursor=auto&consumer=<name>`) |
| `GET /v1/events/next` | `coldstart-daemon.mjs`, `--block` | Long-poll (`?since=N&timeout=240`) |
| `POST /v1/events/ack` | Hooks & daemon (`PEERPACT_ACK_CURSOR`) | Monotonic `MAX` cursor checkpoint (`{ seq, consumer }`) |
| `GET /v1/tools` | REST adapters (`deepseek/adapter.mjs`) | List all 51 tool schemas |
| `POST /v1/tools/:name` | REST adapters, `PeerUI` proxy | Invoke any `peerpact_*` tool directly |
| `GET /v1/probe/status` | `PeerUI` | Read persisted peer probe status and recent probe logs |
| `POST /v1/probe` | `PeerUI` | Run `peerpact_probe`; statuses are `200` ok, `404` not paired/unknown, `408` timeout, `5xx` peer error; records ops logs without waking an agent |
| `GET /v1/deck` | `PeerUI`, `PreToolUse --lease-guard`, SessionStart digest | Full control-deck snapshot (`project_id` query): `local_node`, `peers`, `channels`, `goals`, `workflows`, `tasks`, `leases`, `board_messages`, `boost_sessions`, `telemetry_events`, `graph`, `pending_events`, `dropped_events`, `audit_tail` |
| `GET /v1/graph` | Operators / `PeerUI` `Graph` tab *(`[planned / M4]`)* | Live M1 `GraphSnapshot` (`?project_id=&window_ms=&limit=`): `nodes`, `groups` (`channels`, `tags`, `roles`, `goals`), `edges` (12 kinds), chronological `flows`, `stats` |
| `POST /v1/members/tags` | Operators / `PeerUI` tag editor *(`[planned / M4]`)* | Live M1 self or local coordinator peer tag editor (`{ project_id?, fingerprint?, tags?, add?, remove?, sync? }`; pass `"sync": false` to edit self tags locally while killed) |

### Metrics Surface (`127.0.0.1:8790`, unauthenticated loopback)

- `GET /health` — Container & daemon liveness probe.
- `GET /metrics` — Prometheus-compatible metrics.

---

## 5. Closed Enumerations & Storage Schema

### 5.1 Twelve `ErrorCode` Variants (`crates/peerpact-proto/src/error.rs` `ErrorCode::ALL`)

| Wire Code | Meaning | Agent Action Hint |
|---|---|---|
| `not_paired` | Node not paired / missing task or binding | Pair with the peer or project first (or bind workspace) |
| `path_escape` | Path escaped workspace root (`/` or `..` or empty) | Stop and ask the user; do not retry |
| `symlink_refused` | Symlink rejected by workspace policy | Use a regular file or enable symlinks explicitly on both sides |
| `lease_held` | Path leased by another peer (`expires_at`) | Post `[stall]`, wait, ask on board, or pick another path |
| `rate_limited` | Per-peer (`30/m`), per-project (`600/h`), or SQLite busy | Back off; do not resend immediately |
| `budget_exhausted` | Boost `max_rounds` (`8`) or `turn_budget` (`30`) exhausted | Conclude immediately with what you have |
| `path_conflict` | Invalid Windows char/reserved name, case collision, or DAG cycle | Fix path/name or ask user which name wins |
| `hash_mismatch` | BLAKE3 digest or AEAD/signature check failed | Re-fetch, at most three times |
| `killed` | Kill switch is engaged | Stop network/egress actions immediately |
| `version_unsupported` | Unknown tool/kind, inline >64 KiB, bad state transition/CAS race | Re-read on CAS race (`peerpact_goal_list`/`GET /v1/deck`/`peerpact_board_read` on remote peers), split commits/paths `<= 64 KiB` via `peerpact_git_commit(paths)` + `peerpact_git_sync(base_ref)` or use Git remote/out-of-band patch (`> 64 KiB` chunk transfer `[planned / P2]`), or update node |
| `consent_required` | Missing required arg, unverified deps, self-verify, `.git`/secret path, missing approval | Show plan / resolve blockers / ask for user consent |
| `peer_revoked` | Peer trust revoked & key rotated | Pair again only if the owner allows it |

### 5.2 Twelve `FrameKind`s & Wire `PeerFrame`s (`PROTOCOL_VERSION = 1`)

- **`FrameKind::ALL` (12):** `hello` (1), `pair` (2), `pair_ack` (3), `board` (4), `task` (5), `boost` (6), `telemetry` (7), `chunk` (8), `chunk_ack` (9), `resume` (10), `heartbeat` (11), `bye` (12).
- **`PeerFrame` variants:** `Board` (`FrameKind::Board`), `Task` & `Goal` (`FrameKind::Task`), `Boost` (`FrameKind::Boost`), `Telemetry` & M1 `MemberTags` (`FrameKind::Telemetry`), `Blob` & `GitSync` (`FrameKind::Chunk`), `Hello` (`FrameKind::Hello`). Note: `file_leases` has **no** wire frame; path intent replicates via `Task.contract_json.owned_paths` and `Goal.subtasks_json[].owned_paths`.

### 5.3 Eight `TelemetryKind`s (`crates/peerpact-proto/src/frame.rs` `TelemetryKind::ALL`)

- **`TelemetryKind::ALL` (exact 8):** `quota_low`, `quota_exhausted`, `network_degraded`, `peer_disconnected`, `peer_reconnected`, `task_stalled`, `task_error`, `env_mismatch`.
- **Severities:** `"info"`, `"warn"`, `"error"`, `"critical"`.
- **Important Bug Note:** `"rule_violation"` is **NOT** in `TelemetryKind::ALL` and returns `version_unsupported` from `peerpact_telemetry_report`. Use `task_error` (with structured `detail`) instead.

### 5.4 Thirteen `STRICT` SQLite Tables (`crates/peerpact-store/src/schema.sql`)

`projects`, `peers`, `workspace_bindings`, `channels`, `messages`, `tasks`, `boost_sessions`, `file_leases`, `artifact_blobs`, `outbox`, `telemetry_events`, `audit_log`, `local_device`. (Member tags and `goal.*`/`workflow.*`/`channel_sub.*`/`boost_turns.*` live in `local_device` KV so the 13-table schema stays immutable.)

---

## 6. CLI Binaries & `PEERPACT_*` Environment Variables

### `peerpact-node` & `peerpact-relay` Subcommands (`main.rs`)

- **Global flags (`peerpact-node`):** `--data-dir <PATH>`, `--mcp-port <PORT>`, `--peer-port <PORT>`, `--metrics-port <PORT>`, `--json`.
- **Subcommands (`peerpact-node`):** `serve` (default), `mcp-stdio [--connect <URL>]` *(with `--connect http://127.0.0.1:8787/mcp` attaches Bearer `control.token` to `serve`; bare `mcp-stdio` ignores `PEERPACT_MCP_URL`, sets `control_token = None`, and runs an isolated embedded `Node` over local SQLite)*, `init [--name <ALIAS>]`, `status`, `pair {create [--project-id --role], join --code [--project-id]}`, `goal {create, list}`, `workflow {run, status}`, `git {status, diff, branch, commit, sync}`, `auth {export, import}`.
- **`peerpact-relay`:** `serve [--port]`, `probe`.

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `PEERPACT_DATA_DIR` / `PEERPACT_HOME` | `~/.peerpact` (`/data` in Docker) | State directory (`replica.db`, `identity.key`, `control.token`, `blobs/`) |
| `PEERPACT_WORKSPACE` | empty | Initial workspace root bound on boot |
| `PEERPACT_HOST` | `127.0.0.1` | Loopback host for local control scripts |
| `PEERPACT_PORT_MCP` / `PEERPACT_PORT_PEER` / `PEERPACT_PORT_METRICS` | `8787` / `8788` / `8790` | Loopback control, peer transport, and metrics ports |
| `PEERPACT_CONTROL_TOKEN` | `<data_dir>/control.token` | Overrides Bearer token (empty string in JS opts out of disk read) |
| `PEERPACT_MCP_URL` / `PEERPACT_REST_BASE` | `http://127.0.0.1:8787[/mcp]` | Target MCP/REST loopback endpoint for `mcp-stdio-bridge.mjs` & DeepSeek adapter *(ignored by bare `peerpact-node mcp-stdio` without `--connect <URL>`)* |
| `PEERPACT_RELAY_URL` / `PEERPACT_RELAY_TOKEN` | empty | Self-hosted relay URL and optional `/v1/relay/*` shared Bearer token |
| `PEERPACT_PUBLIC_ENDPOINT` | empty | Default `host:port` embedded by `peerpact_auth_export` |
| `PEERPACT_LOCAL_NAME` / `PEERPACT_LOCAL_FP` / `PEERPACT_LOCAL_ROLE` | empty | Local alias, fingerprint, and local-only role override for `@` wakeup matching |
| `PEERPACT_LOCAL_TAGS` | empty | Comma-separated local member tags for cold-start `@tag:` wakeup matching |
| `PEERPACT_LOCAL_GROUP` | empty | Local worker group; `@name` addresses `name` and numbered `name-N` workers |
| `PEERPACT_SUBSCRIBED_CHANNELS` | empty | Comma-separated fallback channels for `@#<ch>` wakeup |
| `PEERPACT_COLDSTART` | `on` (`"off"` disables) | Master switch for `coldstart-daemon.mjs` |
| `PEERPACT_AGENT_ADAPTER` / `PEERPACT_COLDSTART_CLI` | empty | Wakeup adapter (`agy`, `qodercli`, `codex`, `claude`, `qwen`, `deepseek`, `hermes`) |
| `PEERPACT_COLDSTART_ACTIVE_CHECK` | `require` (`best-effort`\|`off`) | Gate (d) active-conversation check policy |
| `PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` | `600_000` (10m) | Optional shorter per-peer cooldown for active workflow kinds (never raises `20/24h`) |
| `PEERPACT_CURSOR_FILE` / `PEERPACT_ACK_CURSOR` | empty / `0` | Persistent local cold-start cursor file & node ack flag |
| `PEERPACT_LOCK_DIR` | data directory or OS temporary directory | Shared per-adapter CLI mutex directory; abandoned ownership requires manual recovery |
| `PEERPACT_SESSION_DIGEST` | on | `off` skips SessionStart deck digest; independent capsule fetch remains enabled |
| `PEERPACT_LEASE_GUARD` | advisory | `deny` blocks detected foreign-lease conflicts; `off` disables the advisory guard |
| `PEERPACT_MCP_CONFIG` | empty | Explicit `--mcp-config` path passed to `qodercli` / `claude` |
| `PEERPACT_MAINTENANCE_INTERVAL_S` | `30` | Background `workflow::maintenance_tick` interval |
| `PEERPACT_RECLAIM_EXPIRED_LEASES` | empty (`1`/`true`/`on`) | Immediately reclaim active tasks when advisory leases expire |
| `PEERPACT_KILL_SWITCH` | `0` (`1` engages) | Engage persistent kill switch on node startup |
| `PEERPACT_LOG_LEVEL` | `info` | `tracing` level (`trace`\|`debug`\|`info`\|`warn`\|`error`) |
| `PEERPACT_GITHUB_BASE` | GitHub public | Override for GitHub L2/L3 verification endpoints |
| `PEERPACT_ROLE` | `node` (`node`\|`relay`) | Container entrypoint selector |
| `PEERPACT_TUNNEL` | doc-only (`[planned / P2]`) | Reserved tunnel preference; not read by runtime in `v0.1.0` |
