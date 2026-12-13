# PeerPact v2 Coordination Upgrade: Comparative Research & Architecture Design (`teamwork` / `swarm` / `boost`)

| Field | Value |
| :--- | :--- |
| Date | 2026-12-11 |
| Status | Wave2 additive forward-port design; verification evidence is recorded separately |
| Target Repository | `d:\AI-Community` (branch `main`, PeerPact P1.5 baseline) |
| Live Plugin Mirror Target | `C:\Users\Administrator\.gemini\config\plugins\peerpact` (post-verification only) |
| Protocol & Schema Baseline | `schema_version = "1"` (13 STRICT tables), `PROTOCOL_VERSION = 1`, 50 `peerpact_*` tools |

---

## 1. Executive Summary & Invariant Matrix

PeerPact (`peerpact`) provides end-to-end encrypted, multi-machine, cross-provider coordination across seven agent runtimes (`antigravity`, `qoder`, `claude-code`, `codex`, `qwen-code`, `hermes`, `deepseek`). Its P1/P1.5 baseline already delivers task DAG validation, local advisory path leases, convergent `(ts_ms, fp)` swarm claim tie-breaking, bounded `boost` sessions, CAS stale-task reclaim (`reclaim_stale_task`), loopback control-token auth, `#handoff` context capsules, and the `PeerUI` aux-pane sidecar.

However, deep inspection of Gemini/Antigravity's native orchestration stack (`native_swarm`, `native_swarm_coordination`, `swarm_monitor`, `swarm_narrator`, `swarm_pane`, `swarm_board`, Antigravity lifecycle `hooks.md`/`plugins.md`, `qoder-team-orchestration`, and `pyramid_subagent_delegation`) reveals structural capabilities missing from PeerPact P1.5:

1. **Deterministic Overview & Attention Synthesis:** PeerPact's `GET /v1/deck` and `WorkflowStatus` expose raw lists (`goals`, `workflows`, `tasks`, `board_messages`), whereas Gemini's `swarm_narrator` / `swarm_pane` / `swarm_board` compute a ranked `attention` strip (`decision > failure > review > stuck > quota > error > fyi`), phase progression (`1/4..4/4`), and progress counters.
2. **Mid-Flight `[checkpoint]` Markers:** Gemini coordinates multi-slice integration around early runnable `[checkpoint]` posts rather than waiting solely for final `[done]` completion; PeerPact P1.5 only scans `[done]` and `[stall]` in `swarm` mode.
3. **Structured Stall Diagnostics & 3-Alert Cap:** Gemini's `swarm_monitor` classifies stall root causes (unaddressed result, unanswered `@mention`, waiting chain, idle) and caps alerts at **3** per stall before going quiet. PeerPact's `maintenance_tick` emits a 1-shot `PeerFrame::Telemetry("task_stalled")` per `updated_at` stamp without pushing a structured local `task.stalled` wakeup event or classifying `unverified_submission` vs `blocked_dependency`.
4. **Explicit Roles, Sharded Pools, & Independent Verification Gate:** Gemini separates `author`, `verifier` (`1` per `2–4` authors on `3+` slices), `reviewer`, `researcher`, and `coordinator`, supports sharded pools (`<prefix>-1..k` via `@<prefix>`), enforces `#seq` citation over copy-paste, and treats `@mention` strictly as a wakeup doorbell without courtesy-CCing `@coordinator`. PeerPact enforces `verifier_fp != assignee_fp` at `task_verify`, but lacks explicit `role`/`group` contract metadata, structured `verdict` (`approve` | `request_changes`) and `findings` persistence, and workflow-level `sharded_prefix` / `verify_gate` coordination.
5. **Circuit Breaker Residual Risk Ledger:** Qoder/Antigravity's 8-team and verification-wave contracts trip a Circuit Breaker after bounded retries and emit an explicit Residual Risk Ledger rather than silently dropping cancelled or budget-exhausted work.

This design adapts those mechanics into PeerPact without breaking P0/P1 compatibility, ToS boundaries, or E2EE security invariants.

### 1.1 Non-Negotiable Invariant Matrix

| Domain | Source Anchor | Hard Invariant |
| :--- | :--- | :--- |
| **Database Schema** | `crates/peerpact-store/src/schema.sql` | Exactly **13 STRICT tables**, `schema_version = "1"`. Zero DDL migrations. New local metadata lives in `tasks.contract_json`, `messages.body_json`, or `local_device` (`workflow_meta.*`, `stall_alerts.*`, `boost_risks.*`, `local_group.*`). |
| **Wire Protocol** | `crates/peerpact-proto/src/{limits,error,frame}.rs`, `crates/peerpact-node/src/peer/frame.rs` | `PROTOCOL_VERSION = 1`; `ErrorCode::ALL` (12 variants) and `FrameKind::ALL` (12 variants) closed. `PeerFrame` variants unchanged (**no `PeerFrame::Lease`**). Additive JSON fields in `contract_json` / `WorkflowStatus` use `#[serde(default)]`. |
| **Closed 50-Tool MCP Surface** | `crates/peerpact-node/src/mcp.rs`, `tests/mcp_contract.rs`, `plugin/adapters/deepseek/tools-openai.json` | Exactly **50 `peerpact_*` tools** in exact `SPEC_NAMES` order with **unchanged `required` arrays**. Only optional `ToolArgSpec` entries may be added, mirrored 1:1 in `tools-openai.json` (`tests/agent_adapters.rs`). |
| **Public Struct Literals** | `crates/peerpact-node/src/{workflow,events}.rs`, integration tests | No new required fields on `SubtaskPlan`, `WorkflowRunParams`, `GoalCreateParams`, or `Event`. `PeerFrame::Board.attachments` is additive on the wire (`default`, skip-empty); Rust constructors explicitly supply the collection. `WorkflowStatus`, `BoostProgress`, and `MaintenanceReport` accept additive `#[serde(default)]` fields only; `workflow_run` keeps its public signature. |
| **Plugin Manifest & Hooks** | `plugin/plugin.json`, `plugin/hooks.json`, `plugin/scripts/peer-ui.test.mjs` | `plugin/plugin.json` contains **only 4 keys**: `author`, `homepage`, `name`, `repository`. `plugin/hooks.json` sits at plugin root with `peerpact-events` (`SessionStart --arm`, `PreInvocation --drain`, `Stop --drain`, `timeout: 5`). |
| **7-Provider Adapter Parity** | `plugin/adapters/registry.json`, `plugin/adapters/**`, `tests/agent_adapters.rs` | All 7 providers (`antigravity`, `qoder`, `claude-code`, `codex`, `qwen-code`, `hermes`, `deepseek`) stay aligned; Codex hooks strictly omit `PreToolUse`. |
| **ToS & Egress Hygiene** | `crates/peerpact-node/tests/tos_guard.rs`, `crates/peerpact-node/src/egress_guard.rs` | Zero raw Google credential/model-endpoint literals in `plugin/**` or `crates/**`; zero reading, storing, or transmitting of host/Google tokens. `<peer-content>` untrusted data framing on every inbound hook/coldstart payload. |
| **Cold-Start & Boost Bounds** | `plugin/scripts/coldstart-daemon.mjs`, `crates/peerpact-node/src/workflow.rs` | I3 rolling limits (`1/10m/peer`, `20/24h`) and self-echo guard (`author_fp == local_fp` never wakes) enforced. Boost ceilings (`max_rounds <= 8`, `turn_budget <= 30`) never auto-extended. |
| **Rust Safety & Lints** | `Cargo.toml`, `crates/peerpact-node/src/lib.rs` | `#![forbid(unsafe_code)]`, `unwrap_used`/`expect_used`/`panic`/`todo`/`dbg_macro`/`let_underscore_must_use` = `"deny"`, `#![deny(missing_docs)]`, `RUSTDOCFLAGS="-D warnings"`. |
| **Repo & Host Isolation** | `.github/workflows/ci.yml`, user home CLI configs | Never revert/clobber pre-existing dirty `.github/workflows/ci.yml`; never auto-mutate `~/.qoder/settings.json`, `~/.claude/settings.json`, `~/.codex/config.toml`, `~/.qwen/settings.json`, `~/.hermes/config.yaml`; LF-only line endings (`git diff --check` exits 0). |

---

## 2. Comparative Analysis: Gemini (`teamwork` / `swarm` / `boost` / `swarm_board` / `hooks`) vs. PeerPact P1.5

### 2.1 Reference Sources Inspected

| System Layer | Gemini / Antigravity Sources Inspected | PeerPact P1.5 Baseline Inspected |
| :--- | :--- | :--- |
| **Swarm Coordination** | `builtin/skills/native_swarm/SKILL.md`, `builtin/skills/native_swarm_coordination/SKILL.md` | `crates/peerpact-node/src/workflow.rs` (`workflow_run`, `swarm_claim_subgoal`, `format_swarm_brief`), `plugin/skills/peerpact/SKILL.md` |
| **Stall Monitor & Overview** | `builtin/skills/swarm_monitor/SKILL.md`, `builtin/skills/swarm_narrator/SKILL.md`, `builtin/skills/swarm_pane/SKILL.md` | `crates/peerpact-node/src/workflow.rs` (`maintenance_tick`, `collect_board_markers`, `reclaim_stale_task`), `crates/peerpact-node/src/server.rs` (`deck_handler`) |
| **Board Sidecar & Mentions** | `builtin/plugins/swarm/sidecars/swarm_board/{README.md,sidecar.json,main.mjs,channels.mjs}` | `plugin/sidecars/peer_ui/{index.html,app.js,lib/node_client.mjs}`, `crates/peerpact-node/src/tools.rs` (`extract_and_resolve_mentions`, `event_matches_filter`) |
| **Teamwork & Escalation** | `config/plugins/qoder-harness/skills/qoder-team-orchestration/SKILL.md`, `config/rules/{multi_agent_mcp_orchestration_system,pyramid_subagent_delegation}.md` | `crates/peerpact-node/src/{workflow,tools,peer/sync}.rs` (`boost_advance_round`, `boost_conclude`, `apply_boost`, `apply_task`, `handle_goal_frame`) |
| **Lifecycle Hooks & Plugins** | `builtin/skills/agy-customizations/docs/{hooks,plugins}.md` | `plugin/{plugin.json,hooks.json}`, `plugin/scripts/{wait-event,coldstart-daemon,agent-dispatch}.mjs`, `plugin/adapters/**` |

### 2.2 Side-by-Side Architectural Comparison

| Dimension | Gemini / Antigravity Builtin Stack | PeerPact P1.5 Baseline | Upgrade Adaptation Strategy |
| :--- | :--- | :--- | :--- |
| **Topology & Trust** | Single-machine (or LS-backed) trusted conversations sharing local `<appData>/brain/<conv>/.system_generated/swarm/{board.jsonl,members.json}`. | Decentralized E2EE P2P over TCP / relay; paired devices authenticated by Ed25519 + SPAKE2 + GitHub identity; all inbound peer text wrapped in `<peer-content>` untrusted data fences. | **Adapt:** Retain SQLite replica + `PeerFrame` sealed sync; never grant remote peers command authority; surface synthesized overview strictly from local verified DB rows. |
| **Provider Heterogeneity** | Homogeneous Antigravity conversations (`swarm{action:"add", model}`) with `pyramid-agent` (`dsh`, `qoder`, `qwen`) CLI offloading. | 7 distinct providers (`agy`, `qodercli`, `claude`, `codex`, `qwen`, `hermes`, `deepseek`) over Streamable HTTP, stdio (`mcp-stdio-bridge.mjs`), or REST (`/v1/tools`). | **Adapt:** Normalize hook envelopes in `wait-event.mjs` (`renderForHost`), propagate `PEERPACT_LOCAL_ROLE` / `PEERPACT_LOCAL_GROUP` in `agent-dispatch.mjs`, and mirror schema 1:1 to `tools-openai.json`. |
| **Sizing & Workspace Isolation** | `1` worker (`workspace:"inherit"`) for coupled 1–3 file fixes vs `2–5` vertical slices (`workspace:"share"` / `"branch"`); sharded pools via `tasks`/`n` (`<name>-1..k`). | `workflow_run` partitions `owned_paths` across peers (`teamwork`) or broadcasts claims (`swarm`). Separate workspaces are external (`git_collab` worktrees/branches). | **Adapt:** Encode `1` vs `2–5` sizing heuristic in `AGENTS.md`/`SKILL.md`; add `sharded_prefix` (`<prefix>-1..k`) metadata and `@<group>` prefix wakeup without changing workspace binding rules. |
| **Roles & Verification Gate** | Explicit `coordinator`, `author`, `verifier` (1 per 2–4 authors on `3+` slices, never edits product files), `reviewer`, `researcher`. | `tasks` table stores `author_fp`, `assignee_fp`, `verifier_fp` with hard `verifier_fp != assignee_fp` check, but no `role`/`group` fields or `request_changes` verdict + `findings` schema. | **Adapt:** Add optional `role`, `group`, `coordinator_role`, `verify_gate`, `verdict` (`approve` \| `request_changes`), `evidence`, and `findings` stored in `contract_json` & `workflow_meta.*`. |
| **Board Markers & Citations** | `[checkpoint]` (early compiling entrypoint), `[done]`, `[stall]`, clickable `#<seq>` citations instead of copy-paste, `@name` doorbell without `@coordinator` CC. | `collect_board_markers` parses `[done]` and `[stall]` (and `BoardMarker`) in `swarm` mode only; `ref_seq` threads exist without UI `#seq` jump pills. | **Adapt:** Add `[checkpoint]` marker parsing for both `swarm` and `teamwork`, add `#seq` citation extraction + clickable jump pills in PeerUI `Board`, and enforce doorbell discipline in briefs/rules. |
| **Overview & Narrator** | Dedicated `narrator` LLM agent polls `read_board` and writes `view.json` (64 KB cap) / sandboxed `view.html` (`NarratorFrameHost`), plus `swarm_pane` `plan.json`. | `GET /v1/deck` returns raw SQLite snapshots (`workflows`, `goals`, `tasks`, `board_messages`); `PeerUI` renders DAG edges and raw cards. | **Omit LLM narrator & `view.html`; Synthesize deterministically:** Compute `WorkflowOverview` (`phase`, ranked `attention`, `counts`, `residual_risks`) inside Rust `workflow.rs` + read-only `GET /v1/deck` (`reconcile_workflow_snapshot`) with zero extra LLM token cost and zero `innerHTML`. |
| **Stall Detection & Recovery** | Dedicated `swarm_monitor` cron (`*/3 * * * *`) classifies unaddressed results, unanswered `@mentions`, and waiting chains; **3-alert cap** (~10m cooldown); goes dormant on `[done]`. | `maintenance_tick` sends 1-shot `PeerFrame::Telemetry("task_stalled")` per `updated_at` (`stalled_reported.<task_id>`) and runs `reclaim_stale_task` CAS (`pass >= 3` -> `cancelled`). | **Adapt without monitor cron agent:** Upgrade `maintenance_tick` with `StallDiagnostic` classification (`idle_active`, `unverified_submission`, `blocked_dependency`, `idle_assigned`), 3-alert cap (`stall_alerts.<task_id>`), and `EventQueue` `task.stalled` wakeups. |
| **Escalation & Circuit Breaker** | `pyramid-subagent-delegation` / 8-team Sentinel trips Circuit Breaker after bounded iterations and emits a **Residual Risk Ledger**; quota exhaustion switches models (`swarm{action:"model"}`). | `boost` enforces `max_rounds <= 8`, `turn_budget <= 30` (`BudgetExhausted`); `reclaim.pass >= 3` cancels tasks; `quota_exhausted` triggers coordinator redirect/cancel. | **Adapt:** Add `ResidualRisk` ledger merging `reclaim.pass >= 3` cancelled tasks and `boost_conclude(residual_risks)` (`boost_risks.<boost_id>`); preserve `budget_exhausted` state on conclusion; reconcile linked goals/workflows on conclude/remote frames. |
| **Lifecycle Hooks & Wakeups** | `hooks.json` at plugin root; `PreInvocation` receives `invocationNum` (fires before every model call); `Stop` receives `continuationActive`; strict protojson `injectSteps`. | `wait-event.mjs` arms on `SessionStart`, drains on `PreInvocation`/`Stop` with `cursor=auto` + ACK-after-emit, guards `continuationActive`/`stop_hook_active`, and runs `coldstart-daemon.mjs` with I3 gates. | **Translate directly + extend:** Keep `hooks.json` protojson contract intact; enrich `formatEventForFrame` for checkpoints/stalls/verdicts/risks; add optional fail-open active goal digest on `SessionStart`; expand `coldstart-daemon.mjs` `PRIORITY_KINDS` and `@<group>` routing. |

### 2.3 What Is Intentionally Omitted or Bounded

1. **No LLM `narrator` or `monitor` Workers:** Spawning autonomous local LLM agents solely to summarize boards or run `*/3` cron ticks violates PeerPact's zero-token idle discipline and I3 cold-start limits (`20/24h`). Deterministic Rust synthesis in `workflow.rs` + `maintenance_tick` achieves identical observability with zero token burn.
2. **No Sandboxed `view.html` `iframe` or `innerHTML`:** `swarm_board`'s `NarratorFrameHost` supports custom agent-written HTML. PeerPact's `PeerUI` (`plugin/sidecars/peer_ui/app.js`) enforces a strict XSS invariant (zero `innerHTML`, `createElement`/`textContent` only, verified by `peer-ui.test.mjs`), so all overview cards render natively with host theme tokens.
3. **No `PeerFrame::Lease` Wire Variant:** Consistent with P1 (`2026-12-06-peerpact-p1-orchestration-design.md` §2.2), `file_leases` remain strictly local, TTL-bounded advisory intent; path ownership replicates via `Task.contract_json.owned_paths` and `Goal.subtasks_json`.
4. **No Cross-Node Model Switching (`swarm{action:"model"}`):** Each PeerPact machine controls its own credentials and model selection (`tos_guard`). On quota exhaustion, a peer sends `peerpact_telemetry_report(kind="quota_exhausted")` and stops; the coordinator node redirects or cancels the task locally (`reclaim_stale_task`).
5. **No Global CLI Config Auto-Mutation:** `agent-dispatch.mjs` continues to write `~/.qoder`, `~/.claude`, `~/.codex`, `~/.qwen`, or `~/.hermes` only upon explicit operator action (UI button or CLI `--install`), never automatically during plugin load or tests.

---

## 3. Adapted Coordination Model

### 3.1 Sizing Heuristic & Sharded Pools

Before dispatching work, the coordinator applies Gemini's sizing discipline adapted for multi-machine PeerPact projects:

- **1 Coupled Slice (Direct Execution / Single Task):** Default to `1` task when changes are coupled across `1–3` files, share a single edit/test loop, or represent a focused bug fix/refactor. Omit separate `verifier` / `reviewer` ceremony when a single peer owns end-to-end implementation and targeted verification (`verify_gate: false` optional advisory flag).
- **`2–5` Parallel Vertical Slices (`teamwork` DAG or `swarm`):** Split into `2–5` vertical slices only when modules, crates, or files are genuinely independent with disjoint `owned_paths`. Use `teamwork` when slices have ordering edges (`depends_on`) or pre-assigned peers; use `swarm` when peers dynamically claim unblocked slices via `swarm_claim_subgoal` (`(ts_ms, fp)` CAS tie-breaking).
- **Sharded Pools (`sharded_prefix`):** When running homogeneous or sharded workers under one functional role (e.g., `sharded_prefix: "worker"`), `workflow_run` assigns sequential group labels `worker-1`, `worker-2`, ..., `worker-k` into each subtask's `contract_json.group` and `workflow_meta.<workflow_id>` (unless an explicit `group` is already set).

### 3.2 Role Separation & Advisory `verify_gate`

Five canonical roles govern task ownership and brief expectations:

| Role | Scope & Authority | Hard / Advisory Constraints |
| :--- | :--- | :--- |
| `coordinator` | Decomposes `owned_paths` / `depends_on` DAG, launches `workflow_run`, integrates `[checkpoint]`/`[done]` slices, resolves `[stall]`s, concludes `boost` sessions. | Stored in `workflow_meta.<workflow_id>.coordinator_role`; never courtesy-CC'd on intermediate handoffs. |
| `author` | Claims/accepts assigned slice, acquires local advisory `file_leases` (`peerpact_lease_acquire`), implements only `owned_paths`, posts `[checkpoint]` and `peerpact_task_submit`. | Fails closed on `LeaseHeld`; never modifies another slice's `owned_paths`. |
| `verifier` | Recommended `1` per `2–4` authors on `3+`-slice workflows (`verify_gate: true`). Runs full external contract checks and invokes `peerpact_task_verify`. | **Hard invariant:** `verifier_fp != assignee_fp` enforced in `tools.rs` (`task_transition`), `workflow.rs` (`handle_goal_frame`), and `peer/sync.rs` (`apply_task`). Verifiers must not edit author files. |
| `reviewer` | Audits diff completeness, security (`tos_guard`, `egress_guard`), concurrency, and boundaries; posts structured `findings` via `peerpact_task_verify(verdict="request_changes")` or board `#seq` citations. | Read-only over author files; findings must cite concrete trigger + `file:line`. |
| `researcher` | Read-only discovery of callers, runtime configs, or peer artifacts; posts findings on board with `#seq` / file evidence. | Never edits product files or blocks Phase-1 implementation unless a shared interface is unresolved. |

The `verify_gate` boolean on `peerpact_workflow_run` (default `true`) controls **advisory** overview/brief reminders (surfacing missing-verifier warnings in `WorkflowOverview.attention` and `format_swarm_brief`). Setting `verify_gate: false` suppresses missing-verifier advisory noise for 1-slice solo tasks, **without** ever relaxing the hard `verifier_fp != assignee_fp` enforcement in `peerpact_task_verify`.

### 3.3 `[checkpoint]` / `[done]` / `[stall]` Lifecycle & `#seq` Citations

1. **Board Marker Lifecycle (`swarm` AND `teamwork`):**
   - `[checkpoint]`: Posted mid-flight when a compiling entrypoint, stubbed interface, or partial slice is ready for sibling integration or smoke verification. Detected via structured `BoardMarker { kind: "checkpoint", goal_id, task_id }` or non-negated line-leading `[checkpoint]` text (`text_has_non_negated_marker`).
   - `[done]`: Posted when a slice passes its targeted checks, carrying concrete evidence (command + exit output or path + BLAKE3 hash).
   - `[stall]`: Posted immediately on `LeaseHeld`, missing dependency, or blocker, naming the blocking resource or peer.
   - All three markers reuse `goal_id` isolation (`has_concurrent_swarm_goals` / `extract_swarm_tag_goals` / `body_json.goal_id`) so concurrent workflows on the same channel never cross-contaminate markers.
2. **`#seq` Citation Discipline:**
   - Rather than copy-pasting or paraphrasing a peer's report, briefs and handoffs reference board sequence numbers (`#14`, `#18`) or `ref_seq` reply chains. `GET /v1/deck` and `PeerUI` parse `#<digits>` references into clickable citation pills and directed `mention_edges` (`{ from, to, seq, ref_seq }`).

### 3.4 Doorbell `@mentions` & Numbered-Prefix `@<group>` Routing

Every `@mention` wakes an agent (via `PreInvocation` drain or `coldstart-daemon.mjs` subject to I3 limits) and consumes a model turn:

- **Doorbell Rule:** Address **only** the peer(s), role, channel, or group that must act next (`author -> @verifier -> @coordinator`). Never add courtesy CCs like `(cc @coordinator)` on intermediate `author <-> verifier` handoffs. Reserve `@all` strictly for whole-project shared rules or interface breaks.
- **Numbered-Prefix `@<group>` Matching:** Extending P1's `@all`, `@<fp>`, `@<alias>`, `@role:<r>`, and `@#<ch>`:
  - Local group identity is resolved from `local_device["local_group.<project_id>"]` (or fallback `PEERPACT_LOCAL_GROUP`).
  - In `tools.rs` (`extract_and_resolve_mentions` / `event_matches_filter`) and `coldstart-daemon.mjs` (`shouldWake`), `@<token>` matches `local_group` either on **exact** case-insensitive match (`@worker-1` matches `worker-1` only) or **Gemini numbered-prefix** match (`@worker` matches `worker` AND `worker-1`, `worker-2`, ... via `^<token>-\d+$`).
  - Tokens that match neither `@all`, `@role:`, `@#ch`, a known peer fingerprint/alias, nor a matching group still **fail closed** (`[]`).

### 3.5 3-Alert Stall Cap & Stall Diagnostics (`maintenance_tick`)

PeerPact separates remote telemetry reporting from local wakeup diagnostics while preserving P1's 1-shot telemetry dedup:

1. **Telemetry Dedup (`stalled_reported.<task_id>`):** Preserved unchanged — emits `telemetry_events` + `PeerFrame::Telemetry("task_stalled")` + `MaintenanceReport.stalled_tasks` once per `updated_at` stamp when `now - updated_at >= STALL_IDLE_MS` (15 minutes).
2. **Diagnostic Pass & 3-Alert Cap (`stall_alerts.<task_id>`):** A dedicated pass scans unfinished stale tasks in `proposed`, `accepted`, `active`, `blocked`, or `submitted` where `now - updated_at >= STALL_IDLE_MS`:
   - **Classification:**
     - `submitted` idle `>= 15m` -> `reason = "unverified_submission"`, target mention `@<verifier_fp>` (or `@<author_fp>` if unassigned).
     - `blocked` (or `proposed`/`accepted` with unverified `depends_on`) -> `reason = "blocked_dependency"`, target mention `@<assignee_fp>` / `@<author_fp>`.
     - `active` idle `>= 15m` -> `reason = "idle_active"`, target mention `@<assignee_fp>`.
     - `proposed`/`accepted` idle `>= 15m` without blocking deps -> `reason = "idle_assigned"`, target mention `@<assignee_fp>` (if any).
   - **Alert State (`local_device` key `stall_alerts.<task_id>`):** Stores JSON `{"stamp": <updated_at>, "count": <n>, "last_alert_at": <ms>}`. When `updated_at` changes, `count` resets to `0`.
   - **Capped `EventQueue` Emission:** While `count < 3`, increment `count` (`1..=3`), persist `stall_alerts.<task_id>`, push a structured `Event` (`kind: "task.stalled"`, `channel_id: "<project_id>:tasks"`, `mentions`, JSON body with `task_id`, `state`, `reason`, `idle_ms`, `alert_count`, `last_seq`), and append `StallDiagnostic` to `MaintenanceReport.stall_diagnostics`. Once `count >= 3` for the unchanged `updated_at` stamp, **stop emitting** further `task.stalled` alerts (mirroring `swarm_monitor` §"Do not repeat yourself").

### 3.6 Independent Verification Gate (`peerpact_task_verify` / `peerpact_task_decline`)

`peerpact_task_verify` remains the sole authority to move a `submitted` task to `verified` or `rejected` (with `verifier_fp != assignee_fp` strictly enforced):

- `verdict` (optional string, defaults to `"approve"`):
  - `"approve"` -> transitions `submitted -> verified`; if `findings` is omitted, clears stale `findings` in `contract_json` to `[]` so prior defect lists do not linger on an approved task.
  - `"request_changes"` -> transitions `submitted -> rejected` so the assignee can rework and re-submit.
  - Any other non-empty value -> fails cleanly with `ErrorCode::VersionUnsupported`.
- `evidence` (optional string) & `findings` (optional array):
  - Non-array `findings` fails with `ErrorCode::ConsentRequired`.
  - Validated `gate_verdict`, `verifier_evidence` (and `evidence` when supplied), and `findings` are persisted into SQLite `tasks.contract_json` for `verified`, `rejected`, and `declined` (via `peerpact_task_decline`, which also records `decline_reason` + optional `findings`), and broadcast inside outbound `PeerFrame::Task.contract_json` so remote peers see full gate metadata.

### 3.7 Circuit Breaker & Residual Risk Ledger

To prevent infinite retry loops or silent work drops:

1. **Task Circuit Breaker (`reclaim.pass >= 3`):**
   - `reclaim_stale_task_with_event` increments `contract_json.reclaim.pass` on optimistic CAS (`WHERE task_id = ? AND state = 'active' AND assignee_fp = ? AND updated_at = ?`).
   - Passes `1` and `2` reset `state = 'proposed'` and emit `task.reclaimable` / `task.reassigned`.
   - Pass `>= 3` trips the Circuit Breaker: sets `state = 'cancelled'`, clears `assignee_fp`, records `reclaim.reason` and `dead_owner_fp`, and surfaces the task id in `MaintenanceReport.circuit_breakers_tripped`.
   - In `recompute_goal_state`, if all subtasks are terminal (`verified | cancelled`) and at least one is `cancelled`: all `cancelled` -> goal `state = "cancelled"`; mixed `verified` + `cancelled` -> goal `state = "failed"`.
   - In `build_workflow_overview`, any task with `state == "cancelled"` and `reclaim.pass >= 3` emits a `ResidualRisk` entry (`task_id`, `title`, `reason`, `pass`, `dead_owner_fp`, `ref_seq`) and sets `circuit_breaker_tripped = true`, which shifts display-only `WorkflowPhase.label` to `"Tripped"` (`index: 4, total: 4`) without inventing an invalid `GoalRecord.state` enum.
2. **Boost Conclusion & Budget Exhaustion (`boost_conclude`):**
   - Accepts optional `residual_risks` array; persists non-empty entries in `local_device` under `boost_risks.<boost_id>`.
   - If the `boost_sessions` row is already `'budget_exhausted'`, `boost_conclude` records `conclusion` and `residual_risks` **without** overwriting `'budget_exhausted'` with `'concluded'` (preserving audit fidelity).
   - Reconciles any linked `GoalRecord` and `WorkflowStatus` (`boost.boost_id == boost_id`) to `state = "completed"` with `residual_risks` surfaced in both `WorkflowStatus` and the `peerpact_boost_conclude` MCP response.

---

## 4. Rust Core (`crates/peerpact-node`), Plugin Harness (`plugin/`), & PeerUI Sidecar Architecture

### 4.1 MCP Optional Arguments & `tools-openai.json` Parity

All 50 tool names, order, groups, and `required` arrays remain frozen (`tests/mcp_contract.rs`). Only optional `ToolArgSpec` parameters are added in `crates/peerpact-node/src/mcp.rs` and mirrored 1:1 in `plugin/adapters/deepseek/tools-openai.json`:

| Tool | Optional Argument | JSON Schema Type | Semantics |
| :--- | :--- | :--- | :--- |
| `peerpact_task_propose` | `role` | `"string"` | Worker role (`author`, `verifier`, `reviewer`, `researcher`, `coordinator`) |
| `peerpact_task_propose` | `group` | `"string"` | Sharded pool/group label (e.g., `worker-1`) |
| `peerpact_task_verify` | `verdict` | `"string"` | `"approve"` (default -> `verified`) or `"request_changes"` (-> `rejected`) |
| `peerpact_task_verify` | `evidence` | `"string"` | Verification evidence summary or `#seq` reference |
| `peerpact_task_verify` | `findings` | `"array"` | Structured defect/review findings |
| `peerpact_task_decline` | `findings` | `"array"` | Structured decline/rejection findings |
| `peerpact_boost_conclude` | `residual_risks` | `"array"` | Residual risks recorded upon conclusion/budget exhaustion |
| `peerpact_board_post` | `attachments` | `"array"` | Content-addressed attachments, at most 64 KiB combined plaintext bytes |
| `peerpact_board_post` | `auto_redact` | `"boolean"` | Explicitly redact scanner findings before transmission |
| `peerpact_workflow_run` | `roles` | `"array"` | Positional subtask role fallback; non-empty nested role takes precedence |
| `peerpact_workflow_run` | `groups` | `"array"` | Positional subtask group fallback; non-empty nested group takes precedence |
| `peerpact_workflow_run` | `verify_gate` | `"boolean"` | Advisory overview/brief verification gate policy (default `true`) |
| `peerpact_workflow_run` | `coordinator_role` | `"string"` | Coordinator/lead role label stored in `workflow_meta.<workflow_id>` |
| `peerpact_workflow_run` | `sharded_prefix` | `"string"` | Auto-assigns `<prefix>-1..k` groups on subtasks lacking an explicit `group` |

### 4.2 Rust Core (`workflow.rs`, `tools.rs`, `server.rs`, `peer/sync.rs`, `lib.rs`)

1. **New Exported Types in `workflow.rs` (re-exported in `lib.rs` with `///` docs):**
   - `WorkflowPhase { label: String, index: usize, total: usize }` (`Init` 1/4, `In Progress` 2/4, `Verification / Review` 3/4, `Completed` / `Tripped` 4/4).
   - `WorkflowAttentionItem { id: String, kind: String, severity: String, title: String, detail: String, task_id: Option<String>, refs: Vec<Value> }`, deterministically ranked `decision > failure > review > stuck > quota > error > fyi`, then `high > med > low`.
   - `StallDiagnostic { task_id: String, project_id: String, reason: String, owner_fp: Option<String>, last_seq: Option<i64>, idle_ms: i64, alert_count: i64 }`.
   - `ResidualRisk { task_id: Option<String>, boost_id: Option<String>, title: String, reason: String, pass: Option<i64>, dead_owner_fp: Option<String>, ref_seq: Option<i64> }`.
   - `WorkflowOverview { headline: String, phase: WorkflowPhase, progress_done: usize, progress_total: usize, counts: BTreeMap<String, usize>, attention: Vec<WorkflowAttentionItem>, residual_risks: Vec<ResidualRisk>, circuit_breaker_tripped: bool }`.
2. **Additive `#[serde(default)]` Extensions (Zero Breaking Struct Literals):**
   - `BoostProgress`: `turns_used: i64`, `question: Option<String>`.
   - `WorkflowStatus`: `checkpoint_markers: Vec<String>`, `overview: Option<WorkflowOverview>`, `residual_risks: Vec<ResidualRisk>`.
   - `MaintenanceReport`: `reclaimed_tasks: Vec<String>`, `stall_diagnostics: Vec<StallDiagnostic>`, `circuit_breakers_tripped: Vec<String>`.
   - Crate-internal `WorkflowRunOptions` + `workflow_run_with_options(node, params, opts)` keeps `pub async fn workflow_run(node: &Node, params: WorkflowRunParams)` signature intact for existing integration tests.
3. **Attachments, Capsules, and Preserved M1 Identity:**
   - `BoardAttachment` metadata uses a BLAKE3 hash and declared byte count, optional MIME/path and wire bytes. Validate the combined 64 KiB bound, actual bytes, hash, and safe relative path before storage; scan UTF-8 payloads regardless of input encoding. Redaction recalculates hash and size.
   - Automatic `context_handoff` capsules carry `max_hops: 1`, never relay received automatic capsules, and never broadcast `@all` as an automatic wakeup.
   - Preserve authoritative `self_tags`, local-only `local_tags`, effective tags, sender-bound `MemberTags` telemetry, `@tag:` routing, and authenticated deck/graph endpoints.
   - Authenticated `GET`/`POST /v1/sync-settings` expose `{auto_handoff_on_stop, project_id}` inside the normal MCP result envelope. Missing settings default to enabled; invalid/unreadable stored settings fail closed. Related global/default writes are atomic.
4. **Read-Only vs Write Reconciliation (`reconcile_workflow_snapshot` vs `reconcile_workflow`):**
   - `GET /v1/deck` (`server.rs`) runs on a 2-second polling loop from `PeerUI`. Calling a mutating reconciler on every poll would create SQLite write contention.
   - Splitting `reconcile_workflow_snapshot(node, &status)` (pure `SELECT` queries, zero `INSERT`/`UPDATE`) from `reconcile_workflow(node, &mut status)` (persisting synced goals/workflows on write paths and `maintenance_tick`) guarantees `GET /v1/deck` stays strictly read-only while still returning live `overview`, `checkpoint_markers`, `residual_risks`, and `mention_edges` (extracted from `@mentions` and `#seq` citations in `board_messages`).
5. **Remote Peer Sync (`peer/sync.rs` & `workflow.rs`):**
   - `apply_boost` reconciles linked `GoalRecord` and `WorkflowStatus` when an inbound `PeerFrame::Boost` transitions a boost session to `"concluded"` or `"budget_exhausted"`.
   - `handle_goal_frame` preserves existing verification checks on `"completed"` (`boost` concluded or all subtasks locally `verified` with `verifier != assignee`) and keeps `WorkflowStatus` snapshots synchronized.

### 4.3 Plugin Hooks (`wait-event.mjs`), Cold-Start (`coldstart-daemon.mjs`), & 7-Provider Adapters

1. **`plugin/scripts/wait-event.mjs`:**
   - `formatEventForFrame(event)` formats `task.stalled` (`reason`, `idle_ms`, `alert_count`, `last_seq`), `task.verified` / `task.rejected` (`verdict`, `findings`), `boost.budget_exhausted` (`residual_risks`), and `[checkpoint]` markers cleanly inside `<peer-content>`.
   - `PreInvocation` (`--drain --format <host> --event PreInvocation --consumer <c>`) continues single-delivery drain + ACK-after-emit.
   - `SessionStart` (`pullSessionStartHandoffs`) optionally appends a compact active/blocked/stalled workflow summary from `GET /v1/deck` (`<= 500ms` timeout) **only** when `PEERPACT_SESSION_DIGEST !== 'off'` and non-empty items exist, failing open to a no-op otherwise and preserving single-block `<peer-content>` output in existing tests.
   - `Stop` continues to respect `stdin.continuationActive` (Antigravity) / `stdin.stop_hook_active` (Claude/Codex/Qoder/Qwen) and `auto_handoff_on_stop`.
2. **`plugin/scripts/coldstart-daemon.mjs`:**
   - `PRIORITY_KINDS` adds `'task.stalled'`, `'task.verified'`, `'boost.concluded'`, `'boost.budget_exhausted'`, `'workflow.stalled'`.
   - `ACTIVE_WORKFLOW_KINDS` adds `'task.stalled'`, `'workflow.stalled'` (coalesced under `PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS`, still bounded by `PER_DAY_LIMIT = 20`).
   - `shouldWake` evaluates `PEERPACT_LOCAL_GROUP` with exact + numbered-prefix (`@worker` -> `worker` / `worker-1..k`; `@worker-1` -> `worker-1` only) parity.
   - `preambleForKind` differentiates `task.submitted` (verify independently, never edit author `owned_paths`), `task.stalled` / `task.reclaimable` / `task.reassigned` (break stall or claim cleanly), `boost.budget_exhausted` (conclude with residual risks, never extend budget), and `goal.*` (teamwork/swarm coordination).
3. **7-Provider Adapter Parity (`plugin/scripts/agent-dispatch.mjs` & `plugin/adapters/**`):**
   - `registry.json` (`schema: 1`, `protocol_version: 1`) adds declarative capability metadata (`supports_roles`, `supports_checkpoints`, `hook_events`, `consumer`) per provider while keeping CLI templates and paths intact.
   - `agent-dispatch.mjs` propagates optional `PEERPACT_LOCAL_ROLE` / `PEERPACT_LOCAL_GROUP` env hints in `buildAgentCommand` / `renderHostConfig` without breaking existing command shapes or Codex's `PreToolUse`-free `hooks.json`.
   - `plugin/rules/AGENTS.md`, `plugin/skills/peerpact/SKILL.md`, `plugin/adapters/hermes/SKILL.md`, and `plugin/adapters/deepseek/adapter.mjs` system prompt align on `1` vs `2–5` sizing, disjoint `owned_paths` + advisory leases, `[checkpoint]`/`[done]`/`[stall]`, `#seq` citations, doorbell `@mentions`, independent verification, 3-alert stall cap, and Circuit Breaker Residual Risk Ledger.

### 4.4 `PeerUI` Aux-Pane Sidecar (`plugin/sidecars/peer_ui/`)

`PeerUI` adopts `swarm_board`'s high-signal visual ergonomics while preserving its strict XSS invariant (**zero `innerHTML`**, `createElement`/`textContent` only):

- **Workflow Tab:** Renders `WorkflowOverview` (phase progress bar `1/4..4/4`, `done/total` counter, ranked `attention` strip, `[checkpoint]`/`[done]`/`[stall]` pill counters, and a **Residual Risk Ledger** banner/list when `circuit_breaker_tripped` or `residual_risks.length > 0`) plus optional `max_rounds` (`1..8`) and `turn_budget` (`1..30`) inputs in the Workflow launcher (`node_client.mjs` `runWorkflow`).
- **Tasks Tab:** Surfaces `role`, `group`, `gate_verdict`, `findings`, and `reclaim.pass` badges alongside `depends_on`, `owned_paths`, and existing `Pause`/`Resume` buttons.
- **Board Tab:** Parses `#<seq>` references into interactive citation pills (scrolling to and highlighting the target message card) and renders `[checkpoint]`, `[done]`, and `[stall]` badges.
- **Pure Logic Module (`__PEER_UI_LOGIC__`):** Exports `extractWorkflowOverview`, `extractSeqCitations`, `extractTaskGateInfo`, and `classifyBoardMarkers`. When `deck.overview` is absent (legacy nodes or unit fixtures), `extractWorkflowOverview(deck)` synthesizes a deterministic fallback overview directly from `deck.workflows`, `deck.tasks`, and `deck.board_messages`.

---

## 5. Verification & Live Mirroring Plan

Run author gates in the assigned isolated worktree with its dedicated target directory. Integration reruns cross-slice gates after cherry-picking author commits. Live mirroring requires a separate explicitly authorized integration step; it is not an author action. The WSL invocations below use `--exec env` with a clean Linux PATH, never an inherited Windows PATH or shell interpolation.

| Gate | Command / Verification | Pass Criteria |
| :--- | :--- | :--- |
| **G1: Formatting** | `cargo fmt --all -- --check` | Exit 0, zero formatting diffs |
| **G2: Clippy & Lints** | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Exit 0, zero warnings (`unsafe_code = "forbid"`, `unwrap_used`/`expect_used`/`panic`/`let_underscore_must_use` = `"deny"`) |
| **G3: Rustdoc** | `env 'RUSTDOCFLAGS=-D warnings' cargo doc --workspace --no-deps --locked` | Exit 0, zero `missing_docs` or broken doc links |
| **G4: Rust Workspace Tests** | `cargo test --workspace --all-features --locked` plus explicit `tos_guard` and `mcp_contract` | Exit 0 (`agent_adapters`, M1 tags/graph regressions, orchestration, `two_node_e2e`, `cross_provider_capsules`, `teamwork_swarm_boost_v2`) |
| **G5: Node Plugin Tests** | `node --test plugin/scripts/*.test.mjs` | Exit 0 across `adapters`, `coldstart-daemon`, `peer-content`, `peer-ui`, and `wait-event` suites |
| **G6: Git & Host Hygiene** | `git -C d:\AI-Community diff --check` & `git status --short` | Exit 0 (LF-only, zero trailing whitespace); `.github/workflows/ci.yml` un-clobbered; `plugin/plugin.json` 4 keys; global CLI configs untouched |
| **G7: Native Owned Copy Install (authorized integration)** | Source installer dry-run/apply/check in explicit copy mode to [installed peerpact](file:///C:/Users/Administrator/.gemini/config/plugins/peerpact), including dotfiles | All 64 source assets checked; retain removed managed assets, never delete user assets. 35 JS/MJS syntax checks and installed hook smoke pass; legacy non-credential snapshots unchanged. Per-file atomicity, no multi-file rollback; same-user TOCTOU remains. |

### Observed final evidence — 2026-12-13

Verified `CODE_SHA`: `566d790921fd6ddc5edc99ec93c261d4b17c0e1b`. All local gates exited 0: Rust workspace **759/0/0** (49 result blocks, summed test execution 39.09s); explicit MCP **13/0** and TOS **8/0**; fmt, Clippy (42.27s), rustdoc (24.67s), bins (32.64s), audit (286 dependencies, no vulnerabilities reported), shell syntax. Full Linux command: 9m27s. All ten Linux JS files **291/0 + 1 skip**, 32,374.40905ms; isolated Windows **293/0/0**, 25,385.794ms; real-node/relay E2E **92/0/0**, 75,503ms. Docker Compose v5.8.0 validates both configs. CI-style 39-commit/200-file and strict 81-file scans are clean, as are diff/full-tree/protected-ref checks.

Manual independent review #328 approved **0 Critical / 0 Important / 0 Minor**, 16/16 closed within accepted limits, source/log inspection without test reruns. It is not OCR success (Windows Git ownership blocked OCR). Post-review synthetic PEM fixture representation and two mechanical Clippy fixes are covered by final gates. Native copy dry-run/apply/check, syntax and fail-open hook smoke passed; 44 legacy non-credential files matched pre/post. Live host UI activation and native Rust binary deployment are not claimed.

Accepted limits and NOT RUN remain explicit: self-reported recipient-bounded claim time is not consensus; local CAS does not replace inbound UPSERT/global terminal immutability; binary/non-UTF8 is outside text scans; frontend is an isolated DOM/SVG harness and external agent is a recording CLI fixture. Remote peer-held lease conflicts and raw unresolved tag events retain separate unit-fixture coverage. Native Windows Rust/E2E, production multi-host interoperability, actual external models, native browser and Antigravity UI runtime are NOT RUN locally. Exact-final-SHA remote CI remains pending after the docs commit. Full evidence: [HANDOFF.md](file:///D:/AI-Community/docs/HANDOFF.md), [TEST_READY.md](file:///D:/AI-Community/TEST_READY.md).
