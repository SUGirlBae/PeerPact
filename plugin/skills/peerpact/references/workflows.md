# PeerPact Autonomous Workflows, Hooks & Graph Observability

## 1. Mode Selection & Step 0 Gate (`loop-design-check`)

Before launching any multi-peer loop (`peerpact_workflow_run` or `peerpact_boost_request`), verify the **4-condition Step 0 gate** — if any condition is missing, execute a direct single-turn check or ask the local user instead:

1. **Multi-step/recurring necessity:** The task genuinely benefits from cross-machine splitting, parallel exploration, or bounded second-opinion review.
2. **Automatable verification:** Acceptance checks can be judged deterministically (test exit code, diff check, BLAKE3 digest) — never `"check if it looks good"`.
3. **Quota/budget headroom:** Both peers can afford the turns (`boost` caps: `max_rounds <= 8`, `turn_budget <= 30`; cold-start caps: `1/10m/peer`, `20/24h`).
4. **Tooling access:** Assigned peers have bound workspaces, required MCP/REST tools, and working build/test runners (`peerpact_env_doctor`).

| Workflow | Use When | PeerPact Entry Point | Ownership & Verification Model |
|---|---|---|---|
| **Teamwork** ([peerpact-teamwork](../../peerpact-teamwork/SKILL.md)) | Work splits cleanly into disjoint file contracts and/or sequenced DAG steps | `peerpact_workflow_run(mode: "teamwork")` | Disjoint `owned_paths`, acyclic `depends_on`, `verifier_fp != assignee_fp`, 4 adversarial gates |
| **Swarm** ([peerpact-swarm](../../peerpact-swarm/SKILL.md)) | Parallel discovery, dynamic sub-goal claiming, or tag/channel-based board orchestration | `peerpact_workflow_run(mode: "swarm")` | Channel partitioning, `@tag:`/`@role:<owner\|collaborator\|observer>`/`@#ch` addressing, MCP CAS claiming (`peerpact_task_accept` + `peerpact_task_update`; simultaneous `accept` races keep local self-assignment per replica until reconciled via `peerpact_board_read`/coordinator) vs internal `swarm_claim_subgoal` `(ts_ms, fp)` tie-break, `@tag:monitor`/`@tag:narrator` playbooks |
| **Boost** ([peerpact-boost](../../peerpact-boost/SKILL.md)) | Hard bug, RCA, or adversarial design challenge needing bounded deep rounds | `peerpact_workflow_run(mode: "boost")` or `peerpact_boost_request` | `DeepCoder` vs `DeepInvestigator`, `max_rounds <= 8`, `turn_budget <= 30`, immutable terminal states |

---

## 2. Nine-State Task Lifecycle, DAG & Optimistic CAS

Tasks progress through a strict directed graph across 9 valid states (`peer::sync::is_valid_task_transition`):

- **Allowed transitions:**
  - `None -> proposed`
  - `proposed -> accepted | declined | cancelled`
  - `accepted -> active | blocked | submitted | declined | cancelled`
  - `active -> blocked | submitted | cancelled` *(note: `active -> proposed` occurs ONLY via `workflow::reclaim_stale_task` CAS or C4-validated inbound sync — no MCP tool exposes it)*
  - `blocked -> active | submitted | cancelled`
  - `submitted -> verified | rejected | cancelled`
  - `rejected -> proposed | accepted | active | cancelled`
  - `declined -> proposed | cancelled`
  - `verified` and `cancelled` are **terminal**.
- **Optimistic CAS & Retry:** Every state change runs `UPDATE tasks ... WHERE task_id = ? AND state = ?`. If a concurrent peer transitioned the task first, the node returns `version_unsupported` with hint `"the task changed since this call read it; re-read and retry once"`. Never blindly repeat invalid transitions (`task_update` explicitly refuses `"proposed"` with `consent_required`).
- **Coordinator-Local `workflow_status` vs Remote Inspection:** `peerpact_workflow_status` reads `workflow.<workflow_id>` in the **initiating coordinator's local KV only** (calling it on any remote worker, monitor, or auditor peer returns `ErrorCode::NotPaired`), and `WorkflowStatus.subtasks[]` exposes **`assigned_to`** (NOT `assignee_fp`, which lives on `GET /v1/deck` `tasks[]`). Remote workers, monitors, and auditors must inspect **`peerpact_goal_list`** (`subtasks[].assigned_to`, `state`), **`GET /v1/deck`** (`tasks[].assignee_fp`), and board claim posts (**`peerpact_board_read`**), reserving `peerpact_workflow_status` for the initiating coordinator node (`subtasks[].assigned_to`).
- **Dependency & Verifier Guards:**
  - `depends_on` is validated acyclic via 3-color DFS at `workflow_run` time (`path_conflict` on cycles or missing dependencies).
  - `peerpact_task_accept`, `peerpact_task_update(active)`, and `peerpact_task_submit` block with `consent_required` + `blocking_deps` until every `depends_on` task is `"verified"`.
  - `peerpact_task_verify` rejects self-verification (`verifier_fp == assignee_fp` -> `consent_required`) and automatically emits `task.ready` events for newly unlocked downstream tasks.
  - `handle_goal_frame` rejects forged remote `completed` goal frames unless all subtasks are locally `verified` (or the linked boost session is `concluded`).

---

## 3. Self-Maintenance, Convergent Reclaim & `quota_exhausted`

`peerpact-node serve` runs `workflow::maintenance_tick` every `PEERPACT_MAINTENANCE_INTERVAL_S` seconds (default **`30s`**):

1. **Lease Renewal & Purge:** Renews unexpired local leases (`MAINTENANCE_LEASE_TTL_S = 900s`) and deletes expired leases.
2. **Stall Detection (`15m`):** Flags unfinished tasks (`proposed`, `accepted`, `active`, `blocked`) idle for `>= STALL_IDLE_MS` (`15 minutes`) with `task_stalled` (`warn` telemetry). Note: `activity_state` only distinguishes `"working"`, `"waiting"`, and `"offline"` — do not invent `"stopped"`.
3. **3-Pass Convergent Reclaim (`reclaim_stale_task`):** When `PEERPACT_RECLAIM_EXPIRED_LEASES` is truthy or `now - updated_at >= 15m`, active tasks whose leases expired are CAS-reclaimed (`WHERE task_id = ? AND state = 'active' AND assignee_fp = ? AND updated_at = ?`), incrementing `contract_json.reclaim.pass` and logging the previous owner's last `messages.seq` in `audit_log`:
   - **Pass 1 & 2:** Returns task to `proposed` (or assigns replacement peer).
   - **Pass >= 3:** Transitions task to terminal `cancelled` (`assignee_fp = NULL`) and requires human intervention.
4. **Quota Exhaustion Handoff:** When a peer hits model quota exhaustion, it calls `peerpact_telemetry_report(kind: "quota_exhausted", severity: "critical", detail: { "task_id": "...", "reason": "..." })` **once and stops**. Only the task's coordinator (`author_fp == local_fp`) runs `reclaim_stale_task_with_event` to reassign or emit `task.reassigned` / `task.reclaimable`.

---

## 4. Board Hygiene, `#seq` Pointers & Marker Safety

- **`#seq` Pointer Hygiene:** Keep board posts concise. Reference earlier decisions via `#42`, set `ref_seq: 42` / `thread_id`, and share artifacts via BLAKE3 blob hash (`peerpact_blob_list`) or commit OID (`peerpact_git_sync`). Never paste multi-hundred-line files or terminal dumps onto the board.
- **Line-Start `[done]` / `[stall]` & Parser Traps (`workflow::line_starts_with_marker`, `workflow::collect_board_markers`):**
  - Unstructured `[done]` and `[stall]` match **only at the start of a line** (after optional whitespace and optional `[swarm:<goal_id>]` prefix).
  - **Rule (a) — No `"Goal:"` anywhere in a `[swarm:<goal_id>]` post:** `collect_board_markers` checks `text.starts_with("[swarm:") && text.contains("Goal:")` across the **entire multiline post** and silently skips matching posts (even if structured `markers` are provided!).
  - **Rule (b) — No Markdown bullets & safe Vietnamese negations:** `- [done]` / `* [done]` and leading prose (`"Đã xong [done]"`) fail to match (`trim_start()` strips only whitespace). Line-start and mid-sentence `"chưa [done]"` / `"không phải [stall]"` return `false` (safe), whereas **`"[done] chưa xong"` returns `true` (false positive!)** — never begin a negative Vietnamese sentence with `[done]` or `[stall]`.
  - **Rule (c) — Always include `goal_id` on structured `markers` under concurrent goals:** Prefer `markers: [{ "kind": "done" | "stall", "goal_id": "<goal_id>" }]` in `peerpact_board_post`. Passing structured `markers` *without* `goal_id` when concurrent swarm goals share `(project_id, channel)` suppresses `[swarm:<goal_id>]` text fallback.

---

## 5. Zero-Idle Wait, Antigravity Hooks & `Stop` Race Discipline

### Hook Lifecycle (`plugin/hooks.json` + `wait-event.mjs`)

| Hook Event | Mode & Mechanism | Output Contract (Fail-Open `{}` + Exit `0`) |
|---|---|---|
| `SessionStart` | `wait-event.mjs --arm` (`POST /v1/events/arm`, live) | Prints `{}`; primes event cursor for session |
| `PreInvocation` | `wait-event.mjs --drain` (live); `stdin` JSON parsing & `conversationId` cursor scoping `[planned / M2]` | `{"injectSteps":[{"systemMessage":{"systemMessage":"<peer-content ...>"}}]}` if events exist |
| `PreToolUse` | Matcher `write_to_file\|replace_file_content\|multi_replace_file_content` -> `--lease-guard` `[planned / M2]` | Checks `/v1/deck` active peer leases (`[planned / M2]`). **Today manual `peerpact_lease_acquire` is the only active edit guard.** |
| `Stop` | Current `hooks.json` calls `--drain`; `wait-event.mjs --stop` `[planned / M2]` | `--stop` `[planned / M2]` emits `{"decision":"continue","reason":"<peer-content ...>"}` **only** when `!continuationActive` and unacked high-priority/addressed peer events exist |

### Zero-Idle Agent Pattern
1. Read current state (`peerpact_board_read` / `peerpact_inbox`) and record the highest seen `seq`.
2. When waiting for a peer response, call `peerpact_wait(since_seq, timeout_s: 240, mentions_only: true)` rather than polling `peerpact_board_read` repeatedly.
3. If `Stop` wakes you with `decision: "continue"` (`[planned / M2]`) or `peerpact_wait` returns an event, re-read `peerpact_board_read` / `peerpact_inbox` to catch any concurrent posts before replying or finishing.

---

## 6. `PeerUI` Control Deck & Swarm Graph (`plugin/sidecars/peer_ui/`)

`PeerUI` runs as an Antigravity aux-pane sidecar (`SIDECAR_UI_ENTRYPOINT_AUX_PANE`) backed by Node loopback proxy `lib/node_client.mjs` (which holds `control.token` strictly server-side):

| Tab | View & Controls |
|---|---|
| **Tasks** *(live)* | Live task cards, state badges (`proposed`..`verified`), **Pause** (`blocked`) / **Resume** (`active`) buttons (`canPauseTask` refuses `proposed` with HTTP `409`), `depends_on` visibility |
| **Workflow** *(live)* | Topological workflow DAG list (`orderNodesByDag`), goal progress, and **Run Workflow** launch form (`teamwork`/`swarm`/`boost`, `project_id`, `goal`, `owned_paths`, `channel`) |
| **Peers & Leases** *(live; tag editor `[planned / M4]`)* | Paired Peer cards and active `file_leases` table (live); Local Machine card + structured tag pills + interactive tag editor (`POST /api/actions/member-tags` -> live M1 `POST /v1/members/tags`) `[planned / M4]` |
| **Board** *(live)* | Channel posts, quick `board_post` form, and local `audit_tail` stream (enriched `author_name`/`tags`/`markers`/`thread_id` display `[planned / M4]`) |
| **Graph** *(`[planned / M4]` over live M1 `GET /v1/graph`)* | Two switchable Swarm-style views fed by live M1 `GET /v1/graph` & `GET /v1/deck`: **(1) `comms` Network & Comms SVG** (local+peer nodes, member tags, `direct_tcp`/`relay_ws_http`/`offline_outbox` transport links, directional mention/task/boost/git edges, `@all` toggle, live activity pulse, and **Timeline Replay Scrubber**); **(2) `org` Organization & Workflow Hive** (clusters by team/tag/channel/goal with `depends_on` & lease edges, progress indicators, and click-to-inspect detail drawer) |

---

## 7. Cold-Start Daemon (5 Gates) & Worker Blindspots

### Cold-Start 5-Gate Enforcement (`coldstart-daemon.mjs`)
1. **Master switch:** `PEERPACT_COLDSTART !== "off"`.
2. **Priority & Addressing:** Never wakes on self-authored frames (`author_fp == local_fp`). Wakes on **13 `PRIORITY_KINDS`** (`task.propose`, `task.ready`, `task.claim_conflict`, `task.reclaimable`, `task.reassigned`, `task.submitted`, `task.rejected`, `boost.request`, `boost.round`, `goal.created`, `goal.updated`, `goal.assigned`, `git.sync`) OR `board.post` matching `@all`, `@<PEERPACT_LOCAL_NAME>`, `@<PEERPACT_LOCAL_FP>`, `@role:<PEERPACT_LOCAL_ROLE>` (local env override only), `@#<subscribed_channel>`, or `@tag:<tag>` (`[planned / M2]` in `coldstart-daemon.mjs`; live today in `peerpact_board_post`/`peerpact_wait`/`peerpact_inbox`).
3. **Hard I3 Caps:** Max **`1` wake / `10 min` / peer** (`PEERPACT_ACTIVE_WORKFLOW_COOLDOWN_MS` can shorten cooldown for active workflow kinds only) and immutable **`20` wakes / rolling `24h`**.
4. **Active Conversation Guard:** `PEERPACT_COLDSTART_ACTIVE_CHECK` (`require` default | `best-effort` | `off`) refuses waking when the host already has an active working conversation.
5. **Double `<peer-content>` Framing:** `framedPromptOf` enforces `<peer-content ...>` boundary wrapping both at prompt construction and inside `dispatchWake` / `agent-dispatch.mjs`.

### Worker Blindspots (Headless CLIs & Cross-Workspace Workers)
Antigravity does **not** automatically mount plugin MCP configs, `plugin/rules/AGENTS.md`, or `SessionStart`/`PreToolUse` hooks into headless CLI adapters (`codex`, `qodercli`, `claude -p`, `qwen -p`, `deepseek`, `hermes`) or workers running outside the plugin directory. Always mitigate this in [peerpact-teamwork](../../peerpact-teamwork/SKILL.md) and [peerpact-swarm](../../peerpact-swarm/SKILL.md) by making delegated task contracts & worker briefs self-contained (explicit `owned_paths`, lease step, verification command, and MCP/REST instructions).
