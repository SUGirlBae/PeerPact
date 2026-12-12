# PeerPact Development Handoff (`refactor/rebrand-to-peerpact`)

> **Bối cảnh bàn giao / Executive Summary (Tiếng Việt & English)**
> - **Branch**: `refactor/rebrand-to-peerpact` (tách từ `main` tại `942b79e`, bao gồm commit rebrand `65d838e` và các commit snapshot theo từng milestone bên dưới).
> - **Lý do dừng / Why paused**: Gần cạn weekly usage quota trong khi Teamwork Gen4 đang triển khai song song `M2`, `M4` và `E2E-2`. Để không dở dang cục bộ, toàn bộ công việc hoàn thành (`M1`, `M3`) và các phần đang triển khai dở (`M2`, `M4`, `tests_e2e/`) đã được cố định, pass sạch các cổng CI hiện hành, và push lên GitHub kèm tài liệu bàn giao này để agent tiếp theo tiếp tục ngay.
> - **PR liên quan / Related PR**: PR #1 (`chore/add-agents-environment`, commit `6e6bb88`) vẫn đang **OPEN** trên GitHub cho manifest cài đặt cloud env (`.agents/environment.json` đã được cập nhật cho PeerPact trên nhánh `refactor/rebrand-to-peerpact` trong commit `65d838e`).
> - **Ngôn ngữ người dùng / User Language**: Người dùng giao tiếp bằng **tiếng Việt** (`vi`), cần phản hồi ngắn gọn, dẫn link `file://` tới file/symbol khi làm việc trên máy.

---

## 1. Original User Requirements

Verbatim user request (also saved locally in gitignored `.agents/teamwork/ORIGINAL_REQUEST.md` on the original devbox):

1. **Research & upgrade PeerPact plugin harness/flows/hooks**:
   > "tiến hành nghiên cứu sâu các skill teamwork, swarm, boost của gemini, sau đó tiến hành tái tạo tinh chỉnh, điều chỉnh cho phù hợp với bối cảnh sử dụng của peerpact với mục tiêu nâng cấp, hoàn thiện harness, flow, hook,... của hệ thống plugin peerpact"
2. **Apply/install PeerPact plugin into Antigravity for live dev & trial**:
   > "thực hiện áp dụng bộ plugin peerpact vào antigravity để tôi vừa phát triển vừa dùng thử"
3. **Add Member Tags & Swarm-like Graph observability**:
   > "bổ sung tag member, Graph để quan sát quy trình tổ chức và giao tiếp giữa các máy trong mạng node với nhau giống swarm"

Previous completed prerequisites on this branch:
- Environment setup & verification tooling (`build-essential`, `pkg-config`, `sqlite3`, Rust toolchain, Node.js 22).
- Complete rebrand of all legacy `aicomm` / `ai-comm` / `ai_comm` / `AI-Communication` traces to `peerpact` / `PeerPact` / `PEERPACT` (commit `65d838e`).

---

## 2. Current Milestone Status & Verified Baseline

Architecture & detailed interface contracts live in [`PROJECT.md`](../PROJECT.md) and [`TEST_INFRA.md`](../TEST_INFRA.md).

| # | Milestone | Scope | Dependencies | Current Status |
|---|-----------|-------|-------------|----------------|
| **Rebrand** | Rebrand `aicomm` → `PeerPact` | Full workspace, crates, MCP tools, env vars, docs | none | **DONE** (`65d838e`, 131 files) |
| **M1** | Rust Backend: Member Tags & Swarm Graph | F1–F4 (`crates/peerpact-node/**`, `wire.rs`, `tools-openai.json`) | none | **DONE** (Gate PASS: `reviewer_m1_v8` APPROVE, `auditor_m1_v8` CLEAN) |
| **M3** | Plugin Skills & Rules Harness | F9–F13 (`plugin/skills/**`, `plugin/rules/AGENTS.md`, `hermes/SKILL.md`) | none | **DONE** (5/5 Gate PASS) |
| **M2** | Plugin Runtime Wiring, Hooks & Cold-Start | F5–F8 (`plugin/mcp_config.json`, `plugin/hooks.json`, `plugin/scripts/**`) | M1 | **IN_PROGRESS (~85%)** — code implemented; needs 4 E2E alignment fixes + dedicated JS unit tests + verification gate |
| **M4** | PeerUI Member Tags & Swarm Graph Sidecar | F14–F16 (`plugin/sidecars/peer_ui/**`, `plugin/scripts/peer-ui.test.mjs`) | M1 | **IN_PROGRESS (~90%)** — UI & API proxy implemented (Tier 1 UI E2E 5/5 PASS); needs 1 Tier 2 E2E fix + unit tests + gate |
| **E2E** | Opaque-Box E2E Suite (Tiers 1–4) | F18 Part 1 (`TEST_INFRA.md`, `tests_e2e/**`, `TEST_READY.md`) | none | **IN_PROGRESS** — Tiers 1–3 implemented (`59/86` pass); `tier4_workflows.test.mjs` & `TEST_READY.md` not yet written |
| **M5** | Live Antigravity Deployment & Trial | F17 (`plugin/scripts/install-antigravity.mjs`, rebuilt bins, live `~/.gemini/config/plugins/peerpact`) | M1–M4 | **PLANNED (0%)** — not started |
| **Final** | Final E2E Pass (Tiers 1–4) + Tier 5 Hardening | F18 Part 2 + Victory Audit across all CI gates | M1–M5, E2E | **PLANNED (0%)** — not started |

### Verified CI Gates on This Pushed Snapshot

All 8 CI gates from [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) pass on this branch:
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS**
- `cargo test --workspace --all-features --locked`: **711 passed, 0 failed** (across all 46 test targets; unit + integration + hardening + `member_tags_and_graph` + `agent_adapters` + `mcp_contract`)
- `cargo test -p peerpact-node --test tos_guard --locked`: **8 passed, 0 failed**
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`: **PASS**
- `node --test plugin/scripts/*.test.mjs`: **153 passed, 0 failed**
- `docker compose -f container/docker-compose.yml config --quiet` & `container/docker-compose.dev-pair.yml` + `sh -n container/*.sh`: **PASS**
- `git diff-tree --check <empty-tree> HEAD` & CI `secret-scan`: **PASS**

### E2E Suite Baseline (`node tests_e2e/run_all.mjs --json`)

Current snapshot: **59 passed / 86 total** (27 failing due to incomplete M2/M4 edge cases and unimplemented M5 installer):

| Suite File | Tier | Passed | Total | Failed | Notes |
|------------|------|--------|-------|--------|-------|
| `tests_e2e/tier1_backend_graph.test.mjs` | 1 | 10 | 10 | 0 | All M1 backend Member Tags + Graph core tests PASS |
| `tests_e2e/tier2_backend_graph.test.mjs` | 2 | 10 | 10 | 0 | All M1 negative/auth/spoof/bounds tests PASS |
| `tests_e2e/tier1_plugin_ui_install.test.mjs` | 1 | 15 | 21 | 6 | 2 failures in Area 3 (M2), 4 in Area 6 (M5 installer missing); **all Area 5 PeerUI tests PASS** |
| `tests_e2e/tier2_plugin_ui_install.test.mjs` | 2 | 11 | 20 | 9 | 2 failures in Area 3 (M2), 1 in Area 4 (M2 path check), 1 in Area 5 (M4/test), 5 in Area 6 (M5) |
| `tests_e2e/tier3_pairwise.test.mjs` | 3 | 13 | 25 | 12 | Cross-feature failures documented in Section 4 |
| `tests_e2e/tier4_workflows.test.mjs` | 4 | — | — | — | **Not yet created** |

---

## 3. Inventory of Completed Work

### A. Milestone M1 — Rust Backend: Member Tags & Swarm Graph (**DONE**)
- New modules:
  - [`crates/peerpact-node/src/member_tags.rs`](../crates/peerpact-node/src/member_tags.rs) — normalized `ns:val`/slug validation (max 16 tags per `(project_id, fingerprint)`, regex `^[a-z0-9][a-z0-9_:-]{0,31}$`), `local_device` KV persistence (`member_tags.<project_id>.<fp>`, `local_member_tags.<project_id>`), `self_tags` vs `local_tags` merge.
  - [`crates/peerpact-node/src/graph.rs`](../crates/peerpact-node/src/graph.rs) — `GraphSnapshot` synthesis (local + peer nodes, groups by channel/tag/role/goal, edges across transport/mention/broadcast/unicast/reply/task_assign/task_verify/task_dep/boost/lease/git_sync/reclaim, chronological `flows` combining store tables + bounded in-memory `FlowEvent` ring buffer, stats), plus `augment_channel_pairs_from_known_projects`.
  - [`crates/peerpact-node/tests/member_tags_and_graph.rs`](../crates/peerpact-node/tests/member_tags_and_graph.rs) — 16 integration tests covering tags, P2P `PeerFrame::MemberTags` sync, `@tag:<tag>` resolution, `GET /v1/graph`, `POST /v1/members/tags`, enriched `GET /v1/deck`.
- Modified modules:
  - `crates/peerpact-node/src/{lib.rs,main.rs,manual_auth.rs,mcp.rs,server.rs,tools.rs,workflow.rs,peer/{frame,mod,server,sync}.rs}`
  - `crates/peerpact-node/tests/manual_auth.rs` — Hello v2 / outbox concurrency & reseal hardening (`cold_double_export_a_initiates_over_relay_with_offline_b_and_zero_ms_burst` stress-tested 10/10 sequential & 12/12 parallel).
  - `crates/peerpact-transport/src/wire.rs` — read-only transport metadata getters.
  - `plugin/adapters/deepseek/tools-openai.json` — parity with optional tag args on `peerpact_peer_list` / `peerpact_status`.
- **M1 Caveats noted by `worker_m1_v8` (for Tier 5 hardening later)**:
  - Lock-gap coverage relies on existing `manual_auth` contention stress tests rather than separate synthetic barrier subtests, and `known_projects` 5-site symmetry is covered via existing `channel_join_*`/`legacy_only_channel_sub_*` and `member_tags_and_graph` tests rather than a dedicated HTTP test. Consider adding both in Final Phase 2 if extra margin is wanted.

### B. Milestone M3 — Plugin Skills & Rules Harness (**DONE**)
- Modular core skill [`plugin/skills/peerpact/SKILL.md`](../plugin/skills/peerpact/SKILL.md) with progressive-disclosure reference files:
  - [`plugin/skills/peerpact/references/tools-reference.md`](../plugin/skills/peerpact/references/tools-reference.md) (all 50 `peerpact_*` tools)
  - [`plugin/skills/peerpact/references/workflows.md`](../plugin/skills/peerpact/references/workflows.md)
  - [`plugin/skills/peerpact/references/security-and-tos.md`](../plugin/skills/peerpact/references/security-and-tos.md)
- New specialized harness skills adapted from Antigravity `/teamwork`, `/swarm`, `/boost`:
  - [`plugin/skills/peerpact-teamwork/SKILL.md`](../plugin/skills/peerpact-teamwork/SKILL.md)
  - [`plugin/skills/peerpact-swarm/SKILL.md`](../plugin/skills/peerpact-swarm/SKILL.md)
  - [`plugin/skills/peerpact-boost/SKILL.md`](../plugin/skills/peerpact-boost/SKILL.md)
- Synchronized [`plugin/rules/AGENTS.md`](../plugin/rules/AGENTS.md) (<24 KB) and [`plugin/adapters/hermes/SKILL.md`](../plugin/adapters/hermes/SKILL.md).

### C. Milestone M2 — Plugin Runtime, MCP Auth & Hooks (**WIP ~85%**)
- [`plugin/mcp_config.json`](../plugin/mcp_config.json): switched from unauthenticated HTTP URL to stdio transport (`node ${PLUGIN_ROOT}/scripts/mcp-stdio-bridge.mjs`), resolving `401` against `guard_control_request`.
- [`plugin/hooks.json`](../plugin/hooks.json): keeps `SessionStart` (`--arm`), `PreInvocation` (`--drain`), adds `PreToolUse` (`write_to_file|replace_file_content|multi_replace_file_content` -> `--guard`), updates `Stop` (`--stop`).
- [`plugin/scripts/wait-event.mjs`](../plugin/scripts/wait-event.mjs) + new helpers:
  - [`plugin/scripts/lib/event-routing.mjs`](../plugin/scripts/lib/event-routing.mjs)
  - [`plugin/scripts/lib/hook-state.mjs`](../plugin/scripts/lib/hook-state.mjs)
  - [`plugin/scripts/lib/lease-guard.mjs`](../plugin/scripts/lib/lease-guard.mjs)
- [`plugin/scripts/coldstart-daemon.mjs`](../plugin/scripts/coldstart-daemon.mjs): upgraded for `@tag:<tag>` & member tag wake routing.
- [`plugin/scripts/agent-dispatch.mjs`](../plugin/scripts/agent-dispatch.mjs): upgraded `renderHostConfig('antigravity')` to stdio bridge and added `frameWorkerPrompt()` + `WORKER_BOOTSTRAP_MARKER` to solve cold-start worker blindspots.
- Test alignment done for CI parity: updated the 5 pre-M2 assertions in `crates/peerpact-node/tests/agent_adapters.rs:290-321`, `plugin/scripts/adapters.test.mjs`, and `plugin/scripts/coldstart-daemon.test.mjs` to match the M2 contracts strictly.

### D. Milestone M4 — PeerUI Member Tags & Swarm Graph Sidecar (**WIP ~90%**)
- [`plugin/sidecars/peer_ui/lib/node_client.mjs`](../plugin/sidecars/peer_ui/lib/node_client.mjs): added `fetchGraph`, `updateMemberTags`, standalone `control.token` fallback.
- [`plugin/sidecars/peer_ui/lib/handler.mjs`](../plugin/sidecars/peer_ui/lib/handler.mjs) & [`main.mjs`](../plugin/sidecars/peer_ui/main.mjs): wired `/api/graph`, `/api/actions/member-tags`, and `/hive.js`.
- [`plugin/sidecars/peer_ui/index.html`](../plugin/sidecars/peer_ui/index.html), [`styles.css`](../plugin/sidecars/peer_ui/styles.css), [`app.js`](../plugin/sidecars/peer_ui/app.js), and new [`hive.js`](../plugin/sidecars/peer_ui/hive.js):
  - `Local Machine` + `Peers` cards with Member Tag pills (authoritative `self` vs coordinator `local`) and interactive tag editor.
  - New `Graph` tab (`[data-tab="graph"]` / `#tab-graph`) with `Comms` SVG network graph (`@all` toggle, transport states, live edge flow, Timeline Replay Scrubber) and `Org / Hive` grouping view (teams/tags/channels/goals/workflows/leases + detail drawer).
  - Maintains zero `innerHTML`, zero `--vscode-*`, `control.token` isolated to `node_client.mjs`, and `canPauseTask` 409 guard.

---

## 4. Detailed Action Plan & Failing Test Diagnostics (For Next Agent)

Pick up cleanly in this order:

### Step 1: Finish M2 (4 E2E alignment fixes + dedicated unit tests)

Inspect and resolve these exact M2 failures reported by `tests_e2e`:

1. **`tier1_area3_wait_event_hooks_json_arm_drain_and_stop_lifecycle`** (`tests_e2e/tier1_plugin_ui_install.test.mjs:208`):
   - **Observed**: `Expected --lease-guard or --pre-tool-use in PreToolUse args, got: ["--guard"]`.
   - **Fix**: Update `plugin/scripts/wait-event.mjs` `parseArgs` to accept `--lease-guard` and `--pre-tool-use` (keep `--guard` as an alias for compatibility), and change `plugin/hooks.json` `PreToolUse` command to `node ./scripts/wait-event.mjs --lease-guard` (updating the corresponding string pin in `crates/peerpact-node/tests/agent_adapters.rs` and `plugin/scripts/adapters.test.mjs`).
2. **`tier1_area3_pretooluse_lease_guard_blocks_peer_held_paths_and_allows_self_held`** (`tests_e2e/tier1_plugin_ui_install.test.mjs:384`):
   - **Observed**: `Expected write_to_file decision in deny/ask/force_ask, got: {}`.
   - **Root cause clue**: In `plugin/scripts/lib/lease-guard.mjs`, `toLeaseKey(targetAbs, roots)` requires `roots` containing the workspace root when `target` is an absolute path (`targetAbs = path.join(node.wsDir, 'src/peer-locked.rs')`). When the Antigravity stdin payload omits `cwd`/`workspacePaths` (as in that test), `wait-event.mjs` must include `deck?.local_node?.workspace_root` (from the fetched `/v1/deck` payload) and/or `process.cwd()` in `roots`. Also verify `wait-event.mjs` `--guard`/`--lease-guard` handling end-to-end.
3. **`tier2_area3_wait_event_malformed_oversized_stdin_and_conversation_cursor_isolation`** (`tests_e2e/tier2_plugin_ui_install.test.mjs:338`):
   - **Observed**: `conv-iso-B cursor must be isolated from conv-iso-A: {}`.
   - **Root cause clue**: Inspect `plugin/scripts/wait-event.mjs` and `plugin/scripts/lib/hook-state.mjs` for how `conversationId` cursors are seeded on first invocation (`seeded_at` / `PEERPACT_HOOK_STATE_DIR` / `consumer=hook:<conversationId>`). Likely `conv-iso-B` fast-forwarded past existing events or read the shared default cursor when called without prior `SessionStart`.
4. **`tier2_area3_wait_event_stop_returns_empty_when_continuation_active_or_no_priority_events`** (`tests_e2e/tier2_plugin_ui_install.test.mjs:200-279`):
   - Run directly with `node --test --test-name-pattern=tier2_area3_wait_event_stop tests_e2e/tier2_plugin_ui_install.test.mjs` to inspect exact assertion output (check `--stop` priority filtering, `continuationActive` handling, and cursor interaction).
5. **`tier2_area4_hooks_json_and_mcp_config_json_valid_and_script_paths_exist`** (`tests_e2e/tier2_plugin_ui_install.test.mjs:701`):
   - **Observed**: `mcp_config.json script missing: ${PLUGIN_ROOT}/scripts/mcp-stdio-bridge.mjs`.
   - **Fix**: Verify Antigravity's actual `${PLUGIN_ROOT}` vs `./scripts/mcp-stdio-bridge.mjs` resolution (note `plugin/hooks.json` uses `node ./scripts/wait-event.mjs`, relative to plugin root). Either resolve `${PLUGIN_ROOT}` in the E2E manifest check *or* standardize `plugin/mcp_config.json` (plus `agent_adapters.rs` & `adapters.test.mjs`) to `./scripts/mcp-stdio-bridge.mjs` depending on live Antigravity runtime behavior (check M5).
6. **Add M2 JS Unit Tests**: Extend `plugin/scripts/{wait-event,coldstart-daemon,adapters}.test.mjs` to explicitly test `--stop`, `--lease-guard`, `conversationId` cursor isolation, `coldstart-daemon.mjs` `@tag:` matching, `frameWorkerPrompt`, and `renderHostConfig('antigravity')`.

### Step 2: Finish M4 (1 Tier 2 E2E check + PeerUI unit tests)

1. **`tier2_area5_zero_token_leakage_auth_failures_and_non_loopback_rejection`** (`tests_e2e/tier2_plugin_ui_install.test.mjs:776`):
   - **Observed**: `Expected values to be strictly deep-equal: actual ['x'], expected []`.
   - **Root cause clue**: At lines 748–756 of `tier2_plugin_ui_install.test.mjs`, the test sends a valid request through `goodUi` (`POST /api/actions/member-tags` with `{ tags: ['x'] }`) to verify the response does not leak `node.token`, then tests `emptyTokUi` and `wrongTokUi` (`{ tags: ['hacked'] }`), and at line 776 asserts `st.data.local_tags == []` rather than clearing `'x'` or asserting `!local_tags.includes('hacked')` (`'x'` came from the valid `goodUi` call, NOT the invalid token calls). Confirm whether `tier2_plugin_ui_install.test.mjs` or `handler.mjs` needs the fix.
2. **Add M4 JS Unit Tests**: Extend `plugin/scripts/peer-ui.test.mjs` (currently 5/5 passing from baseline) to unit-test `/api/graph`, `/api/actions/member-tags`, standalone `control.token` fallback, Member Tag editor DOM, Graph `comms` & `org` SVG rendering (`hive.js`), and zero `innerHTML` in `hive.js` as well as `app.js`.

### Step 3: Implement M5 (Live Antigravity Installer & Trial Deployment)

Create `plugin/scripts/install-antigravity.mjs` + `plugin/scripts/install-antigravity.test.mjs`:
- CLI flags required by `PROJECT.md §5` and `tests_e2e/tier{1,2}_plugin_ui_install.test.mjs` (Area 6 — 9 tests currently failing due to missing file):
  - Default `--dry-run` (prints plan, performs zero filesystem mutations).
  - `--apply` with `--mode symlink|copy` (reject invalid `--mode` with non-zero exit before writing).
  - `--target <dir>` (default `/home/antigravity/.gemini/config/plugins/peerpact`; refuse unsafe root/system paths or non-empty conflicting directories that lack PeerPact ownership markers without deleting user files).
  - `--check` (verifies target exists, mode/links/files are complete & non-drifted against `plugin/`, fails non-zero if missing or drifted).
  - Idempotent re-apply (never creates nested `plugin/plugin/`).
- Rebuild workspace binaries with `--locked`:
  ```bash
  cargo build --workspace --bins --locked
  ```
- Apply live devbox plugin install & verify `~/.local/bin/peerpact-{node,relay}` symlinks and `/home/antigravity/.gemini/config/plugins/peerpact` (`--apply --mode symlink --check`), plus smoke-test a live `peerpact-node` + `PeerUI` session.
- Reminder: on the original devbox prior to M1–M4, `~/.gemini/config/plugins/peerpact` held an older copy from commit `65d838e` (needs re-applying via `install-antigravity.mjs --apply` once built).

### Step 4: Finish E2E-2 & Final Milestone (`tier3`, `tier4`, Tier 5 Hardening)

1. **Resolve remaining 12 failures in `tests_e2e/tier3_pairwise.test.mjs`** (most depend directly on M2 & M5 above; re-run after Steps 1–3):
   - `tier3_tag_mention_post_wakes_only_tagged_node_through_stop_hook`
   - `tier3_tag_targeted_workflow_assigns_only_matching_peer_and_graph_agrees`
   - `tier3_task_dag_lifecycle_drives_graph_edges_counters_and_flows`
   - `tier3_pretooluse_lease_guard_blocks_edit_tools_on_peer_leased_deck_path_and_fails_open_when_offline`
   - `tier3_offline_peer_graph_shows_outbox_then_message_delivered_after_peer_restart`
   - `tier3_bridge_authenticated_board_post_wakes_remote_peer_via_stop_hook`
   - `tier3_stop_hook_respects_continuation_active_and_never_redelivers_drained_events`
   - `tier3_pre_invocation_drain_frames_tag_addressed_post_as_untrusted_peer_content_with_author`
   - `tier3_swarm_skill_documented_markers_and_tag_syntax_are_honoured_by_live_board`
   - `tier3_installer_copy_target_has_resolvable_hook_and_mcp_scripts_and_identical_rules`
   - `tier3_installed_symlink_plugin_hooks_run_against_live_node`
   - `tier3_peerui_graph_org_view_surfaces_workflow_goal_lease_and_team_tag`
2. **Write `tests_e2e/tier4_workflows.test.mjs`** (>=5 multi-node end-to-end user journeys matching `TEST_INFRA.md §7` areas 1–6) and create `TEST_READY.md`.
3. **Final Milestone Phase 1 & Phase 2**:
   - Achieve 100% pass across all Tiers 1–4 in `node tests_e2e/run_all.mjs`.
   - Perform Tier 5 white-box adversarial hardening & rerun all 8 CI gates below.

---

## 5. Closed Contracts & Guardrails (DO NOT BREAK)

1. **Exact Closed Counts**:
   - `50` `peerpact_*` MCP tools in exact `SPEC_NAMES` order (`crates/peerpact-node/src/mcp.rs` ↔ `plugin/adapters/deepseek/tools-openai.json` ↔ `EXPECTED_50_TOOLS` in `plugin/scripts/adapters.test.mjs`).
   - `12` `ErrorCode`s, `12` `FrameKind`s (`PROTOCOL_VERSION = 1`).
   - `13` `STRICT` SQLite tables in `crates/peerpact-store/src/schema.sql`.
   - Exact `4` fields in `plugin/plugin.json` (`author`, `homepage`, `name`, `repository`).
2. **ToS & Security Guard** ([`crates/peerpact-node/tests/tos_guard.rs`](../crates/peerpact-node/tests/tos_guard.rs)):
   - Scans all non-exempt repo files (INCLUDING `.agents/**`) for the 9 forbidden Google/API literal patterns; only top-level `docs/`, `target/`, `scratch/`, `.git/`, `node_modules/`, `.peerpact/` are skipped. Note CI `secret-scan` also scans **every commit in git history** — never commit forbidden literals outside `docs/` or `tos_guard.rs`.
3. **Rust Lints**: `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]` on library crates, Clippy `-D warnings` (bans `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`), `RUSTDOCFLAGS="-D warnings"`, always `--locked`.
4. **PeerUI Sidecar Invariants** (`plugin/scripts/peer-ui.test.mjs`):
   - Zero `innerHTML` in `app.js` / `hive.js` (use `document.createElement` / `document.createElementNS` + `textContent`).
   - Zero `--vscode-*` CSS custom properties in `styles.css`.
   - `control.token` must stay strictly Node-side in `plugin/sidecars/peer_ui/lib/node_client.mjs` (never returned to browser JS/HTML/JSON).
   - `/preload.js` loaded before `/app.js`; `canPauseTask` refuses `proposed` (`409`).
5. **Rebrand Convention**: Single-word `peerpact` / `PeerPact` / `PEERPACT` (never `peer-pact` or `peer_pact` for package/env identifiers; legacy `aicomm` must never return).
6. **Ephemeral Teamwork Logs**: `.agents/teamwork/` is local-only and gitignored in `.gitignore`. Keep `.agents/environment.json` tracked.

---

## 6. Verification Commands

Run from repo root after finishing M2/M4/M5/E2E:

```bash
# Rust CI gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo test -p peerpact-node --test tos_guard --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# Plugin & E2E JS suites
node --test plugin/scripts/*.test.mjs
node tests_e2e/run_all.mjs --json

# Container & diff hygiene
docker compose -f container/docker-compose.yml config --quiet
docker compose -f container/docker-compose.dev-pair.yml config --quiet
sh -n container/entrypoint.sh && sh -n container/healthcheck.sh
EMPTY_TREE=$(git hash-object -t tree /dev/null)
git diff --check && git diff-tree --check "$EMPTY_TREE" HEAD
```
