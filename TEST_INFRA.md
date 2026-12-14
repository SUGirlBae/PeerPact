# E2E Test Infrastructure (`TEST_INFRA.md`)

## 1. Purpose & Design Philosophy
This document defines the **opaque-box, requirement-driven E2E test infrastructure** for PeerPact (`F18` Part 1), verifying features `F1`–`F17` from `PROJECT.md` and `.agents/teamwork/ORIGINAL_REQUEST.md` strictly through public interfaces:
- Real `peerpact-node` and `peerpact-relay` subprocesses
- Loopback HTTP control plane (`GET /v1/deck`, `GET /v1/graph`, `POST /v1/members/tags`, `POST /mcp`, `GET /v1/tools`, `POST /v1/tools/:name`, `GET/POST /v1/events/*`, Bearer `control.token` auth) and unauthenticated metrics (`GET /health`)
- Real peer-to-peer wire transport / SPAKE2 pairing / encrypted sync between multiple live `peerpact-node` instances (and `peerpact-relay` where applicable)
- Real Node.js stdio/hook/adapter subprocesses (`mcp-stdio-bridge.mjs`, `wait-event.mjs`, `coldstart-daemon.mjs`, `agent-dispatch.mjs`, `install-antigravity.mjs`)
- Real `PeerUI` HTTP router + Node proxy (`plugin/sidecars/peer_ui/lib/{handler,node_client}.mjs`) against a live `peerpact-node`, plus isolated DOM/SVG verification of `app.js` / `hive.js`
- Static contract/compliance validation for `plugin/skills/**`, `plugin/rules/AGENTS.md`, `plugin/plugin.json`, `plugin/adapters/deepseek/tools-openai.json`, and `crates/peerpact-node/tests/tos_guard.rs`

**Opaque-Box & Anti-Mock Rules**:
- Zero internal Rust unit coupling (no importing Rust crates or reading private internal SQLite internals).
- Zero mocks of PeerPact node, crypto, SQLite store, wire sync, MCP server, hook scripts, or PeerUI proxy logic.
- Note on `sidecar_sdk`: Antigravity injects `sidecar_sdk` only inside the host runtime (`plugin/sidecars/peer_ui/node_modules` does not exist on disk). Therefore PeerUI E2E tests host the REAL `createPeerUiHandler` + `createNodeClient` over `node:http` backed by a live `peerpact-node serve` process, and execute real frontend scripts (`app.js`, `hive.js` if present) in a Node `vm` DOM/SVG harness connected to that HTTP server.
- All assertions verify documented request/response schemas, HTTP codes, exit codes, stdio JSON payloads, file/symlink state, and observed multi-node behavior.

## 2. Runtime & Tooling Stack
- **Primary Test Language/Runner**: Node.js built-in `node:test` + `node:assert/strict` (ESM `.mjs`, zero external npm dependencies in `tests_e2e/`).
- **Primary Entry Commands**:
  - Full suite: `node tests_e2e/run_all.mjs`
  - Tier filter: `node tests_e2e/run_all.mjs --tier 1` (`1|2|3|4|all`)
  - Pattern filter: `node tests_e2e/run_all.mjs --filter <substring>`
  - Machine-readable summary: `node tests_e2e/run_all.mjs --json`
- **ToS Compliance Verification**:
  - `cargo test -p peerpact-node --test tos_guard --locked`
  - Neither `TEST_INFRA.md`, `TEST_READY.md`, nor any file under `tests_e2e/**` may contain any of the 9 literal forbidden patterns in `crates/peerpact-node/tests/tos_guard.rs:25-35`.

## 3. Binary & Workspace Resolution
`tests_e2e/lib/harness.mjs` resolves binaries deterministically without mutating `~/.local/bin` or `~/.gemini`:
1. Explicit env overrides (if set): `PEERPACT_E2E_NODE_BIN`, `PEERPACT_E2E_RELAY_BIN`
2. Repo Cargo build artifacts:
   - `target/debug/peerpact-node` (or `target/release/peerpact-node` if newer/configured)
   - `target/debug/peerpact-relay` (or `target/release/peerpact-relay`)
3. Fallback: installed devbox binaries `/home/antigravity/.local/bin/peerpact-node` / `peerpact-relay` (or `$PATH`) if workspace `target/` is absent.

## 4. Environment, Port & Process Isolation
Every test fixture MUST stay completely isolated from live `~/.peerpact`, `~/.gemini`, and `127.0.0.1:{8787,8788,8790}`:
- **Temp Root**: `fs.mkdtempSync(path.join(os.tmpdir(), 'peerpact-e2e-'))`.
  - Per-node `--data-dir <tmp>/node-X/data`, `--mcp-port <p1>`, `--peer-port <p2>`, `--metrics-port <p3>`, isolated `workspace/` git repo, synthetic `HOME` / `USERPROFILE` / `XDG_CONFIG_HOME` / `XDG_DATA_HOME`, and isolated `antigravity-target/` for installer tests.
- **Ephemeral Ports**: Dynamically allocated via `net.createServer().listen(0, '127.0.0.1')` immediately prior to spawning each `peerpact-node`, `peerpact-relay`, or PeerUI HTTP server.
- **Readiness & Auth**:
  - Poll `http://127.0.0.1:<metrics-port>/health` (unauthenticated, returns `200 {"status":"ok",...}`) for `peerpact-node`, and `http://127.0.0.1:<relay-port>/health` for `peerpact-relay`.
  - Read the node's auto-generated 64-hex `<data-dir>/control.token` (or pass explicit `PEERPACT_CONTROL_TOKEN`) and send `Authorization: Bearer <token>` on authenticated requests.
- **Deterministic Cleanup**: Every fixture registers cleanup callbacks executed in `try/finally` AND on `SIGINT`/`SIGTERM`/`beforeExit` to `SIGTERM` (and `SIGKILL` after grace timeout) all spawned children and `fs.rmSync(tmpDir, { recursive: true, force: true })`.

## 5. Parallel-Build Awareness (Concurrent M1–M5 Execution)
`tests_e2e/` is authored independently from `ORIGINAL_REQUEST.md` and `PROJECT.md § Interface Contracts` while M1–M5 may still be in progress:
- Tests encode the exact `PROJECT.md § Interface Contracts` expectations without mocking unbuilt endpoints or weakening assertions.
- During `E2E` track verification (before M1–M5 land on this branch):
  - All test files MUST pass `node --check`, pass `cargo test -p peerpact-node --test tos_guard --locked`, run cleanly without hanging or leaking processes/tempdirs, pass all existing baseline contracts, and fail cleanly with diagnostic assertion mismatches on not-yet-landed M1–M5 features.
  - Full Tiers 1–4 `0`-failure execution is gated in **Final Milestone Phase 1** after M1–M5 merge.

## 6. Directory Layout
```text
tests_e2e/
  run_all.mjs                         # Unified CLI runner supporting --tier, --filter, --json, cleanup traps
  lib/
    harness.mjs                       # Binary resolver, free ports, node/relay/PeerUI spawners, HTTP/MCP/pair/hook helpers
  tier1_backend_graph.test.mjs        # Tier 1 (>=5/area): Member Tags/Sync (F1-F3), Swarm Graph/Deck (F4)
  tier1_plugin_ui_install.test.mjs    # Tier 1 (>=5/area): MCP/Hooks (F5-F8), Skills/Manifest (F9-F13), PeerUI (F14-F16), Installer (F17)
  tier2_backend_graph.test.mjs        # Tier 2 (>=5/area): Boundary/negative/spoof/auth tests for Member Tags & Graph
  tier2_plugin_ui_install.test.mjs    # Tier 2 (>=5/area): Boundary/fail-open/XSS/security/negative tests for Hooks, Skills, PeerUI, Installer
  tier3_pairwise.test.mjs             # Tier 3: Pairwise cross-feature integration matrix
  tier4_workflows.test.mjs            # Tier 4 (>=5 scenarios): End-to-end multi-node & multi-feature application journeys
```

## 7. 4-Tier Coverage Matrix

| Feature Area | Spec Features | Tier 1 (Core >=5) | Tier 2 (Boundary/Neg >=5) | Tier 3 (Pairwise) | Tier 4 (E2E Workflows >=5) |
|---|---|---|---|---|---|
| 1. Member Tags & Sync | F1, F2, F3 | Set/get self & peer tags via HTTP/MCP, normalize/sort, P2P `MemberTags` sync across 2 nodes, `@tag:<tag>` mention resolution, `peerpact_peer_list` tag filter | Invalid tag format/chars, >16 tag limit, spoofed `author_fp != fingerprint` rejection, empty/whitespace tag handling, unauthorized `401`/`403` on `POST /v1/members/tags` | Tags + Graph + PeerUI; `@tag:` + `board_post` + `wait-event --stop` | Multi-node onboarding + tag specialization + targeted `@tag:` workflow dispatch |
| 2. Swarm Graph & Deck | F4 | `GET /v1/deck` additive fields, `GET /v1/graph` nodes/groups/edges/flows/stats, `author_name` join, live `FlowEvent` ring replay, transport link states | Unauthenticated `401`/`403` on `/v1/graph` & `/v1/deck`, unknown `project_id`, `window_ms=0`/`limit=0` bounds, offline peer outbox edge state, ring buffer boundedness | Graph + Task DAG/Leases + Boost edges; Deck + PreToolUse lease guard | Multi-node swarm collaboration with task DAG, boost, leases & replay stream inspection |
| 3. MCP Auth & Hooks | F5, F6, F7, F8 | `mcp-stdio-bridge.mjs` JSON-RPC `initialize`+`tools/call`, `wait-event.mjs` `--arm`/`--drain`/`--stop` (`StopHookResult`), `PreToolUse` lease block, `coldstart-daemon` `@tag:` routing | Wrong/missing `control.token`, offline node fail-open `{}` + exit 0, `continuationActive=true` no-block on `--stop`, malformed stdin JSON resilience, anti-echo/cooldown limiter | MCP + `board_post` + Hook `Stop` wakeup; `PreToolUse` + remote peer lease + release | Antigravity hook lifecycle end-to-end session (SessionStart -> PreInvocation -> PreToolUse -> Stop wakeup) |
| 4. Skills, Rules & Manifest | F9–F13 | `plugin.json` 4-key invariant, `tools-openai.json` 51-tool parity, 4 skills (`peerpact`, `peerpact-teamwork`, `peerpact-swarm`, `peerpact-boost`) + references exist & valid frontmatter, `AGENTS.md` <24KB & consistent | Zero forbidden `tos_guard` literals, no stale/renamed tool names, exact 51 `SPEC_NAMES` order/count, no extra manifest keys, reference links non-broken | Skills/Manifest + Live MCP tool names; Rules + Installer parity | Plugin integrity & adapter parity check across Antigravity + DeepSeek + Hermes |
| 5. PeerUI Sidecar | F14–F16 | Sidecar `/api/state`, `/api/graph`, `/api/actions/member-tags` proxy against live node, DOM/SVG element creation (`comms` & `org` views), tag pill rendering, replay scrubber state | Zero `innerHTML` in `app.js`, zero `--vscode-*` in `styles.css`, zero `control.token` in client JS/DOM, `canPauseTask` 409 on `proposed`, XSS payload escaping in tag/author names | PeerUI + Live Multi-Node Graph/Tags mutation round-trip | Live PeerUI dashboard observing multi-node tag update, comms edges & org cluster inspection |
| 6. Installer & Trial | F17 | `install-antigravity.mjs` default `--dry-run` no writes, `--apply --mode symlink`, `--apply --mode copy`, `--check` pass, binary parity check | `--check` failure on drifted/missing target, invalid `--mode` rejection, unsafe target refusal, clean re-install idempotency, cleanup hygiene | Installer + Skills/Hooks/MCP manifest validation on installed target | Clean sandboxed Antigravity plugin install -> check -> live `mcp_config` + `hooks.json` verification |
