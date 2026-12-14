# PeerPact E2E readiness — observed verification

## Result

**PASS: 92/92 tests, 0 failed, 0 skipped, exit 0**, across all four tiers and six suite files. This is the observed suite pass rate, **not a claim of complete feature coverage**.

- Verified: 2026-12-13, final gates completed 03:19:54 UTC+07:00.
- Product revision (`CODE_SHA`): `566d790921fd6ddc5edc99ec93c261d4b17c0e1b`, clean committed code and rebuilt binaries before this run. This documentation update precedes its own commit and final exact-SHA remote CI check.
- Runtime: Ubuntu-26.04 through WSL; actual node and relay binaries in the explicitly configured Cargo target cache.
- Runner duration: **75,503 ms**; the entire ten-stage Linux final-gates command took 9m27s, not E2E alone.
- Full E2E JSON: [final-e2e.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-e2e.log); command exit 0 is recorded in [task-2892.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/.system_generated/tasks/task-2892.log).
- WSL emitted a systemd user-session warning; the command nevertheless completed, and every suite reported exit 0.

## Exact verified command

```powershell
wsl -d Ubuntu-26.04 -u root --cd /mnt/d/AI-Community --exec env PATH=/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin PEERPACT_E2E_NODE_BIN=/root/.cache/peerpact-cargo-target/debug/peerpact-node PEERPACT_E2E_RELAY_BIN=/root/.cache/peerpact-cargo-target/debug/peerpact-relay node tests_e2e/run_all.mjs --json
```

## Observed counts

| Suite | Pass / total | Fail | Skip | Exit | Runner duration |
|---|---:|---:|---:|---:|---:|
| [tier1_backend_graph.test.mjs](file:///D:/AI-Community/tests_e2e/tier1_backend_graph.test.mjs) | 10/10 | 0 | 0 | 0 | 5,376 ms |
| [tier1_plugin_ui_install.test.mjs](file:///D:/AI-Community/tests_e2e/tier1_plugin_ui_install.test.mjs) | 21/21 | 0 | 0 | 0 | 10,997 ms |
| [tier2_backend_graph.test.mjs](file:///D:/AI-Community/tests_e2e/tier2_backend_graph.test.mjs) | 10/10 | 0 | 0 | 0 | 2,899 ms |
| [tier2_plugin_ui_install.test.mjs](file:///D:/AI-Community/tests_e2e/tier2_plugin_ui_install.test.mjs) | 20/20 | 0 | 0 | 0 | 13,986 ms |
| [tier3_pairwise.test.mjs](file:///D:/AI-Community/tests_e2e/tier3_pairwise.test.mjs) | 25/25 | 0 | 0 | 0 | 23,736 ms |
| [tier4_workflows.test.mjs](file:///D:/AI-Community/tests_e2e/tier4_workflows.test.mjs) | 6/6 | 0 | 0 | 0 | 17,856 ms |

Tier totals: **Tier 1 31/31; Tier 2 30/30; Tier 3 25/25; Tier 4 6/6**. Duration fields are runner observations, not performance guarantees.

## Real boundaries exercised

The suites spawn real PeerPact nodes and relay subprocesses, perform pairing/encrypted peer synchronization, use the real store through public APIs, and execute actual MCP bridges, hook scripts and installer commands. Each fleet uses temporary homes/data/workspaces, ephemeral ports and `finally` cleanup. No fabricated deck, peer identity or synthetic PeerPact event server remains in this E2E suite.

PeerUI uses the actual HTTP handler and node client connected to live nodes, with the actual frontend scripts executed in the sanctioned isolated DOM/SVG harness. This verifies proxy/frontend behavior, **not a running Antigravity sidecar host or a native browser engine**.

Coldstart and dispatch tests use a **recording external headless-agent CLI fixture**. The node, event source, routing daemon, adapter and framing code are real; no external model service or actual agent completion is claimed.

The binary check verifies resolved real binaries against the workspace package version. Current-home and legacy installed binaries are checked for paired existence, version and realpath parity **when present**; no host installation or configuration is created to satisfy the suite.

## Six-area workflow coverage

The six Tier 4 journeys collectively cover the areas in [TEST_INFRA.md](file:///D:/AI-Community/TEST_INFRA.md#L68-L77):

| Area | Observed workflow coverage |
|---|---|
| Member Tags & Sync | Three-node onboarding, live UI tag mutation, encrypted tag sync, tag-targeted workflow assignment; broadcast task visibility retains the selected assignee. |
| Swarm Graph & Deck | Task dependency lifecycle and independent verification, active counters, local advisory lease acquisition/release, boost conclusion, graph edges and chronological replay. |
| MCP Auth & Hooks | Wired SessionStart → PreInvocation → PreToolUse → Stop lifecycle; framed peer text, continuation handling and no redelivery; installed MCP bridge and remote reply wakeup. |
| Skills, Rules & Manifest | Installed asset integrity, canonical 51-tool order, **exact DeepSeek/live inputSchema equality**, rule/reference catalog checks and installed Hermes hook execution. |
| PeerUI Sidecar | Real proxy plus frontend harness: team communications, tag organization clusters and inspectors, workflow/task/lease views and replay controls. |
| Installer & Trial | Isolated copy and symlink dry-run/apply/check/idempotency, installed-path hooks and MCP invocation, adapter and asset parity. |

Additional Tier 3 observations include authenticated bridge → remote Stop, author-aware untrusted framing, targeted tag wakeup, structured board markers, offline/outbox delivery after restart, installed symlink hooks, and goal/workflow/team views. Tier 2 auth tests retain rejection checks and assert rejected requests preserve the authorized `['x']` update without adding `hacked`.

## Explicit coverage gaps

> [!IMPORTANT]
> **GAP — live remote peer-held lease conflict:** v1 leases are local advisory state; public APIs create self-held leases and do not replicate them as peer frames. E2E verifies real local-only visibility, self-held/unleased edit allowance, release and offline fail-open. It does **not** claim a reachable multi-node remote-holder conflict. The authenticated synthetic-policy matrix belongs to [hook-lifecycle.test.mjs](file:///D:/AI-Community/plugin/scripts/hook-lifecycle.test.mjs#L101), outside opaque-box E2E.

> [!NOTE]
> **GAP — raw unresolved tag-only event:** real board posting resolves mentions before the daemon consumes public events. E2E verifies real multi-node tag routing and coldstart, not a fabricated raw unresolved `/v1/events/next` record. That authenticated fixture is separately named `coldstart_cli_once_wakes_on_raw_unresolved_tag_mention_with_bearer_auth` in [coldstart-daemon.test.mjs](file:///D:/AI-Community/plugin/scripts/coldstart-daemon.test.mjs#L1051).

Unit fixture references describe separate coverage; they are not included in the 92 E2E test count.

## Verification scope and NOT RUN

- All six modified/new E2E code files passed `node --check`; final scoped whitespace validation and strict seven-file secret/compliance scan both exited 0: [e2e-final-static.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/e2e-final-static.log).
- Separate final gates on CODE_SHA passed: Rust workspace **759/0/0** across 49 result blocks (39.09s summed reported test execution), explicit MCP **13/0** (0.04s) and TOS **8/0** (0.56s), fmt/Clippy/rustdoc/build/shell checks all exit 0, Cargo audit exit 0 with no vulnerabilities reported (286 dependencies). These are not added to the 92 E2E count.
- All 10 Linux plugin JS files: **291 pass / 0 fail / 1 skip**, 32,374.40905ms. Isolated Windows rerun: **293/0/0**, 25,385.794ms. Earlier concurrent Windows run hit one `ENOBUFS`; it passed the single isolated rerun without test/code/network changes. Resource pressure remains a hypothesis.
- Docker Compose v5.8.0 validated both configurations (exit 0). CI-style text scan covered 39 HEAD-ancestry commits / 200 files; strict scan covered 81 changed files, clean. Full-tree and working diff checks passed.
- Manual independent review **#328 APPROVE, 0/0/0**, closed 16/16 findings within accepted limits. Reviewer inspected source/logs without rerunning tests. This is not OCR success (Windows Git ownership blocked OCR). Post-review synthetic PEM header concatenation and two mechanical Clippy fixes are covered by the fresh final gates.
- Native Windows copy install: dry-run/apply/check exit 0 and `ok:true`, 64 assets; **35** installed JS/MJS syntax checks passed; installed `--arm` hook smoke returned `{}`/exit 0. Legacy pre-rebrand non-credential snapshots (44 files, links not followed) matched exactly. No live UI activation, native host Rust binary install or credential/authentication change is claimed.
- **Accepted limits:** claim timestamps are recipient `created_at - 60s` bounded and self-reported (old catch-up rejection/in-window backdating remain; not consensus). Local CAS does not replace inbound `apply_task` UPSERT or guarantee global terminal immutability. Installer atomicity is per-file, without multi-file rollback; same-user TOCTOU remains. Binary/non-UTF8 content is outside text scanning. The two explicit E2E gaps above remain separate unit-fixture evidence.
- **NOT RUN locally:** native Windows Rust/E2E runtime, production multi-host interoperability, actual external model execution, native-browser rendering and live Antigravity UI activation. GitHub Windows Rust CI must be checked on the final pushed SHA and does not establish Windows JS E2E.
- Full gate/native-install evidence and protected-boundary details: [HANDOFF.md](file:///D:/AI-Community/docs/HANDOFF.md). Final remote exact-SHA CI is pending after this documentation commit, not inferred from earlier green runs.
