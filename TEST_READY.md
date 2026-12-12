# PeerPact E2E readiness — observed verification

## Result

**PASS: 92/92 tests, 0 failed, 0 skipped, exit 0**, across all four tiers and six suite files. This is the observed suite pass rate, **not a claim of complete feature coverage**.

- Verified: 2026-12-12, full log finalized 18:54:30 UTC+07:00.
- Product revision: `b402974286884829b05a716101647e1435519151` (`fix(node): enforce task assignee guard and align MCP/OpenAI schemas`), rebuilt before this run. Test changes were uncommitted during verification.
- Runtime: Ubuntu-26.04 through WSL; actual node and relay binaries in the explicitly configured Cargo target cache.
- Runner duration: **75,298 ms**; surrounding WSL command wall time: approximately 1m49s.
- Full stdout/stderr and shell exit: [e2e-tiers1-4-pass.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/e2e-tiers1-4-pass.log).
- WSL emitted a systemd user-session warning; the command nevertheless completed, and every suite reported exit 0.

## Exact verified command

```powershell
wsl -d Ubuntu-26.04 --cd /mnt/d/AI-Community --exec env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin PEERPACT_E2E_NODE_BIN=/root/.cache/peerpact-cargo-target/debug/peerpact-node PEERPACT_E2E_RELAY_BIN=/root/.cache/peerpact-cargo-target/debug/peerpact-relay node tests_e2e/run_all.mjs --json
```

## Observed counts

| Suite | Pass / total | Fail | Skip | Exit | Runner duration |
|---|---:|---:|---:|---:|---:|
| [tier1_backend_graph.test.mjs](file:///D:/AI-Community/tests_e2e/tier1_backend_graph.test.mjs) | 10/10 | 0 | 0 | 0 | 8,147 ms |
| [tier1_plugin_ui_install.test.mjs](file:///D:/AI-Community/tests_e2e/tier1_plugin_ui_install.test.mjs) | 21/21 | 0 | 0 | 0 | 11,745 ms |
| [tier2_backend_graph.test.mjs](file:///D:/AI-Community/tests_e2e/tier2_backend_graph.test.mjs) | 10/10 | 0 | 0 | 0 | 3,377 ms |
| [tier2_plugin_ui_install.test.mjs](file:///D:/AI-Community/tests_e2e/tier2_plugin_ui_install.test.mjs) | 20/20 | 0 | 0 | 0 | 13,703 ms |
| [tier3_pairwise.test.mjs](file:///D:/AI-Community/tests_e2e/tier3_pairwise.test.mjs) | 25/25 | 0 | 0 | 0 | 20,669 ms |
| [tier4_workflows.test.mjs](file:///D:/AI-Community/tests_e2e/tier4_workflows.test.mjs) | 6/6 | 0 | 0 | 0 | 16,988 ms |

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
| Skills, Rules & Manifest | Installed asset integrity, canonical 50-tool order, **exact DeepSeek/live inputSchema equality**, rule/reference catalog checks and installed Hermes hook execution. |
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
- **NOT RUN in this E2E pass:** native Windows runtime E2E, full Rust workspace/unit suites, production network interoperability, actual external agent/model execution, native-browser rendering or Antigravity host-runtime end-to-end execution.
- Product-unit/build verification was coordinated separately; this document does not relabel it as E2E evidence.
- No commit, push, host binary installation, credential change or authentication relaxation was performed by this E2E worker.
