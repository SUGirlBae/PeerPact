# PeerPact Development Handoff (`refactor/rebrand-to-peerpact`)

## Current delivery checkpoint — 2026-12-13 (UTC+07)

- Branch: `refactor/rebrand-to-peerpact`; repository: [SUGirlBae/PeerPact](https://github.com/SUGirlBae/PeerPact); related [PR #1](https://github.com/SUGirlBae/PeerPact/pull/1).
- **Verified product revision (`CODE_SHA`): `566d790921fd6ddc5edc99ec93c261d4b17c0e1b`.** The review-fix commit changes exactly 24 files relative to `53bb7c09ecf34db64d0b8c5dee0864fee59bd4ba`.
- All 16 whole-change findings (2 Critical, 6 Important, 8 Minor) are closed within the accepted limitations below. Manual independent review **#328: APPROVE, 0 Critical / 0 Important / 0 Minor**. The reviewer inspected source, scope and supplied logs; it did not rerun builds/tests.
- Final local verification and safe native copy installation are complete. This documentation checkpoint precedes its own commit and the final non-force push: **exact-final-SHA remote CI verification remains pending**, not implicitly green from older runs. No merge, release or force-push is authorized.
- User language: concise Vietnamese, with clickable local evidence links.

Architecture and contracts: [PROJECT.md](file:///D:/AI-Community/PROJECT.md). Detailed E2E boundaries: [TEST_READY.md](file:///D:/AI-Community/TEST_READY.md). Requirements: [TEST_INFRA.md](file:///D:/AI-Community/TEST_INFRA.md).

## Milestone status

| Milestone | Observed status |
|---|---|
| Rebrand, M1 backend, M3 harness skills/rules | Implemented; current workspace and contract gates pass. Historical author gates are not substituted for the fresh results below. |
| M2 runtime, MCP authentication, hooks and coldstart | Implemented and hardened; full Windows/Linux plugin tests and real-node E2E pass. |
| M4 member tags and Graph/PeerUI | Implemented; real proxy plus isolated frontend DOM/SVG harness pass. Live Antigravity UI activation is NOT RUN. |
| E2E Tiers 1–4 | **92/92 pass, 0 failed, 0 skipped**, six suites. |
| M5 installer/native deployment | Owned copy installed and checked on Windows; 64 assets, 35 JS/MJS syntax checks, fail-open hook smoke. Live host UI/node trial is NOT RUN. |
| Final hardening | 16 review findings closed; final local gates pass. Final pushed-SHA GitHub CI remains a delivery gate after this docs commit. |

## Fresh verification on CODE_SHA

Final Linux gates ran through WSL **Ubuntu-26.04, root** with `CARGO_TARGET_DIR=/root/.cache/peerpact-cargo-target`; all ten commands exited 0. The overall command took **9m27s**, including compilation and all stages. WSL emitted a root systemd user-session warning but completed; the warning was not repaired.

| Gate | Observed result | Evidence |
|---|---|---|
| Formatting | Exit 0 | [final-fmt.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-fmt.log) |
| Clippy, all targets/features, warnings denied | Exit 0; 42.27s reported by Cargo | [final-clippy.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-clippy.log) |
| Rust workspace, all features, locked | **759 passed / 0 failed / 0 ignored**, 49 result blocks; summed reported test execution 39.09s (not command wall time) | [final-workspace-test.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-workspace-test.log) |
| Explicit MCP / TOS | **13/0** in 0.04s and **8/0** in 0.56s | [final-tos-mcp.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-tos-mcp.log) |
| Rustdoc, warnings denied | Exit 0; 24.67s | [final-doc.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-doc.log) |
| Cargo audit | Exit 0; 286 dependencies, 1,641 advisories loaded, no vulnerabilities reported | [final-audit.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-audit.log) |
| Workspace binaries | Exit 0; 32.64s | [final-build-bins.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-build-bins.log) |
| Container shell syntax | Exit 0 | [final-sh.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-sh.log) |
| All 10 plugin JS test files, Linux | **291 passed / 0 failed / 1 skipped**, 32,374.40905ms | [final-wsl-js-all.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-wsl-js-all.log) |
| All plugin JS test files, isolated Windows rerun | **293 passed / 0 failed / 0 skipped**, 25,385.794ms | [final-win-js.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-win-js.log) |
| Real-node/relay E2E | **92/0/0**, 75,503ms | [final-e2e.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-e2e.log) |
| Docker Compose v5.8.0, both configurations | Both `config -q` exit 0; files unchanged | [final-compose.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-compose.log) |
| Whitespace/history/protected refs | Diff and full-tree checks exit 0; protected refs unchanged | [task-2896.log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/.system_generated/tasks/task-2896.log) |
| CI-style and strict text scans | Clean: 39 HEAD-ancestry commits / 200 files; strict 81 ACMR files from `3db538ee..CODE_SHA` | [CI scan](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-secret-ci.log), [strict scan](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/final-secret-strict.log) |

A concurrent Windows run previously had 292 pass / 1 `ENOBUFS` failure. One isolated full rerun passed without changing code, tests or networking. Concurrent resource pressure is only a hypothesis, not a proven root cause.

## Review closure and post-review changes

The closed package covers authenticated sender/claim binding and bounded timestamps; inbound and local task authorization; NULL-safe local CAS; exact tool description/schema parity; JSON/env/short-PEM redaction; attachment count and post-redaction size bounds; non-board egress metadata guards; bounded HTTP buffering/deadlines; authenticated bridge and owned atomic installation; Windows path/marker safety; peer-content framing; off-loopback bearer suppression; structured capsule filtering/DB warnings; and atomic hook/Stop/seed cleanup.

Review #328 is **manual independent approval, not “OCR passed”**. OCR could not recognize the repository under Windows Git ownership; ownership/global Git settings were not altered to bypass it.

After #328, the same final code commit includes three behavior-preserving cleanups: synthetic PEM test header assembled by concatenation (runtime input unchanged), `is_multiple_of(4)` replacing modulo in the egress guard, and removal of a redundant `return` in the tools match arm. Fresh full gates above cover these changes; no new independent review is claimed for them.

## Native copy installation

The source [installer](file:///D:/AI-Community/plugin/scripts/install-antigravity.mjs) installed to [peerpact](file:///C:/Users/Administrator/.gemini/config/plugins/peerpact) using explicit `--mode copy`:

- `--dry-run`, `--apply`, `--check`: exit 0 and JSON `ok:true`, **64 assets**; [dry log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/native-install-dry.log), [apply log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/native-install-apply.log), [check log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/native-install-check.log).
- All **35 installed JS/MJS files** passed `node --check`; [syntax log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/native-syntax.log).
- Installed hook `--arm` returned exactly `{}` and exit 0 with an unreachable loopback port, an explicitly empty bearer environment value supplied through Node, digest off and scratch-only data/state roots; [smoke log](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/native-smoke.log).
- Legacy installed `ai-comm` was read-only. Non-credential-filtered inventories (44 files, links not followed) are byte-identical: [pre](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/legacy-aicomm-pre.json), [post](file:///C:/Users/Administrator/.gemini/antigravity/brain/c5fea820-dcfa-44d2-9d27-462ab36dafcf/scratch/legacy-aicomm-post.json). Credential-like paths were skipped without opening them.
- No native UI activation, live host integration, host Rust binary installation, credential change, or authentication relaxation is claimed.

## Accepted limitations and coverage gaps

1. Claim timestamps are bounded against the recipient replica's `created_at - 60s`; sufficiently old catch-up can be rejected. Timestamps remain self-reported, authenticated in-window backdating remains possible, and this is not consensus.
2. Local `task_transition` CAS does not replace inbound unconditional `apply_task` UPSERT or guarantee global terminal-state immutability.
3. Installer atomicity is per-file, not a multi-file rollback transaction; same-user TOCTOU remains. Managed assets are checked, but removed assets are retained rather than deleting user files.
4. Secret scanning excludes binary/non-UTF8 content; filtered legacy snapshots are not a credential audit.
5. E2E uses real node/relay/store/MCP/hook/installer boundaries, but frontend execution is an isolated DOM/SVG harness, not native-browser/Antigravity runtime. External agent execution uses a recording CLI fixture, not actual model completion.
6. v1 leases are local advisory state, not replicated remote-holder state. E2E cannot claim a reachable multi-node remote peer-held conflict; the authenticated synthetic unit-policy matrix is separate.
7. Raw unresolved tag-only event routing is unit-fixture coverage; real board posting resolves mentions before public event consumption.
8. **NOT RUN locally:** native Windows Rust/E2E runtime, production multi-host network interoperability, actual external model execution, native-browser rendering and live Antigravity UI activation. GitHub's Windows Rust job must be checked after push; it is not native Windows JS E2E evidence.

## Protected boundaries and next delivery actions

Protected paths remain unchanged versus both `53bb7c09` and `3db538ee`: [proto crate](file:///D:/AI-Community/crates/peerpact-proto), [store crate](file:///D:/AI-Community/crates/peerpact-store), [plugin manifest](file:///D:/AI-Community/plugin/plugin.json). Closed counts remain 51 tools, 12 error codes, 12 frame kinds, protocol v1, 13 STRICT tables, four manifest keys.

Protected refs: `main=942b79eb3678474a358de2b4756d7f2a37ca035c`, `backup/local-aicomm-v2-2026-12-11=38b6374d2bbeb748dfbcc96fb20ad668835e2e1e`; other worktree HEAD `3d29095116e68dbb44fd92a619ed32cfaeed2ded`.

Next: commit only these four evidence documents after strict scan/diff checks; record actual documentation SHA; rerun TOS/history/clean-tree gates; non-force push this branch; verify remote head and every relevant GitHub CI run against that exact final SHA (including audit and Windows Rust). Do not count older green runs. No global Git/ownership edits, protected-path changes, legacy plugin writes, merge or release.
