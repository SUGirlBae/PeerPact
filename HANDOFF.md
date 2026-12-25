# PeerPact Unified Integration Handoff (`HANDOFF.md`)

**Target Integration Branch:** `integration/peerpact-win06-writer-renewal-20261224`
**M0 Baseline Anchor SHA:** `0aed1929f997bba48b20e2fd32513961bb571758` (`tree 512bdaa47ae7176c8d247f462f4b2e75d63b6845`, `2026-12-24 16:47:18 +0000`)
**Verified Code Checkpoint (M2 + Gate 1):** `003e10ff73be3f5ce3124e946ba4528007a93464` (`tree aa7a03a3fff8abdd9133f3b853884545f4cd86e6`)
**Integrity Mode:** `demo` — real-node acceptance required for `G1–G10`; zero mocks/simulations substituted for real-node gates; operator-gated cross-host and live-model runs marked `BLOCKED` / `NOT_RUN` unless explicitly authorized.
**Release Status:** Milestone **M2** integrated and verified through **Gate 1** (`GATE_RESULT.md`) + **Gate 2** (`5d2c06a2` + `40964b77`). Ready to enter **M3** remaining real-node gates (`G2–G10`) and **M4** user dogfood loop (`G1-XH` Windows↔Linux & `G5-LLM` real-model turn remain `BLOCKED / NOT_RUN` until Hùng grants scope). **Not approved for `main` merge or release.**

---

## Navigation & Canonical References

- **Product Roadmap & Gate Spec:** [`docs/PEERPACT_TEAM_RC_PLAN_20261224.md`](docs/PEERPACT_TEAM_RC_PLAN_20261224.md)
- **Live Milestone & Team Handoff Ledger:** [`docs/PEERPACT_LIVE_HANDOFF.md`](docs/PEERPACT_LIVE_HANDOFF.md)
- **Historical v0.1/v0.2 Reference (`refactor/rebrand-to-peerpact`):** [`docs/HANDOFF.md`](docs/HANDOFF.md) *(historical reference only; do not apply old test counts to `0aed1929` or newer integration commits)*

---

## 1. M0 Starting SHA & Ancestry Proof

- **Origin Integration Branch (`refs/remotes/origin/integration/peerpact-win06-writer-renewal-20261224`):** `0aed1929f997bba48b20e2fd32513961bb571758` (`integration: incorporate verified PP-WIN-06 ACL startup fix (source candidate only)`). Zero newer commits exist on origin beyond `0aed1929`; preserve all future commits on this branch and never reset or force-push.
- **Tree SHA:** `512bdaa47ae7176c8d247f462f4b2e75d63b6845`
- **Verified Ancestry & Blob Equivalence in `0aed1929`:**
  - `c7915b86a68e35255ddd088d5663fb311f737dc6` (`fix: exclusive replica writer lifecycle fence`): `git merge-base --is-ancestor` = **`True`** (**INCLUDED**).
  - `480afa6ebcd28784f4282a657ad6261bf8247510` (`test: deterministically verify hosted renewal I/O runs off Tokio runtime`): `git merge-base --is-ancestor` = **`True`** (**INCLUDED**).
  - `2d620d40b474293ca70042841b92b1ea2662ccee` (`fix(win_acl): clear PSModulePath and use direct .NET ACL/DPAPI APIs`): commit ancestry = `False` (imported by blob), **`crates/peerpact-node/src/win_acl.rs` blob `c29d8d6b8e8bba9acab0bcc1a306f4b25f2e6407` is byte-for-byte identical in `0aed1929`** (**EQUIVALENT / INCLUDED**).

---

## 2. Complete Branch Disposition Table (`93` Unique `origin/*` Branches)

All `93` unique `refs/remotes/origin/*` branches audited against `0aed1929` (`38 INCLUDED + 25 EQUIVALENT + 21 SUPERSEDED + 7 TO_INTEGRATE + 2 HOLD = 93`). All pre-existing local `refs/heads/*` mirrors match their `origin/*` counterparts byte-for-byte.

### 2.1 `INCLUDED` (`38` branches — strict ancestors of `0aed1929`, `ref <= 0aed1929`)
Do NOT re-import or merge; all commits are already in `0aed1929` history:

| Branch | HEAD | Rationale |
|---|---:|---|
| `integration/peerpact-win06-writer-renewal-20261224` | `0aed1929` | M0 baseline target integration branch |
| `test/hosted-renewal-deterministic-20261224` | `480afa6e` | Direct parent of `0aed1929` |
| `fix/replica-exclusive-writer-20261224` | `c7915b86` | Ancestor of `480afa6e` / `0aed1929` |
| `experiment/rc-win04-integration-20261224` | `7bbe64df` | Ancestor of `0aed1929` |
| `experiment/rc-win03-ack-integration-20261224` | `c0f2e26e` | Ancestor of `0aed1929` |
| `experiment/rc-win02-interop-20261224` | `b1b0f456` | Ancestor of `0aed1929` |
| `experiment/rc-repair-receipt-checkpoint-20261224` | `57068ebc` | Ancestor of `0aed1929` |
| `integration/peerpact-team-rc-20261224` | `ba0701d9` | Ancestor of `0aed1929` |
| `feat/free-relay-capacity` | `ba3dca96` | Ancestor of `0aed1929` |
| `feat/adaptive-hosted-probe` | `c017fb1a` | Ancestor of `0aed1929` |
| `feat/signed-route-three` | `1793b3df` | Ancestor of `0aed1929` |
| `feat/native-managed-renewal` | `e49ae396` | Ancestor of `0aed1929` |
| `feat/native-relay-grant-lifecycle` | `8c7d7648` | Ancestor of `0aed1929` |
| `feat/native-relay-integrated` | `1630581e` | Ancestor of `0aed1929` |
| `feat/native-do-closed-beta` | `885e67e9` | Ancestor of `0aed1929` |
| `feat/native-do-wss` | `98ac50cc` | Ancestor of `0aed1929` |
| `feat/native-do-relay` | `2fff4271` | Ancestor of `0aed1929` |
| `feat/wss-http-connect-proxy` | `d0ce261b` | Ancestor of `0aed1929` |
| `feat/cloudflare-relay-proxy` | `5df958ee` | Ancestor of `0aed1929` |
| `feat/node-route-sign` | `ee97d821` | Ancestor of `0aed1929` |
| `feat/node-rendezvous` | `ace8f2d5` | Ancestor of `0aed1929` |
| `fix/loopback-peer-bind` | `a0108c01` | Ancestor of `0aed1929` |
| `feat/integrated-v2-updater` | `66138b14` | Ancestor of `0aed1929` |
| `fix/recipient-bound-auth-v2-20261223` | `5b781638` | Ancestor of `0aed1929` |
| `fix/relay-poll-diagnostics-20261223` | `a6ef9f1e` | Ancestor of `0aed1929` |
| `fix/delivery-evidence-20261223` | `7f9a5144` | Ancestor of `0aed1929` |
| `fix/board-live-20261223` | `b692ae13` | Ancestor of `0aed1929` |
| `feat/m4-integration-20261223` | `0412ed7f` | Ancestor of `0aed1929` |
| `feat/m4-durable-relay` | `987af037` | Ancestor of `0aed1929` |
| `feat/m4-bulk-auth-import` | `4882d115` | Ancestor of `0aed1929` |
| `fix/peerpact-agent-relay-20261223` | `e1e9fea1` | Ancestor of `0aed1929` |
| `fix/tech-debt-hardening` | `cd7c16f3` | Ancestor of `0aed1929` |
| `main` | `332ad2cd` | Ancestor of `0aed1929` (do not merge into `main` before G1–G10 + owner approval) |
| `feat/node-handshake-probe` | `d0dee3e9` | Ancestor of `0aed1929` |
| `fix/relay-submit-watermark-order` | `e9aa5792` | Ancestor of `0aed1929` |
| `chore/license-polyform-strict` | `35f172d9` | Ancestor of `0aed1929` |
| `feat/v0.2-mesh-harness-ops` | `496a57ba` | Ancestor of `0aed1929` |
| `refactor/rebrand-to-peerpact` | `102ab2ee` | Ancestor of `0aed1929` |

### 2.2 `EQUIVALENT` (`25` branches — squashed/rebased features already in `0aed1929`)
Diff inspection against `0aed1929` confirms equal or newer implementations already exist in `0aed1929`; do NOT merge:

| Branch | HEAD | Rationale |
|---|---:|---|
| `feat/external-signed-updates` | `6a06b454` | Patch-equivalent already in `0aed1929` (`release-trust.mjs`, `updater.mjs`). |
| `feat/m4-signed-roster` | `64bbbc18` | Patch-equivalent already in `0aed1929` (`roster.rs`). |
| `feat/trusted-wake-projection` | `386d6143` | Squashed into `0aed1929` (`direct_wake.rs`, `schema_v5.sql`). |
| `feat/owned-acp-single-wake` | `4ec7336f` | In `0aed1929` (`owned-acp-single-wake.mjs`, `direct_wake.rs`). |
| `feat/authorized-wake-wait` | `95e21373` | In `0aed1929` (`wake-wait-mcp.mjs`, `/v1/wake/wait`). |
| `feat/direct-mention-wake` | `8c1715d0` | Prototype; `0aed1929` has newer conversation-scoped wake (`schema_v6.sql`). |
| `feat/owned-acp-wake` | `d4cbb87e` | Prototype; `0aed1929` has newer single-item ACP bridge & design docs. |
| `feat/project-conversation-catalog` | `4f02bc6b` | In `0aed1929` (`conversation.rs`, UI `conversation-pool-card`). |
| `feat/managed-conversation-wake` | `985ad40b` | In `0aed1929` (`direct_wake.rs`, `schema_v6.sql`). |
| `feat/project-graph-observation` | `06d2c867` | In `0aed1929` (`graph_observation.rs`, `events.rs`). |
| `feat/project-graph-durable-observation` | `a6a1e36d` | In `0aed1929` (`graph_observation.rs`, SIGKILL recovery). |
| `feat/project-git-scope-fence` | `3b6d8f8d` | In `0aed1929` (`team_scope.rs`, `git_collab.rs`). |
| `feat/project-checkpoint-saga-scope` | `651b3b6d` | In `0aed1929` (`checkpoint_scope.rs`, `checkpoint.rs`). |
| `feat/project-remote-task-status-recovery-wip` | `a093d6c9` | Superseded by `28a22400` -> newer `task_status.rs` in `0aed1929`. |
| `feat/project-remote-task-status` | `28a22400` | In `0aed1929` (newer `task_status.rs`). |
| `feat/project-transport-policy-server-archive` | `0a7d8c99` | In `0aed1929` (`project_transport_policy.rs`, `archive.rs`). |
| `feat/explicit-project-transport-modes` | `d31da607` | In `0aed1929` (`project_transport_policy.rs`, `archive.rs`). |
| `feat/windows-transport-mode-validation` | `904006c3` | Integrated & hardened in `0aed1929`. |
| `feat/windows-integration-followup` | `fb8e8f4f` | Integrated in `0aed1929`. |
| `feat/windows-dpapi-hardening-03` | `a22ea307` | Integrated in `0aed1929`. |
| `fix/direct-peer-ack-idempotent-commit` | `fa74d106` | `inbound_receipt.rs` + `win_acl.rs` integrated in `0aed1929`. |
| `feat/windows-rc-validation-04` | `3c34bf97` | Code (`8a53d40`, `4daf513`) integrated in `7bbe64df`/`0aed1929`; donor doc only differs. |
| `fix/mesh-3node-live-bugs` | `53bef0b0` | All 3 fixes (`flush_outbox_once_fair_window`, `tunnel.rs`, `member_tags.rs`) in `0aed1929`. |
| `feat/peerpact-v03` | `3cfa66b9` | `control_ws.rs`, `events.rs`, `worktree_lease.rs`, `schema_v2..v4.sql` in `0aed1929`. |
| `feat/peerpact-v03-m2-wip` | `3892f5a9` | `control_ws.rs`, `events.rs`, `ScratchIndex`, `worktree_lease.rs`, `schema_v2..v4.sql` in `0aed1929`. |

### 2.3 `SUPERSEDED` (`21` branches — historical CI diagnostics, pre-rebrand chores, replaced WIP backups)
Do NOT merge:

| Branch | HEAD | Category / Rationale |
|---|---:|---|
| `experiment/rc-native-platform-smoke-20261224` | `6fbd621a` | Historical one-off CI workflow branch |
| `experiment/rc-win02-native-gate-20261224` | `6325a0ca` | Historical one-off CI workflow branch |
| `experiment/rc-win03-native-gate-20261224` | `da306e0d` | Historical one-off CI workflow branch |
| `experiment/rc-win03-native-gate-fixed-20261224` | `1e93be49` | Historical one-off CI workflow branch |
| `experiment/rc-win04-macos-gate-20261224` | `81dea040` | Historical one-off CI workflow branch |
| `experiment/rc-win05-macos-15-gate-20261224` | `e2ddd391` | Historical one-off CI workflow branch |
| `experiment/rc-win05-qa03-packages-20261224` | `336ad27a` | Historical one-off CI workflow branch |
| `experiment/replica-writer-native-gate-20261224` | `4de7684c` | Historical one-off CI workflow branch |
| `experiment/replica-writer-native-gate-fixed-20261224` | `629cd91a` | Historical one-off CI workflow branch |
| `experiment/windows-ci-acl-05-gate` | `542ce54c` | Historical one-off CI workflow branch |
| `experiment/windows-ci-acl-05-verify` | `8e12520c` | Historical one-off CI workflow branch |
| `experiment/windows-ci-acl-05-green` | `80306802` | Historical one-off CI workflow branch |
| `experiment/windows-reliability-06-diag` | `83685c98` | Historical one-off CI workflow branch |
| `experiment/windows-reliability-06-qa03` | `e7d4533d` | Historical one-off CI workflow branch |
| `experiment/hosted-renewal-native-gate-20261224` | `09f84e32` | Historical one-off CI workflow branch |
| `chore/add-agents-environment` | `3d290951` | Pre-rebrand `aicomm-node` environment chore |
| `backup/artifact-streaming-wip-20261224` | `419e7a2e` | Raw WIP patch backup; superseded |
| `backup/artifact-bulk-auto-wip-20261224` | `53635d7e` | Superseded by newer `artifact_transfer.rs` in `0aed1929` |
| `experiment/stream-artifacts-v1` | `93c1a915` | Superseded by newer `artifact_transfer.rs` in `0aed1929` |
| `experiment/artifact-bulk-auto-v1` | `8db9ac11` | Superseded by newer `artifact_transfer.rs` in `0aed1929` |
| `fix/windows-ci-acl-05` | `91c8e4af` | `0241783b`+`d665383a` in `0aed1929`; handoff superseded by `PP-WIN-06` |

### 2.4 `TO_INTEGRATE` (`7` branches — selective file/commit cherry-pick ONLY, never blind merge)

| Branch | HEAD | Selective Scope & Conflict Guard |
|---|---:|---|
| `feat/membership-lifetime-ux` | `28c72453` | `docs/membership-lifetime.md`, `crates/peerpact-node/tests/bound_auth.rs` (+78 lines), and invitation-vs-membership UI hints in `plugin/sidecars/peer_ui/index.html` (must preserve `0aed1929`'s `transport-mode`, `conversation-pool-card`, `#open-in-browser`). |
| `fix/windows-reliability-06` | `aef91461` | `tests_e2e/windows_writer_lock/test_writer_lock.py`, `tests_e2e/windows_crosshost_prep/{README.md,prepare_win_client.py}`, `docs/PP-WIN-06-HANDOFF.md` (`win_acl.rs` `2d620d40` already in `0aed1929`). |
| `docs/peerpact-team-rc-plan-20261224` | `5004aa2f` | `docs/PEERPACT_TEAM_RC_PLAN_20261224.md` ONLY (integrated at M0; do not merge older ancestor code). |
| `docs/peerpact-live-progress-20261224` | `f5f1660a` | `docs/PEERPACT_LIVE_HANDOFF.md` ONLY (integrated & link-normalized at M0; historical evidence links point to `f5f1660a`). |
| `test/peerpact-live-acceptance-03` | `453504a3` | `tests_e2e/live_acceptance_03/` harness scripts ONLY; parameterize hardcoded baseline anchor for unified SHA without mutating historical `evidence/`. |
| `test/remote-resilience-qa-02` | `1a004fca` | `tests_e2e/remote_resilience_qa_02/{durable_e2e,mixed_lab,mixed_lab_c7915}` + `docs/PP-REMOTE-QA-02-HANDOFF.md`; parameterize hardcoded SHA pins for unified SHA without mutating historical `evidence/`, and resolve its `outbox` O(N^2) finding via `idx_outbox_pending` in `schema_v7`. |
| `experiment/artifact-2g-stress-fixture` | `e7e43be7` | `crates/peerpact-node/tests/artifact_stress.rs` and `docs/design/artifact-stress-lab.md` ONLY; do not overwrite `0aed1929`'s newer `artifact_transfer.rs` / `server.rs` / `tools.rs`. |

### 2.5 `HOLD` (`2` branches — do not integrate without separate gate & justification)

| Branch | HEAD | Rationale |
|---|---:|---|
| `experiment/artifact-tcp-nodelay-20261224` | `c2a3eaab` | 8/8 A/B trials showed +10.13% on 8 MiB but -5.19% steady rate on 64 MiB; held outside RC. |
| `test/remote-resilience-qa-01` | `07f19ba8` | Superseded by `test/remote-resilience-qa-02`; reference `remote_resilience_qa_01/{artifact,scale50}` harnesses only if needed for G8 50-node/2 GiB runners. |

---

## 3. Parallel Task DAG & Disjoint Ownership

Execution proceeds strictly in dependency order:
`M0` -> `M1.0` (Agent A Foundation, reviewed by Agent F and merged into integration) -> Parallel `M1.B` | `M1.C` | `M1.D` | `M1.E` (each branched from `M1.0` HEAD) -> `M2` (Sequential Agent F independent review + Lead cross-crate integration-wiring pass + full locked verification) -> `M3` (Ordered `G1–G10`) -> `M4` (Real-user dogfood loop & final RC handoff).

### Mandatory Return Status Schema
Every agent report MUST return:
```json
{
  "agent": "<id>",
  "milestone": "<M0|M1.0|M1.B|M1.C|M1.D|M1.E|M2|M3|M4>",
  "worktree_branch": "<branch>",
  "base_sha": "<40-char>",
  "head_sha": "<40-char>",
  "tree_sha": "<40-char>",
  "status": "DONE_WITH_EVIDENCE | BLOCKED | NEEDS_FIX | TIMEOUT | NOT_RUN",
  "commands": [{ "cmd": "...", "exit_code": 0, "duration_s": 0.0, "summary": "..." }],
  "artifacts": [{ "path": "...", "sha256": "..." }],
  "open_risks": []
}
```

### 3.1 Completed Integration Ledger (`M0` -> `M2` + `Gate 1`)

| Milestone | Feature Branch | Feature Commit | Integration Merge SHA | Reviewer Sign-off | Status |
|---|---|---|---|---|---|
| **M0** | `feat/m0-inventory-handoff` | `2ab122684109e2a8ff328d1db1742c9aaaf39e08` | `2cda842be0b0d8ab29a6c03f529f45a6386c0268` | Agent F (`1b892e4c`) | Merged & Pushed |
| **M1.0** | `feat/unified-config-schema-v7` | `a25bcd20537c755dcc640686fb096e8127850fff` | `7e5b59fce5c9586dfa8b35296108edc0f30baf98` | Agent F (`1b892e4c`) | Merged & Pushed |
| **M1.C** | `feat/board-graph-wake-unification` | `d964862a541cf30a78b3d9886412bbff27f5eab` | `35e39c33c16d670e81ca75d0de9bcf56426b7764` | Agent F Shard 2 (`5d2c06a2`) | Merged |
| **M1.E** | `feat/cross-os-packaging-and-ci` | `b1f8d4ceb984a6b3a9aad7a365d736e94fff02c5` | `ad4e4e7c533f4f6f07a8d2015b64eb7d79e4a210` | Agent F (`1b892e4c`) | Merged |
| **M1.B** | `feat/membership-and-transport-hardening` | `b474c44a44acaf5b5695d4811dc661f80c024481` | `dde041507f654552aa208cb402b3c7ccdd0e0878` | Agent F (`1b892e4c`) | Merged |
| **M1.D** | `feat/git-team-artifact-unification` | `fde9a35cef6155d0413ec304ca24ebffd27b4538` | `3e73cc3c3a61b1dacdbbf26b1b8f33961c86c624` | Agent F Shard 2 (`5d2c06a2`) | Merged |
| **M2 Wiring** | `feat/m2-integration-wiring` | `395a8cf81d5f399ee0df806ef7a76b4d3ab50cfe` | `5edd09154d4b5022d734d462fd7fb733e40e3350` | Agent F (`1b892e4c`) | Merged |
| **M2 Gate 1 Repairs** | `feat/gate1-e2e-repairs` | `03e5ee611eb379964857693ba8e2d8408c648c20` | `003e10ff73be3f5ce3124e946ba4528007a93464` (`tree aa7a03a3fff8abdd9133f3b853884545f4cd86e6`) | Agent F (`1b892e4c`), Gate 2 (`5d2c06a2` + `40964b77`) | Merged & Verified |

### Milestone & Worktree Matrix

| Milestone | Owner | Input SHA | Worktree Branch | Disjoint Owned File / Crate Scope | Dependencies | Budget | Acceptance Criteria |
|---|---|---|---|---|---|---|---|
| **M0** | Lead / M0 Docs Builder | `0aed1929` | `feat/m0-inventory-handoff` | `docs/PEERPACT_TEAM_RC_PLAN_20261224.md`, `docs/PEERPACT_LIVE_HANDOFF.md`, `HANDOFF.md` | None | 30m | 93-branch disposition table & DAG committed & pushed after independent review; zero secrets/SSH keys/private hosts; pre/post protected-asset check PASS. |
| **M1.0** | Agent A | M0 HEAD | `feat/unified-config-schema-v7` | `crates/peerpact-sync/src/{config,env}.rs`, `crates/peerpact-store/src/{lib,schema*}.rs`, `crates/peerpact-store/tests/*`, `peerpact-env.toml`, `deploy/samples/*`, `docs/{CONFIG_AND_SCHEMA,SELF_HOSTING}.md` | M0 | 90m | Existing config/env tests intact; additive `PeerPactConfig` (`schema=1`) with fail-closed ACL checks; `schema_v7` (`idx_outbox_pending`, bounded `Pull` compaction, membership ledger) + `EXPLAIN QUERY PLAN` + downgrade fail-closed PASS; scoped project export/restore primitives; Agent F `APPROVE` & merged BEFORE M1.B–M1.E. |
| **M1.B** | Agent B | M1.0 HEAD | `feat/membership-and-transport-hardening` | `crates/peerpact-proto/src/*`, `crates/peerpact-crypto/src/*`, `crates/peerpact-transport/src/*`, `crates/peerpact-relay-core/src/*`, `crates/peerpact-relay/src/{archive,durable,lib,watermark}.rs`, `crates/peerpact-node/src/{bound_auth,hosted_renewal,inbound_receipt,board_receipt,manual_auth,project_transport_policy,route_set,route_sign,roster}.rs`, `crates/peerpact-node/src/peer/*`, `deploy/cloudflare-*/*`, `docs/membership-lifetime.md` | M1.0 merged | 120m | `cargo test --locked` on proto/crypto/transport/relay-core/relay + node auth/transport/membership suites PASS; 15/30/365d/no-expiry expiry, rollback guard, signed revoke/leave, `28c72453` tests integrated; secret scan PASS; Agent F `APPROVE`. |
| **M1.C** | Agent C | M1.0 HEAD | `feat/board-graph-wake-unification` | `crates/peerpact-node/src/{conversation,direct_wake,events,control_ws,graph,graph_observation,member_tags,node_profile,cli_message}.rs`, `plugin/scripts/{wait-event,wake-wait-mcp,agent-dispatch,coldstart-daemon}.mjs`, `plugin/scripts/lib/{direct-mention-wake,owned-acp-single-wake,event-routing}.mjs`, `plugin/sidecars/peer_ui/*` | M1.0 merged | 120m | `cargo test --locked` on graph/wake/conversation/control_ws + `node --test plugin/scripts/*.test.mjs` PASS; `28c72453` UI hints merged cleanly without regressing `0aed1929` UI; secret scan PASS; Agent F `APPROVE`. |
| **M1.D** | Agent D | M1.0 HEAD | `feat/git-team-artifact-unification` | `crates/peerpact-node/src/{artifact_transfer,blob,checkpoint,checkpoint_scope,git_collab,handoff_capsule,process_lease,task_status,team_scope,worktree_lease,workflow}.rs`, `crates/peerpact-node/tests/{artifact_stress,git_collab,m2_worktree_checkpoint_review,project_checkpoint_scope,project_team_scope,two_node_e2e}.rs`, `tests_e2e/{live_acceptance_03,remote_resilience_qa_02}/*`, `docs/design/artifact-stress-lab.md` | M1.0 merged | 120m | Git/worktree/checkpoint/conflict/artifact crate tests PASS against `schema_v7` + `idx_outbox_pending`; `artifact_stress.rs` builds cleanly; QA02/03 runners parameterized for unified SHA without touching historical `evidence/`; secret scan PASS; Agent F `APPROVE`. |
| **M1.E** | Agent E | M1.0 HEAD | `feat/cross-os-packaging-and-ci` | `crates/peerpact-node/src/win_acl.rs`, `crates/peerpact-node/tests/win_subprocess_git_cache.rs`, `tests_e2e/windows_{writer_lock,crosshost_prep}/*`, `.github/workflows/{ci,release}.yml`, `container/*`, `get.{sh,ps1}`, `plugin/scripts/{install-antigravity,updater}.mjs`, `plugin/scripts/lib/{release-trust,release-state,cluster-transaction}.mjs`, `docs/PP-WIN-06-HANDOFF.md` | M1.0 merged | 90m | `win_acl` defense-in-depth + writer-lock 5/5 + installer/updater/rollback + container compose checks + CI matrix (`ubuntu-latest`, `ubuntu-24.04-arm`, `windows-latest`, `macos-15`, `macos-15-intel`) & secret scan PASS; Agent F `APPROVE`. |
| **M2** | Lead + Agent F | M1.B–M1.E | `integration/peerpact-win06-writer-renewal-20261224` | Cross-crate wiring in `crates/peerpact-node/src/{main,lib,server,tools,mcp}.rs`, `crates/peerpact-relay/src/main.rs` + sequential merges | M1.B–M1.E approved | 90m | Zero unreviewed merges; CLI/API/UI wiring complete; `cargo fmt --check`, strict `clippy`, full `--workspace --all-features --locked` tests, `cargo audit`, `tos_guard`, `mcp_contract`, plugin JS tests, `tests_e2e/run_all.mjs --tier all`, secret scan, and protected-asset check all PASS; pushed with handoff update. |
| **M3** | Agents B–F + Lead | M2 HEAD | `integration/peerpact-win06-writer-renewal-20261224` | `docs/PEERPACT_LIVE_HANDOFF.md`, `HANDOFF.md`, `docs/evidence/*` | M2 | <=90m/gate | Ordered `G1–G10` real-node gates on unified candidate SHA; operator-gated cross-host & live-model reported `BLOCKED` / `NOT_RUN` unless explicitly authorized; pushed per milestone. |
| **M4** | Lead + Agent F | M3 HEAD | `integration/peerpact-win06-writer-renewal-20261224` | `docs/PEERPACT_LIVE_HANDOFF.md`, `HANDOFF.md` | G1–G9 | 90m | Full real-user dogfood loop until zero blockers; final `G10` + protected-asset check PASS; await owner approval before any `main` merge or release. |

---

## 4. Ordered Verification Gates (`G1–G10`, Real Nodes Required)

Canonical locked baseline suite (exact commit, zero relaxed timeouts/ACLs/thresholds or skipped tests):
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- `cargo test --workspace --all-features --locked`
- `cargo test -p peerpact-node --test tos_guard --test mcp_contract --test win_subprocess_git_cache --test safety_rules_r1_r8 --locked`
- `node --test plugin/scripts/*.test.mjs`
- `PEERPACT_UPDATE_OFFLINE=1 node tests_e2e/run_all.mjs --tier all`
- `PEERPACT_UPDATE_OFFLINE=1 node --test tests_e2e/bound_auth_ui.test.mjs`

| Gate | Scope & Mandatory Real-Node Checks | Operator-Gated / `BLOCKED` Rule |
|---|---|---|
| **G1** | **Auth + Transport (2 real nodes):** Exact unified SHA build; fresh V2 pair/reply, signed Probe, bidirectional message IDs + receipt + correlated reply. | Local 2-node + CI run directly; **Windows↔Linux cross-host test MUST be reported `BLOCKED` / `NOT_RUN`** unless authorized fresh host details are provided. |
| **G2** | **Team Mesh (3+ real nodes):** 3 independent nodes, all 6 directed paths receive Board receipts; role-scoped direct/broadcast; zero private leak. | Local 3+ real processes. |
| **G3** | **Recovery:** Offline receiver -> pending -> restart same identity exact-once; sender/receiver/relay restart; lost ACK dedup; monotonic cursor; P2P/Server/Hybrid route switch + preferred-route recovery. | Real processes + durable relay (`QA03` + `durable_e2e` on unified SHA). |
| **G4** | **Policy + Server + Membership:** `P2pOnly`/`ServerOnly`/`Hybrid` bidirectional enforcement; 15/30/365d/manual membership expiry, signed revoke/leave, clock-rollback guard, wrong project/role/key rejection; hosted credential renewal & lost-response recovery; server archive/export/restore; zero public admin/secret leak. | Real nodes + private relay. |
| **G5** | **Wake:** Sealed Board -> durable trusted projection -> bounded `wake_wait` (`<=120s`) once; normal/broadcast/replay/wrong-grant/busy/kill/revoke blocked. | **Single real-model turn MUST be reported `BLOCKED` / `NOT_RUN`** unless explicit scope is granted (and stop immediately on quota exhaustion/busy). |
| **G6** | **Hierarchy / Graph:** 2 local sessions on same node/repo, multiple conversations & worktrees isolated; 3-node observer metadata-only in real-time Graph; offline/SIGKILL crash replay exact-once; zero raw body or native session ID leak. | Real nodes + PeerUI sidecar verification. |
| **G7** | **Git / Team:** Disjoint task ownership, local/remote lease & writer exclusivity (`test_writer_lock.py` 5/5), dirty/stale-HEAD protection, diff+test bound to exact commit SHA, independent reviewer CI check, permission-gated merge (no auto-merge `main`). | Real git worktrees + nodes. |
| **G8** | **Artifact + Scale:** **2 GiB** artifact transfer interrupted at **60%** -> resume -> BLAKE3 source==dest (`>=10 GiB` free disk, `<2 GiB` RSS for full 2 GiB E2E, `<1 GiB` strict RSS cap in `tests/artifact_stress.rs`, zero O(N^2) slowdown); synthetic **8/50-node** WSS scale with pre-committed latency/CPU/RAM/queue/reconnect thresholds. | Run in an authorized isolated environment without disturbing external QA02 endurance; never equate synthetic scale with real machines/models. |
| **G9** | **Cross-OS Platforms:** Native CI + runtime verification on Linux (`x86_64` / `aarch64`), Windows (`x86_64` MSVC/GNU), macOS (`arm64` & `x86_64`); `get.sh`/`get.ps1`/updater install, migration, update, rollback, `SHA256SUMS` + Ed25519 `.sig`, attestation; record any missing host/runner explicitly. | Hosted GitHub Actions + local native runs. |
| **G10** | **RC & User Dogfood:** Full strict lint/fmt/Clippy/Rust/Node/E2E/`cargo-audit`/secret-scan + independent review on exact unified SHA; real-user dogfood loop (install -> pair -> communicate -> split work -> coordinate -> offline/recover -> handoff); report remaining gaps & await owner approval before `main` merge or release. | Final `main` merge/release `BLOCKED` pending owner approval. |

### 4.1 M2 + Gate 1 & Gate 2 Verification Snapshot (Bound to `003e10ff73be3f5ce3124e946ba4528007a93464`)

All checks below were executed on or verified cleanly across the exact M2 + Gate 1 code tree (`003e10ff73be3f5ce3124e946ba4528007a93464`, `tree aa7a03a3fff8abdd9133f3b853884545f4cd86e6`):

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (`0` warnings)
- `cargo test --workspace --all-features --locked -- --test-threads=4`: **1253/1253 PASS** (75 suites)
- `cargo test -p peerpact-node --lib win_acl:: --locked -- --test-threads=1`: **13/13 PASS**
- `cargo test -p peerpact-node --test tos_guard --test mcp_contract --test win_subprocess_git_cache --test safety_rules_r1_r8 --locked`: **55/55 PASS** (4 suites)
- `PEERPACT_UPDATE_OFFLINE=1 node --test plugin/scripts/*.test.mjs`: **577/577 PASS** (`0` failed)
- `PEERPACT_UPDATE_OFFLINE=1 node tests_e2e/run_all.mjs --tier all`: **101/101 PASS** (`338s`, real release binaries)
- `PEERPACT_UPDATE_OFFLINE=1 node --test tests_e2e/meta/*.test.mjs`: **24/24 PASS**
- `git diff-tree --check 4b825dc642cb6eb9a060e54bf8d69288fbee4904 HEAD`: **PASS**
- `.github/workflows/ci.yml` `secret-scan`: **PASS** (`0` findings)
- **Release Binaries (`cargo build --workspace --bins --release --locked` on `003e10ff73be3f5ce3124e946ba4528007a93464`):**
  - `target/release/peerpact-node.exe`: SHA-256 `A5167B03A18B366A130C92A48D19E222AE58313E16CEF7DD46790259A5D35726`
  - `target/release/peerpact-relay.exe`: SHA-256 `82A8252DF839401EDDA290E4C0B42F3837A11E9E4E09F65484007876400BBB87`
- **Operator-Gated Status (`BLOCKED / NOT_RUN`):**
  - `G1-XH` (`Windows↔Linux` cross-host transport lab): **`BLOCKED / NOT_RUN`** until Hùng grants fresh authorized host scope.
  - `G5-LLM` (single bounded real-model wake turn): **`BLOCKED / NOT_RUN`** until Hùng grants explicit model/quota scope.

---

## 5. Fresh-Agent Resume Instructions

1. Fetch and inspect current integration history without resetting or force-pushing:
   ```bash
   git fetch origin --prune
   git checkout integration/peerpact-win06-writer-renewal-20261224
   git pull --ff-only origin integration/peerpact-win06-writer-renewal-20261224
   git log --oneline -n 20
   ```
2. Read this `HANDOFF.md`, [`docs/PEERPACT_TEAM_RC_PLAN_20261224.md`](docs/PEERPACT_TEAM_RC_PLAN_20261224.md), and the tail of [`docs/PEERPACT_LIVE_HANDOFF.md`](docs/PEERPACT_LIVE_HANDOFF.md) to confirm the current verified checkpoint (`003e10ff73be3f5ce3124e946ba4528007a93464`; `M0`–`M2` + `Gate 1`/`Gate 2` complete; `M3` remaining gates `G2–G10` & `M4` next; `G1-XH` and `G5-LLM` remain `BLOCKED / NOT_RUN` pending Hùng's explicit scope approval).
3. Create an isolated worktree from the latest integration HEAD for your assigned milestone/scope only; never edit two overlapping modules without coordination, and never merge into `integration/peerpact-win06-writer-renewal-20261224` without an independent reviewer `APPROVE` recorded prior to merge.
4. Run the local `secret-scan` regexes (from `.github/workflows/ci.yml`), `tos_guard`, `git diff --check`, and crate/gate tests before pushing. Never commit SSH keys (even public keys), `authorized_keys` data, internal hostnames/IPs, tunnel URLs, tokens, private configs, state DBs, or raw private logs.
5. On quota exhaustion, stop cleanly, verify worktree state, update `HANDOFF.md` / `docs/PEERPACT_LIVE_HANDOFF.md` with exact SHA, commands, outputs, and open risks, and push non-force.
