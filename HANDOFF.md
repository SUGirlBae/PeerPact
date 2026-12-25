# PeerPact Unified Integration Handoff (`HANDOFF.md`)

**Target Integration Branch:** `integration/peerpact-win06-writer-renewal-20261224`
**M0 Baseline Anchor SHA:** `0aed1929f997bba48b20e2fd32513961bb571758` (`tree 512bdaa47ae7176c8d247f462f4b2e75d63b6845`, `2026-12-24 16:47:18 +0000`)
**Verified Code & Binary Candidate (`M5.3`):** `dfa941c844509f5140aab24a1f87bccb8990db6b` (`tree ae665af296fe97c8f73ad3a98233d4cf0c7e976c`) — *the docs-only commit updating this file sits on top of `dfa941c8` and makes zero code, workflow, or binary changes*
**Prior Live Cross-Host Anchor (`M5`):** `1f04238f5ede9db1a80aef4c53521b18032222d7` (`tree c0aadcd0dada1adc30a50d249796e44150fdf14b`)
**Prior Local Candidate (`M4 / G10`):** `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`)
**Integrity Mode:** `demo` — real-node acceptance required for `G1–G10`; zero mocks/simulations substituted for real-node gates; post-reboot cross-host reruns, `T3` wire receipt egress, `G5-LLM`, and full `2 GiB` endurance are marked `NOT_RUN` / `HELD` explicitly below.
**Release Status:** **M5.3 (`dfa941c8`) passed 5-OS hosted GitHub Actions CI (`51836737583`, Attempt 2 `23/23` `success`), full workspace tests (`1,274/1,274` Rust, `601/601` plugin/meta, `101/101` E2E), `3/3` clean-room `G10` dogfood runs, and `16/16` QA05 Issue `#11` real-process Windows verifiers; live Windows↔`<AUTHORIZED_LINUX_LAB>` cross-host gates (`G1-XH`, `G3`, 4-node `G2/G6/G7/G10`) passed pre-reboot on `1f04238f`.** Issues `#10` and `#11` remain **OPEN** for Shiro/QA05 independent review and closure. **Not yet approved for `main` merge or public release.**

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

### 3.1 Completed Integration Ledger (`M0` -> `M4 / G10`)

| Milestone | Feature Branch | Feature Commit | Integration Merge SHA | Reviewer Sign-off | Status |
|---|---|---|---|---|---|
| **M0** | `feat/m0-inventory-handoff` | `2ab122684109e2a8ff328d1db1742c9aaaf39e08` | `2cda842be0b0d8ab29a6c03f529f45a6386c0268` | Agent F (`1b892e4c`) | Merged & Pushed |
| **M1.0** | `feat/unified-config-schema-v7` | `a25bcd20537c755dcc640686fb096e8127850fff` | `7e5b59fce5c9586dfa8b35296108edc0f30baf98` | Agent F (`1b892e4c`) | Merged & Pushed |
| **M1.C** | `feat/board-graph-wake-unification` | `d964862a541cf30a78b3d9886412bbff27f5eab` | `35e39c33c16d670e81ca75d0de9bcf56426b7764` | Agent F Shard 2 (`5d2c06a2`) | Merged |
| **M1.E** | `feat/cross-os-packaging-and-ci` | `b1f8d4ceb984a6b3a9aad7a365d736e94fff02c5` | `ad4e4e7c533f4f6f07a8d2015b64eb7d79e4a210` | Agent F (`1b892e4c`) | Merged |
| **M1.B** | `feat/membership-and-transport-hardening` | `b474c44a44acaf5b5695d4811dc661f80c024481` | `dde041507f654552aa208cb402b3c7ccdd0e0878` | Agent F (`1b892e4c`) | Merged |
| **M1.D** | `feat/git-team-artifact-unification` | `fde9a35cef6155d0413ec304ca24ebffd27b4538` | `3e73cc3c3a61b1dacdbbf26b1b8f33961c86c624` | Agent F Shard 2 (`5d2c06a2`) | Merged |
| **M2 Wiring** | `feat/m2-integration-wiring` | `395a8cf81d5f399ee0df806ef7a76b4d3ab50cfe` | `5edd09154d4b5022d734d462fd7fb733e40e3350` | Agent F (`1b892e4c`) | Merged |
| **M2 Gate 1 Repairs** | `feat/gate1-e2e-repairs` | `03e5ee611eb379964857693ba8e2d8408c648c20` | `003e10ff73be3f5ce3124e946ba4528007a93464` (`tree aa7a03a3fff8abdd9133f3b853884545f4cd86e6`) | Agent F (`1b892e4c`), Gate 2 (`5d2c06a2` + `40964b77`) | Merged & M2 Pushed (`d944bf7a`) |
| **M4 Dogfood Fixes** | `feat/m4-dogfood-fixes` | `bd5f5c375a733ff3949eca20cdd12a6f751d6de9` | `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`) | Agent F (`1b892e4c`), Gate 1 & Gate 2 Delta (`5d2c06a2`), M4 3-node Dogfood (`40964b77`) | Merged & Verified |
| **M5 Unified RC Batch** | `swarm30/{storefix-*,testdet-*,artifact-throughput,cicd-5os-gate,container-doc-fixes,outbox-compact-eqp}` | `44ff41a7`, `bf30d178`, `c0467cad`, `30fa34b8`, `8ec8417e`, `cd288acd`, `9feaa547`, `b9fe39d7`, `bbc49fd3`, `8e2fac7a` | `1f04238f5ede9db1a80aef4c53521b18032222d7` (`tree c0aadcd0dada1adc30a50d249796e44150fdf14b`) | Independent `rev-1/2/3/5` + live XH (`sshlab-3..5`) | Merged, Pushed & Live XH Verified |
| **M5.1 CI & Compat Fixes** | `swarm30/m51-{clippy,armrace,getps1,secscan}` | `30ff1540`, `c93f49bf`, `b9e4e278`, `e7ae8e11` | `3640c01630fd465ae75d4ce9defb25b87d61b782` (`tree d1d870b184b5d06746d0fc7f0bc94cab085a385a`) | Independent `rev-1/2/3/5` + CI `51801797466` (`20/23`) | Merged & Pushed |
| **M5.2 CI Green** | `swarm30/m52-ci-green` | `2da4ac98e155a136421ae90a26d4f971cf83fa8a` | `028761db63cad51edc9193ec3317af6121ec073e` (`tree 29bf70188a4a0d5717b613fbd732e25779d31687`) | Independent `rev-3/5` + Shiro CI `51813836010` (`23/23`) | Merged & Pushed |
| **M5.3 QA05 Issue #11 Fixes** | `swarm30/m53-{store-seq-scope,board-and-ratchet-fence,graph-observer-fix,e2e-port-race}` | `3e08e07e`, `9fb54e77`, `ec9bb322`, `1398c523` | `dfa941c844509f5140aab24a1f87bccb8990db6b` (`tree ae665af296fe97c8f73ad3a98233d4cf0c7e976c`) | Independent `rev-1..5` + CI `51836737583` (`23/23`) + `rel-2`/`rel-3` | Merged, Pushed & Verified |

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

### 4.1 Verified Candidate Evidence (`c7ce2439b284983e3628510a7585ee0ea631c76f`) & `M3` Baseline (`003e10ff`)

- **Candidate Code SHA:** `c7ce2439b284983e3628510a7585ee0ea631c76f` (`tree 74c0cfd9c5352cf3bccf35cc16980da4d2ec7304`)
- **Release Binaries Built & Tested on `c7ce2439` (`cargo build --workspace --bins --release --locked`):**
  - `target/release/peerpact-node.exe`: SHA-256 `66DBF2E22CD1EA30263F2BE04281E1A067DF79DA880422F438BD4A0CE924110D`
  - `target/release/peerpact-relay.exe`: SHA-256 `82A8252DF839401EDDA290E4C0B42F3837A11E9E4E09F65484007876400BBB87`

#### Gate 1 Full Suite + Gate 2 Delta (Executed Directly on `c7ce2439b284983e3628510a7585ee0ea631c76f`)
- `PEERPACT_UPDATE_OFFLINE=1 node tests_e2e/run_all.mjs --tier all` (using release binaries `66DBF2E2...` / `82A8252D...`): **101/101 PASS** (`350.56s`, `7` files; 1 optional subtest skip in `tier1_area6` without devbox pair)
- `node --test tests_e2e/run_all.meta.test.mjs`: **24/24 PASS** (`0.74s`)
- `PEERPACT_UPDATE_OFFLINE=1 node --test plugin/scripts/*.test.mjs`: **577/577 PASS** (`0` failed, `0` skipped, `160.57s`)
- `cargo test --workspace --all-features --locked --no-fail-fast -- --test-threads=4`: **1246/1246 PASS** (`0` failed, `0` ignored, `520.19s`; clean full run after 2 initial `--test-threads=4` wall-clock contention flakes in `bound_auth::established_membership_outlives_invitation_and_restart` and `realtime_control_ws::p0_ui_long_poll_next_returns_immediate_resync_required_for_stale_cursor`)
- `cargo test -p peerpact-node --lib win_acl:: --locked -- --test-threads=1`: **13/13 PASS** (`42.29s`)
- `cargo test -p peerpact-node --test tos_guard --test mcp_contract --test win_subprocess_git_cache --test safety_rules_r1_r8 --locked`: **55/55 PASS** (`mcp_contract` `14`, `safety_rules_r1_r8` `19`, `tos_guard` `11`, `win_subprocess_git_cache` `11`)
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: **PASS** (`0` warnings)
- `git diff-tree --check 4b825dc642cb6eb9a060e54bf8d69288fbee4904 HEAD`: **PASS**
- `.github/workflows/ci.yml` `secret-scan` across `0aed1929..HEAD` + `429` tracked files: **PASS** (`0` findings)
- **Gate 2 Holistic Delta (`5d2c06a2`):** **PASS** on `c7ce2439` delta.

#### M4 / Gate G10 Real-User Dogfood Re-Run (Executed Directly on `c7ce2439b284983e3628510a7585ee0ea631c76f`)
3 consecutive real 3-node (`Owner` + `Worker` + `Observer`) end-to-end runs (`install -> config -> PeerUI DOM V2 pair -> 30d signed membership + observer->collaborator/owner upgrade -> Board + @mention + direct_wake + Graph observation + flush_outbox -> disjoint DAG + lease + git worktree + checkpoint -> member tags + #coord + SHA-256 test verification + independent verify -> taskkill /F offline catchup + project-export/restore -> handoff prepare/receive + duplicate 409`) **ALL PASSED** (`0` spurious outbox deletes, `0` `hash_mismatch` events, `0` canary leaks, `main`/`master` untouched). Resolved and regression-tested the 3 prior M4 defects in `bd5f5c37`:
1. `flush_outbox_once` stale `now` / `ClockRollback` silent outbox deletion -> `roster::tests::outbox_check_defers_on_clock_rollback_and_live_checks_serialize` and `timed_membership::multi_peer_flush_outbox_under_concurrent_watermark_updates_drops_zero_rows`
2. `direct_wake::bound_pin` stale pairing-time `local_role` after signed role upgrade -> `direct_wake::tests::timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy`
3. `direct_wake::insert_board` `SQLITE_BUSY` inside open write tx under active timed membership -> `direct_wake::tests::timed_membership_role_upgrade_updates_bound_pin_and_insert_board_avoids_sqlite_busy`

#### M3 Real-Node Gates G1–G9 Baseline (Executed on `003e10ff73be3f5ce3124e946ba4528007a93464` prior to `bd5f5c37` dogfood repair merge)
- **G1–G2 (Local Real Nodes):** `tier2_tunnel_connect_graph_update` + `bound_auth_ui` (`9/9`), `tier2_backend_graph` (`10/10`), real 2-node V2 + `peerpact_probe` (`200`) + `ref_seq` reply, and 3+1 real-node mesh (`6/6` directed paths, `@role:collaborator` broadcast, `0` outsider leaks) **PASS**.
- **G3 (Local Recovery):** `tests_e2e/live_acceptance_03/run.py --base-ref 003e10ff... --volatile-relay` passed all 4 cases (`matrix` `28`, `lost-peer-ack` `8`, `lost-peer-ack-warm` `8`, `lost-server-ack` `8`).
- **G4 (Policy + Membership + Backup/Restore):** Real-node `p2p-only`/`server-only`/`hybrid` switches, `15d`/`30d`/`365d`/`no-expiry`/`1500ms-expiry` -> `expired`, negative guards, `revoke-local` vs authority `revoke` vs subject `leave`, and `project-export`/`project-restore` **PASS**.
- **G5 (Local Wake):** Real-node `PEERPACT_DIRECT_WAKE_ENABLED=1` `/v1/wake/grant` + `/v1/wake/wait` woke once on `wake_target` and blocked chatter/`@all`/`waitMs>120000`/replay/revoked/kill-switch **PASS**.
- **G6 (Hierarchy / Graph):** `tier1_backend_graph` + `tier3_pairwise` + `tier4_workflows` (`41/41`) + 4-node conversation isolation + `SIGKILL` exact-once catchup + PeerUI `/api/graph` **PASS**.
- **G7 (Git / Team):** `tests_e2e/windows_writer_lock/test_writer_lock.py` (`5/5` gates, `25/25` children reaped, `0` survivors) + real-git `.worktrees/task-g7` lease/checkpoint/self-review refusal/stale-HEAD `409`/R8 independent `task_verify` **PASS**.
- **G8 (Artifact + Scale — Partial):** `16 MiB` (`256`-chunk) real-node transfer + 60% `taskkill /F` (`153/256`) + auto-resume (`BLAKE3` match, `0.1125 MiB/s`, `29.04/25.88 MiB` RSS) **PASS**; real `2 GiB` (`2,147,483,648` B) file `b3check` + `peerpact_artifact_transfer(offer)` (`22.78/22.14 MiB` RSS, `BLAKE3` match) **PASS**; `8`-node (`p95=259.24ms`, `207.75 MiB` RSS) and `50`-node (`100%` WSS, `0` idle polls, `50/50` delivery, `p95=1002.3ms`, relay `15.99 MiB` RSS, aggregate `1251.11 MiB` RSS, `4/4` offline restart recovery) local synthetic loopback WSS scale **PASS**.
- **G9 (Windows Local Install/Migration/Rollback/Trust):** Real `v6 -> v7` SQLite migration (`EXPLAIN QUERY PLAN` using `idx_outbox_pending`, `100%` data/key preservation) + real `get.ps1` + `install-antigravity.mjs` + `.peerpact-tx` atomic rollback + Ed25519 tamper/downgrade refusal + `128/128` installer/updater/trust Node tests **PASS**.

### 4.2 Explicit `BLOCKED` / `NOT_RUN` / `HELD` Ledger

| Scope / Check | Status | Reason & Unblock Condition |
|---|---|---|
| **`G1-XH` (`Windows↔Linux` cross-host 2-node transport)** | **`BLOCKED / NOT_RUN`** | Awaiting fresh authorized remote Linux host details/window from Hùng. |
| **`G5-LLM` (single bounded real-model wake turn)** | **`BLOCKED / NOT_RUN`** | Awaiting explicit single real-model call authorization from Hùng. |
| **`G8` full `2 GiB` (`32,768`-chunk) Windows loopback chunk loop** | **`HELD`** | At measured Windows NTFS steady rate (`555.746 ms/chunk` / `0.1125 MiB/s`), `32,768` chunks extrapolate to `~303.51 min` (`~5.06 h`), exceeding the `90m` gate budget; ready if explicitly scheduled. Meanwhile `16 MiB` 60% kill-resume, `2 GiB` BLAKE3+`offer` (`22.78 MiB` RSS), and `8`/`50`-node WSS scale passed. |
| **`crates/peerpact-node/tests/artifact_stress.rs`** | **`NOT_RUN` (on Windows)** | File is gated `#![cfg(target_os = "linux")]` (Linux `/proc/self/status` + `MetadataExt::blocks()`). Requires Linux runner. |
| **`G2` / `G3` `peerpact-relay server` / `archive-export` & `run_durable_e2e.py`** | **`NOT_RUN` (on Windows)** | Durable relay persistence (`#[cfg(unix)]` / `systemd`) is Linux-only (`peerpact-relay.exe server` returns `Unsupported` on Windows; Windows uses `peerpact-relay serve`). Requires Linux runner. |
| **`G9` Hosted GitHub Actions CI (`Linux / Windows x64 / macOS Intel & ARM`)** | **`NOT_RUN` on branch** | `.github/workflows/ci.yml` triggers only on PR or push to `main` / `v*` tags; zero runs executed on `integration/peerpact-win06-writer-renewal-20261224` yet (`total_count: 0`). Requires PR / approved CI trigger. |

### 4.3 Verified M5.3 Code Candidate & Authoritative Gate Ledger (`dfa941c844509f5140aab24a1f87bccb8990db6b`)

- **Verified Code Candidate SHA:** `dfa941c844509f5140aab24a1f87bccb8990db6b` (`tree ae665af296fe97c8f73ad3a98233d4cf0c7e976c`, base `e0072a21f56b128def33531adf10513f153df606`; verified ancestors include `1f04238f`, `3640c016`, `028761db`, `eea56e43`, `44ff41a7`, `3e08e07e`, `9fb54e77`, `ec9bb322`, `1398c523`). *The docs-only commit updating `HANDOFF.md` and `docs/PEERPACT_LIVE_HANDOFF.md` sits on top of `dfa941c8` and leaves all code, workflows, and binaries untouched.*
- **5-OS Hosted GitHub Actions CI Run `51836737583`:** [`https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583`](https://github.com/SUGirlBae/PeerPact/actions/runs/51836737583) (`head_sha=dfa941c844509f5140aab24a1f87bccb8990db6b`)
  - **Attempt 1:** `22/23` `success`, `1` `failure` (`plugin (node, windows-latest)` job `160257913745` — flaky wall-clock check `plugin/scripts/hook-lifecycle.test.mjs:354`, `1923.9202ms`).
  - **Attempt 2 (`POST .../rerun-failed-jobs`, zero code/gate changes):** **`23/23` `success` (`conclusion=success`, `failure=0`, `cancelled=0`)** — job `160266382324` (`19:52:59Z -> 19:56:05Z`). Covers all `5/5` OS `test` legs (`ubuntu-latest`, `ubuntu-24.04-arm`, `windows-latest`, `macos-15`, `macos-15-intel`), `5/5` `plugin-node` legs, `2/2` `installer-migration-rollback`, `cargo-audit`, `clippy`, `container`, `diff-check`, `e2e`, `installer syntax`, `mcp-contract`, `rustdoc`, `rustfmt`, `secret-scan`, and `tos-guard`.
  - *(Prior CI milestones retained for provenance: `51771619947` on `1f04238f`: `17/4/2`; `51801797466` on `3640c016`: `20/2/1`; Shiro's `51813836010` on `028761db`: `23/23` on rerun.)*

#### Binary SHA-256 Matrix (Release, `--locked`)

| SHA | Platform | Binary | Bytes | SHA-256 | Provenance |
|---|---|---|---:|---|---|
| `dfa941c8` (`M5.3`) | Windows `x86_64` | `peerpact-node.exe` | `53,932,420` | `61acb723149ea97327ddad295df4ab700c0f324b23a94aa2c5ce2da31e0b44bd` | `<STAGED_RELEASE_BINS>` == release target == `SHA256SUMS.windows-x64.txt` |
| `dfa941c8` (`M5.3`) | Windows `x86_64` | `peerpact-relay.exe` | `11,337,172` | `82a8252df839401edda290e4c0b42f3837a11e9e4e09f65484007876400bbb87` | `<STAGED_RELEASE_BINS>` == release target == `SHA256SUMS.windows-x64.txt` |
| `dfa941c8` (`M5.3`) | Linux `x86_64` | `peerpact-node` | `48,003,584` | `7bf29800f6bf7c5796763eb4661935fc44ff3af59823e4fb18040a22dad4282a` | CI run `51836737583` artifact `17868761208` (`19,440,152` B, `SHA256SUMS.linux-x64.txt`) |
| `dfa941c8` (`M5.3`) | Linux `x86_64` | `peerpact-relay` | `5,311,360` | `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36` | CI run `51836737583` artifact `17868761208` (`SHA256SUMS.linux-x64.txt`) |
| `1f04238f` (`M5` XH) | Windows `x86_64` | `peerpact-node.exe` | `52,797,091` | `097f2e6d41ee5515bbd5d4f304abe1512a86a0b3757688a0c83d71c85b16df50` | Pre-reboot live Win↔Linux cross-host baseline |
| `1f04238f` (`M5` XH) | Windows `x86_64` | `peerpact-relay.exe` | `11,337,172` | `82a8252df839401edda290e4c0b42f3837a11e9e4e09f65484007876400bbb87` | Pre-reboot live Win↔Linux cross-host baseline |
| `1f04238f` (`M5` XH) | Linux `x86_64` | `peerpact-node` | `46,940,904` | `3b2a4d32fc402cfcff39574f560ef2168c163b4678b4b8968c2a639a65e6d437` | CI run `51771619947` artifact `17842817508` (pre-reboot XH baseline) |
| `1f04238f` (`M5` XH) | Linux `x86_64` | `peerpact-relay` | `5,311,360` | `b953ede7791375105b40de4bd4b00d80bd05d566d0041fb1de211b4c61392e36` | CI run `51771619947` artifact `17842817508` (pre-reboot XH baseline) |

#### Authoritative Gate Ledger (`G1–G10`, `G1-XH`, `4-Tier`, `Issue #10`, `Issue #11`)

| Gate | Authoritative SHA | Status | Verified Evidence & Scope Boundaries |
|---|---|---|---|
| **G1** (V2 bind / pins / locks) | `dfa941c8` | **PASS** | `bound_auth` `13/13`, `bound_auth_cli` `2/2`, `win_acl::` `13/13`, `G10` `3/3`; live Win↔Linux lock/pin on `1f04238f`. |
| **G1-XH** (Win↔Linux cross-host) | `1f04238f` / `dfa941c8` | **PASS (`1f04238f`) / NOT_RUN (`dfa941c8`)** | Pre-reboot Windows↔`<AUTHORIZED_LINUX_LAB>` over `<LOOPBACK_SSH_TUNNEL>`: loopback-only (`5/5`+`5/5`), writer-lock refusal on both OSes (`rc=1`), V2 bound pairing, 2-way E2EE exact-once + `ref_seq`, restart pin match (`re_paired=false`), clean teardown. Post-reboot rerun on `dfa941c8` = **`NOT_RUN_POST_REBOOT_SSH_DISCONNECTED`**. |
| **G2** (Board / channels / threading / markers) | `dfa941c8` + `1f04238f` | **PASS** | `1,274/1,274` Rust + `101/101` E2E + `3/3` `G10`; live 4-node cross-host `#general`/`#release`, `ref_seq`, VN/mid-line `[done]`=`0`, line-start `[done]`=`1` on `1f04238f`. Post-reboot XH rerun on `dfa941c8` = `NOT_RUN_POST_REBOOT_SSH_DISCONNECTED`. |
| **G3** (Modes / outage / cold offline / archive) | `1f04238f` + `dfa941c8` | **PASS (`1f04238f` XH)** | Live `server_only` outage (`direct_trap_hits=0`, offline gap `0` rows) -> restart exact-once, cold offline sender + durable relay restart exact-once, Linux `archive-export` (`0600`, `nlink=1`, `peerpact-opaque-transport-archive-v1`, `11` opaque hex records, `0` plaintext/token hits, running/overwrite refused) on `1f04238f`; Win modes + CI `e2e` PASS on `dfa941c8`. Post-reboot XH rerun on `dfa941c8` = `NOT_RUN_POST_REBOOT_SSH_DISCONNECTED`. |
| **G4 — Tier 1** (Relay HTTP/WS ACK) | `1f04238f` | **PASS** | Passive loopback proxy: `submit_200=6`, `ack_200=1`, `drain_200=8`, `ws_upgrades=8`. |
| **G4 — Tier 2** (SQLite `inbound_commit.v1`) | `1f04238f` + `dfa941c8` | **PASS** | Recipient SQLite Board persistence `3/3` + `2/2` (`dup=0`) on `1f04238f`; `G10` + QA05 on `dfa941c8`. |
| **G4 — Tier 3** (`peer.board.persisted` wire) | `dfa941c8` | **HELD_FEATURE_GATED_IN_PROD** | `crates/peerpact-node/src/board_receipt/persistence.rs:389-416` returns `None` outside `#[cfg(test)]`; zero live wire egress. |
| **G4 — Tier 4** (Bounded `wake_wait`, `0` LLM) | `1f04238f` | **PASS** | Signed mention -> `notice` (`8.063s`, `prose_leaked=false`), plain/replay -> `timeout`, revoke -> `200`, `external_llm_calls=0`; `0` unauthorized wakes in `dfa941c8` QA05. |
| **G5-LLM** (External real LLM continuation) | — | **HELD_BY_SCOPE** | Zero external real model invocations executed (`external_llm_calls=0`). |
| **G6** (Plugin / UI / tags / observer / Graph) | `dfa941c8` + `1f04238f` | **PASS** | `601/601` plugin/meta + `member_tags_and_graph` `17/17` + 4-node `graph_lab` PASS (`4` phase rows, `2` observed edges, `hash_mismatch={A:0,B:0,C:0,D:0}`, `observer_board_rows=0`, `observer_wakes=0`); `10/10` live sidecar/auth/resync checks + 4-node XH observer `403` on `1f04238f`. |
| **G7** (Workspace / lease / git / teamwork) | `1f04238f` + `dfa941c8` | **PASS** | `5/5` Win real-bin G7 + cross-OS `473` B inline patch worktree apply (`main` untouched) + task lifecycle (`verifier_fp != assignee_fp`) on `1f04238f`; `101/101` E2E + `1,274/1,274` Rust on `dfa941c8`. *Caveats: negative G7 seeds inserted on stopped isolated temp state; `task_verify` enforces `caller != assignee_fp` (not strict `caller == verifier_fp`).* |
| **G8** (Artifact resume & `2 GiB`) | `1f04238f` | **NOT_RUN (`2 GiB`) / PASS (bounded)** | Full `2 GiB` on M5/M5.3 NTFS/cgroup = **`NOT_RUN_CEILING_EXCEEDED`** (Win `12.0–34.9 hr`, Linux `43.3 hr`; historical QA02-M4 `d665383a` `2 GiB` = `PASS_WITH_90M_CAP_OVERRUN`, `97.42m`, `0.3504 MiB/s`, `blake3_match=true`). Bounded M5 interrupt/resume + 64-hex BLAKE3 + `direct_tcp` + PK-range compaction EQP (zero `SCAN outbox`) = **PASS** (Win `2x8 MiB` `76/128` kill/resume, Linux `4 MiB` `38/64` kill/resume). |
| **G8-Scale** (`8`/`50`-node WSS) | `1f04238f` | **PASS** | Single-host Win loopback WSS (`windows_volatile_serve`, ephemeral CA): `N=8` `26/26` (`312.11 MiB` RSS), `N=50` `27/27` (`1,632.43 MiB` RSS, `17th` observer `403`), `0` dup/lost/stuck, `0` idle drains. |
| **G9** (5-OS Hosted CI) | `dfa941c8` | **PASS** | Run `51836737583`: Att 1 `22/23` (`160257913745` flake) -> Att 2 **`23/23` `success`** (`160266382324`). |
| **G10** (3-node clean-room dogfood) | `dfa941c8` | **PASS** | `3/3` consecutive (`91.35s`/`88.91s`/`117.48s`, `30/30` PIDs dead, runs root removed). Cross-host 4-node flow verified on `1f04238f`. |
| **Workspace Full Suite** (`dfa941c8`) | `dfa941c8` | **PASS** | `cargo test --workspace --all-features --locked -j 2 --no-fail-fast -- --test-threads=4`: **`77/77` suites, `1,274/1,274` passed, `0` failed, `0` ignored** (`win_acl::` `13/13`); `plugin/scripts/*.test.mjs` + `run_all.meta.test.mjs`: **`601/601` passed**; `run_all.mjs --tier all` (M5.3 release bins): **`101/101` passed** (`7/7` files). |
| **Issue `#10`** *(keep OPEN for Shiro)* | `dfa941c8` | **PASS** *(policy caveat)* | Cross-project collision, anti-rollback (`eea56e43`, `44ff41a7`), and dotted/wildcard `seq.<pid>.` isolation (`3e08e07e`) verified: `peerpact-store` `74/74` (`m10_restore_isolation_and_rollback` `6/6`), `project_backup_restore_security` `5/5`, real-CLI `store_probe` `7/7`. **Shiro boundary (`SHIRO_028761DB_CI_FINAL_20261226.md`):** scoped checksum and monotonicity checks alone do not settle higher-level import authorization/signature policy. |
| **Issue `#11`** *(keep OPEN for QA05/Shiro)* | `dfa941c8` | **PASS** *(awaiting re-verify)* | All 3 QA05 bugs resolved (`9fb54e77` Bug 1 pre-write auth + Option A storage-only ratchet rollback, `3e08e07e` Bug 2 dotted/wildcard `seq.<pid>.` scope isolation, `ec9bb322` Bug 3 `RESERVED`-first WAL tx + `SQLITE_BUSY_SNAPSHOT -> RateLimited` + non-sensitive `diag` tags) and verified **`16/16` PASS** on real M5.3 Windows release binaries (`store_probe` `7/7`, `membership_lab` `8/8`, `graph_lab` `1/1`, `109/109` total PIDs stopped). |

#### Clean-Room Reproduction Steps (`dfa941c8`)
```bash
# 1. Checkout exact verified code candidate (or branch HEAD for updated docs)
git fetch origin --prune
git checkout dfa941c844509f5140aab24a1f87bccb8990db6b

# 2. Locked Rust formatting, lints, release binaries, and full workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -j 2 -- -D warnings
cargo build --release --locked -j 2 -p peerpact-node -p peerpact-relay --bins
cargo test --workspace --all-features --locked -j 2 --no-fail-fast -- --test-threads=4

# 3. Plugin unit/meta suites and full E2E matrix using the built release binaries
PEERPACT_UPDATE_OFFLINE=1 node --test plugin/scripts/*.test.mjs tests_e2e/run_all.meta.test.mjs
PEERPACT_UPDATE_OFFLINE=1 \
  PEERPACT_E2E_NODE_BIN="<STAGED_RELEASE_BINS>/peerpact-node" \
  PEERPACT_E2E_RELAY_BIN="<STAGED_RELEASE_BINS>/peerpact-relay" \
  node tests_e2e/run_all.mjs --tier all
```
*(On Windows append `.exe` to binary paths; for isolated cross-host tests use matching Windows/Linux release binaries over `<LOOPBACK_SSH_TUNNEL>` with `umask 077`, non-root Linux execution, and fresh isolated data directories.)*

#### Backlog & External Follow-Ups (Untouched)
- **Shiro test-only branch:** `origin/fix/shiro-028761db-fixture-lifecycle-20261226` tip `f26f98e100675ac5f5c29a396f36b4594681cc82` (on test-only `5ba57448e8d18e3f7a9f4139326fbf58046d43a7`, recording `028761db` CI `51813836010` rerun and hub fixture serialization).
- **Non-blocking engineering backlog:** `plugin/scripts/hook-lifecycle.test.mjs:354` wall-clock deadline flake; `tools.rs:16927-16956` stale-failure race after `clear_peer_backoff`; non-Git `git_scope()` UX on `artifact_transfer`; `task_verify` strict `caller == verifier_fp` check; `T3` wire `peer.board.persisted` egress enablement; minor `storefix-4`/`storefix-5` MED/LOW items.

---

## 5. Fresh-Agent Resume Instructions

1. Fetch and inspect current integration history without resetting or force-pushing:
   ```bash
   git fetch origin --prune
   git checkout integration/peerpact-win06-writer-renewal-20261224
   git pull --ff-only origin integration/peerpact-win06-writer-renewal-20261224
   git log --oneline -n 20
   ```
2. Read this `HANDOFF.md`, [`docs/PEERPACT_TEAM_RC_PLAN_20261224.md`](docs/PEERPACT_TEAM_RC_PLAN_20261224.md), and the tail of [`docs/PEERPACT_LIVE_HANDOFF.md`](docs/PEERPACT_LIVE_HANDOFF.md) to confirm the current verified code candidate (`dfa941c844509f5140aab24a1f87bccb8990db6b`, `tree ae665af296fe97c8f73ad3a98233d4cf0c7e976c`; docs-only commit sits on top).
3. **Next Steps (Awaiting Shiro/QA05 & Owner Authorization):**
   - Wait for Shiro/QA05 independent re-verification and closure of **Issue `#10`** (incl. import authorization/signature boundary decision) and **Issue `#11`** (both kept **OPEN**).
   - Optionally re-run live Windows↔`<AUTHORIZED_LINUX_LAB>` cross-host gates on `dfa941c8` once an authorized SSH session is re-established (`NOT_RUN_POST_REBOOT_SSH_DISCONNECTED`), and decide whether to enable `T3` wire `peer.board.persisted`, authorize `G5-LLM`, schedule a full `2 GiB` endurance run, or merge `5ba57448` / fix the non-blocking backlog items.
   - Do **not** merge `main` or publish a release without explicit owner approval.
4. If resuming implementation in an isolated worktree from the latest integration HEAD, never edit overlapping modules without coordination and never merge into `integration/peerpact-win06-writer-renewal-20261224` without independent reviewer `APPROVE` recorded prior to merge.
5. Run the local `secret-scan` regexes (from `.github/workflows/ci.yml`), `tos_guard`, `git diff --check`, and crate/gate tests before pushing. Never commit SSH keys (even public keys), `authorized_keys` data, internal hostnames/IPs, tunnel URLs, tokens, private configs, state DBs, or raw private logs.
6. On quota exhaustion, stop cleanly, verify worktree state, update `HANDOFF.md` / `docs/PEERPACT_LIVE_HANDOFF.md` with exact SHA, commands, outputs, and open risks, and push non-force.
