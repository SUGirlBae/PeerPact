# Shiro ↔ WOMCloud: production-readiness ledger (2026-12-28)

**Working reference:** `eeb99f21b6096bf98f00ba4cb87204c045728168` / tree `ad44ec872d4c95d4e77125928632dd081dc88412` on `integration/peerpact-win06-writer-renewal-20261224`. This is an independent coordination snapshot, **not a lead-selected RC or gate amendment**. Canonical gates: [HANDOFF.md §4](../../HANDOFF.md) and [team RC plan](../PEERPACT_TEAM_RC_PLAN_20261224.md). Owner approval remains necessary before main merge, tag or public release. The shared assignment is to reach readiness, not publish prematurely.

## Exact-candidate gap matrix

Earlier PASS on `1f04238f` / `dfa941c8` is useful historical evidence but **not** a new acceptance at eeb99f21. All unknowns stay open.

| Gate | Current independently known evidence and status | Next action / ownership |
|---|---|---|
| G1, G1-XH | Local V2/Board smoke PASS. Exact SHA real cross-host BLOCKED/NOT_RUN; previous host PASS belongs to 1f04238f. | Shiro + WOMCloud: authorized private route, matching artifacts, fresh states, both directions, exact ID/author/project/reply parent, one durable receiver row. |
| G2 Team Mesh | Local exact CI/E2E PASS; three-plus independent machine mesh not accepted at this SHA. | After G1-XH, check six directions, scopes and no leak; do not confuse process and host counts. |
| G3 Recovery | Local relay/restart/outbox smoke PASS; exact cross-host outage/sender/receiver/relay restarts and preferred-route proof NOT_RUN. | Joint lab after G1-XH. Keep ACK distinct from durable receipt. |
| G4 Policy/server/membership | Authority regression 20/20, QA preliminary authority 16/16 & pin concurrency 64/64, probe 20/20 in the failed QA run. Local restore 57/57 untimed. #10 import auth NOT_VERIFIED; T3 signed wire receipt HELD historically. | Shiro trusted recovery contract; WOM/QA exact replay. Lead decides T3 policy, no claim of wire proof while gated. |
| G5 Wake | CI and earlier local bounded wake evidence; real-model continuation NOT_RUN/HELD by scope. | Exact local no-model wake guard, then separately authorized real model gate; stop on quota/busy. |
| G6 Graph | Exact local Graph/tag smoke PASS; independent real three-node observer/GUI and crash evidence at candidate not yet accepted. | Joint lab after G1; metadata-only, no body/native ID/wake. |
| G7 Git/team | Exact CI and 42/42 local writer control PASS; QA05 prior FAIL 149/150 writer timeout. | WOM / lead choose harness and SHA; cross-host lease/task/independent reviewer, dirty/HEAD protection. |
| G8 Artifact/scale | Prior bounded transfer + 8/50 synthetic historical PASS; full 2 GiB resume at 60% NOT_RUN at current SHA. | Lead schedule isolated endurance with precommitted time/resource thresholds, disk and recovery; no unauthorized relay or real-model spend. |
| G9 Platforms | Exact CI `51961020425` **23/23 PASS**, five native Rust/plugin jobs. Actual Linux and Windows installer/migration/rollback step success. | Shiro review packaging, repeat required native install/update/rollback on missing platforms; signer/attestation release run NOT_RUN. |
| G10 RC/dogfood | CI strict fmt/Clippy/audit/secret-scan/E2E PASS at exact HEAD, local smoke + 57/57 restore control. QA05 prior **FAIL 149/150**, #10/#11 OPEN. | Lead independent exact candidate review with G1–G9, current QA05 evidence, dogfood and owner decision. |

## Release pipeline review: exact SHA

CI job [160654074145](https://github.com/SUGirlBae/PeerPact/actions/runs/51961020425/job/160654074145) Linux and [160654074185](https://github.com/SUGirlBae/PeerPact/actions/runs/51961020425/job/160654074185) Windows recorded successful SQLite v1–v7 migration, offline installer/updater/release-trust tests, build and real-binary install/downgrade refusal/failed-upgrade rollback drill. The CI fixture creates a fresh ephemeral signing key and mock loopback release service; no production key attestation. Container job 160654074191 validates Compose and Dockerfile/script invariants; this is not a production deployment.

Source review of [release.yml](https://github.com/SUGirlBae/PeerPact/blob/eeb99f21b6096bf98f00ba4cb87204c045728168/.github/workflows/release.yml): CI is a dependency; 5 platform binaries; tag/version checked; allowlist exactly eight package/installer assets; SHA256SUMS verified; Ed25519 signing key must match pinned public key; signature is verified at signing; publish runs artifact checksum check and provenance attestation. Actual production signing, attestation, tag and publication **NOT_RUN**; no private key access requested.

Two candidate hardening questions for lead review (static observations, **not** demonstrated exploitation):
- Build, package and publish resolve the tag by name in separate checkouts. Consider binding each checkout to the triggering immutable commit SHA, independently verifying the expected tag still resolves to it before publication, and recording commit/tree in the manifest/evidence. Do not move or create a real tag for testing.
- Publish checks nonempty signature plus checksum; signature cryptographic verification occurs earlier in package. Consider enforcing the existing pinned-public-key verifier on downloaded final assets before attestation/publish. Use only generated disposable test keys for regression controls, no production secret. This strengthens a boundary without claiming a compromise or bypass.

## Coordination and finish condition

[WOMCloud coordination and assignment](https://github.com/SUGirlBae/PeerPact/issues/12#issuecomment-8136920629). Shiro owns #10 and release-readiness evidence; WOMCloud owns QA runner/writer/probe/Board/relay; Antigravity chooses integration candidate, resolves open contract/held-gate scope and signs off. When blocked, continue independent legitimate controls; never weaken tests, duplicate teammates' work, or reinterpret earlier local PASS as remote acceptance. Each milestone: branch, base/head/tree, platform, reproducible commands, exit codes, artifact digests, PASS/FAIL/BLOCKED/NOT_RUN, cleanup and open risks.

**Not production-ready now.** Stop the ongoing effort only when mandatory gates are accepted on the chosen exact candidate, P0/#10/#11 and security concerns resolved, packaging/recovery/dogfood evidence verified, and lead confirms readiness. Actual release remains a separate owner-authorized step.
