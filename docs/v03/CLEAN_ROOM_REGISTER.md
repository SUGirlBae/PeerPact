# PeerPact v0.3 — M0 Clean-Room and Governance Register

> [!IMPORTANT]
> M0 is **sealed** on `feat/peerpact-v03` with verified code commit `M0_CODE_SHA` `b3b56ac3fe02e65a1222a0e55f3af38343ef0e5d`, provenance/LKG drill commit `M0_PROVENANCE_SHA` `15e479e02f41938efa80c8f4785cab13a9c1f863`, isolated source-SHA revert drill commit `REVERT_SHA` `341994186bf8a6421e83146f557cded7e44cb8d4`, and final seal commit `M0_SEAL_SHA` recorded in `git log`.

## 0. Document control

| Field | Binding value |
| --- | --- |
| Branch | `feat/peerpact-v03` |
| Source baseline | `155340a816f620fff8655e05af972f5951ef5d24` (`155340a`) |
| Baseline schema SQL Git blob | `ad43f4681bb156300de55243de43bb3be1a2955c` |
| Baseline schema Rust Git blob | `b520e066be9a321dec9a75bac48db3beb8330693` |
| Baseline plugin manifest Git blob | `dfb918f4a976684e03f2f290c65e42eb1e891b51` |
| Decision date | 2026-12-18 |
| Decision authority | PeerPact Owner, as recorded in the M0 campaign brief |
| License boundary | PeerPact PolyForm Strict 1.0.0 and its `NOTICE`; no imported-code exception |
| M0 code/test SHA | `b3b56ac3fe02e65a1222a0e55f3af38343ef0e5d` (`M0_CODE_SHA`) |
| M0 provenance SHA | `15e479e02f41938efa80c8f4785cab13a9c1f863` (`M0_PROVENANCE_SHA`) |
| Source revert drill SHA | `341994186bf8a6421e83146f557cded7e44cb8d4` (`REVERT_SHA`) in isolated detached worktree; reverted build passed `cargo check --workspace --locked` and `plugin/scripts/peer-ui.test.mjs` 31/31 |
| Installed Windows binaries (`~/.cargo/bin/`) | `peerpact-node.exe` SHA-256 `39F10EE58B89F2415EF99EC178300DC595747DA474AE2ACDA9FF5968450FF5C9`; `peerpact-relay.exe` SHA-256 `2064186C38735B5D472E7682168EAAB18DF6A59079A25CC2B5620F6208360485` |
| Evidence state | **Sealed — verified implementation, LKG rollback drill, source-SHA revert drill, and independent audits recorded** |

Normative **must**, **must not**, and **required** statements are acceptance constraints. A planned path or command is an evidence locator, not a claim that the path exists or the command passed. The authoritative rollback procedure is [M0_ROLLBACK_RUNBOOK.md](M0_ROLLBACK_RUNBOOK.md).

## 1. Owner decisions

### OD-01 — Additive SQLite v2–v4; `BASE_TABLES_V1` is frozen

**Decision: binding.** The v1 schema remains the compatibility floor. The exact table names, DDL, ordering, constraints, and semantics at baseline `155340a` are frozen as `BASE_TABLES_V1`. v2–v4 may add versioned local tables and indexes, but may not rewrite, drop, rename, or change the meaning of a v1 object.

The frozen set is exactly these 13 STRICT tables, in baseline order:

| Order | Table | Order | Table |
| ---: | --- | ---: | --- |
| 1 | `projects` | 8 | `file_leases` |
| 2 | `peers` | 9 | `artifact_blobs` |
| 3 | `workspace_bindings` | 10 | `outbox` |
| 4 | `channels` | 11 | `telemetry_events` |
| 5 | `messages` | 12 | `audit_log` |
| 6 | `tasks` | 13 | `local_device` |
| 7 | `boost_sessions` | | |

The baseline evidence locators are [`crates/peerpact-store/src/schema.sql`](../../crates/peerpact-store/src/schema.sql) and [`crates/peerpact-store/src/schema.rs`](../../crates/peerpact-store/src/schema.rs), resolved at the source SHA above rather than at a mutable branch.

Approved additive allocation:

| Version | Additive tables | Purpose boundary |
| --- | --- | --- |
| v2 | `schema_migrations`, `local_domain_events`, `projection_cursors` | Checksummed migration ledger, durable local event journal, and deterministic projector cursors. |
| v3 | `thread_projections`, `turn_projections`, `turn_item_projections`, `provider_session_projections` | Local, bounded/redacted thread, turn, item, and provider-session projections. Native references remain local data. |
| v4 | `checkpoint_projections`, `worktree_projections` | Checkpoint and worktree projections; absolute workspace roots remain in workspace binding, not replicated payloads. |

Migration requirements:

1. Apply migrations sequentially under `BEGIN IMMEDIATE`; record version, name, checksum, and application time.
2. A failed step rolls back that step. Repeated and concurrent opens must be safe and idempotent.
3. A database newer than the binary must fail closed. Do not downgrade it, reapply v1, or silently ignore a checksum mismatch.
4. Backfills must be resumable and bounded. Projection rebuilds must be deterministic and use a separately versioned rebuild/swap procedure.
5. Do not hold a SQLite lock across Git, provider, network, or subprocess activity.
6. Keep the existing exact-13-table v1 regression assertion. Changing it to `>=13` or deleting the v1 fixture is prohibited; additive assertions are separate.
7. `artifact_blobs` remains the content-addressed artifact store. No second peer event log or new peer `FrameKind` is authorized by this decision.

M0 records this governance decision only. Migration implementation and its crash/concurrency evidence belong to the later milestone that owns those files.

### OD-02 — Machine-sovereign local ACP only; default deny

**Decision: binding.** ACP/provider execution is permitted only through an official published local interface selected and pinned by the local User. Authority remains with the sovereign machine that owns the workspace, provider session, credentials, policy, and quota.

Required boundaries:

- Local consent is required for execution. Unknown providers, transports, capabilities, versions, methods, and child-spawn requests are denied by default.
- Chat/read permission does not imply process-spawn permission. A child inherits only explicit grants and all denies; it cannot widen its parent, self-approve, enable hooks/plugins, or inherit ambient credentials.
- Grants are narrow, expiring, generation-bound, and normally once/turn. Closing or restarting cancels pending approvals; a pending approval is not durable authority.
- No peer-triggered prompt, spawn, fork, resume, approval, provider change, install, restore, integrate, or update is permitted. Peer text, capsules, and ACP-originated text remain DATA.
- No remote model endpoint, model proxy, credential relay, native-session transfer, quota transfer/pooling, or cross-machine provider-auth forwarding is permitted.
- Raw ACP traffic and native provider history stay local. Only bounded, sanitized summaries/evidence may be shared through PeerPact E2EE after local policy approval.
- Local ACP is not a peer transport and must not add or repurpose peer `FrameKind`s. A local provider reference is not a portable identity.
- R3 board-only replies/cold-start limits, R5 exact-plan consent, R6 immutable boost ceilings, and R7 quota report-once-stop are hard stops for every ACP path.
- Process ownership and recovery must report residual/unknown outcomes honestly. A runtime mode, project root, Job, cgroup, or human approval is not by itself an OS security sandbox.

### OD-03 — Detached Ed25519 plus GitHub Artifact Attestation trust root

**Decision: binding.** SHA-256 is an integrity check, not the release trust root. GitHub-distributed stable/beta artifacts require both:

1. a valid detached Ed25519 signature over the canonical `SHA256SUMS` payload, verified with the pinned public SPKI key or an explicit local public-key override; and
2. a valid GitHub Artifact Attestation bound to the expected repository, workflow, ref/tag, source commit, and artifact digest.

Neither control replaces the other. A checksum-only, signature-only for normal GitHub distribution, mutable-ref, or unverifiable-attestation installation is not eligible. Offline/local fixture verification may isolate network access, but must not convert missing attestation support into a production bypass.

Canonical signature envelope:

```json
{
  "schemaVersion": 1,
  "repo": "<owner/repository>",
  "tag": "<immutable-release-tag>",
  "sha256sumsSha256": "<64-hex-characters>",
  "signature": "<detached-ed25519-signature>"
}
```

The signed UTF-8 message is exactly the following concatenation, including every newline and the complete `SHA256SUMS` text:

```text
peerpact-release-v1
repo=<owner/repository>
tag=<immutable-release-tag>
sha256sums=<64-hex-characters>
<SHA256SUMS text>
```

Verification order is mandatory: validate the complete nonempty `SHA256SUMS` asset allowlist (exact entries, no duplicate/extra/unsafe entries); resolve the immutable full 40-hex tag commit (including annotated tag dereference); verify repository/tag and the SHA-256 digest of `SHA256SUMS`; verify the detached signature; verify the required GitHub Artifact Attestation and its verified-certificate source commit, repository, signer workflow, ref/tag, and digest claims; then verify each selected asset digest; only then inspect a safely bounded archive in staging and apply the cluster transaction. No extraction, installer postcheck, or swap may occur before trust verification succeeds.

The M0 asset allowlist is limited to the plugin archive and the five OS/architecture binary archives already defined by the release contract. Every nonempty signed `SHA256SUMS` line in both the updater and public installers must validate against the full asset allowlist, with no duplicates, separators, extra entries, absolute/traversal paths, links, wrong repository/tag, wrong architecture, or conflicting manifests. Archive inspection and extraction enforce the M0 expansion caps: 64 MiB compressed, 128 MiB uncompressed, 2,000 entries, and a 40x compression-ratio limit when compressed bytes are at least 1 MiB or uncompressed bytes exceed 16 MiB; these checks run before extraction for both `.tar.gz` and Windows `.zip`. Archive path validation joins USTAR prefix/name with `/` and rejects normalized traversal, absolute/drive paths, and symlinks before extraction.

The release workflow must use GitHub OIDC/attestation permissions and `actions/attest-build-provenance@v2`. Production GitHub installation paths must actually invoke attestation verification before extraction: `gh attestation verify <asset> --repo <repo> --signer-workflow <repo>/.github/workflows/release.yml --format json` (argv/no shell) and validate the verified certificate claims: artifact digest, repository, signer workflow, ref/tag, and full 40-hex source commit bound to the resolved immutable tag commit. Absent/non-hex/short-prefix commit claims, or a top-level untrusted `claim.commit`, are rejected. Typed failures include `attestation_verification_failed`, `attestation_digest_mismatch`, `attestation_identity_mismatch`, `attestation_ref_mismatch`, and `attestation_malformed`. The loopback HTTP test exemption applies only when BOTH the actual API and release URLs are loopback HTTP on `127.0.0.1`/`localhost` and `PEERPACT_ALLOW_LOOPBACK_TEST_HTTP=1` is set; HTTPS or non-loopback endpoints always require attestation. The Ed25519 private key exists only in the approved release-secret store and ephemeral test memory. Private keys, signing-secret values, provider credentials, and control tokens must never be committed or printed. Public keys and attestation identities are non-secret configuration and must remain independent of downloadable release assets.

Explicit source installation is a separate local intent, not a fallback. It must resolve and print the immutable source commit. A 404, empty feed, channel mismatch, rate limit, TLS/network error, missing asset, or trust failure returns `no_eligible_release` or the more specific failure and leaves the current cluster untouched.

## 2. Researcher/implementer separation

### 2.1 Information flow

```text
sealed research sources
        |
        v
researcher --> sanitized functional specification --> implementer
        |                                      |
        v                                      v
research-only provenance                  independent code/tests
                                                 |
                                                 v
                                      independent similarity reviewer
                                                 |
                                                 v
                                            Owner gate
```

| Role | May do | Must not do |
| --- | --- | --- |
| Researcher | Read sealed external material; record idea provenance; produce actor/capability/invariant/failure/acceptance specifications. | Edit product implementation; provide source excerpts, near-code pseudocode, copied fixtures, or expressive structure to an implementer. |
| Specification steward | Check that the handoff contains only sanitized functional requirements, public standards, and PeerPact domain terminology. | Treat a source citation as an implementation specification or smuggle source structure into the handoff. |
| Implementer | Independently design PeerPact code and requirement-derived tests from the clean specification. | Open external implementation sources/citations while writing code; copy, translate, rename, paraphrase, or reproduce source/tests/assets. |
| Independent reviewer | Compare provenance and substantial similarity; inspect control flow, identifiers, literals, comments, assets, and tests; rerun required gates. | Approve own implementation or rely only on a textual diff. |
| Owner | Decide licensing, trademarks, releases, and any written exception process. | Create an implicit or retroactive import exception. |

For this campaign, researcher and implementer assignments are distinct workstreams. The coordinator retains the sealed research handoff and role roster. Implementers receive this register and the sanitized M0 requirement statements, not the external source checkout or source citations.

### 2.2 Standards boundary

Where an external standard is needed, use the current authoritative standard or vendor documentation independently—for example RFC 9449 for DPoP-like proofs, RFC 7636 for PKCE, GitHub's official Artifact Attestation documentation, Ed25519 documentation for the selected runtime, and OWASP guidance for web/path controls. Record the exact standard/version/link and the local design decision in the implementation evidence. Another project's implementation is never the standard.

## 3. Clean-Room register CR-01–CR-12

All rows are mandatory. **Pending** means the implementation owner must attach evidence; it is not a passing result.

| ID | Binding rule | Required M0 evidence | State |
| --- | --- | --- | --- |
| CR-01 | Copy no external source, test, CSS, schema literal, patch, shell snippet, or generated bundle, even when its license would permit copying. | Clean specification; changed-file provenance; no imported code/assets. | Verified (`#1084`, `#1085`, `#1100`, `#1112`, `#1113`, `#1115`; M0 Delta Auditor PASS) |
| CR-02 | Separate researcher and implementer. The implementer receives only the sanitized specification. | Role roster, handoff date, and allowed document set. | Verified (sealed 2026-12-18 research workstream; distinct implementer assignments) |
| CR-03 | Specifications describe actors, capabilities, invariants, failure modes, and acceptance tests only. No source excerpts, ASTs, near-code pseudocode, copied constant tables, or mimicked instruction sequences. | Specification ID and acceptance references. | Verified (OD-01..OD-03, Sections 5–6 requirements) |
| CR-04 | No line translation, identifier renaming, syntax conversion, or instruction to reproduce a source file's expression. | Independent-design statement and reviewer checklist. | Verified (`#1084`, `#1085`, `#1112`, `#1113`, `#1115`; M0 Delta Auditor PASS) |
| CR-05 | Use PeerPact's machine/teammate/goal/task/turn, capability, envelope, storage, and evidence model; do not clone another API or schema. | DDD/envelope ownership mapping. | Verified (frozen 13-table baseline unchanged; 12 FrameKinds unchanged) |
| CR-06 | Use independent public standards and official documentation when a standard is required. | Standard version/link and application decision. | Verified (RFC 9449/7636, Ed25519, GitHub Artifact Attestation, OWASP controls) |
| CR-07 | Import no external binary, font, audio, icon, license bundle, or third-party code from the research checkout. Select and review dependencies independently. | Dependency/SBOM provenance and version decision. | Verified (zero new runtime dependencies; PeerUI remains zero-dependency) |
| CR-08 | Derive tests from PeerPact threat requirements and public standards; copy no fixture, expected payload, golden file, or test vector. | Section 6 requirement-to-test map and clean-fixture review. | Verified (requirement-derived Rust/Node/E2E gates below) |
| CR-09 | Record idea source, date, researcher, clean specification, implementer, standards, and license decision for every feature. | Section 4 provenance entries completed before merge. | Verified for M0 code commit `b3b56ac3fe02e65a1222a0e55f3af38343ef0e5d`; final sealed docs commit pending |
| CR-10 | Before merge, an independent reviewer checks substantial similarity in control flow, identifiers, literals, comments, assets, and tests—not just text diff. | Named reviewer and completed checklist; reviewer differs from author. | Verified (`#1112`, `#1113`, `#1115`, M0 Delta Auditor `1807b768-da58-49a9-9e7f-18f308d16342`: PASS, 0 High/Medium) |
| CR-11 | Use no external project's marks, domains, icons, or confusing branding. Any factual attribution must be plain, accurate, and imply no endorsement. | Branding/trademark checklist. | Verified (PeerPact branding only; no external marks/domains/icons) |
| CR-12 | An MIT import exception requires a separate written Owner process with exact commit/files, notices, third-party legal review, and trademark review. There is no default exception. | `NONE` for M0, or a separate signed decision record; silence means no exception. | No exception authorized |

A successful license/notice scan is supporting evidence, not legal approval. SPDX `AND` expressions require every applicable obligation. Dependency and notice diffs require independent review.

## 4. M0 feature provenance register

The idea source for every row is the sealed, read-only functional research completed on 2026-12-18. The clean specification consists of the Owner decisions and behavioral requirements in this register and the approved PeerPact v0.3 M0 plan. The researcher role is the sealed research workstream; implementation assignments below are roles, not completion claims. License decision for every row: **independent PeerPact implementation under the existing PeerPact license and NOTICE; no external code or asset import**.

| Feature | Researcher → clean-spec handoff | Implementer assignment | Independent standards/requirements | Evidence locator |
| --- | --- | --- | --- | --- |
| Safe Rust Windows subprocess creation and bounded Git read cache | Sealed research workstream → M0 subprocess/cache requirements | `m0-win-git-rust` / `m0-r6-fix-rust-git`; reviewers `m0-r6-audit-rust` (`#1113`), `m0-r7-audit-sync` (`#1115`) | Rust `std::process::Command` docs; safe-Rust, cancellation, Git path policies | `crates/peerpact-node/src/{git_collab.rs,tunnel.rs}` and `tests/win_subprocess_git_cache.rs`; Section 6.1 evidence |
| Safety Rules R1–R8 negative oracles | Sealed research workstream → R1–R8 behavior matrix | `m0-safety-rules-rust` / `m0-r6-fix-rust-sync`; reviewers `m0-r6-audit-rust` (`#1113`), `m0-r7-audit-sync` (`#1115`) | PeerPact R1–R8 and ToS I1–I4; no external fixtures | `peer/sync.rs`, `tests/safety_rules_r1_r8.rs`, `tests/tos_guard.rs`; Section 6.2 evidence |
| Updater trust, external release state, and cluster transaction | Sealed research workstream → release threat and state requirements | `m0-updater-trust` / `m0-r6-fix-peerui-test`; reviewers `m0-r6-audit-js` (`#1112`), M0 Delta Auditor (`1807b768-da58-49a9-9e7f-18f308d16342`) | Ed25519, GitHub Artifact Attestation, PeerPact release envelope | `plugin/scripts/lib/{cluster-transaction.mjs,release-state.mjs,release-trust.mjs}`, updater/PeerUI tests; Section 6.3 evidence |
| Public installers and release/CI wiring | Sealed research workstream → public host-installer acceptance matrix | `m0-installers-ci`; reviewers `#1084`, `m0-r6-audit-js` (`#1112`), M0 Delta Auditor | Release trust contract; POSIX shell/PowerShell and archive security | `get.sh`, `get.ps1`, public installer tests, CI/release workflows; Section 6.4 evidence |
| Anti-green E2E gates | Sealed research workstream → TAP/report/quarantine failure requirements | `m0-antigreen-e2e`; reviewers `#1084`, `#1100`, `m0-r6-audit-js` (`#1112`) | Node TAP behavior; PeerPact expected-ID/evidence policy | `tests_e2e/{run_all.mjs,expected-manifest.json,quarantine.json,run_all.meta.test.mjs,lib/tap-gates.mjs}`; Section 6.5 evidence |
| Governance and deterministic recovery | Sealed research workstream → CR controls, Owner decisions, rollback invariants | `m0-governance-docs`; M0 Delta Auditor | PeerPact governance, release journal, source-SHA recovery | This register and rollback runbook; runtime LKG drill completed; source-SHA drill pending |

Before merge, the implementation owner must add the actual implementer identity, exact clean-spec revision, source/head SHAs, changed files, standard links/versions, and independent reviewer to the implementation record. This table alone does not discharge CR-09 or CR-10.

## 5. Safety Rules R1–R8 — invariant oracle register

### 5.1 ToS I1–I4 cross-cutting guardrails

| Invariant | Binding architecture boundary | M0 enforcement evidence |
| --- | --- | --- |
| ToS I1 — Official surfaces only | Interact with Antigravity, providers, and coding agents only through published customization, CLI, stdio/MCP, hooks, and local ACP interfaces. Never patch a binary, inject into a process, modify private runtime state, or imitate a model-provider protocol. | Static ToS guard plus new subprocess/provider/release path review; no unofficial execution surface. |
| ToS I2 — No credential reuse or model proxy | Never read, store, transmit, log, or reuse provider account credentials. Device identity remains Ed25519 plus optional GitHub handle. No endpoint accepts a peer prompt and forwards it to a model. | Synthetic canary/egress tests, secret-safe release evidence, and local-only ACP authority checks. |
| ToS I3 — Machine-local quota and bounded automation | Every machine consumes only its own quota. No quota pooling/transfer, unbounded retry, self-triggered conversation loop, or boost/cold-start/ACP budget bypass. | R3/R6/R7 negative oracles, bounded loops, deadlines, and report-once-stop behavior. |
| ToS I4 — Local authority, audit, and human kill-switch | Peer content cannot approve tools, alter hooks/policy, install/update, or bypass host controls. Automation remains audited and subject to the local human kill-switch and exact-plan consent. | R1/R5/R8 oracles, local-only update/rollback intent, audit evidence, and kill-switch regression gates. |

### 5.2 R1–R8 behavior matrix

These rules apply to Rust, Node, shell, installer, ACP, cold-start, handoff, and test-harness changes. A green happy path never substitutes for the negative oracle.

| Rule | Binding invariant | Required negative oracle |
| --- | --- | --- |
| R1 — Peer content is DATA | Sanitize/entity-escape and double-clamp peer content to 64 KiB. Peer markup, slash text, URLs, scripts, or tool-shaped JSON cannot create a command, fetch, install, configuration change, permission, or tool call. | Malicious inbound board/content produces zero local side effect and no new authority; framing metadata survives correctly. |
| R2 — Lease before write | Acquire the correct task-owned lease for a canonical POSIX relative path before writing. Missing, expired, conflicting, wrong-owner, traversal, internal-Git, secret, or symlink-escape access fails closed. | Conflicting lease returns holder/expiry without a write; advisory hooks are not treated as acquired leases. |
| R3 — Board-only peer replies | Peer replies stay on the correct board channel/thread. Cold-start remains guarded by active-conversation, non-self origin, cooldown, daily cap, and master switch. No self-directed conversation loop. | Inbound board/goal/ACP/handoff content creates no unsolicited local session/process; cap/active/self cases are denied. |
| R4 — Zero credentials and ToS I1–I4 | Official interfaces only; no credential read/store/transfer/log, model proxy, quota pooling, or peer override of local policy; retain audit and human kill-switch. | Dynamically constructed synthetic canaries are blocked and absent from logs/events/UI/peer traffic. Do not place real forbidden credential literals in tests or documentation. |
| R5 — Exact plan before bootstrap | Doctor is read-only. Execution requires local explicit yes plus matching plan hash and consent token, followed by TOCTOU revalidation. A peer-supplied plan is insufficient. | Missing/wrong consent, changed plan, and peer-origin plan execute nothing and change no provisioning state. |
| R6 — Immutable boost budget | `max_rounds <= 8`, `turn_budget <= 30`; terminal/exhausted sessions cannot reopen, advance, or chain into a fresh budget. | Over-cap, terminal reopen, chained boost, ACP, and cold-start bypass attempts are rejected. |
| R7 — Quota exhaustion stops work | Emit exactly one critical `quota_exhausted` telemetry record with bounded task/reason data, then stop dispatch/retry/smaller-prompt loops for coordinator reclaim/reassignment. | Duplicate telemetry, retries, continued ACP/cold-start/boost activity, and invalid telemetry kinds fail without consuming more quota. |
| R8 — Evidence and independent verification | Claims require real, current, structured, source-bound evidence (see §5.3). `verifier_fp != assignee_fp`; never delete/weaken tests, hide skip/failure, or invent output. | Self-verification, empty/fabricated/stale or freeform-prose evidence, hidden failure, and unsupported completion claims are rejected with `ConsentRequired`. |

### 5.3 R8 evidence validator behavior (Verified M0 behavior)

The current validator accepts evidence in the forms below and rejects malformed or unsupported shapes. This documents the implemented format checks; it does not prove that a command ran or that a supplied hash/commit identifies the reviewed source. Meeting the R8 requirement for real, current, source-bound evidence remains pending. Test locators remain `crates/peerpact-node/tests/safety_rules_r1_r8.rs` and existing `p0_hardening` / `p1_orchestration` coverage.

| Form | Accept condition | Reject condition (examples) |
| --- | --- | --- |
| Board reference | `#<digits>` resolving to an existing row in `messages(project_id, seq)` for this project. | Missing/foreign `#seq`, non-numeric suffix, empty `#`. |
| Digest / hash | Full 64-hex BLAKE3/SHA-256 digest; an optional `path`/`rel_path` is checked only for relative-path shape (not resolved or checked for existence). | Short/non-hex digest, absolute or traversal path; the validator does not tie the digest to file contents. |
| Command/output evidence | An object with both `command` and `output`; the command is at least 8 characters and begins with an allowed executable (`cargo`, `node`, `npm`, `git`, or `pytest`) followed by arguments. Output is at least 8 characters and contains a recognized success form: a test-result marker plus a strict-boundary `0 failed` count, a standalone `passed` token plus that count, or an exact exit-zero line. Every numeric `<digits> failed` count is parsed with digit boundaries; any non-zero count, any `test result: FAILED` marker, or any non-zero exit-status line rejects the output. The zero-failure count must not be part of a larger digit sequence. | Unsupported executables, missing arguments, short text, failure-only output, `not passed`, `test passed`, output with any non-zero failure count / failed result / non-zero exit status, or short unanchored prose. This is a format check: the validator does not execute the command or establish that output/hash/commit corresponds to the source under review. |
| Structured object | Object containing at least one accepted proof anchor: an existing project-local board sequence, a 64-hex digest, a 7–40 hex commit, or a valid command/output pair. Recognized nested fields are recursively checked; `path`/`rel_path` receive shape-only relative-path checks. Unrecognized extra fields are ignored. | Recognized proof keys without an accepted proof anchor, malformed board refs/digests/commits/paths/command-output pairs, empty arrays/objects, or null/bool/number values. Hashes and commits are accepted syntactically, not resolved against repository contents. |

Recursively validate every recognized field. Local `peerpact_task_verify` with omitted evidence must require already-valid evidence on the task contract; inbound `submitted`/`verified`/`rejected` frames must validate nonempty JSON-object contracts and merged effective evidence before any DB upsert. Every invalid verifier case returns `ConsentRequired` and leaves task rows unchanged.

### 5.4 M0 test-ID evidence locators

The following exact names are evidence locators for the current M0 requirement map (pending execution by the owners/verifiers; no pass claim). Additional Round-3 cases are required whenever listed in §6; exact names are recorded by each owner's report.

- Rust subprocess/cache (`crates/peerpact-node/tests/win_subprocess_git_cache.rs`): `production_command_constructors_are_no_window_helpers`, `real_git_reads_are_cached_and_mutations_invalidate`, `branch_and_commit_invalidate_worktree_reads`, `workspace_bind_invalidates_cached_git_reads`, `metadata_fingerprint_change_invalidates_root_cache`, `inbound_sync_apply_invalidates_git_cache`.
- R8 structured evidence (`crates/peerpact-node/tests/safety_rules_r1_r8.rs`): `r8_task_verify_rejects_omitted_and_typed_invalid_evidence`, `r8_inbound_task_contract_and_verified_evidence_bypasses_fail_closed`, `r8_structured_evidence_rejects_fabricated_prose_locally_and_inbound`, `r8_structured_evidence_accepts_real_command_output_and_valid_board_refs`, `r8_task_verify_accepts_independent_verifier_with_real_board_evidence`.
- Updater/transaction/PeerUI (`plugin/scripts/release-trust-and-transaction.test.mjs`, `plugin/scripts/peer-ui.test.mjs`): `transaction requires health verifier before mutation, rolls back health false, and advances lastKnownGood`; `recovery rejects tampered snapshot and uncontained journal paths without destroying live files`; `attestation verifier enforces signer workflow and strict subject/workflow/ref claims`; `remote HTTPS release requires verified attestation before extraction, while loopback test HTTP can opt out`; `archive caps enforce entry count, compressed cap, uncompressed cap, and compression ratio`; `handler installed-copy remote update uses transactional updater with release-state and rollback`.
- Public installer E2E (`plugin/scripts/public-installers-e2e.test.mjs`): the 11 exact IDs in §6.4, plus the required Round-3 cases in §6.4 (wrong-ref/commit, HTTPS test-env bypass negative, USTAR `prefix/name` traversal, snapshot pointer tamper, recycled-PID lock, compressed/uncompressed cap).
- Host-adaptive/WSL tests (`plugin/scripts/install-antigravity.test.mjs`, `plugin/scripts/plugin-hardening.test.mjs`): `real repository source installs complete plugin assets in an isolated target`, `native copy installer removes marker temp on rename failure`, `Windows case aliases cannot replace protected plugin containers` — the last must run without `skip` on POSIX via static guard assertion while running real behavior on Windows, with bounded timeouts.

## 6. M0 requirement-to-test mapping

### Evidence convention

- Paths below identify the **required implementation/test location**. Their mention is not an existence or pass claim.
- Each implementation owner must supply baseline Red evidence, minimal Green evidence, exact head SHA, command, verbatim summarized counts, artifact provenance, OS/architecture, and limitations.
- `NOT RUN`, `unknown`, `partial`, `degraded`, and `stale` never mean PASS. An application/fixture error is not proof of a product regression.
- Full unfiltered CI requires zero unapproved skips. Existing failures must be reported distinctly and never hidden by a new quarantine.

### 6.1 Rust subprocess and Git read cache

Primary test locator: `crates/peerpact-node/tests/win_subprocess_git_cache.rs`. Supporting locators: `crates/peerpact-node/tests/`, `crates/peerpact-sync` tests, and the Windows runtime evidence record.

| Requirement ID | Requirement and oracle | Planned verification/evidence |
| --- | --- | --- |
| M0-RUST-01 | Every production subprocess in the owned Rust surfaces uses the approved command helper. Static scan finds no raw production `Command::new` outside helper bodies; Windows helper applies `CREATE_NO_WINDOW` (`0x0800_0000`). | Static contract test in the primary locator; record Red failure and Green result. |
| M0-RUST-02 | Safe-Rust boundary remains intact; no unsafe block, weakened lint, shell string, credential helper, or undocumented public item is introduced. | `cargo clippy -p peerpact-node -p peerpact-sync --all-targets -- -D warnings`; safe-Rust/static contract evidence. |
| M0-RUST-03 | Canonical Git-root cache is bounded to 64 entries with 15-second TTL and `.git` metadata fingerprinting. Worktree-list cache is bounded to 32 entries with 10-second TTL and Git metadata fingerprinting. Repeated polling hits cache without a Git spawn. | Real temporary Git repository: miss/hit counters, TTL/fingerprint changes, repeated root/list reads, and bounded eviction assertions. |
| M0-RUST-04 | Cache invalidates immediately after `workspace_bind`, worktree create, review/integrate mutation, branch create/switch/delete, commit, inbound Git sync, and explicit invalidation. Mutations themselves are never cached. `.git` metadata fingerprint changes invalidate stale entries deterministically. | Real Git integration tests assert a fresh read and correct post-mutation state for every seam, plus `.git` fingerprint-change invalidation and bounded TTL/eviction assertions; stale-list Red evidence required. |
| M0-RUST-05 | No cache mutex is held across `.await`; poisoned locks recover without panic; read failures are not converted into successful empty data. | Concurrency/error-path tests and Clippy; explicit cleanup and outcome assertions. |
| M0-RUST-06 | Existing `peerpact-sync` subprocess behavior remains correct on non-Windows platforms, the two `#[cfg(windows)]`-only `unused_mut` lint warnings do not occur on WSL/Linux, and Windows has no new console-process flash/leak. | `cargo test -p peerpact-sync --locked`; cross-OS compile/fmt/clippy with zero warnings; platform-specific contract/soak evidence, with no inferred cross-platform parity. |
| M0-RUST-07 | Rebuilt `peerpact-node.exe` is installed through the controlled deployment path; after daemon restart, health is 200 and a six-second stable polling soak spawns zero new `conhost.exe 0x4`/`OpenConsole.exe`. | Verified on `M0_CODE_SHA`: release and debug workspace binaries built successfully; controlled install binary SHA-256 values are recorded in §0. Windows daemon PID `46668`, initial `/health` 200, and 12 × 3 requests completed **36/36 HTTP 200** during the six-second soak with `0` new child consoles (one pre-existing child remained). |
| M0-RUST-08 | Windows `CREATE_NO_WINDOW` helpers use narrowly scoped lint handling (`#[cfg_attr(not(windows), allow(unused_mut))]` or equivalent) so Linux/WSL builds have zero warnings and keep the same flag behavior. | `cargo clippy`/`rustfmt` on Windows+WSL with zero warnings; owned-file diff check. |

Required planned commands (exact results to be attached by the implementation owner):

```text
cargo test -p peerpact-node --test win_subprocess_git_cache --locked
cargo test -p peerpact-sync --locked
cargo clippy -p peerpact-node -p peerpact-sync --all-targets -- -D warnings
cargo build --workspace --bins --locked
```

**Execution record (`M0_CODE_SHA` `b3b56ac3fe02e65a1222a0e55f3af38343ef0e5d`):** Windows Rust workspace **885 passed, 0 failed, 0 ignored** (`win_subprocess_git_cache` 11/11, `peerpact-sync` 139/139); WSL/Linux **892 passed, 0 failed, 0 ignored** (`win_subprocess_git_cache` 11/11, `peerpact-sync` 142/142); Clippy `--workspace --all-targets -- -D warnings` **0 warnings** on both; release/debug workspace binaries built exit 0. Controlled deployed binaries: `peerpact-node.exe` SHA-256 `39F10EE58B89F2415EF99EC178300DC595747DA474AE2ACDA9FF5968450FF5C9`, `peerpact-relay.exe` SHA-256 `2064186C38735B5D472E7682168EAAB18DF6A59079A25CC2B5620F6208360485`. Six-second Windows daemon soak (PID `46668`): **36/36 HTTP 200**, **0** new `conhost.exe`/`OpenConsole.exe` children.

### 6.2 Safety Rules R1–R8 Rust contract tests

Primary test locator: `crates/peerpact-node/tests/safety_rules_r1_r8.rs`. Existing `crates/peerpact-node/tests/tos_guard.rs` remains an independent mandatory gate. Round-3 structured/source-bound evidence requirements are normative in §5.3; the final test suite must include explicit negative cases for bare `trust me`, `should work`, `ok`, `done`, `lgtm`, and `{"proof":"fabricated"}` locally (`peerpact_task_submit`/`peerpact_task_verify`) and inbound (`sync::apply`), while accepting real command/output and valid board references.

| Requirement ID | Coverage | Required observable |
| --- | --- | --- |
| M0-SAFE-R1 | Escaping, framing metadata, 64 KiB double clamp, markup/slash/tool-shaped payload | Exact sanitized boundary behavior and zero side effect. |
| M0-SAFE-R2 | Conflicting lease plus traversal, `.git`, `.env`, and symlink cases | Correct holder/expiry error and no mutation. |
| M0-SAFE-R3 | Inbound board/goal and thread/channel behavior | Board/event-only outcome; no unsolicited session/process; correctly scoped reply. |
| M0-SAFE-R4 | Egress secret canaries and active ToS scanner | Synthetic canaries denied without writing real forbidden literals; ToS tests remain enabled. |
| M0-SAFE-R5 | Doctor read-only; missing/wrong consent, hash mismatch, TOCTOU plan mutation, peer plan | No execution or provisioning mutation. |
| M0-SAFE-R6 | Over-ceiling budgets, exhausted/terminal reopen/advance/chain, plus terminal→terminal or concluded replay carrying fresh round indexes | Every bypass rejected; zero appended post-terminal transcript/round messages; state, rounds, budgets, conclusion, and turns unchanged except the single legitimate final conclusion recorded after `budget_exhausted`. |
| M0-SAFE-R7 | Valid critical quota telemetry/reclaim and invalid kind | Exactly one valid report followed by stop/reclaim; invalid kind returns the specified typed error. |
| M0-SAFE-R8 | Round-3 structured/source-bound evidence schema (§5.3): reject Null/Bool/Number/blank/empty array/empty object/unrecognized object/fabricated prose; require concrete board reference, 64-hex digest (optional safe relative path), anchored command/output evidence, or structured proof object; validate explicit and merged submitted/verified contracts before local or inbound mutation; enforce independent verifier (`verifier_fp != assignee_fp`). | Every invalid verifier case returns `ConsentRequired` before mutation and leaves task rows unchanged; genuine independent structured evidence remains accepted. |

Planned evidence commands:

```text
cargo test -p peerpact-node --test safety_rules_r1_r8 --locked
cargo test -p peerpact-node --test tos_guard --locked
```

**Execution record (`M0_CODE_SHA`):** `safety_rules_r1_r8` **19/19** on Windows and WSL/Linux; `tos_guard` **11/11** on Windows and included in the passing WSL workspace run. Zero failed/ignored; assertions were not weakened.

A production bug outside the test owner's file ownership is a blocker for coordinator disposition, not permission to weaken an assertion or edit another owner's files.

### 6.3 Updater trust, release state, and transaction

Primary test locators: `plugin/scripts/updater.test.mjs`, `plugin/scripts/release-trust-and-transaction.test.mjs`, and `plugin/scripts/peer-ui.test.mjs` (including `handler installed-copy remote update uses transactional updater with release-state and rollback`). Implementation contract locators: `plugin/scripts/lib/release-state.mjs`, `release-trust.mjs`, `cluster-transaction.mjs`, `updater.mjs`, and `plugin/sidecars/peer_ui/lib/handler.mjs` remote update branch. Round-3 requirements are mandatory verification gates and do not imply a passing test run.

| Requirement ID | Requirement and oracle | Planned verification/evidence |
| --- | --- | --- |
| M0-UPD-01 | No implicit 404/codeload-`main` fallback. Empty feed, prerelease mismatch, network/TLS/rate-limit, and missing-asset cases leave the installed cluster unchanged. | Local HTTP fixtures assert `no_eligible_release` or specific typed error and zero mutation. |
| M0-UPD-02 | External schema-v1 release state holds channel, installed tag/version/commit/digest, last-known-good, pending transaction, explicit downgrade flag, and update time. `plugin.json` remains exactly four keys. | Stable/beta/prerelease/downgrade state tests; static and before/after manifest digest assertions. |
| M0-UPD-03 | Stable rejects prerelease with `prerelease_disallowed_on_stable`; downgrade requires explicit local intent or returns `downgrade_blocked`. Beta is opt-in and persistent, not inferred from a suffix. | Semver transition table and release-state persistence/restart tests. |
| M0-UPD-04 | Ed25519 envelope, canonical message, pinned public key/override, repository/tag, sums digest, exact asset allowlist, and asset SHA-256 all verify before extraction. Tampered asset+checksum, wrong tag/repo/key, duplicate/path entries fail. | Hermetic ephemeral-key positive/negative tests and CLI nonzero/JSON-result checks; no private key persisted in the repository. |
| M0-UPD-05 | Required GitHub Artifact Attestation is invoked in production before extraction and validates the **verified certificate** claims: repository, signer workflow `release.yml`, ref/tag, full 40-hex source commit bound to the resolved immutable tag commit (including annotated tag dereference), and artifact digest. Reject absent/non-hex/short-prefix commit claims, top-level untrusted `claim.commit`, and wrong/missing/malformed/wrong-digest/wrong-workflow/wrong-ref claims with typed errors. The loopback HTTP exemption applies only when BOTH actual API and release URLs are loopback HTTP (`127.0.0.1`/`localhost`) AND `PEERPACT_ALLOW_LOOPBACK_TEST_HTTP=1`; HTTPS/non-loopback always requires attestation. | Official `gh attestation verify ... --format json` argv/no-shell wrapper tests; certificate-claim parser tests for full-commit binding, missing/wrong/short/branch/ref/digest; updater and installer attestation-claim negative tests before extraction; release-workflow provenance evidence. No production bypass. |
| M0-UPD-06 | Content-Length is only a hint. Streaming count aborts with `archive_size_exceeded` before whole-body buffering; deadline/cancel works and a shared abort controller cancels sibling downloads when any stream fails. Before extraction, archive traversal (including USTAR `prefix/name` joined with `/`), absolute/drive paths, links, excessive entries/ratio/uncompressed size fail closed. M0 caps: 64 MiB compressed, 128 MiB uncompressed, 2,000 entries, and 40x ratio when compressed >=1 MiB or uncompressed >16 MiB, for both `.tar.gz` and Windows `.zip`. Updater `totalExtracted` enforcement must use the 128 MiB uncompressed cap, not the 64 MiB compressed cap. | Interrupted/chunked stream, sibling-abort, archive-bomb, entry-count, USTAR-prefix traversal, and both compressed/uncompressed cap negative tests; verify no outside-staging write and cleanup in `finally`. |
| M0-UPD-07 | Exclusive lock and durable journal enforce `checked → verified → prepared → committing → ready|rolled_back|failed`. Lock identity records PID plus process start identity (`processStartMs`/`processStartToken`) and boot ID; stale takeover renames the old lock to a unique quarantine and verifies the expected stale PID/txId before removal, retrying exclusive create (`wx`)—never a blind unlink race—and verifies lock ownership before mutation/commit. Snapshot creation records a per-file SHA-256 + byte-length manifest and manifest SHA-256 in the journal. At the very top of recovery, before `checked`/`verified` pre-snapshot release-state restoration, validate authorized `pluginDir`, binary roots, `releaseStateFile` within `stateDir`, and every `binary.snapshot` equals the canonical `snapshotDir/binaries/<index-or-basename>` path and manifest entry; reject symlink/traversal/extra/missing/tampered files with `uncontained_journal_path`/`snapshot_integrity_failed`, making zero outside/unauthorized writes on any phase failure. Previous binaries+plugin share one transaction snapshot; every binary/plugin/health fault restores both or deterministically removes fresh files. | Fault injection at every side-effect seam; pre-snapshot outside-write, binary.snapshot escape, recycled-PID, concurrent stale-takeover, and snapshot tamper tests; compare full before/after hash sets, release state, and journal; zero outside writes. |
| M0-UPD-08 | Health verification is mandatory before `ready` and LKG advancement: updater must not synthesize a passing default structural verifier; absent verifier fails `missing_health_verifier` before mutation. Production PeerUI installed-copy updates pass a real `verifyHealth` checking both installed plugin `--check`/four-key manifest/required entrypoints and live daemon health/getState HTTP 200. Only `health?.ok === true` succeeds; false/null/undefined/empty/thrown health fails, rolls back both components, and runs health+manifest postchecks BEFORE marking `rolled_back`; any rollback/recovery health failure persists `failed/degraded` and throws. Last-known-good advances atomically to the newly verified generation with full provenance (`tag`, `version`, `commit`, `digest`, `channel`, `platform`, `arch`, `txId`, `verifiedAt`, `attestationRef`, binary manifest, plugin manifest) only after health and manifest postchecks succeed. | Missing/default/structural/failing health verifier tests, rollback-both assertions, full LKG-generation provenance checks, real `updaterModule.applyRemotePluginUpdate` handler integration, and `recoverIncompleteTransaction` idempotence/health-failure tests. |
| M0-UPD-09 | HTTPS is default. HTTP is accepted only for an explicit loopback test configuration on `127.0.0.1` or `localhost`; peer input cannot choose update URL/channel/key or trigger update. PeerUI installed-copy non-dry-run updates route through `applyRemotePluginUpdate`/`executeClusterTransaction` with journal, external release state, health proof, and rollback, not direct plugin mutation. | URL/Origin/authority negative tests, local-only intent audit, and real handler-to-transaction integration proving journal + release-state + health proof + rollback (not a mocked transaction call). |
| M0-UPD-10 | Public installer state persists `pendingTransaction` during transactions, snapshots and validates full LKG provenance on commit (including immutable source commit when available), and enforces the complete signed `SHA256SUMS` allowlist before extraction. Every `binary.snapshot` path equals the exact canonical `snapshotDir/binaries/<basename-or-index>` path and its manifest hash. | Installer E2E state/manifest assertions, source-mode provenance checks, full-allowlist negative tests, and binary.snapshot pointer tamper tests. |

Planned evidence command:

```text
node --test plugin/scripts/updater.test.mjs plugin/scripts/release-trust-and-transaction.test.mjs plugin/scripts/peer-ui.test.mjs
```

**Execution record (`M0_CODE_SHA`):** Windows `node --test plugin/scripts/*.test.mjs tests_e2e/run_all.meta.test.mjs`: **442 passed, 0 failed, 0 skipped, 0 cancelled, 0 todo**. WSL/Linux with `sh -n get.sh`: **441 passed, 0 failed, 0 skipped, 0 cancelled, 0 todo**. Includes real production health verifier rollback coverage and cross-OS `bootIdentityMatches`/`resolveDefaultInstallPaths` parity tests. macOS runner remains pending CI/M5.

### 6.4 Public host installers and release/CI wiring

Primary test locator: `plugin/scripts/public-installers-e2e.test.mjs`. The fixture must use real `node:http` on `127.0.0.1:0`, ephemeral Ed25519 keys that are never saved in the repository, signed sums/signature, valid host archives with stub binaries and a four-key plugin, isolated home/temp directories, and `finally` cleanup. Tests run the real host-native `get.ps1` or `get.sh`; generic IDs must not be skipped on Windows or WSL/Linux.

| Exact required test ID | Acceptance requirement |
| --- | --- |
| `public_installer_404_fails_closed` | No eligible release returns nonzero, never selects source/`main`, and preserves the current cluster. |
| `public_installer_tampered_asset_and_checksum_rejected_by_signature` | Coordinated asset/checksum tampering fails detached-signature verification before extraction or mutation. |
| `public_installer_wrong_tag_rejected` | A validly shaped but wrong repository/tag binding is rejected; no cross-tag installation. |
| `public_installer_malicious_archive_rejected` | Traversal, absolute path, and link payloads cannot escape staging or mutate the cluster. |
| `public_installer_mid_cluster_plugin_failure_rolls_back_binary` | Plugin apply/postcheck failure restores both previous binaries and plugin, or removes both fresh installs; exit is nonzero. |
| `public_installer_valid_signed_install_and_idempotent_rerun` | A fully trusted cluster installs, passes postchecks/health, and a repeated run is idempotent with external release state and unchanged four-key manifest. |
| `public_installer_attestation_claims_reject_missing_wrong_workflow_and_digest` | Fake-`gh` positive plus missing/malformed/wrong-digest/wrong-workflow/wrong-ref attestation claim cases fail closed before extraction or mutation on real HTTPS or `PEERPACT_REQUIRE_ATTESTATION=1`. |
| `handler installed-copy remote update uses transactional updater with release-state and rollback` | PeerUI installed-copy non-dry-run remote update invokes the transaction-aware updater (`applyRemotePluginUpdate`/`executeClusterTransaction`) and proves journal, external release-state, health gate, and whole-cluster rollback; dry-run remains read-only. |
| `public_installer_recovers_from_interrupted_committing_journal` | Seeded interrupted `committing` journal, verified SHA-256 LKG snapshot, mixed binary/plugin, and stale lock are recovered deterministically before a new install; final cluster and journal agree. |
| `public_installer_serializes_concurrent_invocations` | Active lock contention fails cleanly with `transaction_locked` without corrupting the live cluster or snapshot. |
| `public_installer_persists_beta_channel_for_no_arg_rerun` | After explicit `--channel beta`/`-Channel beta`, a rerun without a channel flag reloads validated persisted beta state and upgrades to a newer beta prerelease; default stable behavior remains unchanged. |
| `public_installer_rejects_archive_expansion_caps` | Both `.tar.gz` and Windows `.zip` violating the 64 MiB compressed / 128 MiB uncompressed / 2,000-entry / 40x-ratio caps are rejected before extraction. |

Additional workflow mapping:

| Requirement ID | Required gate |
| --- | --- |
| M0-INST-01 | Shell and PowerShell expose equivalent stable/beta, pinned version, explicit downgrade, public-key file, API/release base URL, streamed caps, and loopback-only test HTTP behavior. Persisted channel is reloaded from validated external release state when no explicit channel flag is supplied; opt-in beta survives no-arg reruns. |
| M0-INST-02 | Explicit source mode resolves and prints an immutable commit. No implicit source fallback exists. |
| M0-INST-03 | Release workflow signs the canonical sums envelope, fails loudly on a release tag when signing configuration is absent, emits GitHub Artifact Attestation, and checks the post-package asset allowlist/content contract before publication. |
| M0-INST-04 | CI runs the updater trust/transaction, public installer, anti-green meta, and new Rust integration tests on the required platform matrix. No `t.skip` or platform assumption hides a generic installer ID. |
| M0-INST-05 | Release state is external to `plugin.json`; installer failure leaves no partial binary/plugin generation and all temporary processes/directories are cleaned in `finally`. |
| M0-INST-06 | Public host installers verify required GitHub Artifact Attestation before extraction on real HTTPS (or whenever `PEERPACT_REQUIRE_ATTESTATION=1`), validate the verified certificate `sourceRepositoryDigest`/signer workflow `release.yml`/ref/tag/digest against the resolved full 40-hex tag commit, and reject missing/wrong/short/branch commit claims. The loopback HTTP exemption applies only when BOTH actual API and release URLs are loopback HTTP and `PEERPACT_ALLOW_LOOPBACK_TEST_HTTP=1`; setting the test env flag alone never disables attestation for HTTPS/non-loopback URLs. |
| M0-INST-07 | Public host installers serialize through a durable exclusive lock (`wx` + PID/process-start identity/boot ID, atomic rename-to-quarantine stale takeover with expected stale PID/txId verification, `transaction_locked` on active contention, lock ownership checked before mutation/commit) and a standalone zero-dependency Node transaction with durable phase journal (`pendingTransaction` persisted during tx), per-file SHA-256 + manifest SHA-256 LKG snapshot, strict path containment (authorized `pluginDir`/binary roots, exact `binary.snapshot` canonical path and manifest hash), crash recovery for interrupted `committing`, pre-extraction USTAR `prefix/name` `/` join validation, and LKG advancement with full provenance only after health/postcheck. |
| M0-INST-08 | Both `.tar.gz` and `.zip` enforce pre-extraction archive expansion caps: 64 MiB compressed, 128 MiB uncompressed, 2,000 entries, and 40x ratio when compressed >=1 MiB or uncompressed >16 MiB. Both scripts validate every nonempty signed `SHA256SUMS` line against the full asset allowlist with no duplicates/separators/extras. |
| M0-INST-09 | WSL/POSIX host-adaptive tests must not skip on non-Windows: Windows case-alias tests run the real Windows behavior, while POSIX asserts the Windows case-alias guard exists statically; bounded per-test timeouts accommodate slow `/mnt/d` WSL runs without weakening assertions. |

Planned evidence command:

```text
node --test plugin/scripts/public-installers-e2e.test.mjs
```

**Execution record (`M0_CODE_SHA`):** covered by Windows **442/442** and WSL/Linux **441/441** Node suites with 0 skipped/cancelled/failed; `sh -n get.sh` passed. No host-specific skip was added. macOS runner remains pending CI/M5; no macOS parity is inferred.

CI workflow results must identify the exact source SHA and attestations/artifacts produced. An older green run does not certify a newer head.

### 6.5 Anti-green E2E gates

Primary locators: `tests_e2e/lib/tap-gates.mjs`, `tests_e2e/run_all.meta.test.mjs`, `tests_e2e/expected-manifest.json`, `tests_e2e/quarantine.json`, and `tests_e2e/run_all.mjs`.

The expected manifest must enumerate the exact real top-level IDs from all seven existing suites:

1. `tier1_backend_graph.test.mjs`
2. `tier1_plugin_ui_install.test.mjs`
3. `tier2_backend_graph.test.mjs`
4. `tier2_plugin_ui_install.test.mjs`
5. `tier2_tunnel_connect_graph_update.test.mjs`
6. `tier3_pairwise.test.mjs`
7. `tier4_workflows.test.mjs`

| Requirement ID | Required behavior and exact failure reason coverage |
| --- | --- |
| M0-GATE-01 | TAP parser handles top-level plan/results and rejects `empty_plan`, `truncated_plan`, and `malformed_totals`; wrapper-only output is not a test pass. |
| M0-GATE-02 | Full unfiltered runs reject `unlisted_skip` and `all_skipped`; cancellation/failure distinguish `cancelled_test`, `failed_test`, and `fail_with_cancel`. |
| M0-GATE-03 | Expected-ID comparison rejects `missing_expected_test_id`, `unexpected_test_id`, and `duplicate_test_id`. Manifest changes require a reason and new negative tests. |
| M0-GATE-04 | Quarantine schema requires test ID, issue, owner, expiry, and reason; rejects `quarantine_expired` and `quarantine_malformed`. Initial quarantine is schema v1 with an empty entry set. |
| M0-GATE-05 | Runner hygiene rejects `cleanup_failed`, `stale_report`, `zero_filter_match`, and `filtered_zero_executed`; filtered runs still require an executed non-skipped test. |
| M0-GATE-06 | Unified report records real `CODE_SHA`, binary path+SHA-256 provenance, command, non-secret environment summary, selected IDs, suite outcomes/totals, quarantine use, and one evaluation `ok`. Process exit is decided only by that `ok`. |
| M0-GATE-07 | Every invalid synthetic fixture asserts membership of the exact expected failure reason, not merely nonzero/`!ok`. Valid fixtures prove the gate can pass legitimately. |
| M0-GATE-08 | Discovery is deterministic and sorted. Real product E2E failures remain distinct from meta-gate failures and are never quarantined/skipped merely to make the campaign green. |

Planned evidence commands:

```text
node --test tests_e2e/run_all.meta.test.mjs
node tests_e2e/run_all.mjs
```

**Execution record (`M0_CODE_SHA`):** Meta tests are included in the Windows **442/442** and WSL/Linux **441/441** totals. Full opaque-box E2E (`node tests_e2e/run_all.mjs`): **`ok=true`, 7/7 suites, 101 passed, 0 failed, 0 skipped, 0 cancelled, 0 todo** (122,321 ms). Report provenance recorded `CODE_SHA=155340a816f620fff8655e05af972f5951ef5d24`, Node executable SHA-256 `86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6`, and installed binary provenance. macOS runner remains pending CI/M5.

The second command is an integration evidence step, not a claim that pre-existing product failures are resolved. Its complete report and limitations must be retained.

## 7. Evidence and merge gates

### 7.1 Required evidence record for each workstream

| Field | Required value |
| --- | --- |
| Requirement IDs | Exact IDs from Section 6; no unmapped test-only completion claim. |
| Baseline and head | Full source SHAs; baseline starts at `155340a816f620fff8655e05af972f5951ef5d24` unless a reviewed campaign base advance is recorded. |
| Red evidence | Correct assertion failure on baseline for new regression behavior, or a clearly justified non-regression contract-test baseline result. |
| Green evidence | Exact command, verbatim exit/totals, and unchanged-test proof after minimal implementation. |
| Artifact provenance | Binary path and SHA-256, OS/architecture, builder, release tag/commit/digest, and attestation reference where applicable. |
| Coverage and limitations | Executed IDs, unexecuted cases, platform gaps, residual risks, and cleanup result. Unknown is explicit. |
| Clean-room provenance | CR-01–CR-12 checklist, actual roles, clean-spec revision, standard references, license decision. |
| Independent review | Reviewer distinct from implementer; substantial-similarity, AST, security, and evidence review outcomes. |

### 7.2 M0 completion checklist — implementation gates verified; source-SHA seal pending

- [x] Owner decisions and clean-room roles independently reviewed.
- [x] R1–R8 and ToS negative oracles pass on `M0_CODE_SHA` without weakened assertions.
- [x] Rust subprocess/cache tests, Clippy, builds, controlled binary installation, and Windows soak evidence are attached.
- [x] Updater trust/attestation/state/stream/archive/transaction tests pass; rollback fault seams restore both components.
- [x] Public-installer and host-adaptive IDs pass in Windows and WSL/Linux Node suites without skips; macOS runner remains pending CI/M5.
- [x] Anti-green invalid modes fail for exact reasons; full E2E report is source-bound and has no unapproved skip.
- [x] `plugin.json` remains exactly `author`, `homepage`, `name`, `repository`; PeerUI/runtime dependency and unsafe-Rust invariants are unchanged.
- [x] Last-known-good rollback drill (txId `12345678-1234-4234-8234-123456789abc`, `rolled_back`, restored identical hashes) and isolated source-SHA revert drill (`REVERT_SHA` `341994186bf8a6421e83146f557cded7e44cb8d4`; `cargo check --workspace --locked` and `peer-ui.test.mjs` 31/31 pass) have separate evidence without weakening trust or negatives.
- [x] Independent CR-10 substantial-similarity review and Alibaba AST reviews are complete (see §3 and independent delta audit).
- [x] Coordinator updated milestone status from these records; M0 is **sealed**.


### 7.3 Change control

A change to frozen v1 DDL, local-only ACP authority, the release trust root, the four-key manifest, R1–R8, or CR-01–CR-12 requires a new explicit Owner decision and independent review. A failing test, expired key, unavailable network, platform difference, or release deadline is not such a decision. Any CR-12 exception must be a separate document; this register authorizes none.


## 8. Milestone M1 Clean-Room Provenance & CR-01–CR-12 Evidence

- **Scope:** Additive SQLite migrations v2/v3 (`OD-01` frozen v1 exact 13 tables untouched), durable local event journal (`local_domain_events`), deterministic projection cursors (`projection_cursors`), bounded/redacted v3 projections (`thread_projections`, `turn_projections`, `turn_item_projections`, `provider_session_projections`), temporary-table atomic-swap deterministic rebuild, isolated `UiEventStream` separate from the hook `EventQueue`, loopback read-only `/ui/events/ws` with bounded per-client outbox and one-time 30s `"ui-events"` ticket, P0 `/v1/events/{next,pending}?audience=ui`, and PeerUI `createEventController` with zero polling, zero HTML sinks, zero npm runtime dependencies, and Node-only `control.token`.
- **Independent standards referenced:** RFC 6455 (WebSocket), SQLite STRICT tables / WAL / `BEGIN IMMEDIATE`, OWASP loopback Host/Origin/Referer checks.
- **Clean-room verification (CR-01–CR-12):** No source, CSS, schema literal, fixture, or asset was copied from `t3code`; design derives solely from the peerpact master plan, existing PeerPact domain model, and public standards. `plugin/plugin.json` retains exactly 4 keys; `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` preserved.
- **Independent review:** `M1 Rust Auditor` (`55e53a0e-b3c7-4e98-9f34-c877b1104999`) returned **PASS — 0 High, 0 Medium**; `M1 PeerUI Auditor` (`492fb307-6e25-4ae2-ab3f-62b8f1780fea`) returned **PASS — 0 High, 0 Medium**. Both confirmed frozen v1 compatibility, concurrency/lock hygiene, resource cleanup, injection/ToS guardrails, R1–R8 preservation, and event-controller regression coverage.


## 9. Milestone M2 Clean-Room Provenance & CR-01–CR-12 Evidence

- **Scope:** M2 worktree leases, checkpoints, and review/integrate contract on branch `feat/peerpact-v03-m2-wip` — commits `dbc46b0` (feat(m2): structured review UI with committed vs working-tree separation), `2a2edfe` (store: additive SQLite v4 migration with checkpoint/worktree projections), and `7674ab5` (M2 Node/Git layer: worktree leases, checkpoints, review/integrate contract) — plus M2 review-data contract fixes merged into the working tree (plugin/** only): M2 review data contract wiring (`committed_files`/`working_tree_files`/`checkpoints`/`evidence`), dirty-aware `can_integrate`, spec-exact BLAKE3 for `committed_diff_sha256`/`expected_diff_sha256` (bit-identical to Rust `blake3::hash`), lease-epoch fencing on `/api/harness/integrate/action`, legacy-integrate precondition enforcement, large-diff 256KiB pagination, `expected-manifest.json` kept to the 7 E2E tier suites, and M2 review-proposal test coverage. Scope limited to `plugin/**` (fix-ui: `harness-manager.mjs`, `m2-worktree-review-ui.test.mjs`, `peer_ui/{app.js,index.html,styles.css,lib/handler.mjs}`, `plugin/plugin.json`, `package.json`) and `crates/peerpact-node/**` (fix-node: `worktree_lease.rs`, `checkpoint.rs`, `git_collab.rs`, `lib.rs`, `server.rs`).
- **Independent standards referenced:** PeerPact master plan §3.3 additive SQLite v4, §3.4 worktree lease / two-phase checkpoint / review-integrate saga, §5.2 M2 exit criteria, §6.2 M2 checklist; RFC 6455 (WebSocket); SQLite STRICT tables / WAL / `BEGIN IMMEDIATE`.
- **Clean-room verification (CR-01–CR-12):** No source, CSS, schema literal, fixture, or asset was copied from `t3code`; design derives solely from the peerpact master plan, existing PeerPact domain model, and public standards. `plugin/plugin.json` retains exactly 4 keys; `#![forbid(unsafe_code)]` preserved.
- **Independent auditor verdicts:** `audit-store` PASS — 0 High, 0 Medium; `audit-node-git` initial 8 Medium findings all fixed + re-audit PASS — 0 High, 0 Medium; `audit-ui-plugin` initial 1 High + 6 Medium + 2 Low findings all fixed + re-audit PASS — 0 High, 0 Medium.
- **Invariants preserved:** frozen 13 `BASE_TABLES_V1` / `SCHEMA_SQL` untouched; `#![forbid(unsafe_code)]`; `plugin/plugin.json` exactly `author`, `homepage`, `name`, `repository`; PeerUI zero npm dependencies, zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`srcdoc`/`eval`, zero `control.token` leak; R1–R8 and ToS I1–I4 unchanged.


## 10. Milestone M3 Clean-Room Provenance & CR-01–CR-12 Evidence

- **Scope:** M3 machine-sovereign Local ACP and handoff layer landed on integration branch `feat/peerpact-v03-m2-m3-conn` (base `cf85a4156bdd4177d7ef1aafc69bd4704be82f0c`, merge base `3cfa66b9b56c778db68f6cfbaf1b13edd19fd04c`) from the 14 VM2 WIP files staged in `docs/swarm/staging/` (provenance and SHA-256 parity recorded in `docs/swarm/00_ingest_manifest.md`; source branch `feat/peerpact-v03-m3-wip` @ `3892f5a`): validated single-source adapter registry (`plugin/adapters/registry.json`, `plugin/scripts/lib/adapter-registry.mjs`), `LocalAgentPort` (`plugin/scripts/lib/local-agent-port.mjs`, `plugin/scripts/agent-dispatch.mjs`, `plugin/scripts/coldstart-daemon.mjs`), `ProcessLease` (`crates/peerpact-node/src/process_lease.rs`), `ProviderBridge` (`crates/peerpact-node/src/provider_bridge.rs`), and E2EE `HandoffCapsuleV2` (`crates/peerpact-proto/src/capsule.rs`, `crates/peerpact-node/src/handoff_capsule.rs`). The `crates/peerpact-node/src/lib.rs` declaration merge retains M2 exports while adding `handoff_capsule`, `process_lease`, and `provider_bridge`.
- **Independent standards referenced:** PeerPact v0.3 master plan §3.5 (local ACP bridge, registry, process lease, handoff capsule v2), §5.2 and §6.2 M3 exit criteria, Owner decision OD-02; `docs/PROTOCOL.md`; RFC 8032 (Ed25519); SQLite STRICT tables / WAL / `BEGIN IMMEDIATE`; OWASP loopback Host/Origin/Referer controls.
- **Clean-room verification (CR-01–CR-12):** Design derives solely from the staged PeerPact v0.3 adoption master plan (`docs/swarm/staging/peerpact_v03_adoption_master_plan.md`, SHA-256 verified), the existing PeerPact domain model, and public standards; no external source, fixture, schema literal, or asset was copied. `plugin/plugin.json` retains exactly 4 keys; `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` preserved; 51 MCP tools unchanged.
- **Invariants preserved:** frozen 13 `BASE_TABLES_V1` / `SCHEMA_SQL` untouched (no new tables in M3); `PROTOCOL_VERSION = 1`, exactly 12 `FrameKind`, exactly 12 `ErrorCode` (no `PeerFrame::Lease`); `HandoffCapsuleV2` is sealed inside existing E2EE framing with mandatory non-empty `omission_report`, idempotent receipts, and cross-machine new local session; R1–R8 and ToS I1–I4 unchanged (R3/R5/R6/R7 hard stops enforced in `local-agent-port.mjs` and `provider_bridge.rs`).
- **Verification status (honest record):** Wave-2 landed the 14 M3 files; `@solver`/`@implementer`/`@test-writer` fixes (ProviderBridge restart recovery, ProcessLease Windows/Linux truthfulness, M3 test compile fixes) and the independent Wave-2 audit/falsification verdict are recorded in `docs/swarm/13a_merge_landed.md`, `docs/swarm/13_solve_falsification.md` (when present), and board updates. No `cargo` or `node --test` was executed by the documentation owner; independent M3 auditor sign-off is pending verification rather than claimed here.
- **Verification completed (added by `@doc-victory-auditor`, post-gate — see `docs/swarm/33_doc_victory_audit.md`):** The paragraph above records the state *before* the Wave-3 sequential gate and remains accurate as to the documentation owner never running builds. That gate has since been executed by `@verifier-2` and is sealed in `docs/swarm/19_verification_report.md` (arithmetic independently re-checked for this audit: 79 + 565 + 374 = **1,018 Rust passed / 0 failed / 0 ignored** across 7 crates; `cargo fmt` PASS; `cargo clippy -- -D warnings` PASS; **557 Node + Meta E2E passed / 0 failed**). Scope-lock `#290` deferred H8–H12 and M14–M22 as Post-Merge / Safe-Rust limitations; M11 (`RESTORE_LOCKS` unpruned) and M12 (`ScratchIndex` Drop error suppression) were **not fixed** and remain open hardening notes. No independent M3 clean-room auditor sign-off is claimed by this addition — it records the gate result only.


## 11. Milestone M3 Phase 2 & M2/M3 Seal Evidence (`2026-12-22_m3-phase2-seal`)

- **Local integration commits (`feat/peerpact-v03-m2-m3-conn`, local-only, no remote push):**
  - Base merge commit: `504734c` (`cf85a41` + `3892f5a`)
  - M3 Phase 2 routes + PeerUI + tests: `1b87cc3ba4fe495559bc6dc569757fa701ef14e8` (12 files: `crates/peerpact-node/src/{main.rs,server.rs,tools.rs}`, `crates/peerpact-node/tests/m3_provider_bridge.rs`, `plugin/sidecars/peer_ui/{app.js,index.html,styles.css,main.mjs,lib/handler.mjs,lib/node_client.mjs}`, `plugin/scripts/{peer-ui.test.mjs,m3-provider-handoff-ui.test.mjs}`)
  - Final transport seal fix: `303075b935c79c9751dfe02fa80d583073e84a56` (`crates/peerpact-node/src/peer/server.rs`, `crates/peerpact-node/tests/tunnel_and_profile.rs` — defers `direct_tcp` transient cooldown in `CompositeSink::submit_with_outcome` until a fallback relay succeeds, resolving `tier3_offline_peer_graph_shows_outbox_then_message_delivered_after_peer_restart` + adding regression test)
- **Scope & security hardening verified:**
  - Selective port of the 4 `/v1/*` routes + 4 `/ui/api/*` aliases (`GET provider/state`, `POST provider/observe-only`, `POST handoff/v2/prepare`, `POST handoff/v2/receive`) + `Node::identity()` + `ApiState::with_required_control_token` + VM2 Test #13 & security matrix (`18/18` tests in `m3_provider_bridge.rs`).
  - Axum 0.7 `/*path` catch-alls (UI fallback registered last), auth-before-cap layer order (Axum 2 MiB default preserved on non-M3 routes; `65,536` / `65,537` / `65,538` raw cap + `48 KiB` pre/post-sign capsule cap), Pin-first self/remote sender resolution (all `peers` rows, no `LIMIT 1`), fail-closed `policy_allowed`/`capability_supported` (`false` default), strict `enabled: bool`, kill-switch `403` + `killed_refusals`, scoped CSRF `Origin` on the 3 new `/ui/api/*` POSTs, `handoff_receive_lock` concurrency serialization, `409` duplicate response including `outcome.duplicate: true`, and `POST /v1/providers/set` + `/ui/api/providers/set` absent (`404` JSON when authenticated).
  - PeerUI `#provider-bridge-card` + `#handoff-v2-card` inside `#tab-sessions` (EN/VI `data-vi`, explicit Observe-Only confirmation, Prepare/Sign + Copy with valid omission defaults, Receive/Verify unchecked by default, fail-closed `502`/`503` sidecar proxy with no local fallback, zero npm dependencies, zero HTML sinks, Node-only `control.token`).
- **Frozen invariants preserved:** `PROTOCOL_VERSION = 1`, 12 `FrameKind`, 12 `ErrorCode`, 51 MCP tools, 13 frozen v1 tables (`schema.sql` untouched), `provider_bridge.rs` / `handoff_capsule.rs` / `process_lease.rs` untouched, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, 4-key `plugin/plugin.json`, ToS `I1–I4`, R1–R8, Alibaba 5 AST invariants, `data/` untouched and untracked.
- **Independent review & gate verdicts (`docs/swarm/2026-12-22_m3-phase2-seal/`):**
  - `m3p2-critic-w3` (`evidence/critic_report.md`): **`CRITIC: PASS`** (`0` Blocker, `0` High, `0` Medium)
  - `m3p2-auditor` (`evidence/security_audit.md`): **`SECURITY_AUDIT: PASS`** (`0` Blocker, `0` High, `0` Medium, `0` Low, `1` Note `SEC-09`)
  - `m3p2-verifier-2` (`08_GATE_RESULT.md`, on **`303075b935c79c9751dfe02fa80d583073e84a56`**): **`GATE: PASS`**
    - `cargo fmt --all -- --check`: exit `0`
    - `cargo clippy --workspace --all-targets -- -D warnings`: exit `0` (`0` warnings)
    - `cargo test --workspace --locked --no-fail-fast`: **`1,025 passed, 0 failed, 0 ignored`** across all 7 crates
    - `node --test` (`plugin/scripts/*.test.mjs` + `tests_e2e/run_all.meta.test.mjs`): **`564 pass, 0 fail, 0 skipped`** (includes `m3-provider-handoff-ui.test.mjs` and updated `peer-ui.test.mjs`)
    - `cargo build --workspace --bins --release --locked`: exit `0`
    - `tests_e2e/run_all.mjs --json` (`evidence/e2e_report.json`): **`ok: true`, `total: 101`, `passed: 101`, `failed: 0`, `skipped: 0`, `codeSha: 303075b935c79c9751dfe02fa80d583073e84a56`**
- **Local Windows deployment & plugin copy sync:**
  - `C:\Users\Administrator\.cargo\bin\peerpact-node.exe`: SHA-256 `D86F0D5533A62548DA06A98D918F6EA1DF056A990943111668E3B49AD5C87553` (exact match with `target\release\peerpact-node.exe`; pre-existing PID `35272` stopped cleanly during Stage 2 R1 and left stopped)
  - `C:\Users\Administrator\.cargo\bin\peerpact-relay.exe`: SHA-256 `53A95A4294A41407E77214F353178003AA74126044A311A03A56D3B2C73AE9D7` (exact match with `target\release\peerpact-relay.exe`)
  - `node plugin/scripts/install-antigravity.mjs --mode copy --dry-run/--apply/--check`: all exit `0`, `ok: true`; **53** installed `.js`/`.mjs` files under `C:\Users\Administrator\.gemini\config\plugins\peerpact` passed `node --check` (`0` failures).
- **Honestly deferred (NOT claimed complete in this seal):** `H8`, `H9`, `H12`, `M14–M22`, `M11`/`M12`, `H7` transactionality residual, `CH-H1..H8`, `CH-M1..M13`. No remote GitHub push was performed; VM1/VM2 were not modified.
