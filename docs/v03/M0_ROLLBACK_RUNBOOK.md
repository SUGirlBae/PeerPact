# PeerPact v0.3 — M0 Last-Known-Good Rollback Runbook

> [!IMPORTANT]
> This is a planned recovery procedure and evidence template. It has not been executed by this documentation task and does not certify the M0 transaction implementation, an installed cluster, or a rollback drill. Complete the implementation and independently review a drill before using this runbook as production evidence.

## 0. Purpose and scope

This runbook defines deterministic recovery for:

1. the installed **binary + plugin cluster**, including `peerpact-node`, `peerpact-relay`, the managed PeerPact plugin, and external release state; and
2. a **source-level Git revert by immutable commit SHA**.

These are separate operations. Reverting source does not replace installed files, restore a database, or change a running process. Restoring installed files does not revert Git history. Both operations must preserve the trust and anti-green controls defined in [CLEAN_ROOM_REGISTER.md](CLEAN_ROOM_REGISTER.md).

Baseline for the M0 campaign: `155340a816f620fff8655e05af972f5951ef5d24` on `feat/peerpact-v03`.

## 1. Non-negotiable recovery rules

> [!CAUTION]
> Never make a system appear recovered by disabling the controls that detected the incident.

- Never disable Ed25519 verification, GitHub Artifact Attestation, asset/repository/tag/digest binding, archive checks, R1–R8 tests, ToS guards, expected test IDs, anti-green gates, or negative tests.
- Never use checksum-only verification, a mutable `main`/branch fallback, an unverified `.old` file, or an unsigned downloaded artifact as a rollback shortcut.
- Never delete, skip, quarantine, rename, or weaken a failing test merely to obtain a green recovery report.
- Never delete the transaction journal, failure evidence, or the prior last-known-good record. Recovery appends state; it does not rewrite history.
- Never print, attach, commit, or transmit private signing keys, identity keys, control tokens, provider/GitHub credentials, cookies, auth exports, pairing codes, ambient environment dumps, or unredacted secret-bearing paths/content.
- Only a local authorized operator may start rollback. A peer message, capsule, provider response, or release asset cannot trigger it.
- Last-known-good advances only after the complete new health generation succeeds. An ambiguous outcome is `OutcomeUnknown`/`degraded`, not success.
- Do not kill arbitrary PIDs, copy files over running executables, run concurrent installers, force-reset a shared worktree, delete a remote branch, or downgrade SQLite to make an old binary open it.
- If trust, ownership, hashes, journal state, process identity, or health is unknown, stop in a failed/degraded state and escalate. Do not improvise a bypass.

## 2. Recovery model and invariants

### 2.1 Cluster transaction

The required transaction contract is:

```text
checked → verified → prepared → committing → ready
                                      ├──────→ rolled_back
                                      └──────→ failed / degraded
```

The durable journal and exclusive update lock live outside `plugin.json`. A prepared transaction has a unique transaction ID, a snapshot/manifest containing per-file SHA-256 and byte-length entries plus the snapshot-manifest digest, and coverage of the **whole previous cluster**, not just whichever component changed last. The lock is an exclusive create (`wx`) whose identity includes PID, process-start identity/token, and boot identity; stale takeover atomically renames the lock to a unique quarantine and verifies the expected stale PID/txId before removal (retrying `wx`), never a blind unlink race; active contention fails cleanly as `transaction_locked`/`update_locked`, and lock ownership is checked before mutation/commit. Recovery at the very top (including `checked`/`verified` pre-snapshot phases before restoring prior release metadata) must validate authorized `pluginDir`, managed binary roots, `releaseStateFile` within `stateDir`, and every `binary.snapshot` equals the exact canonical `snapshotDir/binaries/<index-or-basename>` path and manifest hash; reject traversal/symlink/extra/missing/tampered files with `uncontained_journal_path` or `snapshot_integrity_failed`, and make zero destructive or outside-root writes on failure. The transaction requires a health verifier before mutation (`missing_health_verifier` if absent; no synthetic passing default) and succeeds only on `health?.ok === true`; any thrown, false, null, undefined, empty, or structural-only health result fails and rolls back both components. Rollback and recovery run health+manifest postchecks BEFORE marking `rolled_back`; any failure persists `failed/degraded` and throws. `lastKnownGood` advances atomically to the newly verified generation with full provenance (`tag`, `version`, `commit`, `digest`, `channel`, `platform`, `arch`, `txId`, `verifiedAt`, `attestationRef`, binary manifest, plugin manifest) only after health and manifest postchecks succeed. Public installer transactions persist `pendingTransaction` during the transaction and verify the same full provenance on commit.

A last-known-good record must bind at least:

| Field | Requirement |
| --- | --- |
| Identity | Release tag, version, immutable source commit, channel, platform, and architecture. |
| Binary provenance | Exact managed binary paths, per-file SHA-256, and verified release asset digest/attestation reference. |
| Plugin provenance | Managed file manifest and SHA-256 set, installer/postcheck contract, and unchanged four-key `plugin.json`. |
| State | External release-state generation, last-known-good pointer, transaction ID/phase, and health generation. |
| Ownership | Paths owned by this installation; fresh-install versus previous-install disposition. |
| Evidence | Verification time, operator intent, health results, and journal/evidence references without secrets. |

The two binaries and plugin are one recovery generation. Restoring only the binary, only the plugin, or files from different transaction IDs is not a valid rollback.

### 2.2 State meanings

| State | Meaning | Operator consequence |
| --- | --- | --- |
| `ready` | The complete generation passed trust verification and health proof. | It may be current; it becomes last-known-good only through the reviewed commit step. |
| `rolled_back` | The complete prior generation was restored and passed the required rollback postchecks. | Verify external state and journal agree; retain evidence. |
| `failed` | A required operation failed before recovery completed. | Keep writers stopped; run idempotent recovery or escalate. Do not report ready. |
| `degraded` | Some outcome, ownership, cleanup, survivor, or health fact remains unknown. | Preserve evidence and escalate; do not run normal update traffic. |
| `OutcomeUnknown` | A side effect may have occurred but its response/evidence was lost. | Reconcile from journal and on-disk hashes before any retry; never blindly replay. |

## 3. Incident preparation

### 3.1 Declare and contain

1. Assign an incident ID and local operator. Record the wall-clock start, current full source SHA, installed tag/commit/digest if known, target tag/commit/digest, and transaction ID.
2. Stop new update attempts and disable only the **new update trigger/scheduling path** if one exists. Do not disable signature, attestation, health, or test gates.
3. Drain active work through the normal launcher/supervisor. Do not terminate a process merely to force an update or rollback.
4. Stop the node/relay and sidecar through their supported lifecycle after drain. Record residual/unknown process outcomes; do not claim a tree is reaped without evidence.
5. Acquire the single per-install update lock. Stale-lock recovery requires PID plus process/start identity validation; a bare PID match is insufficient.

### 3.2 Capture non-secret evidence

Record, without dumping environment variables or file contents:

- full Git source SHA and clean/dirty status metadata;
- installed and target release metadata;
- transaction journal phase and history;
- managed binary/plugin path list and SHA-256 manifest;
- last-known-good transaction ID, snapshot location metadata, and expected manifest digest;
- operating system/architecture and installer mode;
- relevant health/postcheck exit codes and redacted error codes;
- database backup reference and schema version metadata, if persistent state changed.

Secrets remain in their original protected stores. Evidence attachments contain hashes, public keys, public attestation identities, and redacted logs only.

### 3.3 Preconditions before mutation

Abort and mark degraded if any precondition cannot be established:

- The lock is held exclusively and no other installer/updater is active.
- The selected journal and last-known-good snapshot belong to this installation and the same transaction generation.
- Every snapshot file is present, within the owned snapshot root, a regular file, and matches its expected SHA-256.
- The snapshot tag/commit/digest and public attestation reference agree. A snapshot that cannot be tied to previously verified artifacts is not eligible.
- Destination binary/plugin roots are the expected owned paths, not symlinks/junctions escaping those roots.
- There is enough space for a second staged copy and atomic swaps; user data and unmanaged sibling files will not be touched.
- A pre-upgrade SQLite/configuration backup exists when the incident includes a schema or configuration change.

## 4. Deterministic last-known-good restoration

### 4.1 Select the recovery source

Use exactly one of these trusted paths:

1. **Journal snapshot recovery (preferred for an incomplete transaction):** invoke the reviewed recovery entry point from `plugin/scripts/lib/cluster-transaction.mjs` at the incident source SHA. It must implement `recoverIncompleteTransaction` idempotently and follow the steps below. Do not write an incident-specific JavaScript bypass.
2. **Verified pinned-release reinstall:** reinstall the complete last-known-good tag through the reviewed public installer, using the pinned public key and required attestation. This path also performs the full cluster transaction; it is not a manual file-copy shortcut.

If neither reviewed path is operable, stop and escalate. Do not improvise an unsigned recovery tool during the incident.

### 4.2 Journal snapshot algorithm

The transaction implementation and operator must observe this order:

1. **Reconcile, do not retry blindly.** Read the journal, transaction ID, current managed-file hashes, process state, and last-known-good manifest. Determine whether each planned side effect happened. Treat a missing response as unknown until hashes/state settle it.
2. **Revalidate the snapshot.** Check transaction identity, installation ownership, complete binary+plugin membership, path containment, and all hashes. If any item differs unexpectedly, preserve it for evidence and stop rather than overwriting an unknown user change.
3. **Stage the complete prior generation.** Create a new recovery staging directory inside the owned update area. Populate both binaries and the complete managed plugin from the same last-known-good snapshot. Recheck hashes in staging.
4. **Preserve the failed generation.** Move or snapshot current managed files into a transaction-owned evidence/quarantine area according to the reviewed retention policy. Do not delete the journal or the only copy needed for diagnosis.
5. **Restore both components.** For an existing installation, atomically swap the staged prior binaries and managed plugin into place using the platform-safe transaction operation. For a fresh installation with no prior generation, remove exactly the managed fresh binary+plugin set; do not remove user data, unmanaged files, or siblings.
6. **Fail as a cluster.** If any binary or plugin swap/postcheck fails, restore every component from the same snapshot again. A binary-only restoration is still `failed/degraded`. Recovery retries must be safe and idempotent.
7. **Keep release state pending during repair.** Do not write `ready` or advance last-known-good before postchecks. Keep the pending transaction/generation visible so a restart resumes recovery rather than selecting the failed target.
8. **Run static postchecks.** Verify both binary versions/digests, complete managed-plugin hashes, expected installer metadata, and exact four-key `plugin.json`. Confirm that release state remains outside the manifest and no unmanaged sibling changed.
9. **Start one controlled generation.** Start through the normal launcher/supervisor, then check node and, where installed, relay health on their loopback health surfaces. Run the plugin installer `--check`/postcheck and verify the sidecar can authenticate without exposing its token. Do not print credentials in health commands or logs.
10. **Verify behavior.** Confirm the running versions/digests match the restored generation, health remains stable for the documented observation window, required peer connectivity/read-only operations work, and no old failed-generation process remains reported as active.
11. **Commit the rollback record.** Only after all checks pass, atomically record installed tag/version/commit/digest as the restored generation, set the transaction to `rolled_back`, clear its pending state, retain the same last-known-good pointer, increment the health generation, and append the evidence reference.
12. **Release the lock and resume deliberately.** Rerun recovery read-only to prove idempotence. Resume normal work only after the journal, installed files, running processes, and release state agree.

A rollback failure leaves state `failed/degraded`, keeps the lock or safe containment as designed, and requires escalation. It must never be relabeled `ready` merely because the old files are present on disk.

### 4.3 Verified pinned-release reinstall interface

The M0 public-installer contract provides the following semantics. Before an actual drill, confirm the option spelling against the reviewed installer at the exact recovery SHA; the semantics are not optional.

POSIX contract example with non-secret placeholders:

```sh
PEERPACT_VERSION='<LKG_TAG>' \
PEERPACT_RELEASE_PUBKEY_FILE='<PUBLIC_KEY_FILE>' \
sh get.sh --channel stable --allow-downgrade
```

PowerShell contract example:

```powershell
$env:PEERPACT_VERSION = '<LKG_TAG>'
$env:PEERPACT_RELEASE_PUBKEY_FILE = '<PUBLIC_KEY_FILE>'
& .\get.ps1 -Channel stable -AllowDowngrade
Remove-Item Env:PEERPACT_VERSION, Env:PEERPACT_RELEASE_PUBKEY_FILE
```

Requirements for this path:

- `<LKG_TAG>` resolves to the exact previously recorded immutable full 40-hex source commit and asset digests. Any mismatch stops installation.
- Required GitHub Artifact Attestation is verified before extraction (`gh attestation verify ... --format json`, argv/no shell, certificate digest/repo/signer-workflow `release.yml`/ref/tag/full 40-hex commit bound to the resolved tag commit; reject missing/wrong/short/branch/top-level untrusted `claim.commit`); fake-`gh` positive/negative fixtures cover missing or wrong claims. The loopback HTTP test exemption applies only when BOTH actual API and release URLs are loopback HTTP and `PEERPACT_ALLOW_LOOPBACK_TEST_HTTP=1`; setting the test env flag alone never disables attestation for HTTPS/non-loopback endpoints.
- The public installer uses the durable exclusive lock/journal/recovery path with PID + process-start/boot identity and atomic stale-lock quarantine, `transaction_locked` on concurrent contention, `pendingTransaction` persisted during the tx, full LKG provenance on commit (including immutable source commit when available), exact `binary.snapshot` canonical path + manifest hash checks, archived-expansion caps (64 MiB compressed, 128 MiB uncompressed, 2,000 entries, 40x ratio when thresholds apply) for `.tar.gz` and `.zip`, full signed `SHA256SUMS` allowlist validation, USTAR `prefix/name` joined with `/` traversal rejection, and external persisted channel reload when no explicit channel arg is supplied.
- The public-key file contains only the expected public SPKI key. It is not a private key and does not come from the release being verified.
- GitHub Artifact Attestation remains required for GitHub-distributed stable/beta artifacts. No offline or rollback exception disables it.
- Explicit downgrade intent applies only to this local operation; it does not silently become a persistent policy of accepting arbitrary older releases.
- The installer verifies signature, attestation, sums, asset hashes, archive safety, and resource caps before extract/swap, then snapshots and restores the complete cluster on any failure.
- The installer exits nonzero on failure. A zero exit is supporting evidence only; the operator still checks the unified journal and health generation.
- After completion, clear only the non-secret temporary version/public-key overrides as shown. Never dump the shell environment.

Do not run these examples during the documentation task. They are the planned M0 recovery interface, not evidence that the options have already been implemented or tested.

## 5. Fault-seam recovery matrix

| Fault/interruption point | Required deterministic disposition |
| --- | --- |
| Before `verified` | No trusted mutation is permitted. Keep current cluster; fail or resume verification, never extract. |
| After verification, before `prepared` | No cluster mutation should exist. Validate hashes; abort safely or complete snapshot preparation. |
| During snapshot/preparation | Current cluster remains authoritative. Incomplete staging is quarantined/cleaned by owned path only; rerun preparation idempotently. |
| After first binary swap, before second binary | Restore both binaries and plugin from the same snapshot, or remove the complete fresh managed set. Do not continue to plugin apply. |
| After binaries, before/during plugin apply | Restore the entire previous cluster. The public-installer test `public_installer_mid_cluster_plugin_failure_rolls_back_binary` is mandatory evidence. |
| After plugin apply, before postcheck | Run reconciliation, then restore both if any postcheck is missing/failing/stale. File presence is not health. |
| Health failure/timeout | Treat outcome as unknown until process and health evidence reconcile. If not healthy, restore full last-known-good and mark failure/degraded if restoration is incomplete. |
| Crash after health, before journal `ready` | Read the complete health generation and hashes. Commit `ready` only if all evidence matches; otherwise recover last-known-good. Never infer from process uptime alone. |
| Crash during rollback | Re-enter `recoverIncompleteTransaction` with the same transaction ID. Verify every side effect before repeating it; final state must be `rolled_back` or `failed/degraded`. |
| Valid rerun after success | Detect identical installed digests/state, avoid unnecessary mutation, and preserve idempotent journal/evidence behavior. |
| Snapshot/hash/ownership mismatch | Stop in degraded containment. Preserve unknown changes and request operator review; do not force overwrite. |
| Database newer than restored binary | Keep the old binary closed. Restore/run a compatible binary or follow a reviewed additive forward-recovery plan; never downgrade/reapply v1 destructively. |

## 6. Source-level Git revert by immutable SHA

Use this procedure to revert a defective M0 source/gate change. It is independent of installed-cluster recovery and does not authorize a push.

### 6.1 Identify and isolate

1. Record the integration head, known-good full 40-character SHA, defective full 40-character SHA, and expected affected paths. Resolve each with `git rev-parse <sha>^{commit}`; do not rely on a branch or short name during execution.
2. Inspect the exact change with `git show --stat --oneline <BAD_SHA>` and `git diff <BAD_SHA>^ <BAD_SHA> -- <expected paths>`. For a merge or non-simple ancestry, stop and obtain an explicit revert-parent plan.
3. Require a clean recovery worktree. Prefer a new `git worktree add` at the integration head rather than switching or cleaning a shared/dirty worktree. Never use `git reset --hard` or `git clean -fdx` as rollback.
4. Confirm the expected tests and trust controls exist before reverting. If the defective change removed a control, restoration of that control is part of the revert, not an optional follow-up.

### 6.2 Revert one atomic change

From the isolated recovery worktree at the intended integration head:

```sh
git revert --no-commit <BAD_FULL_SHA>
git diff --cached --check
git diff --cached --stat
git diff --cached
```

Review the complete staged diff. It must restore the intended previous behavior without deleting unrelated fixes, signatures, attestations, negative tests, expected IDs, or evidence requirements.

For multiple ordinary commits, create and review an explicit **newest-first** list of full SHAs from `git rev-list --no-merges <LAST_GOOD_SHA>..<BAD_HEAD_SHA>`, then revert those exact SHAs in newest-first order. Do not use an unreviewed range, branch name, or automatic merge-commit revert. Conflicts that tempt removal of a security/test control are a stop condition.

### 6.3 Verify, commit, and hand off

1. Run the complete affected Rust, Node, installer, ToS/R1–R8, anti-green, and release trust/transaction gates at the reverted worktree. Record exact commands, counts, source SHA, artifact hashes, and limitations.
2. Confirm that no test was deleted/skipped/weakened and no signature/attestation requirement was reduced. Check the exact four-key plugin manifest and safe-Rust invariants.
3. Commit the reviewed staged revert locally with a message naming the defective full SHA and reason. Resolve and record the new full commit SHA.
4. Run the required gates again at that exact commit or have exact-final-SHA CI do so. An earlier worktree run does not certify a later commit.
5. Hand the local commit and evidence to the coordinator. **The current M0 campaign does not authorize pushing to GitHub.** Any future push requires separate Owner/coordinator authorization.
6. Separately decide whether installed clusters need Section 4 recovery. Do not claim runtime rollback from a Git revert alone.

If a revert cannot preserve all invariants, leave it uncommitted or unmerged, mark the recovery blocked, and escalate with the conflict/evidence. Never resolve the conflict by disabling the oracle.

## 7. Persistent data and configuration boundary

M0's binary+plugin transaction is not a database time machine.

- Back up SQLite/configuration before an upgrade that changes them. Keep identity keys and other secrets out of ordinary evidence bundles.
- Additive v2–v4 migrations never rewrite v1 DDL. A binary older than the database must fail closed; do not edit `schema_version`, drop additive tables, or reapply v1 to force it open.
- If the last-known-good binary supports the additive schema under its reviewed compatibility contract, restore that binary and run migration/readiness checks before normal traffic.
- If it does not, restore a compatible verified cluster or follow a separately reviewed forward-recovery plan. Do not claim last-known-good restoration while persistent state is incompatible.
- Restore configuration only through an exact reviewed plan with expected hashes and local consent. Preserve unknown user edits; never overwrite an unmanaged configuration merely because it blocks startup.
- `plugin.json` is never a release-state database. Channel, installed/target versions, downgrade intent, pending transaction, and last-known-good remain in external release state.

## 8. Secret-safe operations

### 8.1 Allowed evidence

- Full public source commits, release tags, public repository/workflow/attestation identity, and public key fingerprints.
- SHA-256/BLAKE3 digests, managed relative paths, transaction IDs, timestamps, health status codes, typed error codes, and redacted counts.
- Public SPKI keys when needed for verification, stored separately from release assets and handled as public configuration.

### 8.2 Prohibited evidence and commands

- Private Ed25519 release keys, ephemeral test private keys after test cleanup, PeerPact identity keys, session keys, or wrapped content keys.
- Control tokens, relay/tunnel tokens, GitHub credentials, provider credentials, cookies, pairing codes, native provider sessions/history, or ambient environment output.
- Command lines that place a token/private key directly in argv, shell tracing of secret-bearing commands, or logs of authorization headers/full credential-bearing URLs.
- Auth exports, unredacted database dumps, raw peer/native transcripts, or secret-bearing configuration in incident attachments.

Use OS-protected secret stores and file descriptors/mechanisms supported by the reviewed implementation. Redaction must preserve the error code and evidence needed for diagnosis. If a secret is accidentally exposed, stop distribution of the log, mark the incident security-sensitive, and follow the separate credential-revocation/rotation process; deleting a copied log does not revoke the secret.

## 9. Rollback drill and acceptance evidence

A drill is required before M0 can claim recovery readiness. All runtime recovery checks and the isolated source-SHA revert drill below are verified on `M0_CODE_SHA`.

- [x] Build a hermetic previous and target cluster with ephemeral Ed25519 keys, canonical signed sums, attestation test evidence, stub binaries, and exact four-key plugin.
- [x] Prove production attestation verification is invoked before extraction and rejects missing/malformed/wrong-digest/wrong-workflow/wrong-ref/wrong-or-missing-or-short commit claims; fake-`gh` installer fixtures pass valid and fail invalid claims with zero cluster mutation, and setting `PEERPACT_ALLOW_LOOPBACK_TEST_HTTP=1` does not bypass attestation for HTTPS/non-loopback endpoints.
- [x] Prove interrupted `committing`-journal recovery from a verified per-file SHA-256 snapshot and stale lock succeeds, concurrent active-lock contention fails cleanly with `transaction_locked`, recycled-PID lock is rejected/verified by process-start+boot identity, a beta no-arg rerun retains validated beta channel, USTAR `prefix/name` traversal is rejected, and snapshot pointer tamper cannot copy a different verified snapshot file over a live binary.
- [x] Prove both `.tar.gz` and `.zip` archive-expansion caps (64 MiB compressed, 128 MiB uncompressed, 2,000 entries, 40x ratio) reject bombs/over-cap archives before extraction, full signed `SHA256SUMS` allowlist rejects extra/duplicate/unsafe entries, and snapshot path-containment/integrity tamper tests (including pre-snapshot release-state paths and binary.snapshot outside snapshot roots) make zero outside writes.
- [x] Prove mandatory health proof precedes `ready` (no synthetic structural passing default; missing verifier fails `missing_health_verifier` before mutation), real PeerUI `verifyHealth` checks plugin postcheck plus live daemon health, failed/throw/false/null/empty/structural health rolls back both components, rollback/recovery health failure persists `failed/degraded`, and `lastKnownGood` advances with full provenance only to the newly healthy generation.
- [x] Prove R8 structured/source-bound evidence rejects bare `trust me`/`should work`/`ok`/`done`/`lgtm`/`{"proof":"fabricated"}` locally and inbound, accepts real command+output and valid board refs, and leaves rows unchanged on every rejection.
- [x] Prove `updater.mjs` extracted-size total uses the 128 MiB uncompressed cap (not 64 MiB compressed) and sibling stream downloads abort together when any stream fails.
- [x] Establish previous generation health and record it as last-known-good only after that health generation succeeds.
- [x] Inject each fault in Section 5, including every binary↔plugin seam and health/journal boundary.
- [x] Prove both previous components return with exact hashes, or both fresh components are removed, with no unmanaged sibling/user-data change.
- [x] Repeat recovery after interruption and prove idempotence, lock safety, journal preservation, and deterministic final state.
- [x] Prove a valid rerun is idempotent and last-known-good never advances on failed/unknown health.
- [x] Prove wrong signature, wrong attestation identity/tag/digest, coordinated asset+checksum tampering, malicious archive, and oversized stream cannot mutate the cluster.
- [x] Perform an isolated source-SHA revert drill and verify all affected gates at the exact revert commit (`REVERT_SHA` `341994186bf8a6421e83146f557cded7e44cb8d4`; `cargo check --workspace --locked` exit 0; `node --test plugin/scripts/peer-ui.test.mjs` 31/31 pass; temp detached worktree removed).
- [x] Inspect logs, state, journal, and evidence attachments for secret leakage.
- [x] Obtain independent review of the drill and record residual platform limitations. No platform is inferred from another platform's result.

### 9.1 Incident/rollback record template

| Field | Value to complete from real evidence |
| --- | --- |
| Incident / operator / local approval | M0 rollback readiness drill; coordinator local approval; hermetic temp workspace |
| Start/end and current phase | Single drill run; final phase `rolled_back` |
| Installed, target, restored tags and full commits | Seed LKG `v0.1.0` → attempted target `v0.2.0` (synthetic commit `a...a`) → restored `v0.1.0` |
| Platform / architecture / install mode | Windows x86_64, hermetic temp cluster transaction (macOS pending CI/M5) |
| Transaction ID and journal reference | `12345678-1234-4234-8234-123456789abc`; `state/transaction.json` |
| Before/after binary and plugin manifest digests | Identical before/after: binary `7a26da366ab706aca9f91f09b66c6daa76ccce2c297acce45b596ac49cce97b0`, plugin.json `0a8539e7e3a1e1dc3bc204ddb76917d951da6636513d7079bcfe09e083c5d49a`, runtime `f2b846715e339f136e22dd85a543661c7118f73d5ba0ee430332bfb3ec7ca2a3`, sibling `d10fa685812689c249aa3d2b1207d257ae86a520b8266a198f8a9ac561156241` |
| Public key fingerprint and attestation references | Ephemeral SPKI SHA-256 `22965b3a402d03eaa38bfb5f10ce546dce23bf6e643ffb08019bfb67a7fe55b6` (public fingerprint only; private key never written/logged) |
| Recovery path and exact reviewed command/entry point | `executeClusterTransaction` in-process with post-apply health-failure injection; then `recoverIncompleteTransaction` idempotence check |
| Fault seam or incident trigger | Post-apply `verifyHealth` returned `{ok:false,reason:'drill_injected_health_failure'}` after binary and plugin mutation |
| Health generation and postcheck results | `healthCalls=2` (initial apply fail; rollback postcheck pass); manifest postcheck passed; LKG remained `v0.1.0` |
| Database/config compatibility decision | No DB schema mutation in M0 runtime drill |
| Final state (`rolled_back` or `failed/degraded`) | `rolled_back`; `pendingTransaction=null`; `recoveryStatus=rolled_back` |
| Source revert SHA(s), new commit, and exact-final-SHA gate report | `M0_PROVENANCE_SHA` `15e479e02f41938efa80c8f4785cab13a9c1f863` + `M0_CODE_SHA` `b3b56ac3fe02e65a1222a0e55f3af38343ef0e5d` reverted newest-first → drill `REVERT_SHA` `341994186bf8a6421e83146f557cded7e44cb8d4`; `cargo check --workspace --locked` exit 0, `peer-ui.test.mjs` 31/31; separate from runtime recovery |
| Cleanup/process residual results | Temp dir removed (`cleanupOk=true`); detached worktree removed; 6s Windows soak 36/36 HTTP 200, 0 new console children |
| Secret-redaction review | Passed: private key kept in memory only; no tokens or secrets printed/logged |
| Independent reviewer and residual risks | `#1112`, `#1113`, `#1115`, M0 Delta Auditor `1807b768-da58-49a9-9e7f-18f308d16342` (PASS, 0 High/Medium); macOS runner pending CI/M5 |


Completion rule: file presence, installer exit zero, a running process, or a Git revert alone is insufficient. Runtime recovery is complete only when the complete cluster, running generation, external release state, durable journal, and health evidence agree. Source recovery is complete only when the exact revert commit and required gate evidence agree. Until such records exist, this runbook remains an untested plan.
