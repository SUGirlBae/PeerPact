# W3 Candidate Acceptance Preflight

Test/QA-only runner responding to lead decision
[#8254292427](https://github.com/SUGirlBae/PeerPact/issues/12#issuecomment-8254292427).
It does not select a candidate, alter runtime or the integration ref, merge,
publish, start daemons, run a model, or execute official QA05. It uses a local,
clean Linux checkout and an independently approved handoff, no network fetch.
Historical W1 red baseline at
[2b544150](https://github.com/SUGirlBae/PeerPact/commit/2b5441509ef2d945a723430c1ba8567893266cb0)
remains immutable (2 PASS, 2 expected RED); QA05 historical official FAIL
7/8, G1-XH BLOCKED, G8 full NOT_RUN. No candidate currently tested.

## One command after lead handoff

Before running, use a **fresh isolated** candidate checkout, fetch its exact
lead-selected commit/tree (not automatically selected by this script), retain
the original W1 donor Git object in that checkout, and prepare pinned trusted
Rust/Cargo 1.100.1 plus the isolated locked offline dependency cache. The donor
test module's bytes must be unchanged; candidate code may change. Keep the
candidate and pinned QA05 harness in separate clean checkouts. Do not point
these inputs at personal or production data. The handoff manifest digest must
come from the independent lead decision; do not compute it from an
untrusted substituted file. Use Python 3.12+, Git, Linux.

```sh
python3 -B candidate_preflight.py \
  --candidate-repo "$CANDIDATE_CHECKOUT" \
  --commit "$LEAD_CANDIDATE_SHA" --tree "$LEAD_CANDIDATE_TREE" \
  --manifest "$LEAD_MANIFEST_FILE" --manifest-sha256 "$LEAD_MANIFEST_SHA256" \
  --artifacts-dir "$LOCAL_ARTIFACT_DIR" --harness-repo "$PINNED_QA05_CHECKOUT" \
  --cargo "$PINNED_CARGO" --rustc "$PINNED_RUSTC" --cargo-home "$ISOLATED_CARGO_HOME" \
  --ci-summary "$PINNED_CI_SUMMARY" --ci-summary-sha256 "$LEAD_CI_SUMMARY_SHA256" \
  --output "$NEW_PRIVATE_OUTPUT_DIR"
```

The CI summary and its digest may both be omitted if not yet available; W1
can still be run, but QA05 readiness stays NOT_READY. `--verify-only` permits
metadata-only validation without Cargo (returns exit 0 on metadata PASS,
**W1 NOT_RUN**, not acceptance). All output must be in a new private directory
outside input checkouts/artifacts/cache. Toolchain/cache is an explicit input:
version checks are not supply-chain provenance. If the cloud workspace is
fresh, restore trusted toolchain/cache before the real run. Do not download
dependencies during this offline command. If input, toolchain, selector,
manifest, or W1 execution fails, retain the result and report the blocker.

## Handoff formats

The runner supports the existing exact raw `QA05-BUILD.json` schema 1
(`kind=source-candidate`, source.commit/tree/cargo_lock/adapter/archive/m2_merge,
os/arch, node/relay/wake_wait {path,size,sha256}). It checks the adapter bytes
both from the selected Git source and local packaged artifact. The archive
checksum/m2_merge are recorded-form fields; independently verify archive
provenance via the pinned QA05 runner. Alternatively lead may provide a
single independently hashed local Linux manifest in the following schema:

```json
{
  "schema": "peerpact-w3-manifest-v1",
  "commit_sha": "<lead-selected full commit>",
  "tree_sha": "<lead-selected full tree>",
  "cargo_lock_sha256": "eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7",
  "os": "linux",
  "arch": "x86_64",
  "artifacts": {
    "peerpact-node": {"path": "peerpact-node", "size": 123, "sha256": "<actual 64 hex>"},
    "peerpact-relay": {"path": "peerpact-relay", "size": 456, "sha256": "<actual 64 hex>"}
  }
}
```

Only safe, unique basenames of ordinary local files (no symlinks/traversal).
Size 123/456 above is illustrative, **not evidence**. Artifact SHA verification
binds local bytes to the independently approved manifest; it does not attest
that the external binary came from this source. Offline W1 is freshly built
from a Git archive of the exact commit, with lockfile and test bytes rechecked.
No release artifact is executed by W3.

Optional CI input: one object with `commit_sha` (= candidate) and `jobs` = five
objects with exactly one each of `platform` names ubuntu-x64, ubuntu-arm64,
windows-x64, macos-x64, macos-arm64, plus `head_sha`, `conclusion="success"`,
positive integer `run_id`. It is a field check only; independently verify the
actual GitHub Actions workflow/job status, run IDs and exact candidate SHA.
A self-declared "green" is not authoritative.

## Acceptance safeguards

- Exact candidate HEAD/tree, descendant of approved baseline, neither baseline
  nor W1 donor itself. Exact locked Cargo.lock SHA, exact W1 module SHA, immutable
  W1 baseline evidence hash from donor object (same bytes if included in candidate).
- Local artifact basename/size/hash checks, independently supplied manifest
  SHA, duplicate JSON fields rejected; recheck source, manifest, artifacts, CI
  and harness after W1. New output stores private `w1.private.log` and aggregate
  `preflight.json`. W1 runs in fresh archive/build scratch (removed afterward),
  with minimal env, offline/locked, dedicated process group, 30-minute bound.
- Exact command `cargo test --locked --offline -p peerpact-node --lib w1_ -- --test-threads=1`
  must return 0 AND contain exactly the four original names once, all OK,
  one summary 4 passed / 0 failed / 0 ignored. Compile failure, zero tests,
  filtered/missing or duplicated names, abnormal exit fail. No retries.
- Do not publish unreviewed raw logs. Result PASS only means W3 local W1 +
  metadata pass, not product acceptance. Metadata mode and synthetic tests
  never qualify as W1 or QA05. Prior failures remain separate.
- **Pinned official harness constraint:** `source_gate.select` at
  `474fc73529b1a2847f4b369e13b6d04791548472` requires
  `refs/remotes/origin/integration/peerpact-win06-writer-renewal-20261224`
  to match the expected candidate SHA/tree and recognized first-parent M2
  history. A separate candidate branch can pass W1 but cannot pass that
  official source gate; do not fabricate/update the local tracking ref to
  bypass it. Wait for lead to authorize and publish the integration head,
  refresh actual ref, and verify the authoritative harness/CI before replay.
- After lead approves exact candidate, W1 4/4 PASS, native CI five platforms
  verified live, fresh pinned cache, and harness tracking ref matches, run
  the printed QA05 command **from the pinned harness repository**:
  `python3 tests_e2e/rc_acceptance_05/full.py --commit <SHA> --tree <TREE> --confirm-extensions --compare-observer --m53-local --trace-probes --output <NEW_PRIVATE_OUTPUT>`.
  Use same trusted offline cache and fresh temp output per harness; its
  independent clean builds, actual selectors, cleanup, integrity and strict
  verdict are still required. Preserve first failure even if a recheck
  passes. No official run is launched by W3.

## Self-test

```sh
python3 -B -W error -m unittest -v test_candidate_preflight.py
```

9/9 PASS on Python 3.12.16 Linux: synthetic Git commit/tree/lock/source archive,
changed baseline, manifest/hash/size/path/symlink/duplicate-field negatives,
native QA05 manifest, exact CI fields, exact 4-name libtest parser, metadata
mode and fresh output, gate orchestration and synthetic fake-tool subprocess
with cleanup. The fixture mocks trusted pins and uses synthetic fake tools;
**no Rust build, real candidate, transfer, model, or QA05 was run here**.
Runtime candidate W1 and official QA05 remain NOT_RUN for that candidate.
