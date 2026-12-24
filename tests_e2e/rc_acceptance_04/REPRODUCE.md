# QA04 reproduction notes

Use a clean QA checkout and a private Linux directory. The [harness README](../live_acceptance_03/README.md) has the end-to-end commands. Only run on generated lab data. The start commands have no option for a pre-existing identity, destination, production relay or trial state.

## Offline review of the saved runs

From this QA checkout, with Python 3.11 or later, run the following.

```bash
python3 -B tests_e2e/rc_acceptance_04/verify_evidence.py
(cd tests_e2e/rc_acceptance_04/evidence/linux-wsl && sha256sum -c SHA256SUMS)
```

The verifier requires both runs and all nine cases. It cross-checks the recorded source, inventory, artifact sizes, hashes, unique message IDs across labs, ACK state, pins, graph, three replies, offline mailbox ID, negative outcomes and cleanup. Review the separate [development runs](evidence/linux-wsl/logs/development-runs.json) and the Rust logs for early failures. The checksum file covers the evidence directory. Its own digest is pinned in the [handoff](../../HANDOFF.md).

## Source and lab commands

The checkpoint tar was produced by Git. The first build used its own target directory. The repeat used `build_candidate.py` in another directory, then ran the committed QA harness from an archive of `8a95cc8ba258313eca2b4a3901cfa96c5f7d3a1e`. The following sequence uses the repeat procedure. Use the offline Cargo cache and avoid sharing a build directory with other work.

```bash
set -eu
umask 077
root=$PWD
qa=$root/tests_e2e/live_acceptance_03
qa4=$root/tests_e2e/rc_acceptance_04
logs=$qa4/evidence/linux-wsl/logs
work=$(mktemp -d)
src=13a7fb05de0a68be14d4c17b8e38f71402c8b7a8
first_fix=61c4411616f6a0f0e2e71a76b00ac1994d47f2e2
second_fix=c0f2e26eab08c65a7b48355b6510e6e83fd26d6f
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_BUILD_JOBS=4
git archive --format=tar --output="$work/source.tar" "$src"
pin=$(python3 -B "$qa/build_candidate.py" "$work/source.tar" "$work/locked")
pkg="$work/locked/build/debug"
sha256sum "$pkg"/{peerpact-node,peerpact-relay,wake-wait-mcp.mjs,PP-QA04-SOURCE.json}
python3 -B -m unittest discover -s "$qa" -v
python3 -B -m unittest discover -s "$qa4" -v
python3 -B "$qa/run_candidate.py" --manifest "$pkg/PP-QA04-SOURCE.json" \
    --manifest-sha256 "$pin" --results "$work/reports"
```

The build helper executes `cargo build --offline --locked -j4 --bins -p peerpact-node -p peerpact-relay`. To repeat one case with a fresh pair, substitute its exact name in the following command.

```bash
python3 -B "$qa/run.py" --source-candidate --case lost-peer-ack-warm \
    --manifest "$pkg/PP-QA04-SOURCE.json" --manifest-sha256 "$pin"
```

A nonzero exit from the suite requires inspection. Exit 2 means that a first probe failed while the functional scenarios passed. Every run uses durable storage by default. The only wake adapter exercise is a standalone stdio adapter connected to an HTTP mock. No live registration is made.

## Rust compilation and selected execution

The original combined compilation failed at two test fixtures. To capture the errors without running any tests, continue in the same Bash shell.

```bash
export CARGO_TARGET_DIR="$work/locked/build"
cd "$work/locked/source"
rc=0
cargo test --offline --locked -j4 --lib -p peerpact-node -p peerpact-store \
  -p peerpact-crypto --no-run --message-format=json >"$work/compile.jsonl" \
  2>"$work/compile.log" || rc=$?
echo "compile exit=$rc"
```

The allowlists are the exact full test names in the committed text logs. The lab built the test executables with Cargo, listed names and ran the reviewed filters directly. This equivalent procedure uses `--no-run` and Cargo's machine-readable executable output throughout. The name count and checksum checks prevent an empty filter from triggering the whole suite. Run the two fixture comparisons only if the specified Git objects are already available. Keep raw logs private, especially panic output. The first comparison is expected to fail two assertions.

```bash
(cd "$qa4/evidence/linux-wsl" && sha256sum --check --quiet SHA256SUMS)
subset() {
  local label=$1 count=$2 target=$3
  shift 3
  local -a names
  mapfile -t names < <(awk '$1=="test" && $3=="..." {print $2}' "$logs/$label.txt")
  [[ ${#names[@]} -eq $count && $count -gt 0 ]] || return 1
  local run="$work/test-$label"
  mkdir -p "$run/home" "$run/tmp"
  cargo test --offline --locked -j4 "$@" --no-run --message-format=json \
    > "$run/build.jsonl" 2> "$run/build.log" || return 1
  local exe
  exe=$(python3 -B - "$run/build.jsonl" "$target" <<'PY'
import json, sys
with open(sys.argv[1]) as source:
    records = map(json.loads, source)
    paths = {m["executable"] for m in records if m["reason"] == "compiler-artifact"
             and m["target"]["name"] == sys.argv[2] and m.get("executable")
             and m["profile"]["test"]}
if len(paths) != 1:
    raise SystemExit("ambiguous test executable")
print(paths.pop())
PY
  ) || return 1
  local result=0
  (cd "$run" && env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME="$run/home" TMPDIR="$run/tmp" \
    PEERPACT_PEER_BIND=127.0.0.1 PEERPACT_PROBE_INTERVAL_S=0 PEERPACT_DIRECT_WAKE_ENABLED=0 \
    "$exe" --exact --test-threads=1 --color never "${names[@]}") > "$run/raw.log" 2>&1 || result=$?
  grep '^test result:' "$run/raw.log" || return 1
  [[ $(grep -c '^test .* \.\.\. ' "$run/raw.log") -eq $count ]] || return 1
  return "$result"
}
subset crypto-13a7fb05 18 peerpact_crypto -p peerpact-crypto --lib
subset store-13a7fb05 6 peerpact_store -p peerpact-store --lib
CARGO_TARGET_DIR="$work/graph-build" subset graph-13a7fb05 8 member_tags_and_graph \
  -p peerpact-node --test member_tags_and_graph
cd "$root"
for sha in "$first_fix" "$second_fix"; do
  tag=${sha:0:8}
  git diff --stat "$src" "$sha"
  git archive --format=tar --output="$work/$tag.tar" "$sha"
  mkdir "$work/$tag"
  tar -xf "$work/$tag.tar" -C "$work/$tag"
  result=0
  (cd "$work/$tag" && CARGO_TARGET_DIR="$work/target-$tag" \
    subset "node-$tag" 44 peerpact_node -p peerpact-node --lib) || result=$?
  echo "$tag exit=$result"
done
```

The comparisons differ from the original only inside test modules. The QA checkout stays on its own branch throughout. Keep the V2 fixture tests, bound receipt persistence, authorized-wake integration and card-dependent graph tests excluded until the owner approves their prerequisites. No release, identity migration or deployment step is included.
