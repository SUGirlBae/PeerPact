# Opt-in private artifact stress fixture (source-only)

This fixture is separate from the validated bulk RC, ignored by default and
not executed as part of regular CI. It creates only synthetic sparse input files
in a dedicated temporary directory, uses a private authenticated 127.0.0.1 HTTP
relay, exact pinned identities, explicit auto accept, durable outbox receipt
compaction; drops the next acknowledged Data at 60%, recreates receiver from
disk and checks exact missing chunk recovery and streaming BLAKE3. It does not
call an AI model or publish anything.

Run the bounded 64MiB preflight before the 2GiB gate. Use an authorized Linux
lab with a spare disk, >=7GiB free for the 2GiB case, and an external 3h process
timeout. A killed process may leave its uniquely named synthetic fixture
directory; remove only that fixture after checking no process is using it.

Example (release-optimized, only after the combined RC build is complete):

```sh
mkdir -m 700 -p /path/to/approved/lab-scratch
PEERPACT_ARTIFACT_STRESS=1 PEERPACT_ARTIFACT_STRESS_DIR=/path/to/approved/lab-scratch \
PEERPACT_ARTIFACT_STRESS_MIB=64 cargo test --release --locked -j1 -p peerpact-node \
  --test artifact_stress -- --ignored --nocapture

# If preflight meets the resource guard, transfer the exact test executable
# (verify digest) to a compatible spare Linux VPS or run in the isolated lab.
PEERPACT_ARTIFACT_STRESS=1 PEERPACT_ARTIFACT_STRESS_DIR=/path/to/approved/lab-scratch \
PEERPACT_ARTIFACT_STRESS_MIB=2048 timeout 3h /path/to/exact/artifact_stress-executable \
  --ignored --nocapture
```

Results must include fixture SHA, test executable SHA-256, size, checksum,
checkpoint offset, elapsed time, peak process RSS and allocated disk. No public
relay traffic. This draft has not been compiled/executed; no 2GiB claim.
