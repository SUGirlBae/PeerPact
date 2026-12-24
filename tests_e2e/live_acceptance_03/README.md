# PeerPact QA04 on Linux x86_64

This copy of the [03 harness](https://github.com/SUGirlBae/PeerPact/tree/453504a3e0b4056d40af6fea61311a0a3353d714/tests_e2e/live_acceptance_03) targets the [integration checkpoint](https://github.com/SUGirlBae/PeerPact/blob/13a7fb05de0a68be14d4c17b8e38f71402c8b7a8/docs/RC_WIN03_DIRECT_ACK_CHECKPOINT.md). See [the QA04 handoff](../../HANDOFF.md) for measured outcomes. The historical report and its baseline binaries are outside this run.

## Reproduce the isolated run

Use Linux x86_64 or WSL, Git, Python 3.12+, Node.js and the Rust toolchain with the locked dependencies cached. Run in the QA checkout. Keep the test directory on the private Linux filesystem. Only newly generated lab data belongs there. No SSH, existing node directory, agent, card, registration service or live relay is required.

```bash
set -eu
umask 077
qa="$PWD/tests_e2e/live_acceptance_03"
mock="$PWD/tests_e2e/rc_acceptance_04"
work=$(mktemp -d)
src=13a7fb05de0a68be14d4c17b8e38f71402c8b7a8
git archive --format=tar --output="$work/source.tar" "$src"
pin=$(python3 -B "$qa/build_candidate.py" "$work/source.tar" "$work/locked")
pkg="$work/locked/build/debug"
python3 -B -m unittest discover -s "$qa" -v
python3 -B -m unittest discover -s "$mock" -v
python3 -B "$qa/run_candidate.py" --manifest "$pkg/PP-QA04-SOURCE.json" \
  --manifest-sha256 "$pin" --results "$work/reports"
```

The build helper verifies the exact Git tar bytes and embedded commit before extraction. It fails on differing archive metadata. Git tar SHA-256 in this environment was `e95a6220662ea8cd1b91599df5d4f895bc18a2d6ab65578b695874e27206ee44`. It checks the lock before and after an offline, locked dev build. The manifest is a local inventory of that run. The adapter is pinned independently. A different compiler, target directory or toolchain can change a binary digest. Record the measured bytes for each build. Never use this inventory as release approval.

Each run rehashes all artifacts before launch and checks staged bytes at shutdown. The suite exits 0 on success, 1 on a functional or harness failure and 2 when only first-probe reliability failed. Inspect every JSON report, including `probe_anomalies`. A later success does not erase the initial result. The runner leaves reports, sources and build artifacts in the selected private working directory. Each pair's processes, listeners, temporary databases and tokens are removed at the end of that case.

To repeat one case in a new lab use the same inventory and pin.

```bash
python3 -B "$qa/run.py" --source-candidate --case lost-peer-ack \
  --manifest "$pkg/PP-QA04-SOURCE.json" --manifest-sha256 "$pin"
```

## What the checks demonstrate

| Case | Required observation |
| --- | --- |
| `lost-peer-ack-warm` | Drop the response after B writes once. A must retain the original bytes until the direct retry receives a zero-write ACK. |
| `lost-peer-ack` | Repeat across restarts of both nodes. Check durable ID, pin, sender ACK and the recipient's local inbound commit proof. |
| `lost-server-ack` | Drop the return path after the relay accepts. Verify an automatic retry, one Board row and one local proof independently. |
| `matrix` | Use the same paired nodes across P2P, Server and Hybrid. Check exact IDs, reverse reply references, outage recovery, graph and recipient targeting. Keep B offline at relay restart, then keep A stopped until B stores the offline ID. |
| `durable-guards` | With explicit P2P policy, reject wrong project, edited sequence, a moved membership, observer and revoked roles. Only the unchanged, committed and authorized repeat gets a zero-write ACK. |
| `default-guards` | Repeat on a fresh pair with default routing. This exposes the inner durable project and role checks as well as the explicit-policy TCP precheck covered above. |
| `observer-new`, `revoked-new` | Independently test new messages against a warm session after the lab receiver's durable roster changes. Earlier rejected rows cannot mask the next case. |
| `uncommitted` | Abort the Board insert in the temporary B database. Require at least two genuine negative replies for the same frame, no commit proof or event, and a pending sender. |

Each case uses two real node processes and a private relay on one machine, with ephemeral loopback ports, a fresh short-code pair and a synthetic project. The fault cases only operate on that pair. There is no external state, packet or target option. The TCP and HTTP gates observe or drop real responses. They never manufacture a successful response.

The ordinary inbox and zero-timeout wait check addressed mentions. An empty event ring after restart is allowed. A duplicate must not add an event. The runner verifies both direct-wake tables are empty with the feature off. The [adapter test](../rc_acceptance_04/test_wake_wait_mock.py) uses the pinned script with a synthetic registration and HTTP mock, with no model. Live authorized wake, signed recipient delivery and real-machine operation need separate approval and evidence.

The original baseline helper remains restricted to its own source. The single-case runner keeps the separate RC interface with an independently supplied `PEERPACT-RC-MANIFEST.json`, manifest digest and `--approved-commit`. The source-candidate mode and its additional fault controls cannot certify a release.
