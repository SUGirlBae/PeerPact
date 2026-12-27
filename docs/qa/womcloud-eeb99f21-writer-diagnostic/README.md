# Independent WOMCloud writer diagnostic, 2026-12-27

Subject source: eeb99f21b6096bf98f00ba4cb87204c045728168; tree ad44ec872d4c95d4e77125928632dd081dc88412. CI run 51961020425, artifact 17917391468, ZIP SHA-256 480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0. Node SHA-256 8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89 verified before and after; manifest node and relay PASS. Linux x86_64 release binary. No development build, official Rust replay, cross-host or release approval.

## Results

| Case | Cycles PASS | Ready stages | Writer denials | Status | Cleanup | Max TCP ready ms |
|---|---:|---:|---:|---:|---:|---:|
| Serial | 30/30 | 90/90 | 90/90 | 90/90 | 30/30 | 53 |
| Four concurrent max | 12/12 | 36/36 | 36/36 | 36/36 | 12/12 | 106 |

Every cycle starts a fresh primary, tests nonzero exit and expected writer diagnostic on conflicting serve/init/mcp-stdio on distinct ports, verifies authenticated CLI status, starts a separate replica, kills and reaps primary, restarts without removing its lock file, and checks status. TCP readiness and child liveness are distinct checks; 15-second deadline, 50ms polls, no retry on failure. Port reservation is released before spawning (race remains possible). All state is synthetic, isolated, loopback with stripped environment, and removed. No raw stdout/stderr, addresses, identities, credentials, or process IDs are in the evidence. The result is not the original Rust test or QA05, and cannot establish root cause of Hermes' original startup timeout or historical probe 429. Original Rust FAIL 149/150 remains.

## Reproduction

Use a private working copy of this directory and place the already authorized artifact's verified node executable in eeb99f21-bin/peerpact-node. Do not use real replica data. Run `python3 writer_diagnostic.py 30` for serial; for the bounded parallel case call `diagnostic(i)` for i=1..12 in a ThreadPoolExecutor(max_workers=4), then check all pass. The JSON files are sanitized actual results. No official candidate selection, no gate change, no merge requested.
