# G8: proposed full-transfer evidence field checker

**Offline tooling self-test PASS; full 2 GiB transfer remains NOT_RUN.** Independent lead review required; no gate change. Builds on exact integration eeb99f21b6096bf98f00ba4cb87204c045728168/HANDOFF G8 (2 GiB, cut ~60%, >=10 GiB disk, <2 GiB E2E RSS, 90-minute gate cap) and earlier bounded [16/64 MiB transfer](https://github.com/SUGirlBae/PeerPact/commit/a9f1311bb6627dca1ac3ffcd7c68cb7c784c0101) and [independent BLAKE3](https://github.com/SUGirlBae/PeerPact/commit/e9954b0e8978e8855ef2041569e1471e482f97c5) tooling. The prior 97.42-minute run exceeded the cap; do not count it as a strict time PASS.

This checker validates submitted **report fields** against a separately committed plan; it cannot prove that measurements, digests, process identities or cleanup claims actually occurred. The example in unit tests is a synthetic-only fixture with dummy SHA values, not a candidate or a recorded transfer. Do not publish the fixture as evidence or use the script as a substitute for independent review or actual test. Actual 8/50 synthetic scale, strict Rust fixture RSS <1 GiB, no O(N^2) slowdown, cross-host and full G8 acceptance are separate.

Before an authorized full run, Antigravity selects exact candidate/tree and artifact hashes, private isolated scratch, lead-approved polling tolerance around the 60% cut, hard <=5400s total wall-clock including setup, materialization, independent actual file hashes, cleanup and reporting; reserve cleanup time in advance. The checker requires explicit cut minimum floor 19660/32768 and plan maximum; **lead must independently approve that the maximum is a suitably narrow interval** (not arbitrarily late). Proposed field names in fixture are a handoff format, not authority. Monitor wall-clock from first setup action; bound every CLI/HTTP/hash call to remaining work window, stop at the work deadline, and preserve time for process reaping/cleanup. An actual full runner still needs integration and review.

Report source and materialized destination hashes/byte counts from independently verified BLAKE3 helper on actual files, not zero-stream or regenerated source after deletion; product agreement, resume cursor, no re-pair/manual resume, both sides complete; disk high-water free minimum and Linux /proc/PID/status VmHWM for every measured process incarnation, including sender and receiver before/after restart (distinct instance identifiers, not cumulative RUSAGE_CHILDREN), no missing samples, cleanup status. Verify exact artifact before/after. If observation fails, retain failure, stop and clean up; do not force pass by editing report or resetting budget.

Reproduce self-tests only (Python 3.12.16, offline):
```sh
python3 -B -W error -m unittest -v test_verify_full_g8.py
python3 -B -W error cli_check.py
```
**4/4 unittest PASS** including 42 separately checked negative subcases, missing and invalid field controls; **3/3 CLI PASS** valid synthetic, 5845.2s budget overrun, malformed JSON. No network, no daemon, no artifact transfer. Original test log included. Candidate selection, actual full run, runtime watchdog integration, scale and production remain NOT_RUN.

SHA256:
- verify_full_g8.py f67ded20a899d98369951521a613f8ddb477a787a5f8b397a24334b3cfc0bdb8
- test_verify_full_g8.py f0966aee10a63b7abfbcf64b7bfea640f900354747cd81e7cd9ce3d4c096eb49
- cli_check.py 5226483dd233202841efa31b9f21a1a7485f103b3ad8357c2feb5136e3bc6b16
- self-test.log a1fddefd8df5145a94de061fc59c6cf317d132491f145d11b048183e96ee150d
