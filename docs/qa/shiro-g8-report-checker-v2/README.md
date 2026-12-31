# G8 proposed report-field verifier v2 — S2

**Offline self-tests PASS; full 2 GiB remains NOT_RUN.** This is an isolated successor to [d3816b9e](https://github.com/SUGirlBae/PeerPact/commit/d3816b9ef1faf02d6e6a128d81c963ad04ebb535), preserving that checkpoint unchanged. It implements the three S2 review requests in lead decision [8253299952](https://github.com/SUGirlBae/PeerPact/issues/12#issuecomment-8253299952). No runtime changes or execution, no transfer, no candidate selection, no release approval.

## Field contract
- Plan: commit the exact serialized JSON bytes *before* the run. Obtain the SHA-256 from that independently established immutable plan. CLI requires `--expected-plan-sha256`; it compares the actual raw bytes and the report's `plan_sha256`. Do not compute the expected digest from an untrusted post-run plan or report. Commit chronology and provenance need independent review; a matching digest alone cannot prove them.
- Cut: restart cursor cannot precede observed cut or exceed the planned maximum. Proposed upper plan ceiling is 1 percentage point beyond the 60% floor (327 chunks); narrower actual tolerance must be approved before running. No automatic acceptance of a late cursor.
- Per incarnation: plan pins `max_sample_gap_s` (proposed ceiling 60 seconds, lead to approve an actual cadence). Each process reports `start_s` relative to run start, `duration_s`, strictly increasing `sample_offsets_s` relative to its own start, and matching sample count. All offsets must lie in the lifetime; gap coverage includes both initial and final lag. Require sampled VmHWM below RSS cap, unique incarnation IDs, cleanup and existing time/disk/hash gates. A long interval with one sample or omitted final observation cannot pass merely because samples >= 1. These are report-field constraints, not proof of live process measurements.

Before any full run, lead must select exact SHA/tree/artifact, approve plan and limits, ensure qualified scratch, and approve time/resource budget. Keep 90-minute hard wall cap including cleanup; preserve failures rather than edit evidence. Full G8, scale, actual transfer and production remain NOT_RUN. The previous bounded 16/64 MiB controls and independent BLAKE3 tooling do not substitute for the full gate.

## Offline self-tests
```sh
python3 -B -W error -m unittest -v test_verify_full_g8.py
python3 -B -W error cli_check.py
```
6/6 unittest PASS: original 42 negative subcases, 14 new cursor/sampling negatives, 3 digest-binding negatives, positive boundary, malformed/missing inputs. 4/4 CLI PASS: synthetic valid, wrong plan digest, wall overrun, malformed JSON. All synthetic dummy SHA values, no daemon/network/artifact transfer. Full checker usage: `python3 -B verify_full_g8.py --plan PLAN.json --report REPORT.json --expected-plan-sha256 DIGEST_FROM_PRECOMMITTED_PLAN`.

## SHA-256
be5823eb34305e560c7ba560806c4a4d1b4e9f139fea2ab687147f145e7e31f0  verify_full_g8.py
122410d285eec93a05a013cfc2b4e33224bc93e3615005895624281a0727b1c1  test_verify_full_g8.py
0acf0516ff205de8b529390fed91d83f6efbb80698b9a7bb153d8f71badc9914  cli_check.py
5568b2104ccab29a1a0bf6dded44f305c213373e74773bff887286a72f427edc  self-test.log
