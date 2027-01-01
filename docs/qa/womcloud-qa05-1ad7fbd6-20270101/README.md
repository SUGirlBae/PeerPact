# WOMCloud official selected QA05 local replay — 2027-01-01 UTC

**Strict QA05 PASS; evidence integrity PASS.** Exact newly selected candidate, not release approval. Lead selection/manifest issue #12 comment 8272205378, official run start #11 comment 8272364443.

- Exact integration source `1ad7fbd6005c65ae7a48a8b1db12fbaa615fdf39`, tree `691bc010d9543df7dace88e520889373276cc2e9`, original clean pinned harness `474fc73529b1a2847f4b369e13b6d04791548472`. Rust/Cargo 1.100.1 explicitly pinned, Linux x86_64, Node 24.24.0, locked offline Cargo. No source/harness/selector/timeout changes. Start 03:44:55 UTC, end 03:58:23 UTC (13m28s).
- CI run 53080061000 attempt2 success 23/23; Windows attempt1 FAIL remains historical. Lead immutable CI summary commit `ddbb31ca7d87674020c9dc67ce3333f7c0f38724`, SHA-256 `0ac12a2151da46dc43c819651c804c20baaf3f02c8a990cd7243df326d988169` verified from Git. Canonical CI artifact 18378490153 ZIP/node/relay separately verified and retained, not official QA05 dev binaries.
- Two fresh offline locked builds, byte-identical inventories. QA05-BUILD SHA-256 `ea71c9c56ae37422e296cc9ce2d6571b2e4f775a9d87471a4235e417e20ca861`; dev node `e3c4c3db1d9f9421d35642e1ed6f57621984e26037706bdeb8dceb5c150bf0a1`, dev relay `48a988a06aa79916d0490284ac22d8ef9bb30dc78c0acd220b0c3d1b4256b9f4`, source archive `40c70dacecf8b0e37e5e862f9f0bd8ced2fb439c71cdb9585e9adb7fe9c52439`, cargo lock `eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7`.
- QA04 communication 18/18, Rust selected 150/150, first probe HTTP200 20/20 (zero first 429/missing), timed membership 8/8 initial + 8/8 independent recheck, active/inbound/restart/sender 8/8 each. Authority, Store, graph, observer comparison, clock probes and extensions PASS. Cleanup 82/82 PASS, all 55 children_remaining zero. All 107 original sanitized JSON are byte-preserved; pinned publication patterns and safe keys plus private path checks 107/107. Old eeb99f21 QA05 FAIL and old e879f0d6 G8 FAIL remain separate, not rewritten.
- Runner exit0, integrity0, strict0. Both verifier invocations: `1ad7fbd6 | builds match | QA04 18/18 | Rust selected 150 | membership local rows 0 | acceptance PASS`. Signed recipient receipt NOT_VERIFIED; Windows ACL/DPAPI, macOS QA05, real cross-host, model/wake, downgrade, RC approval NOT_RUN here. W5 and G8 separate runs; no release.

Reproduce with exact clean pinned QA checkout and source/remote gate, in private fresh output:
```
q=tests_e2e/rc_acceptance_05
python3 -B "$q/full.py" --commit 1ad7fbd6005c65ae7a48a8b1db12fbaa615fdf39 --tree 691bc010d9543df7dace88e520889373276cc2e9 --confirm-extensions --compare-observer --m53-local --trace-probes --output "$scratch/run"
python3 -B "$q/verify_evidence.py" --full-output "$scratch/run" --require-probe-trace
python3 -B "$q/verify_evidence.py" --full-output "$scratch/run" --require-probe-trace --require-pass
```
Run `sha256sum -c SHA256SUMS`; point original verifier at `evidence/` for independent verification.
