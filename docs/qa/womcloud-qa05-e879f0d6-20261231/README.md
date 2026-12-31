# WOMCloud official selected QA05 local replay — 2026-12-31 UTC

**Strict QA05 PASS; evidence integrity PASS.** Lead-authorized exact candidate, not release approval. Lead selection and CI summary [issue #12](https://github.com/SUGirlBae/PeerPact/issues/12#issuecomment-8256940628); [official run start](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8257103396).

- Exact integration source `e879f0d67eaea43b6a7805cf29d82aac6fabd1fa`, tree `b4ecb5f581069cd296425c9ef6d7812ac61ca50c`, original clean pinned harness `474fc73529b1a2847f4b369e13b6d04791548472`. Actual fetched remote ref and source gate match. No source/harness/selector/timeout changes. Rust/Cargo 1.100.1, Linux x86_64, Node 24.24.0, locked offline Cargo, fresh private isolated output. Started 2026-12-31 14:44:46 UTC, completed 14:56:02 UTC (11m16s).
- CI run 52978620740 completed success, 23/23 exact jobs, all five native platforms. CI summary SHA256 `f7b238d0d3ca63f18ffba1bfdd92c7d1581ba2bf2bbffe6ea1510e87047c6210`; W3 full PASS (W1 4/4) prior selected artifact, separate local verifier check with CI summary PASS and actual live job confirmation. Canonical release CI ZIP 18336375010 retained outside repo; **not** the official harness's dev binaries.
- Two fresh offline locked source builds, byte-identical inventories. QA05-BUILD SHA256 `58f4badb083b9701f3f7a98b71d1203a8806ad382e91a255c3f71f9ef787cc6d`; dev node `94a6d8b689072bc322ca0ae07d3c69a5eef02d067119db59f166c5cd87c0ea6a`, dev relay `bafbd5e0459bc46ffafc39e294585d12b331b89ebc518c0944aa31c282cac17d`, source archive `6e0063bf19d9b755f85617b29002c50bc4ad9a57e1791ddf113f0d5727808716`, lock `eab4143a35e1274d5616d3df9a34a196cabda2b6a6aaa723b9df029e0dd432a7`.
- QA04 communication 18/18, Rust selected 150/150, first payload status HTTP 200 20/20 (0 first 429 or missing), timed membership 8/8 first and 8/8 independent recheck; all active/inbound/restart/sender checks 8/8. Authority, Store, graph, observer comparison, clock probes and extensions PASS. Both build summaries PASS, 82 cleanup PASS, all 55 children_remaining counts zero. Original eeb99f21 QA05 FAIL (7/8 initial) remains separate history; no causal claim about the historic timeout or 429.
- All 107 original sanitized JSON reports byte-for-byte. Original publication patterns / safe keys, extra workspace/private path/address checks: 107/107 clean. No binary, raw logs, credentials, private endpoints or databases. Signed recipient receipt NOT_VERIFIED; actual independent hosts, Windows ACL/DPAPI, macOS QA05, live model/wake, old binary downgrade and RC approval NOT_RUN. Issue #10 independent acceptance / Shiro cross-review still separate; no merge or release.

Reproduce in original harness with approved exact source ref and private output:
```sh
q=tests_e2e/rc_acceptance_05
python3 -B "$q/full.py" --commit e879f0d67eaea43b6a7805cf29d82aac6fabd1fa --tree b4ecb5f581069cd296425c9ef6d7812ac61ca50c --confirm-extensions --compare-observer --m53-local --trace-probes --output "$scratch/run"
python3 -B "$q/verify_evidence.py" --full-output "$scratch/run" --require-probe-trace
python3 -B "$q/verify_evidence.py" --full-output "$scratch/run" --require-probe-trace --require-pass
```

Observed runner exit **0**, integrity **0**, strict **0**. Both verifier invocations report `e879f0d6 | builds match | QA04 18/18 | Rust selected 150 | membership local rows 0 | acceptance PASS`. In this directory run `sha256sum -c SHA256SUMS`; point original verifier at `evidence/` for independent integrity and strict checking. The earlier failing evidence is unchanged.
