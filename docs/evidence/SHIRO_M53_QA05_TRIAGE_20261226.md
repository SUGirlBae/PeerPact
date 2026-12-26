# Shiro independent triage — QA05 / M5.3 (2026-12-26)

Integration HEAD `b17bf97cafa2faa5a573685b666bba81cd366241`; runtime candidate `dfa941c844509f5140aab24a1f87bccb8990db6b`. Antigravity remains integration lead. This is an evidence-only addition to the Shiro review branch; no runtime, CI gate, issue status, or release changes.

## Reconciled status

- **PASS (QA05, not Shiro):** Linux dev builds 2/2 bit-matching; same-host live delivery 18/18; selected Rust 150/150; graph 7/7; Store 8/8. Earlier CI 23/23 and Shiro local 4/4 remain valid for the tested candidate.
- **FAIL (QA05):** membership setup 4/16 (12 complete, 48 actually executed post-sync rejection commands preserved state). Isolated Rust API reproduction: sequential 128/128, concurrent 40/64, 24 HashMismatch, no persisted-state mismatch on reopen. [Setup](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8088385924), [isolated probe](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8088457196).
- **FAIL (QA05, independent sample):** 19/20 first probe results 200, one 429 followed by 200 on retry. No established shared cause with authority. [Probe result](https://github.com/SUGirlBae/PeerPact/issues/11#issuecomment-8088620036). Earlier interrupted cleanup sample remains separate; QA05 fixed harness only with regression evidence, not runtime.
- **BLOCKED/NOT_RUN:** exact-M5.3 post-reboot independent two-host test; no new authenticated Windows lab route. Earlier real Windows–Linux result on `1f04238f` is historical. Signed wire receipt to sender, model calls and full release acceptance NOT_RUN/not verified. #10 and #11 remain OPEN.

## Authority — independent mechanism check

At [roster.rs:723–814](https://github.com/SUGirlBae/PeerPact/blob/b17bf97cafa2faa5a573685b666bba81cd366241/crates/peerpact-node/src/roster.rs#L723-L814), `pin_project_authority` validates identity, applies additive migrations, begins a deferred transaction, reads existing pin and orphan counts, then inserts pin and clock watermark. SQL errors map to HashMismatch, as do genuine consistency failures. By contrast [begin_live_membership_tx](https://github.com/SUGirlBae/PeerPact/blob/b17bf97cafa2faa5a573685b666bba81cd366241/crates/peerpact-node/src/roster.rs#L929-L944) obtains the SQLite writer lock with a zero-row UPDATE before reads.

Shiro ran a **synthetic SQLite 3.55.0 WAL model**, two connections in fresh disposable DBs, 16 independent samples per condition:
- **FAIL 16/16** stale deferred reader started before a different project's writer committed; attempted upgrade raised SQLITE_BUSY_SNAPSHOT (517), with failed pin absent and successful pin/watermark intact.
- **PASS 16/16** same zero-row UPDATE as the existing helper, before the first read on each connection; second writer waited; both pin/watermark pairs persisted, no sentinel row inserted.
- No network, real keys, daemon, Rust compilation, or production database. This establishes the SQLite mechanism, **not** the exact SQLite error in QA05's Rust trace. Migration contention is not excluded. Cargo/Rust unavailable here; exact candidate fix and Rust replay NOT_RUN.

Suggested narrow candidate for lead review: after migrations, reuse the existing writer-first transaction helper for pinning (not the helper that inserts a project clock sentinel before the orphan check); keep validation, conflict and orphan rejection, transactional pin plus watermark, and commit unchanged. Capture bounded, non-secret operation-stage/SQLite error classification to distinguish contention from actual corruption; avoid adding blanket retry or suppressing HashMismatch. Acceptance: reproduce QA05's two-project WAL probe before/after; add concurrent same-project exact-authority idempotence and conflicting-authority rejection; orphan/corrupt pin fail closed; reopen DB and assert full state; then replay membership and CI without adjusting thresholds. A timeout/busy outside the modeled snapshot case remains a separate failure.

## Probe 429 — separate investigation

[probe_one](https://github.com/SUGirlBae/PeerPact/blob/b17bf97cafa2faa5a573685b666bba81cd366241/crates/peerpact-node/src/tools.rs#L4550-L4610) can return ACK status directly OR map a local ErrorCode. [exchange_probe](https://github.com/SUGirlBae/PeerPact/blob/b17bf97cafa2faa5a573685b666bba81cd366241/crates/peerpact-node/src/tools.rs#L4750-L4860) can fail immediately during enqueue or after a durable delivery attempt; an empty outbox sample does not distinguish causes. Possible local sources include workload admission and nonblocking per-peer mutation lock before sealing ([enqueue](https://github.com/SUGirlBae/PeerPact/blob/b17bf97cafa2faa5a573685b666bba81cd366241/crates/peerpact-node/src/tools.rs#L12541-L12562), [seal](https://github.com/SUGirlBae/PeerPact/blob/b17bf97cafa2faa5a573685b666bba81cd366241/crates/peerpact-node/src/tools.rs#L12362-L12368)). No evidence to select one or call it the authority failure. Diagnose by recording ACK vs local error and stage (admission / peer lock / durable transport failure) at first attempt, with no secret/session contents and no changed external semantics. Do not silently retry to inflate first-attempt PASS, bypass peer lock, or raise limits. Verify on a fresh sample and report original attempts separately from recovery.

This checkpoint does not request a merge or issue closure.
