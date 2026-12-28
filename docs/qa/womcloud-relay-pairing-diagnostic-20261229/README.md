# Focused relay pairing bootstrap control after official QA05 FAIL

**12/12 focused local controls PASS; original official QA05 FAIL unchanged.** No reproduction of the 35-second host peer-row timeout in this bounded fresh sample; cause UNKNOWN. [Original evidence](https://github.com/SUGirlBae/PeerPact/tree/e46413ed38bb4c97c19c79d18e811aa74166d6e6/docs/qa/womcloud-qa05-eeb99f21-20261228), original first `relay-expired` before active control, no guard steps; recheck 8/8 did not replace failure. This control is not another acceptance replay, not a claim of expiry enforcement or a fix.

Source `eeb99f21b6096bf98f00ba4cb87204c045728168` / tree `ad44ec872d4c95d4e77125928632dd081dc88412`; exact original harness `474fc73529b1a2847f4b369e13b6d04791548472`. Fresh offline locked dev build, inventory manifest SHA256 `83b9c262fe2316bd415afb10815bae0a46be939adad85505b424dfdd630b6c88` identical to official build; fixture SHA256 `7649b3fa306b4c961fc7af8a61626cdeb36ab7fe640b5b9ab8b331499a242d7e` identical to original failure. Linux x86_64 Rust/Cargo 1.100.1, Python 3.12.16, Node 24.24.0. 2026-12-28 17:10:55–17:15:38 UTC. Script uses original `MembershipScenario.bootstrap()` with real node/relay, fresh in-memory synthetic fixture and positive membership Board control, no expired guard trial. It wraps two original wait functions to count polls and elapsed monotonic time, retains 30/35-second budgets and original polling, no new in-case retries. Read-only aggregate state after setup returned or failed, no raw bodies/keys/IDs or external nodes. Snapshot mailbox counters are observations, not attestation. Scope labels explicitly exclude QA05 acceptance.

- 12 sequential fresh cycles, 12/12 setup + active control, 12/12 one pinned peer on each node, 12/12 cleanup and 0 remaining child processes. `host_ready` max 329 ms; `host_peer_row` max 170 ms, 2 polls each. Gate errors 0; snapshots 12/12 observed. New build/lab root removed. No new pairing timeout. 14 JSON and script pass original QA05 safe-key/pattern scan plus private path/address pattern scan.
- The failing original `run.py:113` comes after `pair_join` returns `proof_queued=true`. In exact `tools.rs:3875–3911`, this reflects successful `sink.submit_pairing`, not proof of host-side durable peer-row write. The receive path at `tools.rs:17267` calls `host_pair_complete`; aggregate HTTP/mailbox observations do not distinguish cryptographic proof handling from queue/drain timing. Do not increase the wait or add retry; if independently reproduced, instrument separate allowlisted events for submit result, host receive, host pair completion result, row write and re-open, with original 35s deadline preserved. No product patch without evidence.

Re-run only this focused diagnostic under isolated exact harness/lock/cache, from the pinned harness checkout, using new private output directory and no real credentials:

```sh
export PEERPACT_UPDATE_OFFLINE=1
export PYTHONPATH="$PWD/tests_e2e/rc_acceptance_05"
python3 -B /path/to/pairing_diagnostic.py "$PWD" "$fresh_output" --cycles 12
```

Original official QA05 gate remains FAIL; real independent hosts G1-XH BLOCKED, live model and release NOT_RUN. Nothing merges or changes runtime/CI gates.
