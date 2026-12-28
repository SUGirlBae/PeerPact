# #10 — valid timed bundle vs independently pinned different authority

**Reproduction PASS 3/3; import trust-boundary preflight FAIL 3/3.** The target accepted and persisted records that its existing authority does not recognize; the membership evaluator correctly marks them invalid. No bypass or grant of access is demonstrated. Separate focused control extends [valid timed recovery](https://github.com/SUGirlBae/PeerPact/commit/278de09f71ef1a83bb6776a14b00503af5720da6); the prior missing-pin and pre-pinned-correct controls are not repeated here as acceptance.

Exact integration eeb99f21b6096bf98f00ba4cb87204c045728168 / tree ad44ec872d4c95d4e77125928632dd081dc88412; Linux x86_64 CI node SHA256 8b9023cf51fcff28c1371c45933d85d1a2a42cd309a5e03418e634e35e760c89, manifest before/after PASS. Python 3.12.16, cryptography 50.0.0, verified [BLAKE3 helper](https://github.com/SUGirlBae/PeerPact/tree/e9954b0e8978e8855ef2041569e1471e482f97c5/docs/qa/shiro-g8-blake3-preflight) binary 8876469166c09ece558e2ff34e511e7e2373d2a1434db8eaa91cb35dd8f28e21. All test-only keys generated fresh in memory, no extraction of node private keys, no raw credentials or fingerprints reported. Authentic normal CLI/HTTP, loopback-only, no tampered record, no fabricated signature, no DB writes outside product. Same source A/B bound V2, independent source authority and two valid one-hour grants, one authorized Board row each. D separate target starts with a *different*, independently installed valid authority and a local Board row in an unrelated project (no peer), then stops. Source A is stopped and exports an unmodified valid timed bundle. D stops before restore, its DB+WAL physical file bytes hashed in place before and after (only equality Boolean recorded), counts and selected scoped/neighbor rows read by SQLite read-only. D starts solely to list membership after import, then is stopped. No post, grant or communication from D after recovery, no auto-trust, no testing against real data.

Results first cycle and 2 fresh repeats (same unchanged script):

- 3/3 fresh source setup and valid export; 63/63 named characterization assertions; cleanup 3/3 and artifact integrity PASS.
- Target pre-restore tuple pin/records/watermarks/Board = 1/0/1/0; restore reported exit 0 and matching project ID 3/3, physical DB+WAL fingerprint changed 3/3; afterwards 1/2/3/1. Target pin still matches its independent original authority, unrelated Board row unchanged 3/3.
- Post-restore membership list HTTP 200, both imported memberships `invalid` 3/3. This is evidence of import accepted despite known authority mismatch and subsequent fail-closed state, not proof of communication or a signature verification bypass. No assertion of cross-project data loss.
- Physical hash alone can change due to SQLite housekeeping; the before/after membership/ledger/Board counts independently establish mutation. It is not proof of logical state equality, and the companion negative recovery gate should use semantic state fingerprint plus relevant side effects.
- Atomic snapshot, wrong *signature* and malformed/tampered archive tests, full import authorization, QA05, real cross-host, model and release acceptance still NOT_VERIFIED/NOT_RUN as applicable.

Reproduce only in disposable scratch with the verified exact artifact and helper:
```sh
python3 -B wrong_pin_control.py --binary /path/to/peerpact-node --b3 /path/to/b3_stream --output first.json --cycles 1
python3 -B wrong_pin_control.py --binary /path/to/peerpact-node --b3 /path/to/b3_stream --output repeat.json --cycles 2
```

Report contains diagnostic observations rather than an acceptance exit-code gate. SHA256:
- wrong_pin_control.py 2afe0a344ab528929a395b7af7cf58184df97d4c06df0dd27427bf85b250a85a
- first.json c75c39c11e93a6783459f54102bebc4dd4ba492595c202c4b72c8d176d9d4c62
- repeat.json a6467c418296f67d4cb7ceb6317d2e057ecf369cf4fd14ec2fa8887bd04e7793

Recommend lead explicitly choose no-mutation preflight refusal or isolated incomplete staging, never automatic trust from archive. Distinguish wrong or missing independently trusted authority and expected project, verify canonical signatures and records before any writes inside the same import transaction, preserve fail-closed orphan/invalid state and monotonic rollback guards. Require end-to-end negative tests with populated destination and unchanged state. No runtime/gate changes, no merge/release; #10 OPEN pending lead.
