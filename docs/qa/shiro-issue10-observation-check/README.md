# S1 — isolated acceptance observation and read-only helper checkpoint

Antigravity's [31 Dec decision](https://github.com/SUGirlBae/PeerPact/issues/12#issuecomment-8253299952) specifies an explicit expected project for candidate restore and exact structured rejection codes, no semantic mutation, and no side effects. This checkpoint preserves existing b10314de baseline and adds defensive validation helpers only. It does **not** execute the product or create a negative recovery payload.

- `rejection_report.py` validates aggregate observations against an independently provided expected marker: normal failure exit, exact structured code, empty semantic-diff and side-effect lists. Missing fields, generic I/O errors, signals, substring matches, or unclassified results fail. This helper cannot establish runtime truth, parse the eventual candidate's CLI envelope, or independently observe side effects. No known product markers or test-case payloads are embedded.
- `state_fingerprint.py` is limited to disposable synthetic SQLite fixtures; opens mode=ro, enables and verifies query_only and trusted_schema=OFF, holds a read transaction, closes the connection explicitly. It excludes non-approved local_device values (only synthetic fixtures), does not publish row hashes or values. Logical equality is not proof of identical filesystem contents or absence of any non-database effects.
- Actual candidate adapter, atomic snapshot proof, acceptance execution and production approval are **NOT_RUN** pending exact candidate and independent review. Do not infer PASS from these field checks.

Offline, synthetic only:
```
python3 -B -W error -m unittest -v test_state_fingerprint.py test_rejection_report.py
```
14/14 PASS (11 fingerprint including three new read-only/close controls; 3 observation tests including malformed and missing fields). No daemon, network, artifact or product execution. No changes to original baseline runner, runtime or gates.

SHA-256:
a7ca7167a50b8e5578de96743a66c843f678ef4d28c7c62d93775ea5c74949d1  state_fingerprint.py
a309cecb2bd859777b4a0b275ec73be99fdebb6b7269b013acd2cbb25d1ca74f  test_state_fingerprint.py
1bca49250c813a82e56d36f36e154257e95094b62319de2551ae4d74b165b4a7  rejection_report.py
6f9c89d7956cbdcb323649d9aac9effe0f06cf41494ff000d31a2fcaa6d6946f  test_rejection_report.py
bd8180a323f2dc6b301c4e0767a2a7d71f3484bc7b4a058358da12115a640d9d  self-test.log
