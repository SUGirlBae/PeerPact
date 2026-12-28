# G3 private loopback relay custody/restart diagnostic — 2026-12-28

Source eeb99f21b6096bf98f00ba4cb87204c045728168 / tree ad44ec872d4c95d4e77125928632dd081dc88412, Linux x86_64 exact release artifact 17917391468 from CI run 51961020425. Retained ZIP rehashed 480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0; the historical GitHub artifact link is now provenance only (expired). Node and relay SHA256 pins in all reports, verified before and after. No new CI, no runtime changes.

Purpose: independent focused release control, not QA05 or G1-XH. Short-code pair via authenticated loopback relay; both local policies explicitly server-only with nodes stopped. B seeds a local row to produce distinct parent seqs, sends parent to A; both pins checked. B is killed; A posts reply to exact parent. Sender acked_at proves transport ACK only, not recipient persistence. B has zero Board rows for reply. Read synthetic relay state.v1, compare SHA256 of ciphertext to exact sender outbox frame, verify one matching frame in B mailbox. Kill A and relay, restart only relay; same frame and delivery seq present, both nodes stopped; relay opens its own BLAKE3-checksummed snapshot. Start B while A still stopped; actual recipient Board ID/author/body/project/parent resolve, exactly one durable row, absent other project. Wait for relay queue drain, reopen B still without A, then reopen A, compare pins and ACK; reopen both and verify one row on each. No model/wake, only local synthetic state, raw relay snapshots/tokens/identities not published.

Initial run FAIL at server-only configuration: the harness incorrectly required MCP ok/data for the project-mode CLI, which emits raw policy JSON (source main.rs emit_json). Preserved original script + result. Fixed only CLI response parser (accept raw policy object with exact project/deployment schema and exit 0), no product/policy/timeouts changed. Corrected first run PASS 20/20 checks, then three fresh independent cycles PASS 60/60 checks, cleanup 4/4 with zero children, no test directories/listeners. Initial failure remains separate. Not proof of signed recipient receipt, remote machine identity, 429 root cause, full G3 acceptance, QA05 or release readiness.

Reproduction: copy both scripts into a disposable private directory beside writer_diagnostic.py (from parent) and exact verified binaries in eeb99f21-bin/. Run python3 -B relay_custody_diagnostic_initial.py 1 (preserved harness failure), then python3 -B relay_custody_diagnostic.py 1 and python3 -B relay_custody_diagnostic.py 3. No arbitrary relay, secrets or user data. Digest results are generated from fresh synthetic messages so they differ across runs.

- fixed script SHA256 75d411c39a7fb9593521a3919ac13f5c490c6350cade9806e2655b8d35d2f4c6
- original script SHA256 201fa99172ae8b933226bcf7f1ed8877a91a9622a06fe6d3acbadf306fdd077e
- initial result SHA256 0da4308113df44841b9b60125ed67094ad5e50209e85bc407e13e1a0e710b9dd
- corrected one-cycle result SHA256 8156363793b37f99807ec3d15538429aa06b85a3d683362f749e7e0340fac5d5
- final three-cycle result SHA256 fbfbd0e901b501bb7b7ead9167a3235d434f24f19619f5379b7c6ebc99b92ada

G3 real cross-host recovery remains NOT_RUN/BLOCKED; local QA05 runner remains NOT_RUN pending lead selection. Hermes 149/150 FAIL preserved.
