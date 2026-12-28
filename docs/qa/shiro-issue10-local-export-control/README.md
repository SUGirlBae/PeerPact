# Shiro #10 — real Linux binary local export/restore control (2026-12-28)

**Source:** `eeb99f21b6096bf98f00ba4cb87204c045728168`, runtime tree `ad44ec872d4c95d4e77125928632dd081dc88412`, integrated CI run 51961020425 (23/23). Linux x86_64 release artifact 17917391468; ZIP SHA-256 `480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0`. Verified manifest before/after; binary SHA-256 asserted by the harness.

## Result

3/3 fresh disposable V2 pairs, 57/57 recorded checks on the final harness (repeat of the initial 3/3 run, equal sanitized JSON). All children reaped, every reserved port released, fresh state removed. No existing identities, model, real machine access, direct DB writes, or test-gate changes. Local synthetic message only. Auth cards and control material never published.

- A legitimate B→A Board message was durable exactly once at A. Export of A **succeeded while A's daemon held its writer lock** (3/3). This is an observed property, **not** evidence of a consistent online snapshot during mutation.
- Restore to running A, even using a different MCP port, refused with expected CLI error (3/3). A remained running and recipient row unchanged.
- After both daemons stopped, offline export + idempotent re-restore to A preserved the exact row (3/3). Fresh untimed destination C accepted restore, preserved one exact recipient row and re-exported equal message ID/author/project/body tuples (3/3). No new communication from C was tested, no identity transfer.
- Untimed payload had zero membership records and watermarks. **Timed membership/pin restore NOT_RUN**, import signer/authorization NOT_VERIFIED, online concurrent snapshot consistency NOT_VERIFIED. No closure of #10 or claim of release readiness.

This narrows the remaining contract question: export currently permits a live writer; restore excludes it. Lead should decide offline-only enforcement versus intentional transactional online snapshot. Do not weaken restore fence or infer authorization from content checksum. QA05 historical FAIL 149/150 remains; G1-XH BLOCKED/NOT_RUN. No integration source change.

## Reproduce

Linux, Python 3.12.16, exact trusted CI artifact extracted, verify its manifest. Use an unused output pathname:

```sh
python3 -B local_export_control.py --binary /path/to/peerpact-node --output /tmp/shiro-local-export-control.json
```

Harness hashes the binary before and after, creates isolated temporary states with fresh loopback processes, and reports only booleans, counts, and stable labels. Result file `local-export-control-final.json` is the sanitized final run.
