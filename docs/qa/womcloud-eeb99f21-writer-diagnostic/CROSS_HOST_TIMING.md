# P0–P5 timing worksheet — blank / NOT_RUN

Keep this beside each side's separate sanitized JSON from [CROSS_HOST_PLAN.md](CROSS_HOST_PLAN.md). Do not add fields to the strict paired validator JSON. This blank worksheet neither claims execution nor replaces the independent evidence. Do not record raw IDs, endpoints, addresses, identities, secrets, machine identifiers, or absolute clock readings here.

- Test ID: <new agreed non-secret synthetic nonce>
- Side (A or B): <side>
- Candidate source/tree: <agreed SHA/tree>
- Agreed startup deadline: 15000 ms.
- Agreed delivery deadline: <fix in ms before launch; same value both sides>
- Agreed maximum offline recovery deadline: <fix in ms before launch>
- Phase acknowledgments: <counter/event, previous phase acknowledgement reference, outcome>; never subtract timestamps across hosts.

Fill independently using a local monotonic clock. For startup start the timer at process spawn; stop only after live process plus authenticated status. For normal recipient observation start at the agreed receive-phase boundary locally, not the remote sender's wall clock; for offline recovery start at B's recovery invocation after P4 prerequisites, stop at exact recipient Board entry. Note polling period and count. Preserve actual elapsed time even when late; do not extend the deadline or resend to obtain a green verdict.

| Phase | Local event / start boundary | Agreed deadline ms (if applies) | Elapsed ms | Polls | Result (PASS/FAIL/BLOCKED/NOT_RUN) | Prior phase acknowledgment reference |
|---|---|---:|---:|---:|---|---|
| P0 | Primary startup invocation → live status | 15000 | | | NOT_RUN | |
| P0 | Writer refusal start → nonzero expected exit | <agree> | | | NOT_RUN | |
| P1 | A send / B receiver phase → exact Board row | <agree> | | | NOT_RUN | |
| P2 | B send / A receiver phase → exact Board row | <agree> | | | NOT_RUN | |
| P3 | B stops before A send; A observes transport ACK separately | <agree> | | | NOT_RUN | |
| P4 | A stopped; relay restarted durable state | <agree> | | | NOT_RUN | |
| P4 | B starts alone → live status | 15000 | | | NOT_RUN | |
| P4 | B recovery invocation → same synthetic message ID exactly once, A still stopped | <agree> | | | NOT_RUN | |
| P5 | Each side reopen → live status, prior rows + digest match and one entry each | 15000 startup only | | | NOT_RUN | |
| P5 | Own children reaped, ports released, synthetic state removed | <agree> | | | NOT_RUN | |

Sender records the stopped-during-recovery assertion and acknowledgement only after recipient's P4 acknowledgment; recipient independently records the recovery and no resend. Recheck prior message digests in P5 against the same run, as a separate sanitized observation, not a raw identity or a new validator field. Timing and phase acknowledgments do not prove host identity or signed receipt. A timeout, absent ack, route loss, or conflicting phase remains a failure/blocker of the claimed scope; preserve failure evidence.
