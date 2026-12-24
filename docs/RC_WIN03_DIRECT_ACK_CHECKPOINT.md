# PeerPact integration checkpoint — 24 December 2026

**SOURCE CANDIDATE — not approved for production, no official binary manifest.**
This checkpoint makes the latest work available for parallel review and clean
isolated builds. Do not replace existing node data, resend historical pending
frames, import new cards, start an actual AI agent, merge main, or deploy on
the strength of this checkpoint.

## Provenance and independent evidence

- Shiro's published base: 57068ebc45cb5a9d72e59fc600aac5f6f73f939f
  (private V2 repair/vault and test-only recipient receipts).
- Antigravity PP-WIN-03: a22ea307efd7e5b2978574506c47284e55a1d9ba;
  direct lost-ACK donor: fa74d10611cdd3538c608907ebf262f086d35df0.
  Antigravity reports native Windows 4/4 independent acceptance scenarios
  (warm/cold lost-peer-ACK, lost-server-ACK, matrix) and C1–C5 Windows E2E.
  This evidence applies only to that donor.
- Codex independent harness and baseline observations:
  453504a3e0b4056d40af6fea61311a0a3353d714, tests_e2e/live_acceptance_03.
  Base fb8e8f4 failed both warm and cold lost-peer-ACK on Windows and WSL.

The merge retains the existing V2 repair journal, durable membership checks,
wake and graph changes. Windows read-only lock validation and host renewal
hardening are included. On the direct retransmit path, check the current
durable project membership in addition to the donor's exact committed-frame
proof; do not weaken the cryptographic replay guard. Recipient-to-sender
signed receipt issuance remains test-only and is distinct from a TCP ACK.

## Gates still open

A compile check was started, but no results from this integrated source are
claimed at this checkpoint. Test the exact integrated source on Linux, native
Windows and macOS, including direct warm/cold lost ACK, negative replay and
project membership cases, V2 recovery, receipt, transport matrix and Windows
ACL/DPAPI. Independently verify final package hashes only after the full gate.
Original trial and queued messages remain HOLD/UNKNOWN; no real mention or
model invocation has been approved by this checkpoint.
