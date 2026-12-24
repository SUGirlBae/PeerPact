# Pinned repair journal — test-only foundation

Baseline: hardened crypto commit `2f93098ba1f254507af0f065f18bdf7fdf07c131`.
The private `#[cfg(test)]` module in peerpact-store models the phase machine and
exercises a SQLite transaction on disposable fixtures. It is not a callable
production Store API. No cryptographic secret is serialized: the staged value
must start with `synthetic-candidate-`. Existing runtime files and schemas
are unchanged. Scope is a synthetic representation of verified full pins,
role, project and bound-pair marker, not a substitute for actual signed marker
verification. The generation floors and exact cached response hashes are
persisted; commit updates the candidate session and journal in one
`BEGIN IMMEDIATE` transaction using exact-value CAS. The fixture uses
`PRAGMA synchronous=FULL` on the test connection.

Suggested targeted test (after permission to build):
`cargo test --locked -p peerpact-store --lib repair_journal_fixture`.

This fixture does not solve consent, secret protection, runtime writer fencing,
old receiver-receipt reconciliation, signed durable receipts, coordinated
responder abort, crash-resumable intermediate crypto or authenticated status
lookup. Process reopening, injected rollback and writer contention are tested
here, not actual power-loss or kill-at-instruction recovery. The booleans in
`Preconditions` are **test doubles only**; a future caller must provide an
unforgeable checked node context under actual membership/peer gate locks.

No data cleanup, role change, new pairing, public API, network exchange,
production installation or live-node migration is permitted from this module.
Before promoting any path, audit all ordinary session/outbox writes, use
protected staging with real crypto and commit receipts, explicitly reconcile
receiver-persistence evidence (transport ACK is not enough), and run the
complete two-sided recovery acceptance gate. The synthetic journal preserves
old attempt state while uncertain, and refuses pending/unscoped outbox rows,
inflight work and unresolved receiver receipts. Expiration alone never
unlocks a possibly committed attempt.
