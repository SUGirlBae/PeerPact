# Isolated pinned V2 repair terminal stage (source only)

This is a private **unreachable** foundation on the tested startup-fence
baseline and protected-crypto stage. There is no repair command, control/API
entry point, network send, permit constructor, actual receiver ledger,
protected-stage storage, live session installation, or deployment.

## Sequence

* Initialize and reserve the existing exact historical bound pair and
  generation, while the ordinary-start fence is durable.
* Persist `ExportIntent` **before** any proposal/reply can escape, and
  `ReplyBound` before confirmation. Preserve exact authenticated proposal and
  reply envelope digests/generations. Future authority must atomically bind
  these transitions to the protected ephemeral blob and signed outbound
  message; this code does not yet store either blob or pre-commit message.
* The authenticated protected candidate carries a cryptographically exact
  commit binding (both full pins, project, historical pair digest, generations,
  signed proposal/reply envelope digests, key transcript and signed initiator
  confirmation digest). An ordinary legacy volatile candidate cannot issue
  a commit receipt.
* Under the existing checked permit and SQLite FULL / BEGIN IMMEDIATE, CAS
  the exact old session record to the candidate (same pin, local role, project,
  new independently derived directional keys, zero counters, checked epoch
  increment). Save exact public signed confirmation and local signed commit
  receipt in the **same transaction**. There is no second secret-bearing
  session record. Return the envelope only after commit. Other peer/session
  state is unchanged. Never reseal old packets or purge outbox data.
* Local phase `CommittedFenced` remains fenced after restart. Recover the
  exact cached public confirmation and receipt instead of deriving a new
  candidate. The peer receipt must match the same authenticated transcript and
  exact pinned **other** identity. Verify it and persist `Completed` before
  permitting ordinary startup. The startup check also verifies both cached
  signatures and the confirmation binding; corrupted/unknown phase records
  remain fenced. Receipt signing authenticates an issuer assertion, not
  storage by itself; safety requires the returning code's atomic transaction.
* A real, newly checked permit is still required to accept/retrieve receipts
  after original TTL. Once any export intent exists, expiry is not local
  abort permission; there is no rollback-to-old-session action.

Each local side may commit while the other is still fenced. After first commit
and restart, retransmit the exact confirmation + cached local receipt; the
other side finishes the protected stage and commits, then both can accept
each other's receipts. A dropped terminal receipt is retrievable even after
normal counters advance, under current authoritative pins/consent and same
original attempt. To avoid erasing evidence while the peer still waits, this
experimental stage **refuses a new repair after Completed**. A separate
authenticated receipt-retirement mechanism is required before repeated
repairs can be supported.

## Remaining mandatory gates and blocked cases

No production permit mint exists; it must borrow a real offline exclusive
replica guard and enforce exact consent, kill/revocation, durable stage CAS,
bilateral receiver-persistence reconciliation and no pending/inflight
transport. Windows lifecycle lock must be integrated and tested. Do not
export proposal/reply until protected storage + journal transition are one
atomic checked action. Do not export initiator confirmation until its
candidate and exact cached envelope have committed.

The existing protected stage rejects an uncommitted agreement after original
TTL. If one side installed before expiry and the other never committed, an
expired uncommitted side remains **fenced**; this revision intentionally
provides no time-bypass, rollback, automatic retry/new generation or unilateral
abort. A separately reviewed authenticated recovery decision for this case is
still required. Terminal receipts already durably committed can be verified
after expiry with new scoped consent. An OS/DB rollback or coordinated
deletion/corruption of both journal and sentinel remains outside the
cooperative fence's guarantee. Existing old relay ACKs are not automatically
treated as recipient storage proof.

## Verification (not run in source-only checkpoint)

Exact protected-crypto test:
`cargo test --locked --offline -p peerpact-crypto --lib repair::commit::tests`

Actual disposable signed pair SQLite fixtures (incl. existing journal tests):
`cargo test --locked --offline -p peerpact-node --lib bound_auth::repair_journal::tests -- --test-threads=1`

Existing startup CLI fence exact test, plus full protected crypto and ordinary
regression tests required. New fixtures cover initiator restart before
confirmation export, exact cached receipt, responder commit/reopen, own receipt
rejected as peer, expiry with fresh consent, current revocation, corruption,
actual bidirectional AEAD after repair, unrelated peer/session unchanged,
terminal cache after traffic advances, and SQLite rollback if journal update
fails after session CAS. No real transport or production state touched.
