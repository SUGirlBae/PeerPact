# Recipient-bound manual pairing: design and baseline defect

Implementation note: the first v2 milestone intentionally uses a distinct
single-use opening wrapper, not a provisional v1 import, so it can atomically
create a new peer and never replace any existing session. See
[GUI/CLI/MCP operation](../bound-auth-v2.md). The future authenticated rekey
work in this design remains unimplemented. No existing v1 peer is automatically upgraded.

Baseline: 7f9a5144. The preserved fixture `fixtures/salt_order_repro.rs.txt`
is deliberately not discovered by Cargo: two baseline regression expectations
fail. To reproduce in a disposable checkout, copy the fixture to
`crates/peerpact-node/tests/salt_order_repro.rs` and run
`cargo test --locked -p peerpact-node --test salt_order_repro`. Remove the copied
fixture afterward. The diagnostics branch does not fix this pairing defect.

## Findings

A v1 card authorizes its issuer and salt, but does not specify which previously
exported local salt the recipient should use. `select_and_bind_own_export_salt`
selects FIFO unbound, then same-peer binding, then last export (including
another peer's binding). `upgrade_unstarted_imported_sessions` creates a
candidate for a newly exported salt instead of changing an already bound
primary. A matching incoming encrypted frame can promote that candidate.
Consequently both nodes can report "established" while first outbound Board
fails with HashMismatch. A signed card reused with a new member can similarly
fail when an issuer had already bound its old salt to another peer.

The deterministic test actually seals, relays, opens and persists a Board; a
transport-only delivery receipt cannot substitute. On the tested baseline:
* existing A-C relationship, B exports an opening, A imports B then exports
  ordinary A reply, B imports: A's first Board fails, but starting B first
  makes both directions work;
* after A's earlier card is used for C and a new card is used for D, new B
  imports the earlier card and vice versa: B's first Board fails.

Short-term workaround (only verified for first case): use freshly generated
cards, never re-use an older still-valid card for another member; import
without automatic Hello, exchange cards in the same project, then let the
fresh opening-card author send the first harmless targeted message. Confirm
actual recipient Board and reverse Board. This is not a durable guarantee.

## v2 explicit recipient-bound reply

Retain v1 wire format/canonical signing bytes exactly. V2 reply uses schema 2,
new format ID and signature domain. It binds a fresh issuer salt to the exact
signed v1 opening (canonical card hash and signature, project and recipient
full signing/static public identity, original salt and expiry). Include the
opening card itself or a hash with exact local signed-card lookup; do not
accept an unsigned fingerprint-only binding. The opening is not transferable
as a reusable reply. Require explicit expiry on both, no embedded pair code,
same project, distinct identities. The receiving identity must compare full
public keys, not the short display fingerprint.

1. B exports a fresh opening and records the canonical digest and salt in a
   durable one-time opening registry, state unbound. A imports the opening
   as a provisional member, without queuing Hello; save exact verified card.
2. A explicitly exports reply for that pinned opening. Revalidate card
   signature, expiry, project, full identity and current trust state.
   Generate fresh issuer salt; derive exact symmetric session using existing
   sorted salt combine algorithm. Commit the transcript and session together
   before returning the signed reply. No broad upgrade/candidate selection.
3. B imports v2 specifically addressed to B. Validate nested opening, exact
   local export digest and salt (not retired/claimed for another pair), issuer
   signature and project/identity. For a new pair, install exact session and
   consume opening in one transaction. For an existing unstarted provisional
   pair, replace only if verified counters zero and no queued/sealed traffic.
4. A and B can now immediately transmit in either direction; signed Board or
   signed probe is required to call the transport live. The exact same reply
   can be re-imported idempotently without resetting counters, even if the
   original opening registry is retired, only while the same accepted
   transcript and bound nonrevoked peer still exists (freshness rules apply).
   Different reply or legacy card cannot downgrade a committed v2 pairing.

Persist opening registry and pair transcript as part of a transactional
session/membership record; full key collision and revocation are fail-closed.
Avoid split commit where a new pin or endpoint is written before session or
transcript. Existing v1 import writes membership/relay before salts; it is not
sufficient for this transition. Serialise membership and per-peer mutation
with the same lock ordering as inbound and outbound. The generic session
installation helper increments epoch and retains old snapshots for outbox
resealing, so a dedicated fresh install path is necessary. Verify durable
and live primary counters, no previous sessions, candidate send counters,
unconfirmed candidate, probe rollback, pending reseal/Hello/outbox or revoke.
Do not clear an existing outbox; an already-used session needs a new explicit
authenticated rekey handshake and remains on its old primary until confirmed.
Crash between transcript and live state must recover exact session atomically
from DB before any route starts.

V2 reply cannot participate in discovery/roster or ordinary bulk cards;
those are not recipient-scoped exchanges. Reject unsupported reply types in
single/bulk paths before any state writes. No implicit trust on discovery,
privilege changes, model wake, or application execution.

UI: import-and-pin defaults to no Hello; backend returns verified recipient
fingerprint, project, expiry and reply eligibility. "Generate signed reply"
enabled only on fresh single import and same active project; disable on
project/input revision, expiry, revoke or multi-card result. Ordinary tunnel
export stays legacy/unbound. CLI/MCP/HTTP expose explicit reply operation;
legacy APIs keep existing behavior, no silent change to their signs.

## Acceptance

Red tests in the preserved fixture must turn green by routing through explicit bound
reply. Add exact legacy signing vector, cross-project and wrong full identity
(including same short fp collision), modified signed binding, expired
opening/reply, reused and retired opening, stale reply after rekey, old v1
downgrade, revoke, used traffic/in-flight Hello, concurrent export/inbound,
restart recovery and same-card replay preserving counters. Verify issuer-first
and receiver-first two-way actual Board persistence, with prior existing peers
and without requiring trial decryption or any application bootstrap. Include
one live Windows/Linux test only after the protocol and tests are reviewed.

## Migration and deployment

Treat existing v1 sessions as legacy; no automatic upgrade, counter reset, or
queue drain. Existing used pairs continue operating until explicit authorized
rekey can complete. Old versions must reject v2 as unsupported, never reinterpret
it as v1. Existing stored export history lacking canonical signed-card digest
is not eligible for v2 opening consumption; issue fresh v1 opening via upgraded
export with durable digest. Adding optional schema/DB fields requires additive
migration and restart tests against a pre-upgrade replica. New pairing state must
remain non-runnable until atomic persistence succeeds. Preserve queues and pending
frames on migration/rekey failure.
