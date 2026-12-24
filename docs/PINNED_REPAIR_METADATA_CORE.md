# Pinned V2 repair: private metadata reservation foundation

This is **not an operational repair**. Based on the tested SQLite fixture
(b3d871a), the private child module of bound_auth compiles independently of
new dependencies, but no caller can obtain a production VerifiedPermit.
The only constructor is inside disposable tests. The API can neither export
a proposal nor stage a real candidate nor install a session. No HTTP, MCP,
routing, ordinary session writer, or runtime startup path is changed.

The metadata journal uses existing local_device rows and an atomic
initialization sentinel to detect a missing half. It strictly validates the
current full pinned identities, project, role, canonical signed V2 pairing
digest, historical signatures, exact current durable session digest and
epoch, absence of stale candidates/partial rotations, unique canonical
roster/session/marker keys, empty pending/unscoped outbox and current consent
horizon. It persists only public metadata/digests, directional generation
floors and exact current reservation evidence; exact duplicate returns the
same reserved metadata, while competing/replayed generations fail closed.
SQLx transaction guard and BEGIN IMMEDIATE with synchronous=FULL protect
each transaction; use exact value CAS. A sentinel and journal both deleted
or rolled back cannot be distinguished from first initialization without a
future external anti-rollback anchor, so explicit trusted first migration
is mandatory. The raw old session exists only in the pre-existing protected
row; it is read to verify scope/digest but not copied to the journal,
returned, logged, or rewritten.

Pre-export abort is possible only within this deliberately non-exporting
phase, with a newly authorized exact checked permit; generation floors
remain consumed. Expiry does not automatically issue a fresh attempt,
remove metadata or make any session active. Once exported, a distinct
coordinated signed abort/commit receipt protocol is necessary. Do not extend
the pre-export abort to such states. Never expose the marker digest as an
arbitrary caller credential.

## Integration required before use

1. First iteration is offline-only: acquire the existing replica-mode lock
   exclusively under an independently reviewed typed guard and require the
   old cooperative daemon and ordinary offline commands to be stopped.
   Add a durable unresolved-journal startup gate *after* shared lock
   acquisition and *before* Node, identity, runtime sinks, ProjectMode or
   Auth RouteSign special branches. Check the exact namespace
   `pinned_repair.v1.<canonical-fp>` and its
   `pinned_repair.v1.initialized.<canonical-fp>` sentinel. Missing half,
   malformed/case-ambiguous/unknown records and unresolved phases refuse
   normal startup. Only strict idle/aborted_pre_export currently terminate
   this metadata-only protocol. After terminal release, normal traffic may
   legitimately change the old digest/counters; do not compare archived
   session digests as a startup gate for terminal records. Lock ownership
   does not prove that legacy binaries or raw SQLite writers cooperate.
2. Implement bilateral receiver persistence evidence. The historical
   outbox acked_at transport flag is not delivery proof. Until old uncertain
   IDs are reconciled, no permit constructor may exist. For explicitly
   abandoned/known-failed exact IDs, a future authorized bilateral signed
   audit disposition can mark unverified/failed-by-operator while retaining
   the original logical ID, row and reason; it must never mark delivered
   or silently delete history, and requires verified no queued/in-flight
   work at both endpoints. Current API still refuses unresolved evidence. An opaque nonzero
   digest is NOT an authorization check; only tests use synthetic digests.
3. Add a separately reviewed exact typed VerifiedPermit constructor requiring
   authenticated operator consent, current kill/revocation, proven full
   pinned scope and typed offline exclusive lock, verified exact incoming cryptographic
   proposal (for remote generation), and durable reconciliation evidence.
   Require the real scope, action, old session digest, fence revision and
   consent horizon to agree. Do not deserialize or cast an untrusted request
   into this type. Preserve the private fields and no public control entry.
4. Add protected candidate/intermediate state and signed commit/finish
   receipts independently, with atomic journal+session commit and exact
   restart/fencing semantics. Incomplete/uncertain attempts must stay
   fenced, and no pre-export-only abort rule may apply after export. Do not
   turn a reservation result into authorization to publish or install.
5. Synthetic fault/restart/duplicate/security review, then a verified
   two-machine acceptance run, before deployment.

Suggested targeted test after a build is authorized:
`cargo test --locked -p peerpact-node --lib bound_auth::repair_journal::tests`.
Existing store fixture tests remain required.

## Ordinary startup fence (experimental)

A read-only consistent SQLite transaction checks the bounded repair namespace
before ordinary replica opening/migration/identity creation, project-mode
operations and local route signing. A missing fresh replica is allowed; existing
unsafe paths, unknown version/phase, aliases, oversized records, missing halves,
bad sentinel or reserved state are rejected without exposing DB content. Expiry
does not release a reservation. Valid idle or pre-export-aborted metadata may
remain after ordinary session counters change. The check grants no permit.
This is a cooperative fence only: no defense against rollback of the whole
replica, deletion of both records, old binaries or uncooperative SQLite writers.
This exact baseline has Unix lifecycle locks only; the Windows lock must be
integrated and tested before enabling any maintenance operation there.
