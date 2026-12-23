# Pairing invitation, membership and hosted access are different lifetimes

Current behavior: the recommended v2 invitation is single-use, expires in
1–600 seconds, and cannot be reimported after expiration. A completed pair
stores durable project peer trust and session state independently. It has no
automatic expiration; local revocation terminates that relationship. Signed
route changes and relay access renewal do not renew an invitation or create a
second peer. Legacy v1 card lifetime controls presentation/import of the card,
not the installed membership. A hosted relay's short bearer/grant remains a
separate access control and must never be embedded in a permanent card.

## Proposed team membership policy (not implemented)

Support 15 days, 30 days, 365 days, and manual-only expiration as explicit
project-authorized membership terms, distinct from the short invitation.
A project must have an explicitly pinned membership authority and trust
policy. Current sponsored roster is discovery ONLY, not a membership authority.
A remote peer's locally claimed owner role is not itself proof of an agreed
project-wide authority. No general member may eject another member.

- Introduce a domain-separated canonical signed record containing project ID,
  full subject identity, full authority identity, membership generation,
  issued-at, optional expiration, operation (`grant`, `revoke`, `leave`) and
  role. Grant/revoke must be signed by the locally agreed authority; leave
  must have the subject's signature for the same exact identity/project.
- Keep the highest verified generation and durable tombstone per project/full
  identity. Equal exact replay is idempotent; different bytes at equal
  generation, stale grant, invalid signature, wrong project or unauthorized
  issuer fail closed. A fresh grant following removal requires explicit
  reauthorization, never automatic route discovery or card reimport.
- Apply record, local peer/session state and queued-delivery disposition as
  one guarded durable transition. Fail closed on storage failure. Expired
  membership cannot seal, submit, drain/open, dispatch a wake, restore a session,
  or re-admit via legacy card/proof. Existing history remains readable locally.
- Persist a monotonic observed clock watermark to avoid local rollback
  extending already-expired terms. Evaluate expiry on every security boundary,
  not just a periodic timer. On restart/after offline, apply latest authenticated
  revocation and membership epoch before accepting new messages. An offline
  member cannot know a remote revocation instantly; document that bound and
  require authority synchronization before a protected project resumes.
- Existing sessions use a short-fingerprint global index and current local
  revoke operates across projects. Do not bolt project-wide timed membership
  onto this path without full identity/project scope on session state,
  outbox and route caches. Keep legacy projects compatible and do not claim
  distributed admin kick until the authority protocol is actually enforced.
- UI presents separate invitation lifetime and membership status/term. Only
  offer timed controls once server capability and enforcement exist. Manual
  revoke must clearly distinguish this local node's trust from a distributed
  authorized project eject. Self-leave must not imply authority to remove
  others. No agent or arbitrary incoming message gets membership permission.

Acceptance: two real peers across invitation expiry, offline restart, exact
idempotent pair refresh without duplicate cards; for a future timed policy,
15/30/365/manual validity on injectable clock and actual submit/receive gates,
persisted revoke on restart, old/out-of-order records, non-owner kick,
wrong-project/full-key claim, self-leave subject mismatch, revoked outbox,
clock rollback, and 8/50 isolated synthetic member identities. Verify hosted
relay authority and peer membership separately. No permanent shared bearers.
