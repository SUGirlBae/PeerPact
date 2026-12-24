# Protected one-attempt X25519 stage (crypto only)

Baseline hardened crypto `2f93098ba1f254507af0f065f18bdf7fdf07c131`.
The original volatile EphemeralSecret API is unchanged. The additional
typed stages preserve a freshly generated per-attempt X25519 scalar across
an offline process restart using the existing dalek StaticSecret
(static_secrets and default zeroize features); they never use the node's
long-term static secret or the old broken traffic session. Only the
existing transcript, all-zero DH check, salted traffic key derivation and
separate confirmation KDF/tag are used. The responder rederives the exact
candidate and confirmation key rather than storing an unbound candidate.

The secret blob is a fixed 113 bytes: explicit 8-byte domain/version,
role, exact signed proposal digest, exact signed reply+tag digest (or zero
before reply on initiator), local generation, fresh scalar. It has no Debug,
Clone, generic serde, display or public raw-scalar accessor. Ownership is
consumed when encoding or confirming. The sole explicit protected-byte
borrow is for protected storage; the blob and decoded temporary scalar
buffer are zeroizing. Restore verifies exact independently expected
proposal/reply bindings, full scope/pins, signatures, timing, generation,
and reconstructed public key. It rejects all-zero scalar/shared secret.
Raw random scalar bytes are dalek-clamped: changes to ignored clamping bits
are equivalent scalar representations, so protected storage integrity is
still mandatory; this is not a standalone disk tamper detector.

## Mandatory caller contract, not implemented here

- Use only independently reviewed protected storage with confidentiality,
  integrity, strict owner/platform ACL, anti-rollback and bounded input,
  never logs, plaintext public metadata journals, HTTP/MCP envelopes,
  generic JSON, command args/env or cross-device secret transfer.
- Reserve generation and each phase atomically. Persist the exact signed
  proposal and protected initiator blob BEFORE export; persist exact signed
  reply including tag and responder blob BEFORE export. Retries return
  original immutable public bytes, never call propose/respond again for
  the same accepted attempt.
- Before initiator restore/confirm, verify local consent/current pins and
  authenticated reply, durably CAS-bind its exact envelope digest and
  responder generation to the original reservation. Supply the prior
  responder high-water from that checked reservation. Never replace an
  accepted binding with another reply or restore a consumed phase with
  another transcript. The public metadata structs are NOT capabilities.
- After confirm/finish, protected candidate + authenticated confirmation/
  receipt and journal phase must commit atomically before any export or
  installation. Do not emit a second confirmation or reuse an old
  candidate after a rollback. Duplicate/lost public responses must be
  served from immutable durable receipts. On crash before the next phase
  commits, only the same exact transcript can deterministically resume.
- Maintain actual exclusive offline replica lock and startup gate, current
  revocation/kill, verified bilateral delivery reconciliation, and retain
  signed terminal disposition. Expired unresolved stages stay fenced;
  no unilateral reset or reuse. Securely remove retired staged secrets
  according to protected storage policy. Memory zeroization is not
  physical disk erasure or a power-loss guarantee.

No storage adapter, CLI, network, Node, session installation, protected
candidate commit, durable permit or production integration is included.
The tests are synthetic crypto tests, not evidence of real durable recovery
or cross-machine delivery. Suggested test after build authorization:
`cargo test --locked -p peerpact-crypto --lib repair`.
