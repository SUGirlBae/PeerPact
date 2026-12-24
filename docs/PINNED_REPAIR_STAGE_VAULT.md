# Private offline stage vault (source-only foundation)

This is **not** a working repair command or a deployment. No production
permit constructor, external wire operation, automatic repair, relay call or
startup key installation is introduced. The actual exclusive replica guard,
current membership/consent and verified bilateral receiver-persistence
reconciliation remain required before a caller can use this private code.

## Independent protected key (Unix only)

- One independently random 256-bit XChaCha20-Poly1305 key is provisioned
  explicitly before any repair journal exists, under a checked
  `Initialize` permit. The key is NOT derived from the node identity,
  previous traffic key, password, device fingerprint, token, or remote input.
- The existing data directory must already be owner-only, a real directory,
  with an existing owner-only identity file and regular single-link replica.
  The vault file is named `pinned-repair-vault-v1.key` and contains a format
  marker, a digest of the local **public** identity, and independent key
  bytes. Both the final file and crash-left temp filename use the existing
  `*.key` secret-path exclusions. Key creation writes into an owner-only
  tempfile, checks file UID/mode/link count, syncs, publishes without
  clobbering another key, then syncs the file and parent directory. Errors
  are sanitized. Existing file open checks metadata before/after, owner,
  mode, single link and size; no symlinks. A key is never re-created when
  missing or present-but-invalid. Read/commit reacquires and validates the
  existing on-disk key against the in-memory key before writing state.
- SQLite's `PRAGMA database_list` main file must match the checked replica
  path. Subsequent stage operations require the same exact local identity,
  private permit, existing pin and local association, valid consent horizon,
  old session CAS, quiescence, and receiver-evidence digest. Provisioning
  does not create the identity or open any extra remote service.
- **Windows and other non-Unix systems fail closed.** The existing Windows
  integrated branch has `win_acl.rs` (owner-only DACL and reparse checks)
  and an fs4 replica lifecycle lock. Those are helpful for a future adapter
  but its ACL hardening routine mutates permissions before checking: a
  vault reader needs a verification-only routine and no-clobber durable
  publication plus equivalent opened file identity/link checks. Do not
  assume a Windows adapter or DPAPI exists here.

## One transaction per exact phase

- Original public proposal/reply envelopes remain typed, signed and bounded.
  AEAD authenticated data binds exact local scope (including both full
  identities and historical pairing digest), reservation ID, local/remote
  generation floors, phase, revision, export digests, exact public proposal
  and reply, and the prior remote generation. Signature/key confirmation and
  the local reservation horizon are verified before publishing ciphertext.
- The initiator's initial `ExportIntent` persists the exact signed proposal
  and encrypted 113-byte secret stage in one FULL SQLite
  `BEGIN IMMEDIATE` exact journal CAS. A responder's two metadata
  transitions through `ReplyBound` are committed together with its exact
  proposal/reply and encrypted stage in a single transaction; no half-phase
  is durable if the update rolls back. A replay must re-read the exact
  committed stage instead of generating a new ephemeral for the same
  committed attempt.
- Initiator reply binding authenticates the old stored blob under its exact
  prior-phase AAD, verifies the new reply and confirmation against the old
  floor, and re-encrypts the **same** ephemeral (fresh random nonce) under
  the new phase AAD in the same journal CAS. No secret bytes or key enter
  SQLite, JSON, logs, command-line arguments, environment, or a public
  reply. The journal contains only bounded ciphertext and signed public
  envelopes. Ciphertext can be included in a replica dump; never include
  its key in project backup/export/sync or a handoff.
- Restore checks a fresh exact `ReadStage` permit and current phase/revision,
  verifies ciphertext integrity and independently reconstructs the exact
  signed cryptographic stage. The candidate-install transaction checks the
  protected stage again before atomically replacing the session and retiring
  the stage ciphertext. Replayed stale phases/ciphertexts, replaced pins,
  wrong identity/attempt, unknown state and expired consent fail closed.
  No receipt or ordinary startup authorization is inferred from storage
  alone. The existing signed terminal protocol remains mandatory.

## Boundaries

This protects stage confidentiality against SQLite-only disclosure and
stage substitution under current authoritative local metadata and owner-only
filesystem protection. It does not protect against a compromised same-UID
process, privileged OS user, whole-replica and vault rollback, or an
attacker holding the vault key. The cooperative exclusive lifecycle guard
must precede every operation and prohibit legacy writers. Do not copy the
vault alongside a shared backup. Historical SQLite encrypted pages/WAL
may retain ciphertext after logical retirement; no secure erasure claim
is made. An orphan key from an interrupted first provisioning may be loaded
only if valid; never silently replace it. A half-committed repair whose
proposal expires still requires separately authenticated recovery; timeout
does not clear the fence.

## Disposable tests (source only; not compiled here)

- Full signed two-replica protected stage creation, reopen, exact reply
  restoration, transaction rollback injection, stale re-export/attempt and
  cross-phase ciphertext replay denial; both candidates and terminal
  receipts, stage retirement and startup fencing.
- Unsafe modes, hard link, symlink, wrong profile/DB, changed key and missing
  key rejection; no recreation after prior journal.
- Non-Unix load is explicitly unsupported.

Run on the approved reserved test environment:
`cargo test --locked --offline -p peerpact-node --lib bound_auth::repair_journal::tests -- --test-threads=1`.
Existing protected crypto tests remain mandatory.
