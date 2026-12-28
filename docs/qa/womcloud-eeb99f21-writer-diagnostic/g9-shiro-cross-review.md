# Independent cross-review of Shiro G9 prepublication control — 2026-12-28

PASS: 19/19 fixture-only guard checks, 3/3 existing exact focused tests. This is an independent execution on WOMCloud's Linux x86_64 workspace, not a reread of Shiro's result. No production workflow executed, no real tag/release/attestation, production signer/secret access, model call or runtime modification. Full G9 remains NOT_RUN. No change to Shiro's packaging lane or lead gate.

- Exact checked-out source commit eeb99f21b6096bf98f00ba4cb87204c045728168 / tree ad44ec872d4c95d4e77125928632dd081dc88412, clean Git status before and after.
- Shiro donor [4921bb6c](https://github.com/SUGirlBae/PeerPact/commit/4921bb6cf55722529d37139832ba16d919171b6b): exact Git blob release-prepublish-control.mjs SHA256 de5242fbf5aea8fb18b9241783852b46efa28c2b205e8295d7fe5e9583659c90; release-trust.mjs SHA256 28fd3b195a7aa81a66752361c7ed5b4d0fd18670dfd4069ec51958a08f237650.
- Node v24.24.0, isolated HOME/TMPDIR, no inherited service variables, offline update flag, ephemeral keys/dummy refs only.
- Results 2026-12-28T04:14:52Z–04:14:55Z. Fresh result byte-for-byte identical to Shiro's pinned JSON, SHA256 501584256c8b4e029cebe9c8c469ff50800368edc8780baf81b5bd27d82d957a. All 19 labels PASS, cleanup and unchanged checkout true, empty TMPDIR.
- Focused test output: tests 3; pass 3; fail 0; cancelled/skipped/todo 0; duration 808.053316 ms. Local test-output SHA256 063ca9797ffcdd717ae1c870b483304cb67f2da27cbcd36d094e628837c5690e.

Commands: use a separate clean Git checkout at the exact source revision and extract the donor script from commit 4921bb6c into a private scratch directory; run with isolated environment, no real keys or refs.

```sh
PEERPACT_UPDATE_OFFLINE=1 node release-prepublish-control.mjs /path/to/exact-checkout /path/to/unused-result.json
cd /path/to/exact-checkout
PEERPACT_UPDATE_OFFLINE=1 node --test --test-name-pattern='^(attestation requires full 40-hex commit binding from verified certificate fields and rejects short/branch/top-level commit claims|remote updater resolves immutable full40 tag commit via git refs and annotated deref, and rejects branch/short metadata|real 8-line release SHA256SUMS matches the published allowlist and verifies trust)$' plugin/scripts/release-trust-and-transaction.test.mjs
```

Review conclusion: the fixture checks exact 8 assets, signed manifest, trust-root/repo/tag/content and regular-file boundary, synthetic moved ref and immutable checkout. This validates the proposed candidate guard offline, not the actual workflow. If approved by lead, keep verification code itself at the approved immutable commit; resolve expected tag to that commit at the relevant publication boundary; run the final downloaded package check with the existing pinned production public key, refusing overrides. No real tag/key/publish experiment.

G3 4/4 local and G5 1/1 local no-model controls independently reviewed by Shiro in #12 comment 8138761929. QA05 still NOT_RUN pending lead candidate/harness; G1-XH BLOCKED, Hermes 149/150 FAIL retained.
