# W6 G8 attempt 01 — setup failed; transfer NOT_RUN

Exact candidate and precommitted plan: e879f0d67eaea43b6a7805cf29d82aac6fabd1fa, canonical CI artifact 18336375010; plan commit e4b4997098d2d877ecd512654f361e96e1111fa4 / SHA256 a5d7fb0093ea9bdeb13fdb12cf4245f4752c7259f1bb0db58e6acb9a9b0e7b62. Actual runner SHA256 7a9e626c4d1e07b4e165b863aebfd516989747e7ee5e984be5302527e5734589. Started 2026-12-31 19:02:11 UTC and stopped after 208.025 seconds including cleanup.

V2 bound pair + p2p-only readback both PASS; non-sparse 2 GiB synthetic source built and independently hashed. Initial offer returned local API transport failure after the runner's 180-second per-operation timeout. No offer completion confirmed, zero accept calls or observed transfer chunks. No receiver cut/restart or destination materialization. Root cause unknown; the time is consistent with the runner's per-call timeout but the exact exception type was not retained. This is a setup failure, not an endurance-transfer result. Strict S2 field verifier exit1 because required transfer fields were not reached; no fabricated anchors/fields.

All owned child processes reaped, ports released, scratch removed. Minimum sampled free disk 57,561,792,512 bytes; peak sampled VmHWM 27,868 KiB. No disk/RSS/work-time guard failure. Canonical node and hasher bytes unchanged. Original plan and failed report retained without replacing evidence. Any later run requires a new documented decision and fresh output; unchanged overall wall/cut/resource limits.

No external relay, live model, real cross-host test, production assets, merge, tag or release.
