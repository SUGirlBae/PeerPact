# G8 feasibility rehearsal — Shiro, 2026-12-28

**Not a G8 acceptance run.** G8 full **2 GiB transfer interrupted at 60%** remains NOT_RUN, exact candidate not lead-selected, no real cross-host claim. Separate from #10 and WOMCloud QA05 lane.

Source `eeb99f21b6096bf98f00ba4cb87204c045728168`, tree `ad44ec872d4c95d4e77125928632dd081dc88412`; exact CI artifact 17917391468 (ZIP SHA-256 `480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0`), Linux x86_64, Python 3.12.16. Verified extracted node+relay SHA256 manifest before and after. Only the node binary was executed.

Method: two fresh real processes, V2 bound pairing, explicit stopped-daemon P2P-only policy, fresh synthetic source, explicit local workspace binding, offer/auto-accept, receiver SIGKILL at first observed cursor at/after floor(0.6 * total chunks), restart same state (no re-pair or manual pull/resume), wait sender and receiver complete, explicit materialization. Product BLAKE3 offer/sender/receiver agreement plus independently streamed SHA-256 equality of actual source and destination bytes; **no independent BLAKE3 tool available, not claimed**. No private key extraction, no public relay, no model, no user workspace. Loopback only. 210 s cap, observed per-process VmHWM and free-disk guard; at each sample threshold abort if RSS >=1 GiB or free disk <10 GiB. Node children reaped, ports released, and dedicated state removed for each run.

| Sample | Observed cut/reopen | Transfer incl. interruption | MiB/s | Linear 2 GiB planning arithmetic (not prediction) | Peak sampled per-process VmHWM |
|---|---|---|---|---|---|
| Initial 16 MiB | 153/256 → 153 | 13.632 s | 1.173709 | 29.08 min | 38.89 MiB |
| Final 16 MiB | 154/256 → 154 | 32.979 s | 0.485157 | 70.36 min | 39.60 MiB |
| Final 64 MiB | 614/1024 → 614 | 79.005 s | 0.810075 | 42.14 min | 40.22 MiB |

All **3/3 PASS** (25/25 recorded checks): initial control had 7 checks; final harness additionally read back P2P-only on each stopped replica (9 checks per final sample). First control used the preliminary fixed-size script, final script has a 16/64 MiB selector and mode readback; all results retained. Independent SHA-256 of 16 MiB repeated identically. The 64 MiB result used 59.41 GiB minimum free disk. The root used the Cloud workspace overlay (about 60 GiB free); default /tmp is a separate tmpfs with ~4.9 GiB free and **does not meet the full gate disk prerequisite**. Never run full 2 GiB on that tmpfs.

All observed rates exceed the 90-minute arithmetic minimum of 2048 MiB / 5400 s ≈ 0.3793 MiB/s. The two 16 MiB results differ due to restart/recovery timing (~18 s gap in final sample); no root-cause or 2 GiB ETA guaranteed. Fixed restart/hash overhead and historical table growth mean simple extrapolation is only planning. Full run needs lead-selected exact candidate, verified independent streaming BLAKE3, compatible isolated environment with >=10 GiB free through run, explicit time budget and resource sampling, no substitution or threshold weakening. Recommend precommit 90-minute checkpoint and stop/FAIL-or-BLOCKED per lead budget; record exact cut index, restart cursor, all chunks, checksums, time, RSS/disk, cleanup. Do not disguise cap overrun as PASS.

Reproduction with exact binary and **unused output names**, sufficiently spacious approved scratch root:

```sh
python3 -B g8_preflight.py --mib 16 --binary /path/peerpact-node --root /path/to/scratch --output /path/to/scratch/g8-16.json
python3 -B g8_preflight.py --mib 64 --binary /path/peerpact-node --root /path/to/scratch --output /path/to/scratch/g8-64.json
```

The script intentionally only supports 16/64 MiB, not full endurance. No integration/runtime/gate change.
