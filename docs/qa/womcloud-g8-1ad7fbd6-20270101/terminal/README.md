# W6-G8 full 2 GiB on 1ad7fbd6 — TERMINAL PASS

Exact lead-approved candidate `1ad7fbd6005c65ae7a48a8b1db12fbaa615fdf39` tree `691bc010d9543df7dace88e520889373276cc2e9`, artifact 18378490153 CI 53080061000 attempt2 23/23. Lead authorization issue #12 comment 8272205378, precommit `62904d6b8fe5b7d9e4b984540b45e6754dfd5857`, independent lead plan review 8272432732. Precommitted plan SHA `c9b7d9d78f2d233d8d15991d9751102fb7ef924e526ac9cd80247128ba9e32b4`; runner changed only candidate/tree/node pins from prior attempt03. Guards unchanged. New isolated same-host p2p-only synthetic transfer, not independent hosts or production data.

Actual 04:02:13–04:28:48 UTC (26m35s), outer runner exit 0, work1595.125s wall1595.314s incl cleanup, below 5220/5400 bounds. One initial accept, actual fixed-window cut at 19660/32768, receiver SIGKILL and restart same state at 19660 (zero rollback), no re-pair/repair/manual resume. Automatic resumed transfer to 32768/32768; both states complete. Original source and materialized destination each independently read exactly 2147483648 bytes, BLAKE3 `6d92e06b4887f00801df89c399e34d79f234549e08911c8b3f323a9242b7f9dd`, matches product hash. 12/12 steps true, 13 post-restart checkpoints, no guard failure. 321 disk samples min54852104192 B, peak daemon53240 KiB, samples within cadence, 5/5 instances reaped, ports released, lab empty. Exact pre/post node/hasher and canonical ZIP+relay verified. Original report byte-preserved; strict S2 field verifier exit0, fields valid (structure only, separate from actual runtime). Historic e879f0d6 attempts remain setup FAIL / BLOCKED-UNVERIFIED / terminal FAIL; new candidate PASS does not rewrite history. No release approval or signing.

Reproduce strict validation of immutable evidence with preflight plan and S2 checker:
```
sha256sum -c SHA256SUMS
python3 -B ../preflight/verify_full_g8.py --plan ../preflight/g8-plan.json --report g8-report.json --expected-plan-sha256 c9b7d9d78f2d233d8d15991d9751102fb7ef924e526ac9cd80247128ba9e32b4
```
Independent Shiro and lead review pending. No manual resume or duplicate run.
