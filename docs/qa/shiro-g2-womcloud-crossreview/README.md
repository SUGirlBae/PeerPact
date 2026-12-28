# Shiro independent G2 local mesh review (2026-12-28)

Reviewed WOMCloud donor `24504590718212b80c65faae2a794d82183b410f` (eight mesh QA/docs files and one imported writer helper). Verified all nine Git blob SHA1s and seven SHA256 entries in WOMCloud README. Preserved original two refused initial topology runs as FAIL in historical evidence; did not rerun those attempts or weaken bound pairing checks. Corrected four-daemon same-host topology uses distinct D identity for the private project. Exact CI ZIP `480cf1fb4250eb7b17099eaa90e7fcab5541aca19043b2f13cf05491935801b0` verified; node and relay SHA256SUMS passed before/after; Linux Python 3.12.16. Source integration `eeb99f21b6096bf98f00ba4cb87204c045728168`.

From isolated scratch with the exact donor scripts and verified CI node, ran `python3 -B mesh_diagnostic.py 1` then `python3 -B mesh_diagnostic.py 3` (unchanged scripts, exit 0 both). **4/4 fresh cycles; 132/132 named checks; 24/24 directed receiver deliveries; 12/12 broadcast receiver deliveries; all 4 cleanups PASS.** Exact Board ID/author/body/scope, one durable row, no nonrecipient/wrong-project row, wrong-project send refused without mutation, unchanged after ACK and all four node restarts, identity and pins retained, no direct wake. ACK is not a signed receipt. No real multi-host, full role matrix, signed receipt, model, QA05 or production release verification.

Result hashes:

- shiro-mesh-first.json `ddf062727c975497abeb8e7bf7d4d9db2797f669f74e0ab8322d4aff1cb54e37`
- shiro-mesh-repeat.json `5993cc6d6eee674530aff363779a5448940589151026a11a60c72bd0450f8e6e`

G2 focused local control PASS; full G2 and G1-XH NOT_RUN/BLOCKED. QA05 historical 149/150 FAIL retained; #10 OPEN; no runtime or integration changes.
