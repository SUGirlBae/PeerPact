# G8: independent BLAKE3 streaming tool preflight

**PASS checksum tooling; full PeerPact 2 GiB transfer NOT_RUN.** No candidate/lead/gate change. This addresses the independent checksum prerequisite from [bounded transfer preflight](../shiro-g8-preflight/README.md). Only synthetic bytes, local process, no relay, network transfer, existing identity or model.

Source: official [BLAKE3-team/BLAKE3 1.8.2](https://github.com/BLAKE3-team/BLAKE3/tree/df610ddc3b93841ffc59a87e3da659a15910eb46), exact commit df610ddc3b93841ffc59a87e3da659a15910eb46. Fetched through authorized GitHub read (public upstream), verified all eight exact Git blob IDs; upstream library and licenses **not added to PeerPact**. Used official portable C implementation, no unverified binary or system package install. Debian Linux x86_64, CC 14.2.0, Python 3.12.16. Upstream blob IDs:

- `c/blake3.h`: `08932954cb97d725053801cb394bf71b49856fcc`
- `c/blake3_impl.h`: `facd5997435736a9f15491f490805ceff6c0453f`
- `c/blake3.c`: `74fc2e73be1cb7849b7f4c959ea51b4671fa45d8`
- `c/blake3_dispatch.c`: `52db905868928457a7bc73f81938856c7731e878`
- `c/blake3_portable.c`: `062dd1b47fb6424f4d3db4c6edd2f90efcb92973`
- `test_vectors/test_vectors.json`: `f6da91792c6cdf5c6a0f6dad01803045bb204a68`
- `LICENSE_A2`: `d512ca94d0ca6bf6a7272b16c83f51b7045902ca`
- `LICENSE_CC0`: `0e259d42c996742e9e3cba14c677129b2c1b6311`

Built a tiny standalone streaming wrapper `b3_stream.c`, unkeyed default 32-byte BLAKE3. Binary SHA256 8876469166c09ece558e2ff34e511e7e2373d2a1434db8eaa91cb35dd8f28e21. No real private key. Build and test, in a fresh disposable directory with verified upstream source under `upstream-verified`:

```sh
cc -O3 -std=c11 -Wall -Wextra \
  -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 \
  -DBLAKE3_USE_NEON=0 -Iupstream-verified/c b3_stream.c \
  upstream-verified/c/blake3.c upstream-verified/c/blake3_dispatch.c \
  upstream-verified/c/blake3_portable.c -o b3_stream
python3 -B verify_b3_stream.py --binary ./b3_stream \
  --vectors upstream-verified/test_vectors/test_vectors.json --output ./unused-result.json
# Future full run hashes the actual offered and materialized files independently:
./b3_stream 1m /path/to/isolated-synthetic-input
./b3_stream 64k /path/to/isolated-materialized-output
```

**Observed:** 35/35 official unkeyed vectors at both chunk sizes (70/70 checks), 16 and 64 MiB regenerated deterministic source hashes each matched the previous reported PeerPact BLAKE3 at both buffer sizes (4/4); these are regenerated input checks only, not independent post-hoc reads of deleted destination files. Streamed exactly 2,147,483,648 zero bytes through the helper twice (64 KiB / 1 MiB buffer), same digest, 2.730/3.084 s in final run. Initial isolated two-stream timing was 2.858/2.901 s; max child RSS cumulative 8960 KiB in the initial fresh process, 159832 KiB in final harness after earlier 64 MiB vector fixture (cumulative RUSAGE_CHILDREN, **not** direct per-hasher measurement). These are hash-only, no materialized 2 GiB file, no transmission or endurance; disk and full-process resource gates unchanged. Independent digest setup ready for full candidate selection; preserve artifact/file size and 60% cut, actual source/destination BLAKE3, elapsed time/RSS/disk, cleanup and explicit lead time window.

G9 cross-review WOMCloud [bc4c237b](https://github.com/SUGirlBae/PeerPact/commit/bc4c237b4754a1f3363feaa59980f7ca6966caaf) reports independent 19/19 + 3/3 PASS and identical output SHA256 501584256c8b4e029cebe9c8c469ff50800368edc8780baf81b5bd27d82d957a. No production signing/ref/attestation or workflow change. Integration eeb99f21 still CI 23/23, QA05 original FAIL149/150, G1-XH BLOCKED, #10 OPEN.
