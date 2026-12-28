/* Local test helper: official BLAKE3 C library; unkeyed 32-byte streaming file digest. */
#include "blake3.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    size_t cap = strcmp(argv[1], "64k") == 0 ? 65536 : strcmp(argv[1], "1m") == 0 ? 1048576 : 0;
    if (!cap) return 2;
    FILE *in = strcmp(argv[2], "-") == 0 ? stdin : fopen(argv[2], "rb");
    if (!in) return 3;
    uint8_t *buf = malloc(cap); if (!buf) { if(in != stdin) fclose(in); return 4; }
    blake3_hasher h; blake3_hasher_init(&h); uint64_t size = 0;
    size_t n; while ((n = fread(buf, 1, cap, in)) != 0) {
        if (UINT64_MAX - size < n) { free(buf); if(in != stdin) fclose(in); return 5; }
        size += n; blake3_hasher_update(&h, buf, n);
    }
    if (ferror(in)) { free(buf); if(in != stdin) fclose(in); return 6; }
    free(buf); if (in != stdin && fclose(in) != 0) return 7;
    uint8_t out[BLAKE3_OUT_LEN]; blake3_hasher_finalize(&h, out, sizeof out);
    for(size_t i=0;i<sizeof out;i++) printf("%02x", out[i]);
    printf(" %" PRIu64 "\n",size);
    return 0;
}
