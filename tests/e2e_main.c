/* End-to-end check: take an image produced by tools/otatool.py and the public
 * key that goes with it, install it into the simulated device and report.
 *
 *   ./build/ota_e2e app.ota keys/ota_public.bin
 *
 * This is the test that would catch the two sides drifting apart: the Python
 * tool writes the header, the C code parses it. */
#include "ota.h"
#include "sim_flash.h"
#include <stdio.h>
#include <stdlib.h>

static long slurp(const char *path, uint8_t **out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    *out = (uint8_t *)malloc((size_t)n);
    if (!*out || fread(*out, 1, (size_t)n, f) != (size_t)n) { fclose(f); return -1; }
    fclose(f);
    return n;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s image.ota public.bin\n", argv[0]); return 2; }

    uint8_t *blob = NULL, *pub = NULL;
    long blob_len = slurp(argv[1], &blob);
    long pub_len = slurp(argv[2], &pub);
    if (blob_len < (long)OTA_HDR_SIZE || pub_len != 32) {
        fprintf(stderr, "bad inputs (image %ld B, key %ld B)\n", blob_len, pub_len);
        return 2;
    }

    sim_flash f;
    ota_flash_ops ops;
    sim_init(&f);
    sim_ops(&ops, &f);
    if (ota_state_init(&ops, 1) != OTA_OK) { fprintf(stderr, "state init failed\n"); return 1; }

    ota_session s;
    int rc = ota_begin(&s, &ops, pub, blob);
    if (rc != OTA_OK) { fprintf(stderr, "ota_begin: %d\n", rc); return 1; }

    uint32_t payload = (uint32_t)(blob_len - OTA_HDR_SIZE), off = 0;
    while (off < payload) {
        uint32_t take = payload - off > OTA_CHUNK_SIZE ? OTA_CHUNK_SIZE : payload - off;
        rc = ota_write_chunk(&s, off, blob + OTA_HDR_SIZE + off, take);
        if (rc != OTA_OK) { fprintf(stderr, "chunk at %u: %d\n", off, rc); return 1; }
        off += take;
    }

    rc = ota_finish(&s);
    if (rc != OTA_OK) { fprintf(stderr, "ota_finish: %d\n", rc); return 1; }

    int slot = -1;
    if (ota_select_boot_slot(&ops, &slot) != OTA_OK) { fprintf(stderr, "no bootable slot\n"); return 1; }
    if (ota_confirm_running_slot(&ops) != OTA_OK) { fprintf(stderr, "confirm failed\n"); return 1; }

    printf("installed %u B from %s, device now boots slot %d\n", payload, argv[1], slot);
    free(blob); free(pub);
    return 0;
}
