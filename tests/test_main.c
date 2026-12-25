/* Unit and fault-injection tests for the secure OTA core.
 * Everything runs on the host against the simulated flash in sim_flash.c. */
#include "ota.h"
#include "ed25519.h"
#include "sha2.h"
#include "sim_flash.h"
#include "test_image.h"
#include <stdio.h>
#include <string.h>

static int checks = 0, failures = 0;

#define CHECK(cond, ...) do {                       \
    checks++;                                       \
    if (!(cond)) {                                  \
        failures++;                                 \
        printf("  FAIL %s:%d  ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); printf("\n");          \
    }                                               \
} while (0)

static void section(const char *name) { printf("\n%s\n", name); }

/* install the given image blob, chunk by chunk */
static int install(ota_flash_ops *ops, const uint8_t *blob, size_t blob_len,
                   const uint8_t *pubkey, int stop_after_chunk)
{
    ota_session s;
    int rc = ota_begin(&s, ops, pubkey, blob);
    if (rc != OTA_OK) return rc;

    uint32_t payload_len = (uint32_t)(blob_len - OTA_HDR_SIZE);
    uint32_t off = 0;
    int chunk_no = 0;
    while (off < payload_len) {
        uint32_t take = payload_len - off;
        if (take > OTA_CHUNK_SIZE) take = OTA_CHUNK_SIZE;
        rc = ota_write_chunk(&s, off, blob + OTA_HDR_SIZE + off, take);
        if (rc != OTA_OK) return rc;
        off += take;
        if (stop_after_chunk >= 0 && ++chunk_no > stop_after_chunk) return OTA_ERR_FLASH;
    }
    return ota_finish(&s);
}

int main(void) {
    sim_flash f;
    ota_flash_ops ops;
    int slot;

    section("header and crc");
    {
        ota_header h;
        int rc = ota_header_parse(&h, IMG_V7);
        CHECK(rc == OTA_OK, "parse of a good header returned %d", rc);
        CHECK(h.fw_version == 7, "version was %u", h.fw_version);
        CHECK(h.image_size == IMG_V7_PAYLOAD, "size was %u", h.image_size);

        uint8_t bad[OTA_HDR_SIZE];
        memcpy(bad, IMG_V7, OTA_HDR_SIZE);
        bad[0] ^= 0xff;
        CHECK(ota_header_parse(&h, bad) == OTA_ERR_HEADER, "bad magic accepted");

        CHECK(ota_crc32("123456789", 9) == 0xcbf43926u, "crc32 check value wrong");
    }

    section("happy path");
    {
        sim_init(&f); sim_ops(&ops, &f);
        CHECK(ota_state_init(&ops, 1) == OTA_OK, "state init failed");
        int rc = install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1);
        CHECK(rc == OTA_OK, "install returned %d", rc);
        CHECK(ota_select_boot_slot(&ops, &slot) == OTA_OK && slot == 1,
              "expected to boot the new slot, got %d", slot);
        CHECK(ota_confirm_running_slot(&ops) == OTA_OK, "confirm failed");
        CHECK(ota_select_boot_slot(&ops, &slot) == OTA_OK && slot == 1,
              "confirmed slot should stay selected");
    }

    section("rejects what it should reject");
    {
        sim_init(&f); sim_ops(&ops, &f); ota_state_init(&ops, 1);
        CHECK(install(&ops, IMG_BADSIG, IMG_BADSIG_LEN, OTA_PUBKEY, -1) == OTA_ERR_SIGNATURE,
              "image signed with the wrong key was accepted");

        sim_init(&f); sim_ops(&ops, &f); ota_state_init(&ops, 1);
        CHECK(install(&ops, IMG_TAMPERED, IMG_TAMPERED_LEN, OTA_PUBKEY, -1) == OTA_ERR_HASH,
              "payload tampered after signing was accepted");

        sim_init(&f); sim_ops(&ops, &f); ota_state_init(&ops, 7);
        CHECK(install(&ops, IMG_V3, IMG_V3_LEN, OTA_PUBKEY, -1) == OTA_ERR_ROLLBACK,
              "downgrade below min_version was accepted");

        sim_init(&f); sim_ops(&ops, &f); ota_state_init(&ops, 1);
        {
            ota_session s;
            CHECK(ota_begin(&s, &ops, OTA_PUBKEY, IMG_V7) == OTA_OK, "begin failed");
            CHECK(ota_write_chunk(&s, 64, "x", 1) == OTA_ERR_SEQUENCE,
                  "out-of-order chunk was accepted");
            CHECK(ota_finish(&s) == OTA_ERR_SIZE, "short image was accepted");
        }
    }

    section("corruption in flash is caught at finish");
    {
        sim_init(&f); sim_ops(&ops, &f); ota_state_init(&ops, 1);
        ota_session s;
        CHECK(ota_begin(&s, &ops, OTA_PUBKEY, IMG_V7) == OTA_OK, "begin failed");
        uint32_t payload = IMG_V7_PAYLOAD, off = 0;
        while (off < payload) {
            uint32_t take = payload - off > OTA_CHUNK_SIZE ? OTA_CHUNK_SIZE : payload - off;
            ota_write_chunk(&s, off, IMG_V7 + OTA_HDR_SIZE + off, take);
            off += take;
        }
        f.slot[1][500] ^= 0x08;                           /* one bit flips in the slot */
        CHECK(ota_finish(&s) == OTA_ERR_HASH, "a flipped bit in flash slipped through");
    }

    section("power loss at every flash operation");
    {
        /* One full life of an update: install, first boot, confirm. The supply
         * is cut at operation 0, then 1, then 2... until a run completes with
         * no cut, so every operation is covered. Each cut point is repeated
         * with a different number of bytes landing before the lights go out. */
        static const int partial[] = {0, 1, 7, 40, 63, 64, 500, 1023};
        int cuts = 0, points = 0, bad = 0;
        for (size_t p = 0; p < sizeof partial / sizeof partial[0]; p++) {
            for (long cut = 0; ; cut++) {
                sim_init(&f); sim_ops(&ops, &f);
                ota_state_init(&ops, 1);
                memcpy(f.slot[0], "OLD-FIRMWARE", 12);
                sim_fail_after(&f, cut, partial[p]);

                int s1 = -1;
                int rc = install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1);
                if (rc == OTA_OK) rc = ota_select_boot_slot(&ops, &s1);
                if (rc == OTA_OK) rc = ota_confirm_running_slot(&ops);
                int was_cut = !f.powered;
                if (was_cut && rc == OTA_OK) bad++;      /* a cut must not report success */
                if (was_cut) cuts++; else if (cut > points) points = (int)cut;

                sim_power_cycle(&f);
                int s2 = -1;
                if (ota_select_boot_slot(&ops, &s2) != OTA_OK) bad++;
                /* whatever slot was chosen must hold a complete image */
                else if (s2 == 0 && memcmp(f.slot[0], "OLD-FIRMWARE", 12) != 0) bad++;
                else if (s2 == 1 && memcmp(f.slot[1], IMG_V7 + OTA_HDR_SIZE, IMG_V7_PAYLOAD) != 0) bad++;
                if (!was_cut) break;
            }
        }
        printf("  %d flash operations, %d simulated power cuts\n", points, cuts);
        CHECK(points > 0 && cuts == points * 8, "only %d cuts over %d operations", cuts, points);
        CHECK(bad == 0, "%d cuts left the device without a complete image", bad);
    }

    section("no second update until the first is confirmed");
    {
        sim_init(&f); sim_ops(&ops, &f);
        ota_state_init(&ops, 1);
        memcpy(f.slot[0], "OLD-FIRMWARE", 12);
        CHECK(install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1) == OTA_OK, "install failed");
        ota_select_boot_slot(&ops, &slot);
        ota_session s;
        CHECK(ota_begin(&s, &ops, OTA_PUBKEY, IMG_V7) == OTA_ERR_STATE,
              "update accepted while the fallback was the only good image");
        CHECK(memcmp(f.slot[0], "OLD-FIRMWARE", 12) == 0, "fallback image was erased");
        ota_confirm_running_slot(&ops);
        CHECK(install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1) == OTA_OK,
              "update refused after confirmation");
    }

    section("payload sits at offset 0 of the slot, unmodified");
    {
        sim_init(&f); sim_ops(&ops, &f);
        ota_state_init(&ops, 1);
        install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1);
        CHECK(memcmp(f.slot[1], IMG_V7 + OTA_HDR_SIZE, IMG_V7_PAYLOAD) == 0, "slot differs");
    }

    section("rollback after a new image fails to confirm");
    {
        sim_init(&f); sim_ops(&ops, &f);
        ota_state_init(&ops, 1);
        ota_confirm_running_slot(&ops);
        CHECK(install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1) == OTA_OK, "install failed");

        for (int attempt = 1; attempt <= OTA_MAX_BOOT_ATTEMPTS; attempt++) {
            CHECK(ota_select_boot_slot(&ops, &slot) == OTA_OK && slot == 1,
                  "attempt %d should still try the new slot", attempt);
            /* the app never calls ota_confirm_running_slot: it is crashing */
        }
        CHECK(ota_select_boot_slot(&ops, &slot) == OTA_OK && slot == 0,
              "after %d failed boots the old slot should come back, got %d",
              OTA_MAX_BOOT_ATTEMPTS, slot);
    }

    section("anti-rollback floor rises only on confirmation");
    {
        sim_init(&f); sim_ops(&ops, &f);
        ota_state_init(&ops, 1);
        CHECK(install(&ops, IMG_V7, IMG_V7_LEN, OTA_PUBKEY, -1) == OTA_OK, "install v7 failed");
        ota_select_boot_slot(&ops, &slot);
        ota_confirm_running_slot(&ops);
        CHECK(install(&ops, IMG_V3, IMG_V3_LEN, OTA_PUBKEY, -1) == OTA_ERR_ROLLBACK,
              "v3 installed after v7 was confirmed");
    }

    section("signature verification against RFC 8032");
    {
        /* vector 2 from RFC 8032, section 7.1 */
        static const uint8_t pk[32] = {
            0x3d,0x40,0x17,0xc3,0xe8,0x43,0x89,0x5a,0x92,0xb7,0x0a,0xa7,0x4d,0x1b,0x7e,0xbc,
            0x9c,0x98,0x2c,0xcf,0x2e,0xc4,0x96,0x8c,0xc0,0xcd,0x55,0xf1,0x2a,0xf4,0x66,0x0c};
        static const uint8_t sig[64] = {
            0x92,0xa0,0x09,0xa9,0xf0,0xd4,0xca,0xb8,0x72,0x0e,0x82,0x0b,0x5f,0x64,0x25,0x40,
            0xa2,0xb2,0x7b,0x54,0x16,0x50,0x3f,0x8f,0xb3,0x76,0x22,0x23,0xeb,0xdb,0x69,0xda,
            0x08,0x5a,0xc1,0xe4,0x3e,0x15,0x99,0x6e,0x45,0x8f,0x36,0x13,0xd0,0xf1,0x1d,0x8c,
            0x38,0x7b,0x2e,0xae,0xb4,0x30,0x2a,0xee,0xb0,0x0d,0x29,0x16,0x12,0xbb,0x0c,0x00};
        const uint8_t msg = 0x72;
        CHECK(ed25519_verify(sig, &msg, 1, pk) == 1, "RFC 8032 vector 2 failed");
    }

    printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
