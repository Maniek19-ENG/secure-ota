/* Secure A/B firmware update: image format, slot bookkeeping, streaming install.
 *
 * The core is platform independent. Everything that touches real flash goes
 * through ota_flash_ops, so the same code runs on a device and in tests.
 */
#ifndef OTA_H
#define OTA_H
#include <stddef.h>
#include <stdint.h>

#define OTA_MAGIC       0x4F54414Du   /* "OTAM", little endian in the file */
#define OTA_HDR_VERSION 1u
#define OTA_HDR_SIZE    128u
#define OTA_CHUNK_SIZE  1024u
#define OTA_MAX_IMAGE   (1024u * 1024u)

/* Image header. Laid out explicitly, written and read byte by byte, so the
 * format does not depend on the compiler's padding or the target's endianness. */
typedef struct {
    uint32_t magic;
    uint16_t hdr_version;
    uint16_t flags;
    uint32_t fw_version;      /* monotonic; used for anti-rollback */
    uint32_t image_size;      /* payload bytes that follow the header */
    uint8_t  sha256[32];      /* over the payload */
    uint8_t  signature[64];   /* Ed25519 over (header with signature zeroed) */
    uint8_t  reserved[16];
} ota_header;

typedef enum {
    OTA_SLOT_EMPTY = 0,
    OTA_SLOT_VALID,          /* installed and confirmed good */
    OTA_SLOT_PENDING,        /* installed, waiting for the app to confirm it */
    OTA_SLOT_BAD             /* failed verification or too many boot attempts */
} ota_slot_state;

typedef struct {
    uint8_t  state;
    uint8_t  boot_attempts;
    uint16_t pad;
    uint32_t fw_version;
    uint32_t image_size;
    uint8_t  sha256[32];
} ota_slot_meta;

/* Persistent state, kept outside both slots. */
typedef struct {
    uint32_t      magic;
    uint32_t      seq;           /* increases on every save; newest valid wins */
    uint8_t       active;        /* 0 or 1 */
    uint8_t       pad[3];
    uint32_t      min_version;   /* anti-rollback floor */
    ota_slot_meta slot[2];
    uint32_t      crc32;
} ota_state;

/* Flash the platform provides. Offsets are relative to the slot. The payload
 * goes in at offset 0, exactly as built, so a stock bootloader can start it;
 * the update header is checked in RAM and never written to the slot. */
typedef struct {
    int (*erase_slot)(void *ctx, int slot);
    int (*write)(void *ctx, int slot, uint32_t off, const void *buf, size_t len);
    int (*read)(void *ctx, int slot, uint32_t off, void *buf, size_t len);
    /* Two independent state records. The core always writes the one it did
     * not just read from, so a torn write cannot destroy the live copy. */
    int (*save_state)(void *ctx, int copy, const ota_state *st);
    int (*load_state)(void *ctx, int copy, ota_state *st);
    void *ctx;
} ota_flash_ops;

typedef enum {
    OTA_OK = 0,
    OTA_ERR_ARG = -1,
    OTA_ERR_FLASH = -2,
    OTA_ERR_HEADER = -3,
    OTA_ERR_SIGNATURE = -4,
    OTA_ERR_HASH = -5,
    OTA_ERR_ROLLBACK = -6,      /* image is older than min_version */
    OTA_ERR_SIZE = -7,
    OTA_ERR_SEQUENCE = -8,      /* chunk arrived out of order */
    OTA_ERR_STATE = -9
} ota_err;

/* Streaming install into the inactive slot. */
typedef struct {
    const ota_flash_ops *ops;
    ota_header           hdr;
    int                  target_slot;
    uint32_t             received;    /* payload bytes written so far */
    int                  open;
} ota_session;

#define OTA_MAX_BOOT_ATTEMPTS 3

void     ota_header_serialize(uint8_t out[OTA_HDR_SIZE], const ota_header *h);
int      ota_header_parse(ota_header *h, const uint8_t in[OTA_HDR_SIZE]);
uint32_t ota_crc32(const void *data, size_t len);

/* Verifies the header's signature, the size and the version floor, and that
 * the running slot is confirmed. Only then erases the other slot. */
int ota_begin(ota_session *s, const ota_flash_ops *ops, const uint8_t pubkey[32],
              const uint8_t header_bytes[OTA_HDR_SIZE]);
/* Chunks must arrive in order; offset is the payload offset. */
int ota_write_chunk(ota_session *s, uint32_t offset, const void *data, size_t len);
/* Re-reads the slot from flash, checks the hash, marks the slot pending. */
int ota_finish(ota_session *s);
void ota_abort(ota_session *s);

/* Boot path. */
int ota_state_init(const ota_flash_ops *ops, uint32_t initial_version);
int ota_select_boot_slot(const ota_flash_ops *ops, int *slot_out);
int ota_confirm_running_slot(const ota_flash_ops *ops);
int ota_mark_bad(const ota_flash_ops *ops, int slot);

#endif
