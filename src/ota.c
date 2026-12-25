#include "ota.h"
#include "sha2.h"
#include "ed25519.h"
#include <string.h>

#define STATE_MAGIC 0x53544154u   /* "STAT" */

/* ---- little helpers: explicit little-endian serialisation ---- */

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

void ota_header_serialize(uint8_t out[OTA_HDR_SIZE], const ota_header *h) {
    memset(out, 0, OTA_HDR_SIZE);
    put32(out + 0, h->magic);
    put16(out + 4, h->hdr_version);
    put16(out + 6, h->flags);
    put32(out + 8, h->fw_version);
    put32(out + 12, h->image_size);
    memcpy(out + 16, h->sha256, 32);
    memcpy(out + 48, h->signature, 64);
    memcpy(out + 112, h->reserved, 16);
}

int ota_header_parse(ota_header *h, const uint8_t in[OTA_HDR_SIZE]) {
    memset(h, 0, sizeof *h);
    h->magic = get32(in + 0);
    if (h->magic != OTA_MAGIC) return OTA_ERR_HEADER;
    h->hdr_version = get16(in + 4);
    if (h->hdr_version != OTA_HDR_VERSION) return OTA_ERR_HEADER;
    h->flags = get16(in + 6);
    h->fw_version = get32(in + 8);
    h->image_size = get32(in + 12);
    memcpy(h->sha256, in + 16, 32);
    memcpy(h->signature, in + 48, 64);
    memcpy(h->reserved, in + 112, 16);
    if (h->image_size == 0 || h->image_size > OTA_MAX_IMAGE) return OTA_ERR_SIZE;
    return OTA_OK;
}

uint32_t ota_crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return ~crc;
}

/* The signature covers the header with the signature field zeroed, which is
 * what the signing tool does too. */
static void signed_bytes(uint8_t out[OTA_HDR_SIZE], const ota_header *h) {
    ota_header tmp = *h;
    memset(tmp.signature, 0, sizeof tmp.signature);
    ota_header_serialize(out, &tmp);
}

/* ---- persistent state ---- */

static uint32_t state_crc(const ota_state *st) {
    ota_state tmp = *st;
    tmp.crc32 = 0;
    return ota_crc32(&tmp, sizeof tmp);
}

static int record_ok(const ota_state *st) {
    return st->magic == STATE_MAGIC && st->active <= 1 && st->crc32 == state_crc(st);
}

/* Reads both records and keeps the newest one that passes its CRC.
 * which_out receives the copy index it came from, or -1 if none was valid. */
static int state_load_ex(const ota_flash_ops *ops, ota_state *st, int *which_out) {
    ota_state a, b;
    int ok_a = (ops->load_state(ops->ctx, 0, &a) == 0) && record_ok(&a);
    int ok_b = (ops->load_state(ops->ctx, 1, &b) == 0) && record_ok(&b);

    if (!ok_a && !ok_b) { if (which_out) *which_out = -1; return OTA_ERR_STATE; }
    if (ok_a && (!ok_b || (int32_t)(a.seq - b.seq) >= 0)) {
        *st = a; if (which_out) *which_out = 0;
    } else {
        *st = b; if (which_out) *which_out = 1;
    }
    return OTA_OK;
}

static int state_load(const ota_flash_ops *ops, ota_state *st) {
    return state_load_ex(ops, st, NULL);
}

static int state_save(const ota_flash_ops *ops, ota_state *st) {
    ota_state cur;
    int which = -1;
    (void)state_load_ex(ops, &cur, &which);
    int target = (which == 0) ? 1 : 0;      /* never overwrite the live record */
    st->seq = (which < 0) ? 1u : cur.seq + 1u;
    st->crc32 = state_crc(st);
    return ops->save_state(ops->ctx, target, st) == 0 ? OTA_OK : OTA_ERR_FLASH;
}

int ota_state_init(const ota_flash_ops *ops, uint32_t initial_version) {
    ota_state st;
    memset(&st, 0, sizeof st);
    st.magic = STATE_MAGIC;
    st.seq = 0;
    st.active = 0;
    st.min_version = initial_version;
    st.slot[0].state = OTA_SLOT_VALID;
    st.slot[0].fw_version = initial_version;
    st.slot[1].state = OTA_SLOT_EMPTY;
    return state_save(ops, &st);
}

/* ---- install ---- */

int ota_begin(ota_session *s, const ota_flash_ops *ops, const uint8_t pubkey[32],
              const uint8_t header_bytes[OTA_HDR_SIZE]) {
    if (!s || !ops || !pubkey || !header_bytes) return OTA_ERR_ARG;
    memset(s, 0, sizeof *s);

    int rc = ota_header_parse(&s->hdr, header_bytes);
    if (rc != OTA_OK) return rc;

    uint8_t signed_hdr[OTA_HDR_SIZE];
    signed_bytes(signed_hdr, &s->hdr);
    if (!ed25519_verify(s->hdr.signature, signed_hdr, OTA_HDR_SIZE, pubkey))
        return OTA_ERR_SIGNATURE;

    ota_state st;
    rc = state_load(ops, &st);
    if (rc != OTA_OK) return rc;

    if (s->hdr.fw_version < st.min_version) return OTA_ERR_ROLLBACK;

    /* Installing erases the other slot. While the running image is still
     * unconfirmed, that other slot is the only one known to work, so refuse
     * until the application has confirmed itself. */
    if (st.slot[st.active].state != OTA_SLOT_VALID) return OTA_ERR_STATE;

    s->ops = ops;
    s->target_slot = st.active ? 0 : 1;
    s->received = 0;

    /* Record the target as empty before touching it: a power cut from here on
     * must never leave a half-erased or half-written image looking valid. */
    st.slot[s->target_slot].state = OTA_SLOT_EMPTY;
    st.slot[s->target_slot].boot_attempts = 0;
    rc = state_save(ops, &st);
    if (rc != OTA_OK) return rc;

    if (ops->erase_slot(ops->ctx, s->target_slot) != 0) return OTA_ERR_FLASH;

    s->open = 1;
    return OTA_OK;
}

int ota_write_chunk(ota_session *s, uint32_t offset, const void *data, size_t len) {
    if (!s || !s->open || !data) return OTA_ERR_ARG;
    if (offset != s->received) return OTA_ERR_SEQUENCE;
    if (len == 0 || len > OTA_CHUNK_SIZE) return OTA_ERR_ARG;
    if (offset + len > s->hdr.image_size) return OTA_ERR_SIZE;

    if (s->ops->write(s->ops->ctx, s->target_slot, offset, data, len) != 0)
        return OTA_ERR_FLASH;
    s->received += (uint32_t)len;
    return OTA_OK;
}

int ota_finish(ota_session *s) {
    if (!s || !s->open) return OTA_ERR_ARG;
    if (s->received != s->hdr.image_size) return OTA_ERR_SIZE;

    /* Hash what is actually in flash, not what we think we wrote. */
    sha256_ctx c;
    sha256_init(&c);
    uint8_t buf[256];
    uint32_t left = s->hdr.image_size, off = 0;
    while (left) {
        uint32_t take = left > sizeof buf ? (uint32_t)sizeof buf : left;
        if (s->ops->read(s->ops->ctx, s->target_slot, off, buf, take) != 0)
            return OTA_ERR_FLASH;
        sha256_update(&c, buf, take);
        off += take; left -= take;
    }
    uint8_t digest[32];
    sha256_final(&c, digest);
    if (memcmp(digest, s->hdr.sha256, 32) != 0) return OTA_ERR_HASH;

    ota_state st;
    int rc = state_load(s->ops, &st);
    if (rc != OTA_OK) return rc;
    st.slot[s->target_slot].state = OTA_SLOT_PENDING;
    st.slot[s->target_slot].boot_attempts = 0;
    st.slot[s->target_slot].fw_version = s->hdr.fw_version;
    st.slot[s->target_slot].image_size = s->hdr.image_size;
    memcpy(st.slot[s->target_slot].sha256, s->hdr.sha256, 32);
    st.active = (uint8_t)s->target_slot;
    rc = state_save(s->ops, &st);
    if (rc != OTA_OK) return rc;

    s->open = 0;
    return OTA_OK;
}

void ota_abort(ota_session *s) { if (s) s->open = 0; }

/* ---- boot path ---- */

int ota_select_boot_slot(const ota_flash_ops *ops, int *slot_out) {
    ota_state st;
    int rc = state_load(ops, &st);
    if (rc != OTA_OK) return rc;

    int a = st.active, b = a ? 0 : 1;

    if (st.slot[a].state == OTA_SLOT_PENDING) {
        if (st.slot[a].boot_attempts >= OTA_MAX_BOOT_ATTEMPTS) {
            st.slot[a].state = OTA_SLOT_BAD;
            if (st.slot[b].state == OTA_SLOT_VALID) {
                st.active = (uint8_t)b;
                rc = state_save(ops, &st);
                if (rc != OTA_OK) return rc;
                *slot_out = b;
                return OTA_OK;
            }
            rc = state_save(ops, &st);
            if (rc != OTA_OK) return rc;
            return OTA_ERR_STATE;      /* nothing bootable: caller must recover */
        }
        st.slot[a].boot_attempts++;
        rc = state_save(ops, &st);
        if (rc != OTA_OK) return rc;
        *slot_out = a;
        return OTA_OK;
    }

    if (st.slot[a].state == OTA_SLOT_VALID) { *slot_out = a; return OTA_OK; }
    if (st.slot[b].state == OTA_SLOT_VALID) {
        st.active = (uint8_t)b;
        rc = state_save(ops, &st);
        if (rc != OTA_OK) return rc;
        *slot_out = b;
        return OTA_OK;
    }
    return OTA_ERR_STATE;
}

int ota_confirm_running_slot(const ota_flash_ops *ops) {
    ota_state st;
    int rc = state_load(ops, &st);
    if (rc != OTA_OK) return rc;
    int a = st.active;
    st.slot[a].state = OTA_SLOT_VALID;
    st.slot[a].boot_attempts = 0;
    if (st.slot[a].fw_version > st.min_version) st.min_version = st.slot[a].fw_version;
    return state_save(ops, &st);
}

int ota_mark_bad(const ota_flash_ops *ops, int slot) {
    if (slot < 0 || slot > 1) return OTA_ERR_ARG;
    ota_state st;
    int rc = state_load(ops, &st);
    if (rc != OTA_OK) return rc;
    st.slot[slot].state = OTA_SLOT_BAD;
    return state_save(ops, &st);
}
