#include "sim_flash.h"

void sim_init(sim_flash *f) {
    memset(f, 0, sizeof *f);
    memset(f->slot, 0xff, sizeof f->slot);
    f->fail_at = -1;
    f->powered = 1;
}

void sim_power_cycle(sim_flash *f) { f->powered = 1; f->fail_at = -1; f->writes = 0; }

void sim_fail_after(sim_flash *f, long writes, int partial_bytes) {
    f->fail_at = writes; f->writes = 0; f->partial_bytes = partial_bytes;
}

static int s_erase(void *ctx, int slot) {
    sim_flash *f = (sim_flash *)ctx;
    if (!f->powered) return -1;
    f->writes++;
    if (f->fail_at >= 0 && f->writes > f->fail_at) {
        memset(f->slot[slot], 0xff, SIM_SLOT_SIZE / 2);   /* half erased */
        f->powered = 0;
        return -1;
    }
    memset(f->slot[slot], 0xff, SIM_SLOT_SIZE);
    return 0;
}

static int s_write(void *ctx, int slot, uint32_t off, const void *buf, size_t len) {
    sim_flash *f = (sim_flash *)ctx;
    if (!f->powered) return -1;
    if (off + len > SIM_SLOT_SIZE) return -1;
    const uint8_t *p = (const uint8_t *)buf;

    f->writes++;
    size_t n = len;
    int cut = (f->fail_at >= 0 && f->writes > f->fail_at);
    if (cut) n = (size_t)f->partial_bytes < len ? (size_t)f->partial_bytes : len;

    for (size_t i = 0; i < n; i++) f->slot[slot][off + i] &= p[i];  /* NOR: bits only clear */
    if (cut) { f->powered = 0; return -1; }
    return 0;
}

static int s_read(void *ctx, int slot, uint32_t off, void *buf, size_t len) {
    sim_flash *f = (sim_flash *)ctx;
    if (!f->powered) return -1;
    if (off + len > SIM_SLOT_SIZE) return -1;
    memcpy(buf, f->slot[slot] + off, len);
    return 0;
}

static int s_save(void *ctx, int copy, const ota_state *st) {
    sim_flash *f = (sim_flash *)ctx;
    if (!f->powered) return -1;
    if (copy < 0 || copy > 1) return -1;
    f->writes++;
    if (f->fail_at >= 0 && f->writes > f->fail_at) {
        /* a torn state write: half the bytes land, then the lights go out */
        size_t n = (size_t)f->partial_bytes < sizeof(ota_state)
                       ? (size_t)f->partial_bytes : sizeof(ota_state) - 1;
        memcpy(f->state_blob[copy], st, n);
        f->state_valid[copy] = 1;
        f->powered = 0;
        return -1;
    }
    memcpy(f->state_blob[copy], st, sizeof(ota_state));
    f->state_valid[copy] = 1;
    return 0;
}

static int s_load(void *ctx, int copy, ota_state *st) {
    sim_flash *f = (sim_flash *)ctx;
    if (!f->powered) return -1;
    if (copy < 0 || copy > 1) return -1;
    if (!f->state_valid[copy]) return -1;
    memcpy(st, f->state_blob[copy], sizeof *st);
    return 0;
}

void sim_ops(ota_flash_ops *ops, sim_flash *f) {
    ops->erase_slot = s_erase;
    ops->write = s_write;
    ops->read = s_read;
    ops->save_state = s_save;
    ops->load_state = s_load;
    ops->ctx = f;
}
