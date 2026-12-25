/* A flash device you can switch off in the middle of a write.
 *
 * Pages behave like NOR flash: erase sets 0xff, a write can only clear bits.
 * set_fail_after(n) makes the n-th following write succeed partially and then
 * report a power loss, which is the case that breaks naive updaters. */
#ifndef SIM_FLASH_H
#define SIM_FLASH_H
#include "ota.h"
#include <stdint.h>
#include <string.h>

#define SIM_SLOT_SIZE (64u * 1024u)

typedef struct {
    uint8_t  slot[2][SIM_SLOT_SIZE];
    uint8_t  state_blob[2][sizeof(ota_state)];
    int      state_valid[2];
    long     writes;
    long     fail_at;        /* -1 = never */
    int      powered;        /* cleared when the simulated supply drops */
    int      partial_bytes;  /* how much of the failing write lands in flash */
} sim_flash;

void sim_init(sim_flash *f);
void sim_power_cycle(sim_flash *f);
void sim_fail_after(sim_flash *f, long writes, int partial_bytes);
void sim_ops(ota_flash_ops *ops, sim_flash *f);

#endif
