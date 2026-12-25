/* ESP-IDF glue (untested sketch): maps the portable core onto the two OTA app
 * partitions and an NVS blob for the state records.
 *
 * This file has never been compiled with ESP-IDF or run on a board. Read
 * esp32/README.md for what is missing before relying on it. */
#include "ota.h"
#include <string.h>

#if defined(ESP_PLATFORM)
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "nvs.h"
#include "nvs_flash.h"

#define NVS_NAMESPACE "ota"
static const char *NVS_KEY[2] = { "state0", "state1" };

typedef struct {
    const esp_partition_t *part[2];
} esp_ota_ctx;

static esp_ota_ctx g_ctx;

static int esp_erase(void *ctx, int slot) {
    esp_ota_ctx *c = (esp_ota_ctx *)ctx;
    return esp_partition_erase_range(c->part[slot], 0, c->part[slot]->size) == ESP_OK ? 0 : -1;
}

static int esp_write(void *ctx, int slot, uint32_t off, const void *buf, size_t len) {
    esp_ota_ctx *c = (esp_ota_ctx *)ctx;
    return esp_partition_write(c->part[slot], off, buf, len) == ESP_OK ? 0 : -1;
}

static int esp_read(void *ctx, int slot, uint32_t off, void *buf, size_t len) {
    esp_ota_ctx *c = (esp_ota_ctx *)ctx;
    return esp_partition_read(c->part[slot], off, buf, len) == ESP_OK ? 0 : -1;
}

static int esp_save(void *ctx, int copy, const ota_state *st) {
    (void)ctx;
    nvs_handle_t h;
    if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK) return -1;
    esp_err_t e = nvs_set_blob(h, NVS_KEY[copy], st, sizeof *st);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e == ESP_OK ? 0 : -1;
}

static int esp_load(void *ctx, int copy, ota_state *st) {
    (void)ctx;
    nvs_handle_t h;
    if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK) return -1;
    size_t len = sizeof *st;
    esp_err_t e = nvs_get_blob(h, NVS_KEY[copy], st, &len);
    nvs_close(h);
    return (e == ESP_OK && len == sizeof *st) ? 0 : -1;
}

int ota_port_esp32_init(ota_flash_ops *ops) {
    g_ctx.part[0] = esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                        ESP_PARTITION_SUBTYPE_APP_OTA_0, NULL);
    g_ctx.part[1] = esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                        ESP_PARTITION_SUBTYPE_APP_OTA_1, NULL);
    if (!g_ctx.part[0] || !g_ctx.part[1]) return -1;

    ops->erase_slot = esp_erase;
    ops->write      = esp_write;
    ops->read       = esp_read;
    ops->save_state = esp_save;
    ops->load_state = esp_load;
    ops->ctx        = &g_ctx;
    return 0;
}

/* Hands the chosen slot to the ESP-IDF bootloader and restarts. */
int ota_port_esp32_boot(int slot) {
    const esp_partition_t *p = g_ctx.part[slot];
    if (!p) return -1;
    if (esp_ota_set_boot_partition(p) != ESP_OK) return -1;
    esp_restart();
    return 0;   /* not reached */
}
#endif /* ESP_PLATFORM */
