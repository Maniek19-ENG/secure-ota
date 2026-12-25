# ESP32 integration (untested)

`ota_port_esp32.c` maps `ota_flash_ops` onto ESP-IDF: the slots are the
standard `ota_0` and `ota_1` partitions and the two state records are NVS
blobs. It was written from the ESP-IDF documentation. **It has not been
compiled with ESP-IDF and has not run on a board.**

What to know before trying it:

* The signed payload is the plain `.bin` from `idf.py build`. The core writes
  it at offset 0 of the slot, where the ESP-IDF bootloader expects it. The
  128-byte update header is checked in RAM and never reaches the partition.
* `ota_select_boot_slot()` runs inside the application, because the ESP-IDF
  bootloader does not call this code. New firmware that crashes before it gets
  that far is therefore **not** counted as a failed boot. Covering that case
  needs `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`, or a custom bootloader.
* The MQTT client is not included: feed the `begin` payload to `ota_begin()`,
  each `chunk` payload (4-byte little-endian offset, then data) to
  `ota_write_chunk()`, and call `ota_finish()` on `finish`.
