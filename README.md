# Secure OTA: signed A/B firmware updates in 7.2 KB of C

A firmware updater core for microcontrollers in C99. It checks an Ed25519
signature before it touches flash, installs into the slot the device is not
running from, and goes back to the old firmware if the new one never confirms
that it works.

Signature check, both hashes and the install logic come to **7 326 bytes of
Cortex-M3 code with no static RAM**. No heap, no TLS stack, no libc beyond
`memcpy`, `memset` and `memcmp`.

**Status: tested on a PC against simulated flash. It has not run on a board.**

```
 app.bin -> otatool.py sign -> app.ota -> MQTT -> ota_begin()        signature, version
                                                  ota_write_chunk()  into the idle slot
                                                  ota_finish()       hash read back from flash
                                                       |
     old slot  <- three boots without a confirm -  new slot, pending
                                                       |
                                               app confirms -> valid
```

## Two bugs the tests found

The first version kept its bookkeeping in a single record. Cutting the power
halfway through writing it left a device that could not choose a slot at all.
There are now two records with sequence numbers and CRCs, and a save never
overwrites the one that is currently valid.

The second one was worse because every test passed. If another update arrived
while the new firmware was still on trial, the installer erased the old slot,
which at that point held the only image known to work. `ota_begin()` now refuses
until the running firmware has confirmed itself.

## What happens when things go wrong

| Situation | Result |
|---|---|
| Power lost during any flash operation of an update | a complete image still boots |
| Bit flipped in the new slot | `OTA_ERR_HASH`, slot never becomes bootable |
| Signed with another key | `OTA_ERR_SIGNATURE`, flash untouched |
| Payload edited after signing | `OTA_ERR_HASH` |
| Older version replayed | `OTA_ERR_ROLLBACK` |
| New firmware never confirms | old slot returns after three boots |
| Second update before the first is confirmed | `OTA_ERR_STATE`, old slot untouched |

An update performs eight flash operations from `ota_begin()` to confirmation for
the 3 000-byte test image. The suite cuts the power at every one of them, eight
times each with a different number of bytes landing first: 64 cuts.

## Running the checks

```bash
make test       # 33 checks on simulated flash
make vectors    # FIPS 180-4 and RFC 8032 vectors, 400 cases signed by Python
make e2e        # sign with the Python tool, install with the C code
make mqtt       # the same, through a local MQTT broker
make opt        # the suite at -O0, -O1, -O2, -O3 and -Os
make sanitize   # AddressSanitizer and UndefinedBehaviorSanitizer
make arm        # Cortex-M3 code size
```

`vectors`, `e2e` and `mqtt` need `pip install cryptography`, `mqtt` also needs
`paho-mqtt` and `amqtt`, and `arm` needs `ziglang`.

| Cortex-M3, -Os | text | data | bss |
|---|---|---|---|
| `sha2.o` | 2 916 | 0 | 0 |
| `ed25519.o` | 2 654 | 0 | 0 |
| `ota.o` | 1 756 | 0 | 0 |

These are object files, before linking. On an x86-64 PC one signature check
takes about 1.6 ms. I have no timing for a microcontroller.

## Using it

```bash
python3 tools/otatool.py keygen --out keys/
python3 tools/otatool.py sign --key keys/ota_private.pem --version 7 --in app.bin --out app.ota
python3 tools/otatool.py publish --image app.ota --host broker.local --topic device/42/ota
```

```c
ota_session s;
ota_begin(&s, &ops, ota_public_key, header_bytes);
ota_write_chunk(&s, offset, data, len);     /* in order, up to 1 KB each */
ota_finish(&s);                             /* slot becomes pending */
/* after the reboot, once the application is happy: */
ota_confirm_running_slot(&ops);
```

`ota_flash_ops` is the only thing to write for a new platform: erase, read,
write, and load/save for the two state records. `esp32/` has an untested
ESP-IDF version of it. `docs/THREAT-MODEL.md` lists what this design stops and
what it does not.

The signature code is written for this project and has not been audited. For a
product, use a reviewed library.

## Licence

MIT.
