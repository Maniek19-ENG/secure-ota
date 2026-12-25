# What this protects against, and what it does not

## Assumptions

The private signing key never leaves the machine that signs releases. The
public key is compiled into the bootloader image, so changing it means
reflashing over the wire port, not pushing an update. The attacker is assumed
to control the network completely: they can see every byte, drop it, replay it
and inject their own.

## Covered

**An attacker who can publish to the update topic.** Every image carries an
Ed25519 signature over its header, and the header carries the SHA-256 of the
payload. A header that was not signed with the private key is refused before
anything in flash is touched.

**An attacker who edits a signed image.** The header is signed; the payload is
covered by the hash inside that header. Changing either breaks verification.
The hash is computed by reading the slot back from flash after the write, not
from the bytes that passed through RAM, so a write that silently failed is
caught as well.

**Replaying an old, genuine image.** Each image has a version number, and the
device keeps a floor that rises when a new image is confirmed good. An attacker
who replays last year's firmware, bugs and all, gets `OTA_ERR_ROLLBACK`.

**Power loss at any point.** The new image goes into the slot the device is not
running from, and the device only switches after the hash check passes. The
bookkeeping lives in two records with sequence numbers and CRCs, and a save
always writes the record that was not just read, so a torn write leaves the
previous one intact. The test suite cuts the supply at each of the eight flash
operations in an update and checks that a complete image still boots.

**An image that installs and then does not work.** A freshly installed slot is
`PENDING`, not `VALID`. The application has to call `ota_confirm_running_slot()`
after it is satisfied with itself. If it never does, three boot attempts later
the bootloader marks that slot bad and goes back to the previous one.

**A second update before the first has proved itself.** While the running image
is unconfirmed, the other slot holds the only firmware known to work, and
installing would erase it. `ota_begin()` refuses until the application confirms.

## Not covered

**Tampering with flash after the install.** The hash is checked once, at the end
of the install. The boot path trusts the state record and does not hash the slot
again. Checking at every boot is the job of the platform's secure boot.

**Reading the firmware off the device.** The image is signed, not encrypted.
Anyone with the flash in their hand can read it. Encryption is a separate
feature and on ESP32 it belongs to flash encryption, not to this layer.

**Physical attacks.** Glitching, decapping, JTAG left enabled. Out of scope,
and mostly answered by secure boot and efuses rather than by C code.

**Side channels in verification.** Everything this code touches is public:
image bytes, signature, public key. The implementation is not constant time,
and for signature verification that is the normal trade-off.

**A compromised signing key.** Nothing here helps. Key rotation would need a
second trusted key or a provisioning path, which this project does not have.

**Denial of service.** An attacker who can flood the update topic can keep the
device busy. Rate limiting belongs to the transport, not to the installer.
