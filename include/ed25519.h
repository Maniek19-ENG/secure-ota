/* Ed25519 signature verification (RFC 8032), verification only.
 * No heap, no secret data: everything it touches is public. */
#ifndef ED25519_H
#define ED25519_H
#include <stddef.h>
#include <stdint.h>

/* Returns 1 if sig is a valid Ed25519 signature of msg under pubkey, else 0. */
int ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                   const uint8_t pubkey[32]);

#endif
