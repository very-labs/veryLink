#ifndef VLINK_IDENTITY_SAS_H
#define VLINK_IDENTITY_SAS_H

#include <stdint.h>

/*
 * Compare-code pairing (docs/03 §6): the responder commits to a nonce before
 * it sees the initiator's, so a man in the middle cannot grind the six-digit
 * code. h is the Noise handshake hash.
 */

void vlink_sas_commit(const uint8_t h[64], const uint8_t nr[32], uint8_t out[64]);
int vlink_sas_verify(const uint8_t h[64], const uint8_t nr[32], const uint8_t commit[64]);
/* Six decimal digits, NUL-terminated (out must hold 7 bytes). */
void vlink_sas_code(const uint8_t h[64], const uint8_t ni[32], const uint8_t nr[32],
                    char out[7]);

#endif
