#ifndef VLINK_FEC_H
#define VLINK_FEC_H

#include <stddef.h>
#include <stdint.h>

/*
 * XOR parity over equal-length datagrams (docs/02 §9). One loss per group is
 * recoverable. The policy that enables it per path lives in the path layer;
 * the mechanism is off by default.
 */
#define VLINK_FEC_MAX_GROUP 16

/* parity = XOR of all parts, zero-padded to parity_len. */
void vlink_fec_parity(const uint8_t *const *parts, const size_t *lens, int count, uint8_t *parity,
                      size_t parity_len);

/* Recover parts[missing] into out (parity_len bytes); returns 0 on success. */
int vlink_fec_recover(const uint8_t *const *parts, const size_t *lens, int count,
                      const uint8_t *parity, size_t parity_len, int missing, uint8_t *out);

#endif
