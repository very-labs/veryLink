#ifndef VLINK_IDENTITY_BASE32_H
#define VLINK_IDENTITY_BASE32_H

#include <stddef.h>
#include <stdint.h>

/*
 * Crockford base32 (docs/03 §5.1): the alphabet proves the entropy of a
 * token, so decoding is strict — I/L read as 1, O as 0, case-insensitive,
 * optional separators, and the trailing bits must be zero.
 */

/* Uppercase, no padding. Returns the number of characters written (0 on
 * overflow). */
size_t vlink_base32_encode(const uint8_t *in, size_t len, char *out, size_t cap);

/*
 * Strict decode. `allow_separators` lets '-' through (group tokens are shown
 * as pl2-XXXX-XXXX-...); PT2 texts never contain them. Returns 0 on success.
 * With `out_len` NULL the decoded length must equal `exact`.
 */
int vlink_base32_decode(const char *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len,
                        int allow_separators);

#endif
