#ifndef VLINK_UTIL_VARINT_H
#define VLINK_UTIL_VARINT_H

#include <stddef.h>
#include <stdint.h>

/*
 * QUIC-style variable length integers: the top two bits of the first byte
 * give the width (1, 2, 4 or 8 bytes), the remaining bits carry the value.
 * The maximum representable value is 2^62 - 1.
 */
#define VLINK_VARINT_MAX ((UINT64_C(1) << 62) - 1)

size_t vlink_varint_size(uint64_t v);
/* Writes into p; returns 0 on success and stores the width in *out_len. */
int vlink_varint_write(uint8_t *p, size_t cap, uint64_t v, size_t *out_len);
/* Reads from p; returns 0 on success and stores the width in *out_len.
 * Non-minimal encodings are accepted by the wire reader (they are legal
 * input), but vlink_varint_write always emits the shortest form. */
int vlink_varint_read(const uint8_t *p, size_t cap, uint64_t *v, size_t *out_len);

#endif
