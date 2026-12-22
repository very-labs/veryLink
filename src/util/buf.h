#ifndef VLINK_UTIL_BUF_H
#define VLINK_UTIL_BUF_H

#include <stddef.h>
#include <stdint.h>

/* Growable byte buffer. All writers return 0 on success, -1 on allocation
 * failure; a failed write leaves the buffer unchanged. */
typedef struct vbuf {
    uint8_t *p;
    size_t len;
    size_t cap;
} vbuf;

void vbuf_init(vbuf *b);
void vbuf_reset(vbuf *b);
void vbuf_free(vbuf *b);

int vbuf_reserve(vbuf *b, size_t extra);
int vbuf_put(vbuf *b, const void *data, size_t n);
int vbuf_u8(vbuf *b, uint8_t v);
int vbuf_u16(vbuf *b, uint16_t v);
int vbuf_u32(vbuf *b, uint32_t v);
int vbuf_u64(vbuf *b, uint64_t v);
int vbuf_zero(vbuf *b, size_t n);

#endif
