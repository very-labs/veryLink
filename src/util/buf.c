#include "util/buf.h"

#include <stdlib.h>
#include <string.h>

void vbuf_init(vbuf *b) {
    b->p = NULL;
    b->len = 0;
    b->cap = 0;
}

void vbuf_reset(vbuf *b) { b->len = 0; }

void vbuf_free(vbuf *b) {
    free(b->p);
    b->p = NULL;
    b->len = 0;
    b->cap = 0;
}

int vbuf_reserve(vbuf *b, size_t extra) {
    size_t need;
    size_t cap;
    uint8_t *p;

    if (extra > (size_t)-1 - b->len) return -1;
    need = b->len + extra;
    if (need <= b->cap) return 0;

    cap = b->cap ? b->cap : 64;
    while (cap < need) {
        if (cap > ((size_t)-1) / 2) return -1;
        cap *= 2;
    }
    p = (uint8_t *)realloc(b->p, cap);
    if (!p) return -1;
    b->p = p;
    b->cap = cap;
    return 0;
}

int vbuf_put(vbuf *b, const void *data, size_t n) {
    if (n == 0) return 0;
    if (vbuf_reserve(b, n) != 0) return -1;
    memcpy(b->p + b->len, data, n);
    b->len += n;
    return 0;
}

int vbuf_u8(vbuf *b, uint8_t v) {
    if (vbuf_reserve(b, 1) != 0) return -1;
    b->p[b->len++] = v;
    return 0;
}

int vbuf_u16(vbuf *b, uint16_t v) {
    if (vbuf_reserve(b, 2) != 0) return -1;
    b->p[b->len++] = (uint8_t)(v >> 8);
    b->p[b->len++] = (uint8_t)(v & 0xffu);
    return 0;
}

int vbuf_u32(vbuf *b, uint32_t v) {
    if (vbuf_reserve(b, 4) != 0) return -1;
    b->p[b->len++] = (uint8_t)(v >> 24);
    b->p[b->len++] = (uint8_t)(v >> 16);
    b->p[b->len++] = (uint8_t)(v >> 8);
    b->p[b->len++] = (uint8_t)(v & 0xffu);
    return 0;
}

int vbuf_u64(vbuf *b, uint64_t v) {
    if (vbuf_reserve(b, 8) != 0) return -1;
    b->p[b->len++] = (uint8_t)(v >> 56);
    b->p[b->len++] = (uint8_t)(v >> 48);
    b->p[b->len++] = (uint8_t)(v >> 40);
    b->p[b->len++] = (uint8_t)(v >> 32);
    b->p[b->len++] = (uint8_t)(v >> 24);
    b->p[b->len++] = (uint8_t)(v >> 16);
    b->p[b->len++] = (uint8_t)(v >> 8);
    b->p[b->len++] = (uint8_t)(v & 0xffu);
    return 0;
}

int vbuf_zero(vbuf *b, size_t n) {
    if (vbuf_reserve(b, n) != 0) return -1;
    memset(b->p + b->len, 0, n);
    b->len += n;
    return 0;
}
