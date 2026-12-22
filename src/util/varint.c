#include "util/varint.h"

size_t vlink_varint_size(uint64_t v) {
    if (v < (UINT64_C(1) << 6)) return 1;
    if (v < (UINT64_C(1) << 14)) return 2;
    if (v < (UINT64_C(1) << 30)) return 4;
    return 8;
}

int vlink_varint_write(uint8_t *p, size_t cap, uint64_t v, size_t *out_len) {
    size_t n;

    if (v > VLINK_VARINT_MAX) return -1;
    n = vlink_varint_size(v);
    if (cap < n) return -1;

    switch (n) {
    case 1:
        p[0] = (uint8_t)v;
        break;
    case 2:
        p[0] = (uint8_t)(0x40u | (uint8_t)(v >> 8));
        p[1] = (uint8_t)(v & 0xffu);
        break;
    case 4:
        p[0] = (uint8_t)(0x80u | (uint8_t)(v >> 24));
        p[1] = (uint8_t)(v >> 16);
        p[2] = (uint8_t)(v >> 8);
        p[3] = (uint8_t)(v & 0xffu);
        break;
    default:
        p[0] = (uint8_t)(0xc0u | (uint8_t)(v >> 56));
        p[1] = (uint8_t)(v >> 48);
        p[2] = (uint8_t)(v >> 40);
        p[3] = (uint8_t)(v >> 32);
        p[4] = (uint8_t)(v >> 24);
        p[5] = (uint8_t)(v >> 16);
        p[6] = (uint8_t)(v >> 8);
        p[7] = (uint8_t)(v & 0xffu);
        break;
    }
    if (out_len) *out_len = n;
    return 0;
}

int vlink_varint_read(const uint8_t *p, size_t cap, uint64_t *v, size_t *out_len) {
    uint8_t first;
    size_t n;
    uint64_t x;

    if (cap == 0) return -1;
    first = p[0];
    n = (size_t)1 << (first >> 6);
    if (cap < n) return -1;

    x = (uint64_t)(first & 0x3fu);
    switch (n) {
    case 1:
        break;
    case 2:
        x = (x << 8) | p[1];
        break;
    case 4:
        x = (x << 8) | p[1];
        x = (x << 8) | p[2];
        x = (x << 8) | p[3];
        break;
    default:
        x = (x << 8) | p[1];
        x = (x << 8) | p[2];
        x = (x << 8) | p[3];
        x = (x << 8) | p[4];
        x = (x << 8) | p[5];
        x = (x << 8) | p[6];
        x = (x << 8) | p[7];
        break;
    }
    if (x > VLINK_VARINT_MAX) return -1;
    if (v) *v = x;
    if (out_len) *out_len = n;
    return 0;
}
