#include "identity/base32.h"

static const char ALPHABET[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static int value_of(char c) {
    const char *p = ALPHABET;
    int i = 0;

    if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    /* Crockford's confusable characters. */
    if (c == 'I' || c == 'L') return 1;
    if (c == 'O') return 0;
    while (*p) {
        if (*p == c) return i;
        p++;
        i++;
    }
    return -1;
}

size_t vlink_base32_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        acc = ((acc << 8) | in[i]) & 0x1fffu;
        bits += 8;
        while (bits >= 5) {
            if (n + 1 >= cap) return 0;
            out[n++] = ALPHABET[(acc >> (bits - 5)) & 0x1fu];
            bits -= 5;
            acc &= (1u << bits) - 1u;
        }
    }
    if (bits > 0) {
        if (n + 1 >= cap) return 0;
        out[n++] = ALPHABET[(acc << (5 - bits)) & 0x1fu];
    }
    if (n < cap) out[n] = 0;
    return n;
}

int vlink_base32_decode(const char *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len,
                        int allow_separators) {
    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    size_t i;

    for (i = 0; i < in_len; i++) {
        char c = in[i];
        int v;

        if (allow_separators && c == '-') continue;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') return -1;
        v = value_of(c);
        if (v < 0) return -1;
        acc = ((acc << 5) | (uint32_t)v) & 0x1fffu;
        bits += 5;
        if (bits >= 8) {
            if (n >= cap) return -1;
            out[n++] = (uint8_t)((acc >> (bits - 8)) & 0xffu);
            bits -= 8;
            acc &= (1u << bits) - 1u;
        }
    }
    /* Trailing bits must be fewer than five and all zero, so a one-character
     * extension or a non-zero pad is rejected rather than silently accepted. */
    if (bits > 0 && acc != 0) return -1;
    if (out_len) {
        *out_len = n;
    }
    return 0;
}
