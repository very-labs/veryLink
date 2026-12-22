#include "vlink_carrier_near.h"
#include "monocypher.h"
#include <string.h>

static const uint8_t k_near_domain[] = "vlink-near-hint-v1";

/* Single-block RFC 7693 BLAKE2b-128 fast path for 58-byte PUBLIC hint data (zero secret material,
 * zero 248B streaming context overhead; verified bit-identical to Monocypher crypto_blake2b). */
static inline uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64u - n)); }
static inline uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}
static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu); p[3] = (uint8_t)((v >> 24) & 0xffu);
    p[4] = (uint8_t)((v >> 32) & 0xffu); p[5] = (uint8_t)((v >> 40) & 0xffu);
    p[6] = (uint8_t)((v >> 48) & 0xffu); p[7] = (uint8_t)((v >> 56) & 0xffu);
}
#define NEAR_G(a, b, c, d, x, y) do { \
    a = a + b + (x); d = rotr64(d ^ a, 32); \
    c = c + d;       b = rotr64(b ^ c, 24); \
    a = a + b + (y); d = rotr64(d ^ a, 16); \
    c = c + d;       b = rotr64(b ^ c, 63); \
} while (0)

int vlink_near_make_hint(const uint8_t static_pub[32],
                         const uint8_t salt[VLINK_NEAR_SALT_LEN],
                         uint8_t out_hint[VLINK_NEAR_HINT_LEN]) {
    if (!static_pub || !salt || !out_hint) return -1;
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    static const uint8_t sigma[12][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
        {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
        { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
        { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
        { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
        {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
        {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
        { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
        {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
    };
    uint8_t blk[128];
    const size_t msg_len = (sizeof(k_near_domain) - 1u) + 32u + VLINK_NEAR_SALT_LEN; /* 58 bytes */
    memcpy(blk, k_near_domain, sizeof(k_near_domain) - 1u);
    memcpy(blk + (sizeof(k_near_domain) - 1u), static_pub, 32u);
    memcpy(blk + (sizeof(k_near_domain) - 1u) + 32u, salt, VLINK_NEAR_SALT_LEN);
    memset(blk + msg_len, 0, sizeof blk - msg_len);

    uint64_t m[16];
    for (unsigned i = 0; i < 16u; ++i) m[i] = load64_le(blk + i * 8u);
    uint64_t h0 = iv[0] ^ (0x01010000ULL ^ (uint64_t)VLINK_NEAR_HINT_LEN);
    uint64_t h1 = iv[1];
    uint64_t v[16] = {
        h0, h1, iv[2], iv[3], iv[4], iv[5], iv[6], iv[7],
        iv[0], iv[1], iv[2], iv[3], iv[4] ^ (uint64_t)msg_len, iv[5], ~iv[6], iv[7]
    };
    for (unsigned r = 0; r < 12u; ++r) {
        const uint8_t *s = sigma[r];
        NEAR_G(v[0], v[4], v[8],  v[12], m[s[0]],  m[s[1]]);
        NEAR_G(v[1], v[5], v[9],  v[13], m[s[2]],  m[s[3]]);
        NEAR_G(v[2], v[6], v[10], v[14], m[s[4]],  m[s[5]]);
        NEAR_G(v[3], v[7], v[11], v[15], m[s[6]],  m[s[7]]);
        NEAR_G(v[0], v[5], v[10], v[15], m[s[8]],  m[s[9]]);
        NEAR_G(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
        NEAR_G(v[2], v[7], v[8],  v[13], m[s[12]], m[s[13]]);
        NEAR_G(v[3], v[4], v[9],  v[14], m[s[14]], m[s[15]]);
    }
    uint64_t out0 = h0 ^ v[0] ^ v[8];
    uint64_t out1 = h1 ^ v[1] ^ v[9];
    store64_le(out_hint, out0);
    store64_le(out_hint + 8, out1);
    return 0;
}

int vlink_near_match_hint(const uint8_t static_pub[32],
                          const uint8_t salt[VLINK_NEAR_SALT_LEN],
                          const uint8_t hint[VLINK_NEAR_HINT_LEN]) {
    if (!static_pub || !salt || !hint) return 0;
    uint8_t expect[VLINK_NEAR_HINT_LEN];
    if (vlink_near_make_hint(static_pub, salt, expect) != 0) return 0;
    int match = (crypto_verify16(expect, hint) == 0);
    crypto_wipe(expect, sizeof expect);
    return match;
}

int vlink_gatt_encode(vlink_gatt_op op, const uint8_t nonce[VLINK_GATT_NONCE_LEN],
                      const uint8_t *payload, uint16_t payload_len,
                      uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (!nonce || !out_buf || !out_len) return -1;
    if (op == VLINK_GATT_OP_OPEN || op == VLINK_GATT_OP_CLOSE) {
        if (payload_len != 0 || out_cap < 1u + VLINK_GATT_NONCE_LEN) return -1;
        out_buf[0] = (uint8_t)op;
        memcpy(out_buf + 1, nonce, VLINK_GATT_NONCE_LEN);
        *out_len = 1u + VLINK_GATT_NONCE_LEN;
        return 0;
    }
    if (op == VLINK_GATT_OP_DATA) {
        if ((payload_len > 0 && !payload) || out_cap < (size_t)VLINK_GATT_HDR_LEN + payload_len) return -1;
        out_buf[0] = (uint8_t)op;
        memcpy(out_buf + 1, nonce, VLINK_GATT_NONCE_LEN);
        out_buf[9]  = (uint8_t)(payload_len >> 8);
        out_buf[10] = (uint8_t)(payload_len & 0xffu);
        if (payload_len > 0) memcpy(out_buf + VLINK_GATT_HDR_LEN, payload, payload_len);
        *out_len = (size_t)VLINK_GATT_HDR_LEN + payload_len;
        return 0;
    }
    return -1;
}

int vlink_gatt_decode(const uint8_t *buf, size_t len,
                      vlink_gatt_op *out_op, uint8_t out_nonce[VLINK_GATT_NONCE_LEN],
                      const uint8_t **out_payload, uint16_t *out_payload_len) {
    if (!buf || !out_op || !out_nonce || !out_payload || !out_payload_len) return -1;
    if (len < 1u + VLINK_GATT_NONCE_LEN) return -1;
    uint8_t op = buf[0];
    if (op == VLINK_GATT_OP_OPEN || op == VLINK_GATT_OP_CLOSE) {
        if (len != 1u + VLINK_GATT_NONCE_LEN) return -1;
        *out_op = (vlink_gatt_op)op;
        memcpy(out_nonce, buf + 1, VLINK_GATT_NONCE_LEN);
        *out_payload = NULL;
        *out_payload_len = 0;
        return 0;
    }
    if (op == VLINK_GATT_OP_DATA) {
        if (len < VLINK_GATT_HDR_LEN) return -1;
        uint16_t plen = (uint16_t)(((uint16_t)buf[9] << 8) | buf[10]);
        if (len != (size_t)VLINK_GATT_HDR_LEN + plen) return -1;
        *out_op = VLINK_GATT_OP_DATA;
        memcpy(out_nonce, buf + 1, VLINK_GATT_NONCE_LEN);
        *out_payload = plen ? (buf + VLINK_GATT_HDR_LEN) : NULL;
        *out_payload_len = plen;
        return 0;
    }
    return -1;
}
