#include "vlink_lan_group.h"
#include "monocypher.h"
#include <string.h>

static const uint8_t k_group_domain[] = "vlink-group-psk-v1";
static const uint8_t k_lan_id_domain[] = "vlink-lan-id-v1";
static const uint8_t k_probe_magic[8] = {'V', 'L', 'L', 'P', 'R', 'O', 'B', 'E'};
static const uint8_t k_reply_magic[8] = {'V', 'L', 'L', 'R', 'E', 'P', 'L', 'Y'};

static int crockford_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
    if (c == 'O') return 0;
    if (c == 'I' || c == 'L') return 1;
    if (c >= 'A' && c <= 'H') return 10 + (int)(c - 'A');
    if (c >= 'J' && c <= 'K') return 18 + (int)(c - 'J');
    if (c >= 'M' && c <= 'N') return 20 + (int)(c - 'M');
    if (c >= 'P' && c <= 'T') return 22 + (int)(c - 'P');
    if (c >= 'V' && c <= 'Z') return 27 + (int)(c - 'V');
    return -1;
}

int vlink_group_derive_psk(const char *token_str, uint8_t out_psk[32]) {
    if (!token_str || !out_psk) return -1;
    uint8_t raw[VLINK_GROUP_TOKEN_BYTES];
    memset(raw, 0, sizeof raw);
    unsigned bits = 0, bit_count = 0, symbols = 0;
    size_t out_idx = 0;

    for (const char *p = token_str; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '-' || c == ' ' || c == '\t') continue;
        int v = crockford_val(c);
        if (v < 0 || symbols >= 32u) {
            crypto_wipe(raw, sizeof raw);
            return -1;
        }
        bits = (bits << 5) | (unsigned)v;
        bit_count += 5u;
        symbols++;
        if (bit_count >= 8u) {
            bit_count -= 8u;
            raw[out_idx++] = (uint8_t)((bits >> bit_count) & 0xffu);
        }
    }
    if (symbols != 32u || out_idx != VLINK_GROUP_TOKEN_BYTES) {
        crypto_wipe(raw, sizeof raw);
        return -1;
    }
    /* Reject trivial all-zero token */
    uint8_t acc = 0;
    for (size_t i = 0; i < sizeof raw; ++i) acc |= raw[i];
    if (acc == 0) {
        crypto_wipe(raw, sizeof raw);
        return -1;
    }

    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, 32, raw, sizeof raw);
    crypto_blake2b_update(&ctx, k_group_domain, sizeof(k_group_domain) - 1u);
    crypto_blake2b_final(&ctx, out_psk);
    crypto_wipe(raw, sizeof raw);
    return 0;
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

int vlink_lan_probe_build(const uint8_t nonce[VLINK_LAN_NONCE_LEN], uint64_t now_s,
                          uint8_t out_pkt[VLINK_LAN_PROBE_LEN]) {
    if (!nonce || !out_pkt) return -1;
    memset(out_pkt, 0, VLINK_LAN_PROBE_LEN);
    memcpy(out_pkt, k_probe_magic, 8);
    put_be64(out_pkt + 8, now_s);
    memcpy(out_pkt + 16, nonce, VLINK_LAN_NONCE_LEN);
    return 0;
}

int vlink_lan_probe_parse(const uint8_t *pkt, size_t len, uint64_t now_s,
                          uint8_t out_nonce[VLINK_LAN_NONCE_LEN]) {
    if (!pkt || !out_nonce || len < VLINK_LAN_PROBE_LEN) return -1;
    if (memcmp(pkt, k_probe_magic, 8) != 0) return -1;
    uint64_t ts = get_be64(pkt + 8);
    uint64_t diff = (now_s >= ts) ? (now_s - ts) : (ts - now_s);
    if (diff > 120ULL) return -1;
    memcpy(out_nonce, pkt + 16, VLINK_LAN_NONCE_LEN);
    return 0;
}

static void lan_compute_tag(const uint8_t nonce[VLINK_LAN_NONCE_LEN],
                            const uint8_t static_pub[32], uint16_t tcp_port,
                            const uint8_t *name, size_t nlen, uint8_t out_tag[VLINK_LAN_TAG_LEN]) {
    uint8_t pbe[3] = {(uint8_t)(tcp_port >> 8), (uint8_t)(tcp_port & 0xffu), (uint8_t)nlen};
    crypto_blake2b_ctx ctx;
    crypto_blake2b_keyed_init(&ctx, VLINK_LAN_TAG_LEN, nonce, VLINK_LAN_NONCE_LEN);
    crypto_blake2b_update(&ctx, k_lan_id_domain, sizeof(k_lan_id_domain) - 1u);
    crypto_blake2b_update(&ctx, static_pub, 32);
    crypto_blake2b_update(&ctx, pbe, sizeof pbe);
    crypto_blake2b_update(&ctx, name, nlen);
    crypto_blake2b_final(&ctx, out_tag);
}

static int valid_printable_name(const uint8_t *s, size_t nlen) {
    if (!s || nlen == 0 || nlen >= 64u) return 0;
    for (size_t i = 0; i < nlen; ++i) {
        if (s[i] < 0x20u || s[i] >= 0x7fu) return 0;
    }
    return 1;
}

int vlink_lan_reply_build(const uint8_t nonce[VLINK_LAN_NONCE_LEN],
                          const uint8_t static_pub[32], uint16_t tcp_port,
                          const char *device_name,
                          uint8_t *out_pkt, size_t out_cap, size_t *out_len) {
    if (!nonce || !static_pub || !tcp_port || !device_name || !out_pkt || !out_len) return -1;
    size_t nlen = strnlen(device_name, 64);
    if (!valid_printable_name((const uint8_t *)device_name, nlen)) return -1;
    size_t total = 8u + VLINK_LAN_TAG_LEN + 2u + 1u + nlen;
    if (total > VLINK_LAN_REPLY_MAX || total > out_cap) return -1;

    memcpy(out_pkt, k_reply_magic, 8);
    lan_compute_tag(nonce, static_pub, tcp_port, (const uint8_t *)device_name, nlen, out_pkt + 8);
    out_pkt[24] = (uint8_t)(tcp_port >> 8);
    out_pkt[25] = (uint8_t)(tcp_port & 0xffu);
    out_pkt[26] = (uint8_t)nlen;
    memcpy(out_pkt + 27, device_name, nlen);
    *out_len = total;
    return 0;
}

int vlink_lan_reply_verify(const uint8_t *pkt, size_t len,
                           const uint8_t expected_nonce[VLINK_LAN_NONCE_LEN],
                           const uint8_t expected_pub[32],
                           uint16_t *out_tcp_port, char *out_name, size_t name_cap) {
    if (!pkt || !expected_nonce || !expected_pub || len < 28u || len > VLINK_LAN_REPLY_MAX) return -1;
    if (memcmp(pkt, k_reply_magic, 8) != 0) return -1;
    uint16_t port = (uint16_t)(((uint16_t)pkt[24] << 8) | pkt[25]);
    uint8_t nlen = pkt[26];
    /* Check exact packet length BEFORE reading pkt[27..27+nlen] to prevent heap-buffer-overflow! */
    if (!port || nlen == 0 || nlen >= 64u || 27u + (size_t)nlen != len ||
        !valid_printable_name(pkt + 27, nlen)) return -1;

    uint8_t expect_tag[VLINK_LAN_TAG_LEN];
    lan_compute_tag(expected_nonce, expected_pub, port, pkt + 27, nlen, expect_tag);
    int bad = crypto_verify16(expect_tag, pkt + 8);
    crypto_wipe(expect_tag, sizeof expect_tag);
    if (bad != 0) return -1;

    if (out_tcp_port) *out_tcp_port = port;
    if (out_name && name_cap > 0) {
        size_t copy = nlen < name_cap - 1u ? nlen : name_cap - 1u;
        memcpy(out_name, pkt + 27, copy);
        out_name[copy] = '\0';
    }
    return 0;
}

void vlink_lan_ratelimit_init(vlink_lan_ratelimit *rl, uint32_t burst, uint32_t rate_per_sec) {
    if (!rl) return;
    memset(rl, 0, sizeof *rl);
    uint32_t b = burst ? burst : 16u;
    if (b > 100000u) b = 100000u;
    rl->burst_milli = b * 1000u;
    rl->rate_per_sec = rate_per_sec ? (rate_per_sec > 100000u ? 100000u : rate_per_sec) : 8u;
    rl->tokens_milli = rl->burst_milli;
}

int vlink_lan_ratelimit_allow(vlink_lan_ratelimit *rl, uint64_t now_ms) {
    if (!rl) return 0;
    if (!rl->initialized) {
        rl->initialized = 1;
        rl->last_ms = now_ms;
    } else if (now_ms > rl->last_ms) {
        uint64_t dt = now_ms - rl->last_ms;
        if (dt > 60000ULL) dt = 60000ULL;
        uint64_t add = dt * (uint64_t)rl->rate_per_sec; /* dt_ms * rate_per_sec == milli-tokens */
        uint64_t next = (uint64_t)rl->tokens_milli + add;
        rl->tokens_milli = next > rl->burst_milli ? rl->burst_milli : (uint32_t)next;
        rl->last_ms = now_ms;
    }
    if (rl->tokens_milli < 1000u) return 0;
    rl->tokens_milli -= 1000u;
    return 1;
}
