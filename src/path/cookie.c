#include "vlink_cookie.h"
#include "monocypher.h"
#include <string.h>

static const uint8_t k_cookie_domain[] = "vlink-udp-cookie-v1";

static int is_nonzero_key32(const uint8_t key[32]) {
    uint8_t acc = 0;
    for (int i = 0; i < 32; ++i) acc |= key[i];
    return acc != 0;
}

static int mint_for_epoch(const uint8_t secret[32], uint64_t epoch,
                          const uint8_t *peer_addr, size_t addr_len, uint16_t peer_port,
                          uint8_t out_cookie[VLINK_COOKIE_LEN]) {
    if (!secret || !is_nonzero_key32(secret) || !peer_addr ||
        (addr_len != 4u && addr_len != 16u) || !out_cookie) {
        return -1;
    }
    /* Single-shot stack buffer (19B domain + 11B meta + 4/16B addr <= 46B) eliminates streaming overhead. */
    uint8_t msg[sizeof(k_cookie_domain) - 1u + 11u + 16u];
    size_t off = sizeof(k_cookie_domain) - 1u;
    memcpy(msg, k_cookie_domain, off);
    msg[off + 0] = (uint8_t)(epoch >> 56);
    msg[off + 1] = (uint8_t)(epoch >> 48);
    msg[off + 2] = (uint8_t)(epoch >> 40);
    msg[off + 3] = (uint8_t)(epoch >> 32);
    msg[off + 4] = (uint8_t)(epoch >> 24);
    msg[off + 5] = (uint8_t)(epoch >> 16);
    msg[off + 6] = (uint8_t)(epoch >> 8);
    msg[off + 7] = (uint8_t)(epoch & 0xffu);
    msg[off + 8] = (uint8_t)(peer_port >> 8);
    msg[off + 9] = (uint8_t)(peer_port & 0xffu);
    msg[off + 10] = (uint8_t)addr_len;
    memcpy(msg + off + 11u, peer_addr, addr_len);
    crypto_blake2b_keyed(out_cookie, VLINK_COOKIE_LEN, secret, 32u, msg, off + 11u + addr_len);
    return 0;
}

/* `now_s` MUST be monotonic seconds (CLOCK_MONOTONIC); valid across [epoch-1, epoch] (31..60s). */
int vlink_cookie_mint(const uint8_t secret[32], uint64_t now_s,
                      const uint8_t *peer_addr, size_t addr_len, uint16_t peer_port,
                      uint8_t out_cookie[VLINK_COOKIE_LEN]) {
    return mint_for_epoch(secret, now_s / VLINK_COOKIE_EPOCH_S, peer_addr, addr_len, peer_port, out_cookie);
}

int vlink_cookie_verify(const uint8_t secret[32], uint64_t now_s,
                        const uint8_t *peer_addr, size_t addr_len, uint16_t peer_port,
                        const uint8_t cookie[VLINK_COOKIE_LEN]) {
    if (!cookie) return -1;
    uint64_t epoch = now_s / VLINK_COOKIE_EPOCH_S;
    uint8_t cur[VLINK_COOKIE_LEN] = {0}, prev[VLINK_COOKIE_LEN] = {0};
    if (mint_for_epoch(secret, epoch, peer_addr, addr_len, peer_port, cur) != 0) return -1;
    int ok_cur = (crypto_verify16(cur, cookie) == 0);
    int ok_prev = 0;
    if (epoch > 0) {
        if (mint_for_epoch(secret, epoch - 1u, peer_addr, addr_len, peer_port, prev) == 0) {
            ok_prev = (crypto_verify16(prev, cookie) == 0);
        }
    }
    crypto_wipe(cur, sizeof cur);
    crypto_wipe(prev, sizeof prev);
    return (ok_cur | ok_prev) ? 0 : -1;
}
