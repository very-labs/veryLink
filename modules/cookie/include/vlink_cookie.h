#ifndef VLINK_COOKIE_H
#define VLINK_COOKIE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Stateless Public UDP Address-Validation Cookie (Mode 3 IPv6/UDP anti-amplification guard).
 *
 * Eliminates unauthenticated UDP reflection amplification and session-slot exhaustion DoS:
 * before allocating any session state on a public UDP socket, the server returns a 16-byte
 * stateless cookie bound to (src_ip, src_port, 30-second epoch). Only a client that truly
 * receives packets at `src_ip:src_port` can echo back the cookie within [epoch-1, epoch]. */

#define VLINK_COOKIE_LEN      16u
#define VLINK_COOKIE_EPOCH_S  30u

/* Compute stateless 16-byte cookie for (peer_addr, peer_port) at `now_s`. */
int vlink_cookie_mint(const uint8_t secret[32], uint64_t now_s,
                      const uint8_t *peer_addr, size_t addr_len, uint16_t peer_port,
                      uint8_t out_cookie[VLINK_COOKIE_LEN]);

/* Constant-time verification accepting current and previous 30s epoch bucket.
 * Returns 0 if valid, -1 if spoofed, tampered, or expired. */
int vlink_cookie_verify(const uint8_t secret[32], uint64_t now_s,
                        const uint8_t *peer_addr, size_t addr_len, uint16_t peer_port,
                        const uint8_t cookie[VLINK_COOKIE_LEN]);

#ifdef __cplusplus
}
#endif
#endif
