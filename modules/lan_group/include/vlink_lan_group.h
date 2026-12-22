#ifndef VLINK_LAN_GROUP_H
#define VLINK_LAN_GROUP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Multi-machine auto-mesh primitives (docs/31 §2.3):
 *  1. 160-bit Crockford Base32 Group Token -> 32-byte Noise PSK (pairing only, zero QR!).
 *  2. Anti-amplification LAN discovery (600B PROBE -> <=549B REPLY, keyed BLAKE2b-128 ID tag)
 *     + token-bucket rate limiter, designed to pair with `vlink_phys_if` subnet broadcasts. */

#define VLINK_GROUP_TOKEN_BYTES 20u  /* 160 bits = 32 Crockford Base32 chars */
#define VLINK_LAN_PROBE_LEN     600u /* Padded request length; REPLY is strictly <= 549B (0 amplification) */
#define VLINK_LAN_REPLY_MAX     549u
#define VLINK_LAN_NONCE_LEN     16u
#define VLINK_LAN_TAG_LEN       16u

/* Decode a 160-bit Crockford Base32 group token (32 symbols; dashes/spaces ignored,
 * I/L->1, O->0, case-insensitive) and derive a 32-byte Noise PSK via keyed BLAKE2b-256.
 * Returns 0 on success, -1 on malformed token or insufficient entropy. */
int vlink_group_derive_psk(const char *token_str, uint8_t out_psk[32]);

/* Build a 600-byte padded anti-amplification LAN PROBE carrying `nonce[16]`. */
int vlink_lan_probe_build(const uint8_t nonce[VLINK_LAN_NONCE_LEN], uint64_t now_s,
                          uint8_t out_pkt[VLINK_LAN_PROBE_LEN]);

/* Parse a received LAN PROBE (enforces len >= VLINK_LAN_PROBE_LEN & timestamp skew <= 120s). */
int vlink_lan_probe_parse(const uint8_t *pkt, size_t len, uint64_t now_s,
                          uint8_t out_nonce[VLINK_LAN_NONCE_LEN]);

/* Build a <=549-byte LAN REPLY tagged with BLAKE2b-128(key=nonce, "vlink-lan-id-v1" || static_pub_32). */
int vlink_lan_reply_build(const uint8_t nonce[VLINK_LAN_NONCE_LEN],
                          const uint8_t static_pub[32], uint16_t tcp_port,
                          const char *device_name,
                          uint8_t *out_pkt, size_t out_cap, size_t *out_len);

/* Verify a LAN REPLY against our `expected_nonce` and known `expected_pub[32]` (constant-time). */
int vlink_lan_reply_verify(const uint8_t *pkt, size_t len,
                           const uint8_t expected_nonce[VLINK_LAN_NONCE_LEN],
                           const uint8_t expected_pub[32],
                           uint16_t *out_tcp_port, char *out_name, size_t name_cap);

/* Global token-bucket rate limiter for LAN probe responders (burst=16, refill=8/s). */
typedef struct vlink_lan_ratelimit {
    int initialized;
    uint64_t last_ms;
    uint32_t tokens_milli;
    uint32_t burst_milli;
    uint32_t rate_per_sec;
} vlink_lan_ratelimit;

void vlink_lan_ratelimit_init(vlink_lan_ratelimit *rl, uint32_t burst, uint32_t rate_per_sec);
/* Returns 1 if allowed (consumes 1 token), 0 if throttled. `now_ms` must be monotonic. */
int vlink_lan_ratelimit_allow(vlink_lan_ratelimit *rl, uint64_t now_ms);

#ifdef __cplusplus
}
#endif
#endif
