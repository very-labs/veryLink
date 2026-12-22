#ifndef VLINK_CARRIER_NEAR_H
#define VLINK_CARRIER_NEAR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Near-Field Offline Carrier Primitives (AWDL / BLE privacy & GATT framing, docs/31 §2.4):
 *  1. Privacy-preserving AWDL Bonjour / BLE discovery hint:
 *     `hint[16] = BLAKE2b-128("vlink-near-hint-v1" || static_pub[32] || salt[8])`.
 *     Prevents passive sniffers from tracking static device identities or names.
 *  2. Cross-platform BLE GATT stream framing (`OPEN` with 8B random nonce, `DATA`, `CLOSE`)
 *     for Windows WinRT GATT peripherals (where L2CAP CoC peripheral API is unavailable
 *     and `GattSession.DeviceId` may stay stale across reconnects). */

#define VLINK_NEAR_SALT_LEN 8u
#define VLINK_NEAR_HINT_LEN 16u

typedef enum vlink_gatt_op {
    VLINK_GATT_OP_OPEN  = 0x01, /* [op(1)][nonce(8)] */
    VLINK_GATT_OP_DATA  = 0x02, /* [op(1)][nonce(8)][len_be(2)][payload...] */
    VLINK_GATT_OP_CLOSE = 0x03  /* [op(1)][nonce(8)] */
} vlink_gatt_op;

#define VLINK_GATT_NONCE_LEN 8u
#define VLINK_GATT_HDR_LEN   11u /* op(1) + nonce(8) + len(2) for DATA */

int vlink_near_make_hint(const uint8_t static_pub[32],
                         const uint8_t salt[VLINK_NEAR_SALT_LEN],
                         uint8_t out_hint[VLINK_NEAR_HINT_LEN]);

/* Constant-time match of advertised (salt, hint) against a paired peer's static_pub[32].
 * Returns 1 if matched, 0 otherwise. */
int vlink_near_match_hint(const uint8_t static_pub[32],
                          const uint8_t salt[VLINK_NEAR_SALT_LEN],
                          const uint8_t hint[VLINK_NEAR_HINT_LEN]);

/* Encode/decode BLE GATT stream bridge frames (safe for ATT MTU chunking). */
int vlink_gatt_encode(vlink_gatt_op op, const uint8_t nonce[VLINK_GATT_NONCE_LEN],
                      const uint8_t *payload, uint16_t payload_len,
                      uint8_t *out_buf, size_t out_cap, size_t *out_len);

int vlink_gatt_decode(const uint8_t *buf, size_t len,
                      vlink_gatt_op *out_op, uint8_t out_nonce[VLINK_GATT_NONCE_LEN],
                      const uint8_t **out_payload, uint16_t *out_payload_len);

#ifdef __cplusplus
}
#endif
#endif
