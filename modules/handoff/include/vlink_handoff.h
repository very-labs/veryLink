#ifndef VLINK_HANDOFF_H
#define VLINK_HANDOFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Control-Plane vlinkd -> Direct SDK Data-Plane Handoff Token (docs/30 §3).
 *
 * When a DIRECT_SDK service registers with vlinkd, vlinkd enforces all ACL/role checks
 * and issues a short-lived MAC-authenticated Handoff Token containing the target service's
 * public key and direct/relay candidate endpoints. The client SDK then dials the service
 * directly (zero data-plane load on vlinkd) and speaks its native multi-channel protocol. */

#define VLINK_HANDOFF_MAX_CANDS 4u
#define VLINK_HANDOFF_MAC_LEN   32u
#define VLINK_HANDOFF_SIG_LEN   64u /* VLH2 EdDSA asymmetric signature length */
#define VLINK_HANDOFF_MAX_WIRE  768u

typedef struct vlink_handoff_cand {
    uint8_t tier;       /* vlink_path_tier: 0=LAN, 1=Direct IPv6/UDP, 2=Primary Relay, 3=Bulk Relay */
    uint16_t port;
    char host[64];      /* IPv4, IPv6, or private hostname */
} vlink_handoff_cand;

typedef struct vlink_handoff_token {
    char service[64];
    char target_pub[65];   /* 64-hex Ed25519/X25519 service public key */
    char client_pub[65];   /* 64-hex authorized client key */
    char role[16];         /* "guest" | "member" | "operator" | "admin" */
    uint64_t issued_ms;    /* Unix epoch ms (CLOCK_REALTIME) */
    uint64_t expires_ms;   /* Unix epoch ms */
    uint8_t cand_count;
    vlink_handoff_cand cands[VLINK_HANDOFF_MAX_CANDS];
} vlink_handoff_token;

/* Encode & sign `token` with 32-byte `gateway_key` (keyed BLAKE2b-256 with domain separation).
 * Returns 0 on success, -1 on invalid fields or insufficient capacity. */
int vlink_handoff_issue(const vlink_handoff_token *token, const uint8_t gateway_key[32],
                        uint8_t *out_wire, size_t out_cap, size_t *out_len);

/* Verify VLH1 MAC (constant-time), wall-clock validity, expected service & client_pub, and decode token.
 * Returns 0 on valid token, -1 on tamper, expiry, or mismatch. */
int vlink_handoff_verify(const uint8_t *wire, size_t wire_len, const uint8_t gateway_key[32],
                         uint64_t now_ms, const char *expected_service,
                         const char *expected_client_pub, vlink_handoff_token *out_token);

/* ---- VLH2: Nebula-style Asymmetric EdDSA Offline Signing (Monocypher EdDSA-BLAKE2b) ----
 * Uses a dedicated EdDSA signing keypair (separate from X25519 Noise GATEWAY_ID).
 * Any DIRECT_SDK service can verify tokens offline using only the pinned 32-byte `public_key`,
 * eliminating symmetric `handoff.key` distribution across machines. */
int vlink_handoff_keygen_eddsa(const uint8_t seed[32], uint8_t secret_key[64], uint8_t public_key[32]);

int vlink_handoff_issue_eddsa(const vlink_handoff_token *token, const uint8_t secret_key[64],
                              uint8_t *out_wire, size_t out_cap, size_t *out_len);

int vlink_handoff_verify_eddsa(const uint8_t *wire, size_t wire_len, const uint8_t public_key[32],
                               uint64_t now_ms, const char *expected_service,
                               const char *expected_client_pub, vlink_handoff_token *out_token);

#ifdef __cplusplus
}
#endif
#endif
