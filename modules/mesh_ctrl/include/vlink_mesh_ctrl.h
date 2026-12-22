#ifndef VLINK_MESH_CTRL_H
#define VLINK_MESH_CTRL_H

#include <stddef.h>
#include <stdint.h>
#include "vlink_ext.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Modular Federated Mesh Control & MagicDNS Plugin (`vlink_mesh_ctrl`, docs/34):
 * - Pure ISO C11 public header (ZERO OS headers leaked).
 * - Plugs into `vlink_ext_registry` on Lane C message types `0x90..0x9F` (`cap_bit = 1u << 16`).
 * - Control-plane wire mutations (`0x91 UPSERT`, `0x92 REVOKE`) are authenticated with a 32-byte
 *   keyed BLAKE2b-256 MAC (`ctrl_key`) so non-admin peers can NEVER forge roster entries or revocations.
 * - Separate revocation table prevents tombstones from exhausting active node slots.
 */

#define VLINK_MESH_CAP_BIT        (1u << 16)
#define VLINK_MESH_MSG_MIN        0x90u
#define VLINK_MESH_MSG_HELLO      0x90u
#define VLINK_MESH_MSG_UPSERT     0x91u
#define VLINK_MESH_MSG_REVOKE     0x92u
#define VLINK_MESH_MSG_SDP_SIGNAL 0x93u
#define VLINK_MESH_MSG_MAX        0x9fu

#define VLINK_MESH_MAX_NODES      64u
#define VLINK_MESH_MAX_REVOKED    128u
#define VLINK_MESH_MAX_ENDPOINTS  4u
#define VLINK_MESH_MAX_SDP        4096u
#define VLINK_MESH_MAC_LEN        32u

typedef struct vlink_mesh_node {
    int used;
    int revoked;
    char pubkey[65];          /* 64-char lowercase hex identity */
    char hostname[32];        /* Lowercase DNS label [a-z0-9-], never "localhost" */
    char site_id[32];         /* Owning vlinkd site label */
    char role[16];            /* guest | member | operator | admin */
    uint8_t vip[4];           /* Deterministic 100.64.x.y CGNAT IPv4 */
    uint64_t last_seen_ms;    /* Monotonic ms */
    uint64_t upsert_gen;      /* Monotonic UPSERT epoch to block downgrade replay */
    uint8_t is_exit_node;     /* 1 if node advertises Exit Node capability */
    uint8_t endpoint_count;
    char endpoints[VLINK_MESH_MAX_ENDPOINTS][64];
} vlink_mesh_node;

typedef void (*vlink_mesh_sdp_cb)(void *ctx, const char *from_pubkey,
                                  const uint8_t *sdp, size_t sdp_len);

typedef struct vlink_mesh_roster {
    vlink_mesh_node nodes[VLINK_MESH_MAX_NODES];
    char revoked_keys[VLINK_MESH_MAX_REVOKED][65];
    size_t revoked_count;
    uint64_t revocation_gen;  /* Strictly monotonic revocation epoch */
    uint8_t ctrl_key[32];     /* Federated control-plane MAC key (fail-closed if all-zero) */
    int has_ctrl_key;
    char auth_peer[65];       /* Optional Noise-authenticated session peer pubkey for HELLO/SDP binding */
    vlink_mesh_sdp_cb on_sdp;
    void *sdp_ctx;
} vlink_mesh_roster;

void vlink_mesh_roster_init(vlink_mesh_roster *r, const uint8_t ctrl_key[32],
                            vlink_mesh_sdp_cb on_sdp, void *sdp_ctx);
/* Bind HELLO/SDP_SIGNAL sender identity to the Noise-authenticated session peer (NULL clears). */
int vlink_mesh_roster_set_auth_peer(vlink_mesh_roster *r, const char *peer_pubkey);

int vlink_mesh_derive_vip(const char *pubkey, uint8_t out_vip[4]);

int vlink_mesh_roster_upsert(vlink_mesh_roster *r, const char *pubkey, const char *hostname,
                             const char *site_id, const char *role, uint8_t is_exit_node,
                             uint64_t now_ms);

/* Strictly monotonic revocation (`new_gen > r->revocation_gen` required; rejects UINT64_MAX wrap). */
int vlink_mesh_roster_revoke(vlink_mesh_roster *r, const char *pubkey, uint64_t new_gen);
int vlink_mesh_is_revoked(const vlink_mesh_roster *r, const char *pubkey);

const vlink_mesh_node *vlink_mesh_lookup_host(const vlink_mesh_roster *r, const char *name);
const vlink_mesh_node *vlink_mesh_lookup_vip(const vlink_mesh_roster *r, const uint8_t vip[4]);
const vlink_mesh_node *vlink_mesh_lookup_key(const vlink_mesh_roster *r, const char *pubkey);

int vlink_mesh_ctrl_register(vlink_ext_registry *reg, vlink_mesh_roster *roster);

/* Authenticated wire encoders (`ctrl_key` signs 0x91 UPSERT & 0x92 REVOKE with BLAKE2b-256 MAC). */
int vlink_mesh_encode_hello(const char *pubkey, uint64_t now_ms, uint8_t *out, size_t cap, size_t *out_len);
int vlink_mesh_encode_upsert(const vlink_mesh_node *node, const uint8_t ctrl_key[32],
                             uint8_t *out, size_t cap, size_t *out_len);
int vlink_mesh_encode_revoke(const char *pubkey, uint64_t gen, const uint8_t ctrl_key[32],
                             uint8_t *out, size_t cap, size_t *out_len);
int vlink_mesh_encode_sdp(const char *from_pubkey, const uint8_t *sdp, size_t sdp_len,
                          uint8_t *out, size_t cap, size_t *out_len);

#ifdef __cplusplus
}
#endif
#endif
