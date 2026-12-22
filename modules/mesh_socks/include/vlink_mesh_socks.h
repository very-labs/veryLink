#ifndef VLINK_MESH_SOCKS_H
#define VLINK_MESH_SOCKS_H

#include <stddef.h>
#include <stdint.h>
#include "vlink_mesh_ctrl.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Modular Userspace RFC 1928 SOCKS5 & Target Policy Plugin (`vlink_mesh_socks`, docs/34):
 * - Pure ISO C11 public header (ZERO OS headers leaked).
 * - Enables zero-TUN, zero-root Tailscale-equivalent networking & Exit Node routing that
 *   coexists 100% cleanly with system VPN/proxy clients.
 */

typedef enum vlink_socks_atyp {
    VLINK_SOCKS_ATYP_IPV4   = 0x01,
    VLINK_SOCKS_ATYP_DOMAIN = 0x03,
    VLINK_SOCKS_ATYP_IPV6   = 0x04
} vlink_socks_atyp;

typedef enum vlink_socks_reply {
    VLINK_SOCKS_REP_OK               = 0x00,
    VLINK_SOCKS_REP_GENERAL_FAILURE  = 0x01,
    VLINK_SOCKS_REP_NOT_ALLOWED      = 0x02,
    VLINK_SOCKS_REP_NET_UNREACHABLE  = 0x03,
    VLINK_SOCKS_REP_HOST_UNREACHABLE = 0x04,
    VLINK_SOCKS_REP_CMD_UNSUPPORTED  = 0x07,
    VLINK_SOCKS_REP_ATYP_UNSUPPORTED = 0x08
} vlink_socks_reply;

typedef struct vlink_socks_target {
    vlink_socks_atyp atyp;
    uint16_t port;
    uint8_t ip[16];     /* 4 bytes for IPV4, 16 bytes for IPV6 */
    char domain[256];   /* NUL-terminated FQDN for ATYP_DOMAIN */
} vlink_socks_target;

typedef struct vlink_socks_policy {
    int allow_loopback;    /* Default 0 (SSRF guard: blocks 127.0.0.0/8, ::1, localhost) */
    int allow_private_lan; /* Default 1 (allows 10/8, 172.16/12, 192.168/16 subnet routing) */
    int allow_exit_node;   /* Default 0 (must explicitly opt-in to route public Internet) */
} vlink_socks_policy;

/* Parse RFC 1928 greeting `[0x05][nmethods][methods...]`.
 * Returns bytes consumed (>0) if NO_AUTH (0x00) is offered, 0 if incomplete, -1 if unsupported/invalid. */
int vlink_mesh_socks_parse_greeting(const uint8_t *buf, size_t len, uint8_t out_reply[2]);

/* Parse RFC 1928 CONNECT request `[0x05][0x01][0x00][atyp][addr][port_be16]`.
 * Returns bytes consumed (>0) on complete valid CONNECT, 0 if incomplete, -1 on error (sets `*out_rep`). */
int vlink_mesh_socks_parse_connect(const uint8_t *buf, size_t len,
                                   vlink_socks_target *out_target, vlink_socks_reply *out_rep);

/* Build RFC 1928 reply (10 bytes IPv4 `0.0.0.0:0`). Returns bytes written (10) or -1. */
int vlink_mesh_socks_build_reply(vlink_socks_reply rep, uint8_t out[10]);

/* Evaluate target against security policy & optional `vlink_mesh_roster` (MagicDNS + 100.64.x.y):
 * - If target matches a non-revoked mesh node (by `*.vlink` domain or `100.64.x.y` VIP), sets `*out_peer`
 *   and returns `VLINK_SOCKS_REP_OK`.
 * - Otherwise enforces SSRF loopback / LAN / Exit Node policy; returns `VLINK_SOCKS_REP_OK` or `NOT_ALLOWED`. */
vlink_socks_reply vlink_mesh_socks_route(const vlink_socks_target *target,
                                         const vlink_socks_policy *policy,
                                         const vlink_mesh_roster *roster,
                                         const vlink_mesh_node **out_peer);

#ifdef __cplusplus
}
#endif
#endif
