#ifndef VLINK_UDP_FWD_H
#define VLINK_UDP_FWD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct vlink_ext_registry;

/*
 * Modular UDP Port Forwarding Plugin over Encrypted Lane R (`vlink_udp_fwd`, docs/37):
 * - Pure ISO C11 public header (ZERO OS headers leaked).
 * - Designed for UDP-native low-latency protocols (RDP-UDP 3389, media/game streaming UDP)
 *   with ZERO TCP-over-TCP head-of-line blocking and default-deny port allowlist SSRF protection.
 * - Plugs into `vlink_ext_registry` on message range `0xB0..0xBF`, capability bit `1u << 18`.
 */

#define VLINK_UDPFWD_CAP_BIT      (1u << 18)
#define VLINK_UDPFWD_MSG_MIN      0xB0u
#define VLINK_UDPFWD_MSG_MAX      0xBFu
#define VLINK_UDPFWD_MSG_DATA     0xB0u
#define VLINK_UDPFWD_MSG_CLOSE    0xB1u

#define VLINK_UDPFWD_HDR_LEN      6u
#define VLINK_UDPFWD_MAX_PAYLOAD  1400u
#define VLINK_UDPFWD_MAX_RULES    16u
#define VLINK_UDPFWD_MAX_FLOWS    64u

#define VLINK_UDPFWD_FLAG_V1      0x10u
#define VLINK_UDPFWD_FLAG_REPLY   0x01u

typedef struct vlink_udpfwd_rule {
    int used;
    uint16_t port_min;
    uint16_t port_max;
} vlink_udpfwd_rule;

typedef struct vlink_udpfwd_flow {
    int used;
    uint16_t flow_id;
    uint16_t target_port;
    uint64_t last_seen_ms;
    uint8_t  client_tag[16]; /* Opaque caller-defined client addr/port key */
    uint8_t  client_tag_len;
} vlink_udpfwd_flow;

typedef void (*vlink_udpfwd_deliver_fn)(void *user_ctx, uint16_t flow_id, uint16_t target_port,
                                        uint8_t flags, uint8_t dscp,
                                        const uint8_t *payload, size_t payload_len);

typedef struct vlink_udpfwd {
    vlink_udpfwd_rule rules[VLINK_UDPFWD_MAX_RULES]; /* Default-deny allowlist! */
    vlink_udpfwd_flow flows[VLINK_UDPFWD_MAX_FLOWS];
    uint64_t idle_ttl_ms; /* Default 60000 ms */
    uint16_t next_flow_id;
    uint64_t rx_forwarded;
    uint64_t rx_denied;
    vlink_udpfwd_deliver_fn on_deliver;
    void *user_ctx;
} vlink_udpfwd;

void vlink_udpfwd_init(vlink_udpfwd *u, vlink_udpfwd_deliver_fn on_deliver, void *user_ctx);

/* Default-deny allowlist configuration: must explicitly allow port(s) such as 3389 or 47998..48010. */
int vlink_udpfwd_allow_range(vlink_udpfwd *u, uint16_t port_min, uint16_t port_max);
int vlink_udpfwd_allow_port(vlink_udpfwd *u, uint16_t port);
int vlink_udpfwd_port_allowed(const vlink_udpfwd *u, uint16_t port);

/* Wire codec (6-byte header + payload <= 1400B). Returns encoded length or -1 on error. */
int vlink_udpfwd_encode(uint16_t flow_id, uint16_t target_port, uint8_t flags, uint8_t dscp,
                        const uint8_t *payload, size_t payload_len,
                        uint8_t *out, size_t out_cap);

int vlink_udpfwd_decode(const uint8_t *wire, size_t wire_len,
                        uint16_t *out_flow_id, uint16_t *out_target_port,
                        uint8_t *out_flags, uint8_t *out_dscp,
                        const uint8_t **out_payload, size_t *out_payload_len);

/* NAT flow-table management (bounded 64 flows, idle-TTL eviction). */
int vlink_udpfwd_bind_flow(vlink_udpfwd *u, const uint8_t *client_tag, size_t tag_len,
                           uint16_t target_port, uint64_t now_ms, uint16_t *out_flow_id);
const vlink_udpfwd_flow *vlink_udpfwd_lookup_flow(const vlink_udpfwd *u, uint16_t flow_id);
void vlink_udpfwd_sweep(vlink_udpfwd *u, uint64_t now_ms);

/* Register `0xB0..0xBF` (cap `1u << 18`) into `vlink_ext_registry`. Enforces port allowlist on RX! */
int vlink_udpfwd_register(struct vlink_ext_registry *reg, vlink_udpfwd *u);

#ifdef __cplusplus
}
#endif
#endif
