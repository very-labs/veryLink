#ifndef VLINK_CARRIER_OPS_H
#define VLINK_CARRIER_OPS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Unified Pluggable Carrier Plugin Contract (`vlink_carrier_ops`, docs/32 & docs/33).
 *
 * Every transport — LAN TCP, USB usbmuxd, Apple AWDL, BLE L2CAP/GATT, self-hosted
 * `vlink-relay`, OR outsourced WAN overlays (`EasyTier --no-tun`, `Tailscale tsnet`,
 * TLS reverse-proxy tunnels) — implements this exact function table.
 *
 * Upper-layer policies (`vlink_media_strategy`, `vlink_rt_input`, future FEC) consume
 * the optional low-level primitives (`send_datagram`, `get_telemetry`, `cancel_queued`)
 * for M + N decoupled composition without duplicating logic per carrier. */

#define VLINK_CARRIER_MAX_PLUGINS 16u
#define VLINK_CARRIER_MAX_NAME    32u
/* Matches VLINK_E_WOULD_BLOCK (-3) in include/vlink/error.h so carriers integrate directly with node.c */
#define VLINK_CARRIER_WOULD_BLOCK (-3)

typedef enum vlink_carrier_flags {
    VLINK_CARRIER_RELIABLE    = 1u << 0, /* Byte-stream reliable ordered (TCP / L2CAP / EasyTier-TCP) */
    VLINK_CARRIER_DATAGRAM    = 1u << 1, /* Unreliable message-framed datagrams (UDP / QUIC / KCP) */
    VLINK_CARRIER_OUTSOURCED  = 1u << 2, /* Backed by external overlay daemon (EasyTier / tsnet / proxy) */
    VLINK_CARRIER_NEARFIELD   = 1u << 3  /* Offline near-field link (AWDL / BLE / USB) */
} vlink_carrier_flags;

typedef struct vlink_carrier_telemetry {
    uint64_t tx_queued_bytes; /* Unsent bytes queued in carrier/socket buffer */
    uint32_t srtt_ms;         /* Smoothed RTT in ms (0 = unknown) */
    uint16_t loss_permille;   /* 0..1000 */
    uint32_t max_dgram_bytes; /* Max single datagram payload (0 if datagrams unsupported) */
    uint64_t est_bw_bps;      /* Estimated available bandwidth in bits/sec (0 = unknown) */
} vlink_carrier_telemetry;

typedef struct vlink_carrier_conn vlink_carrier_conn;

typedef struct vlink_carrier_ops {
    const char *name;      /* Lowercase identifier: "tcp", "awdl", "ble", "relay", "easytier", "tsnet" */
    uint32_t flags;        /* Bitmask of vlink_carrier_flags */

    /* Required stream/lifecycle primitives (all calls non-blocking once connected). */
    int (*dial)(void *plugin_ctx, const char *endpoint, uint32_t timeout_ms,
                vlink_carrier_conn **out_conn);
    ptrdiff_t (*read)(vlink_carrier_conn *conn, uint8_t *buf, size_t cap);
    ptrdiff_t (*write)(vlink_carrier_conn *conn, const uint8_t *buf, size_t len);
    int (*poll_fd)(vlink_carrier_conn *conn); /* Returns >= 0 pollable fd, or -1 if polled externally */
    void (*close)(vlink_carrier_conn *conn);

    /* Optional low-level primitives (may be NULL; callers degrade gracefully).
     * Note: Layer 1 carries opaque encrypted frames/bytes; frame cancellation happens BEFORE
     * Noise encryption in Layer 2/3, never inside Layer 1 byte streams. */
    int (*send_datagram)(vlink_carrier_conn *conn, const uint8_t *buf, size_t len);
    ptrdiff_t (*recv_datagram)(vlink_carrier_conn *conn, uint8_t *buf, size_t cap);
    int (*get_telemetry)(vlink_carrier_conn *conn, vlink_carrier_telemetry *out);
} vlink_carrier_ops;

typedef struct vlink_carrier_slot {
    int used;
    const vlink_carrier_ops *ops;
    void *ctx;
} vlink_carrier_slot;

typedef struct vlink_carrier_registry {
    vlink_carrier_slot slots[VLINK_CARRIER_MAX_PLUGINS];
} vlink_carrier_registry;

void vlink_carrier_registry_init(vlink_carrier_registry *reg);
int vlink_carrier_register(vlink_carrier_registry *reg, const vlink_carrier_ops *ops, void *ctx);
int vlink_carrier_unregister(vlink_carrier_registry *reg, const char *name);
const vlink_carrier_slot *vlink_carrier_find(const vlink_carrier_registry *reg, const char *name);

/* Built-in adapter for outsourced local TCP tunnels (`EasyTier --no-tun`, `Tailscale tsnet`,
 * TLS proxy tunnels, or plain LAN TCP). Endpoint syntax: "host:port" (IPv4, IPv6 "[::1]:port", or host).
 * MTU note: callers running Noise over an outsourced encrypted tunnel should set inner MTU <= 1200B
 * to avoid double-encapsulation fragmentation. */
const vlink_carrier_ops *vlink_carrier_tcp_tunnel_ops(void);

#ifdef __cplusplus
}
#endif
#endif
