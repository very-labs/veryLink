#ifndef VLINK_PHYS_IF_H
#define VLINK_PHYS_IF_H

#include <stddef.h>
#include <stdint.h>
#include <vlink/endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Physical interface discovery & VPN/TUN bypass helper.
 * Enumerates up to VLINK_PHYS_MAX_IFACES physical non-VPN/non-Fake-IP adapters
 * so direct P2P STUN/hole-punching can bind to a real NIC when a local proxy/VPN
 * owns the default route.
 */
#define VLINK_PHYS_MAX_IFACES 8

typedef enum {
    VLINK_IF_UNKNOWN = 0,
    VLINK_IF_ETHERNET = 1,
    VLINK_IF_WIFI = 2,
    VLINK_IF_USB_NIC = 3,      /* USB RNDIS / CDC-NCM / iPhone USB hotspot */
    VLINK_IF_THUNDERBOLT = 4,  /* macOS/PC Thunderbolt Bridge (10-40 Gbps) */
    VLINK_IF_CELLULAR = 5
} vlink_if_kind;

typedef struct vlink_phys_iface {
    char name[32];
    int kind;                  /* vlink_if_kind */
    vlink_endpoint addr;       /* IPv4 or global unicast IPv6, port = 0 */
} vlink_phys_iface;

/* Pure classifier (unit-testable without OS interfaces).
 * Returns 1 if `name` is a virtual/VPN/loopback/tunnel interface that should be skipped. */
int vlink_phys_is_virtual_name(const char *name);

/* Pure kind classifier from interface name (e.g. "en0", "usb0", "bridge0", "pdp_ip0"). */
int vlink_phys_classify_name(const char *name);

/* Enumerate active physical IPv4 (and optionally global IPv6) interfaces, skipping
 * loopback, VPN/TUN, link-local, and RFC 2544 Fake-IP (198.18.0.0/15).
 * Returns count written (0..cap). */
int vlink_phys_enumerate(vlink_phys_iface *out, int cap, int include_ipv6);

/* Bind a non-blocking UDP socket directly to `iface->addr` on an ephemeral port (or `port`).
 * Returns fd >= 0 on success (writes actual bound port to `*actual_port`), or -1 on error. */
int vlink_phys_bind_udp(const vlink_phys_iface *iface, uint16_t port, uint16_t *actual_port);

/* Returns 1 iff at least one active physical non-cellular NIC (Ethernet/Wi-Fi/USB/Thunderbolt)
 * holds an RFC1918 private IPv4 (excludes cellular 10.x CGNAT, VPN utun/tun, and Fake-IP). */
int vlink_phys_has_lan_ipv4(void);

/* Returns 1 iff an active VPN/tunnel interface (utun/tun/wg/ipsec/ppp) with an assigned IP exists. */
int vlink_phys_is_vpn_active(void);

#ifdef __cplusplus
}
#endif

#endif
