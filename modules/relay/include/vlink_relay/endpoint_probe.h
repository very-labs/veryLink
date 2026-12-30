#ifndef VLINK_RELAY_ENDPOINT_PROBE_H
#define VLINK_RELAY_ENDPOINT_PROBE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Cross-platform, bounded, UNAUTHENTICATED endpoint probe helper.
 *
 * Security invariant:
 * - Probing ONLY checks reachability / STUN protocol hint.
 * - `out->trusted` is ALWAYS 0. Callers MUST pin the remote 64-hex gatewayID /
 *   relayID (and entryRoute for vlink-relay) via QR, invite, user confirmation,
 *   or an authenticated `vlinkd` RELAYS response before opening any session.
 * - Pure ISO C11 public header (zero OS headers leaked).
 */

typedef enum vlink_ep_probe_kind {
    VLINK_EP_PROBE_UNREACHABLE   = 0,
    VLINK_EP_PROBE_STUN_SERVER   = 1,
    VLINK_EP_PROBE_TCP_REACHABLE = 2
} vlink_ep_probe_kind;

typedef struct vlink_ep_probe_result {
    vlink_ep_probe_kind kind;
    uint32_t rtt_ms;    /* Meaningful when kind != UNREACHABLE */
    int trusted;        /* ALWAYS 0 (advisory-only, never implies identity) */
    char note[128];     /* Plain-language status/warning */
} vlink_ep_probe_result;

/* Build a 20-byte RFC 5389/8489 STUN Binding Request. Returns 0 on success, -1 on error. */
int vlink_ep_probe_build_stun_req(uint8_t out[20], const uint8_t txid[12]);

/* Strictly validate an RFC 5389/8489 STUN Binding Success Response header and txid.
 * Returns 1 if valid, 0 otherwise. */
int vlink_ep_probe_validate_stun_resp(const uint8_t *buf, size_t len,
                                      const uint8_t expected_txid[12]);

/* Pure cross-platform validation helpers shared across C/Swift/Android/CLI. */
/* Canonical RFC 1918 IPv4 (10/8, 172.16/12, 192.168/16) or 127.0.0.1.
 * Rejects leading zeros, public IPs, and proxy Fake-IP (198.18.0.0/15). */
int vlink_ep_is_private_lan_ipv4(const char *host);
/* 1..64 ASCII bytes matching [A-Za-z0-9.-]. */
int vlink_ep_is_safe_host(const char *host);
/* Exact 6 ASCII digits. */
int vlink_ep_is_valid_pin(const char *pin);

/* Probe a bare host:port with clamped socket timeout budget (200..5000 ms).
 * Runs: (1) UDP STUN Binding Request (up to half the budget), then
 * (2) non-blocking TCP connect check (remaining budget).
 * Note: getaddrinfo() is synchronous and may exceed the socket timeout if DNS stalls.
 * Never sends unauthenticated application payloads and never trusts any remote key.
 * Returns -1 only when out is NULL; invalid host/port returns 0 with UNREACHABLE. */
int vlink_ep_probe_host(const char *host, uint16_t port, uint32_t timeout_ms,
                        vlink_ep_probe_result *out);

#ifdef __cplusplus
}
#endif

#endif
