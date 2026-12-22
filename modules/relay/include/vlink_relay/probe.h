#ifndef VLINK_RELAY_PROBE_H
#define VLINK_RELAY_PROBE_H

#include <stddef.h>
#include <stdint.h>
#include <vlink/endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * P1 micro-module: `vlink_relay_probe`
 * Same-port private relay probe & echo wire protocol (docs/26-relay-capability-design.md).
 * Demultiplexes cleanly on the relay's existing UDP socket via 4-byte magic "VLRP"
 * without interfering with Noise XXpsk3 data packets.
 */
#define VLINK_RELAY_PROBE_TXID 12
#define VLINK_RELAY_PROBE_VER  1

typedef enum {
    VLINK_RPROBE_REQ  = 1,
    VLINK_RPROBE_RESP = 2
} vlink_rprobe_type;

typedef struct vlink_rprobe_req {
    uint16_t flags;
    uint8_t txid[VLINK_RELAY_PROBE_TXID];
    uint64_t client_ts_ms;
} vlink_rprobe_req;

typedef struct vlink_rprobe_resp {
    uint16_t flags;
    uint8_t txid[VLINK_RELAY_PROBE_TXID];
    uint64_t client_ts_ms;
    vlink_endpoint observed;  /* Client public IPv4 or IPv6 + port seen by relay */
    uint8_t load_pct;         /* Relay CPU/bandwidth load 0..100 */
    uint16_t queue_depth;     /* Relay active egress queue depth */
    int fake_ip;              /* 1 if observed falls in 198.18.0.0/15 Fake-IP range */
} vlink_rprobe_resp;

/* O(1) packet demux check: returns 1 if buffer begins with VLRP v1 magic, 0 otherwise. */
int vlink_relay_probe_is_packet(const uint8_t *buf, size_t len);

/* Build a 28-byte RELAY_PROBE_REQ packet. Returns bytes written (28) or 0 on error. */
size_t vlink_relay_probe_build_req(uint8_t *buf, size_t cap,
                                   const uint8_t txid[VLINK_RELAY_PROBE_TXID],
                                   uint64_t client_ts_ms, uint16_t flags);

/* Parse RELAY_PROBE_REQ. Returns 0 on success, -1 on invalid/truncated packet. */
int vlink_relay_probe_parse_req(const uint8_t *buf, size_t len, vlink_rprobe_req *out);

/* Build RELAY_PROBE_RESP (38 bytes for IPv4, 50 bytes for IPv6). Returns bytes written or 0. */
size_t vlink_relay_probe_build_resp(uint8_t *buf, size_t cap,
                                    const vlink_rprobe_req *req,
                                    const vlink_endpoint *observed,
                                    uint8_t load_pct, uint16_t queue_depth);

/* Parse RELAY_PROBE_RESP and verify expected_txid (if non-NULL). Returns 0 on success, -1 on error. */
int vlink_relay_probe_parse_resp(const uint8_t *buf, size_t len,
                                 const uint8_t expected_txid[VLINK_RELAY_PROBE_TXID],
                                 vlink_rprobe_resp *out);

/* Deterministic relay selection score (lower is better; UINT32_MAX if Fake-IP/unusable). */
uint32_t vlink_relay_probe_score(uint32_t rtt_ms, uint8_t load_pct,
                                 uint16_t queue_depth, int fake_ip);

#ifdef __cplusplus
}
#endif

#endif
