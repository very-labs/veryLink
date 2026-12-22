#ifndef VLINK_RELAY_PUNCH_H
#define VLINK_RELAY_PUNCH_H

#include <stddef.h>
#include <stdint.h>
#include <vlink/endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * P2 micro-module: `vlink_relay_punch`
 * Coordinated P2P hole-punch signaling & relay standby/resume wire protocol
 * (docs/26-relay-capability-design.md).
 * SECURITY: VLPC frames MUST be carried inside an authenticated Noise outer control
 * channel (never accepted unauthenticated on a raw public UDP socket).
 */
#define VLINK_RPUNCH_VER      1
#define VLINK_RPUNCH_MAX_CAND 4

typedef enum {
    VLINK_RPUNCH_OFFER   = 1, /* client -> relay: advertise direct candidates */
    VLINK_RPUNCH_SYNC    = 2, /* relay -> both:   synchronized punch trigger */
    VLINK_RPUNCH_STANDBY = 3, /* client -> relay: direct ready, enter standby */
    VLINK_RPUNCH_RESUME  = 4  /* client -> relay: direct lost, resume relay */
} vlink_rpunch_type;

typedef struct vlink_rpunch_cand {
    uint8_t kind;            /* vlink_path_kind */
    vlink_endpoint endpoint; /* IPv4 or IPv6 + port */
} vlink_rpunch_cand;

typedef struct vlink_rpunch_msg {
    uint8_t type;            /* vlink_rpunch_type */
    uint16_t flags;
    uint64_t session_tag;
    uint16_t start_after_ms; /* SYNC: delay before firing simultaneous probes */
    uint16_t window_ms;      /* SYNC: punch window (e.g. 5000 ms) */
    uint16_t keepalive_sec;  /* STANDBY: light keepalive interval (e.g. 30 s) */
    int cand_count;
    vlink_rpunch_cand cands[VLINK_RPUNCH_MAX_CAND];
    int fake_ip_dropped;     /* count of Fake-IP candidates filtered out */
} vlink_rpunch_msg;

/* O(1) packet demux check: returns 1 if buffer starts with VLPC v1 magic. */
int vlink_rpunch_is_packet(const uint8_t *buf, size_t len);

/* Build OFFER / SYNC / STANDBY / RESUME frame (Fake-IP candidates automatically filtered).
 * Returns bytes written (>0) or 0 on error. */
size_t vlink_rpunch_build(uint8_t *buf, size_t cap, const vlink_rpunch_msg *msg);

/* Parse a VLPC v1 frame; rejects truncated/malformed packets and filters Fake-IP candidates.
 * Returns 0 on success, -1 on error. */
int vlink_rpunch_parse(const uint8_t *buf, size_t len, vlink_rpunch_msg *out);

/* Relay-side standby/resume state machine per session. */
typedef enum {
    VLINK_RSTATE_ACTIVE  = 0,
    VLINK_RSTATE_STANDBY = 1,
    VLINK_RSTATE_EXPIRED = 2
} vlink_relay_state;

typedef struct vlink_relay_standby {
    int state;
    uint64_t last_seen_ms;
    uint64_t keepalive_ms;
    uint64_t expiry_ms;
    uint32_t standby_transitions;
    uint32_t resume_transitions;
} vlink_relay_standby;

void vlink_relay_standby_init(vlink_relay_standby *s, uint64_t now_ms, uint64_t expiry_ms);
void vlink_relay_standby_enter(vlink_relay_standby *s, uint64_t now_ms, uint16_t keepalive_sec);
void vlink_relay_standby_keepalive(vlink_relay_standby *s, uint64_t now_ms);
/* Returns 0 on resume to ACTIVE, -1 if session already expired (must reconnect). */
int  vlink_relay_standby_resume(vlink_relay_standby *s, uint64_t now_ms);
int  vlink_relay_standby_step(vlink_relay_standby *s, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif
