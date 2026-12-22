#ifndef VLINK_RELAY_CTL_H
#define VLINK_RELAY_CTL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * P3 micro-module: `vlink_relay_ctl`
 * Relay congestion backpressure, hot device revocation, and multi-relay (primary <-> backup)
 * hot failover pool with hysteresis (docs/26-relay-capability-design.md).
 * SECURITY: VLRC frames MUST be carried inside an authenticated Noise outer control
 * channel (never accepted unauthenticated on a raw public UDP socket).
 */
#define VLINK_RCTL_VER       1
#define VLINK_RCTL_MAX_POOL  4

typedef enum {
    VLINK_RCTL_BACKPRESSURE = 1,
    VLINK_RCTL_REVOKE       = 2
} vlink_rctl_type;

typedef struct vlink_rctl_backpressure {
    uint64_t session_tag;
    uint64_t suggested_bps;  /* 0 = clear cap */
    uint8_t queue_pct;       /* 0..100 */
    uint8_t reason_code;     /* 0=normal, 1=egress_queue, 2=peer_loss */
} vlink_rctl_backpressure;

typedef struct vlink_rctl_revoke {
    uint64_t session_tag;
    uint8_t device_pub[32];  /* raw 32-byte X25519 public key */
} vlink_rctl_revoke;

int vlink_rctl_is_packet(const uint8_t *buf, size_t len);

/* Build/parse BACKPRESSURE (26 bytes) */
size_t vlink_rctl_build_backpressure(uint8_t *buf, size_t cap, const vlink_rctl_backpressure *bp);
int    vlink_rctl_parse_backpressure(const uint8_t *buf, size_t len, vlink_rctl_backpressure *out);

/* Build/parse REVOKE (48 bytes) */
size_t vlink_rctl_build_revoke(uint8_t *buf, size_t cap, const vlink_rctl_revoke *rv);
int    vlink_rctl_parse_revoke(const uint8_t *buf, size_t len, vlink_rctl_revoke *out);

/* Combine relay ramp budget with active backpressure suggestion (0 = uncapped). */
uint64_t vlink_rctl_effective_bps(uint64_t ramp_bps, uint64_t backpressure_bps);

/* Multi-relay hot failover pool (primary low-jitter + secondary bulk) with 20-point hysteresis. */
typedef struct vlink_relay_slot {
    int used;
    int alive;
    int fake_ip;
    uint32_t score;
    uint8_t queue_pct;
    uint64_t last_ok_ms;
    char label[24];
} vlink_relay_slot;

typedef struct vlink_relay_pool {
    vlink_relay_slot slots[VLINK_RCTL_MAX_POOL];
    int count;
    int active;            /* index of current primary relay, or -1 */
    uint64_t stale_ms;     /* mark relay stale if no probe OK within stale_ms */
    uint32_t switch_count;
} vlink_relay_pool;

void vlink_relay_pool_init(vlink_relay_pool *pool, uint64_t stale_ms);
int  vlink_relay_pool_add(vlink_relay_pool *pool, const char *label);
void vlink_relay_pool_update(vlink_relay_pool *pool, int idx, uint32_t rtt_ms,
                             uint8_t load_pct, uint16_t queue_depth, uint8_t queue_pct,
                             int fake_ip, uint64_t now_ms);
void vlink_relay_pool_mark_down(vlink_relay_pool *pool, int idx);
/* Returns index of best relay (0..count-1) or -1 if all relays unavailable. */
int  vlink_relay_pool_pick(vlink_relay_pool *pool, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif
