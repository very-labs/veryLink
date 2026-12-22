#ifndef VLINK_PATH_RACE_H
#define VLINK_PATH_RACE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fast First-Connect + Continuous Dynamic Path Promotion Engine (docs/30 §1).
 *
 * - Tier 0: LAN / USB / Thunderbolt (<2ms, zero relay)
 * - Tier 1: Direct IPv6 / UDP hole-punched path (Best-Effort, zero VPS cost)
 * - Tier 2: Primary low-jitter relay (e.g. primary edge relay)
 * - Tier 3: Secondary high-bandwidth bulk relay (e.g. secondary dual-stack relay) */

#define VLINK_RACE_MAX_PATHS 16u

typedef enum vlink_path_tier {
    VLINK_TIER_LAN           = 0,
    VLINK_TIER_DIRECT        = 1,
    VLINK_TIER_PRIMARY_RELAY = 2,
    VLINK_TIER_BULK_RELAY    = 3
} vlink_path_tier;

typedef enum vlink_promote_action {
    VLINK_PROMOTE_NONE            = 0,
    VLINK_PROMOTE_SWITCH_PRIMARY  = 1, /* Make-Before-Break primary path switch */
    VLINK_PROMOTE_ACTIVATE_BULK   = 2, /* Spin up secondary bulk path for Per-Stream Striping */
    VLINK_PROMOTE_DEACTIVATE_BULK = 3  /* Sleep idle secondary bulk path after 60s to save battery */
} vlink_promote_action;

typedef struct vlink_path_cand {
    int used;
    int probed;
    uint32_t id;
    vlink_path_tier tier;
    int reachable;
    uint32_t ema_rtt_ms;     /* 0 = unmeasured */
    uint16_t loss_permille;  /* 0..1000 */
    uint32_t score;          /* Higher is better */
    uint8_t consecutive_wins;
    uint64_t last_probe_ms;
    uint64_t last_ok_ms;
} vlink_path_cand;

/* Note: all `now_ms` arguments MUST come from a monotonic clock (CLOCK_MONOTONIC). */
typedef struct vlink_path_race {
    vlink_path_cand cands[VLINK_RACE_MAX_PATHS];
    uint32_t active_primary_id;
    uint32_t active_bulk_id;
    uint32_t last_good_id;
    uint64_t last_switch_ms;
    int bulk_idle_active;
    uint64_t bulk_idle_since_ms;
    uint32_t cooldown_ms;       /* Default 15000 ms */
    uint32_t bulk_idle_ms;      /* Default 60000 ms */
    uint32_t probe_stale_ms;    /* Default 30000 ms */
} vlink_path_race;

void vlink_path_race_init(vlink_path_race *r);
int vlink_path_race_add(vlink_path_race *r, uint32_t id, vlink_path_tier tier);
int vlink_path_race_remove(vlink_path_race *r, uint32_t id);

/* Fast First-Connect: select up to `max_out` candidate IDs to dial immediately in parallel.
 * On Wi-Fi (`on_wifi != 0`), prioritizes LAN + last_good; on cellular, prioritizes last_good + primary relay. */
size_t vlink_path_race_first_wave(const vlink_path_race *r, int on_wifi,
                                  uint32_t *out_ids, size_t max_out);

/* Mark which candidate won initial connection (or current active primary). */
void vlink_path_race_set_active(vlink_path_race *r, uint32_t id, uint64_t now_ms);

/* Record a background probe result (`ok == 0` marks unreachable). */
int vlink_path_race_record_probe(vlink_path_race *r, uint32_t id, int ok,
                                 uint32_t rtt_ms, uint16_t loss_permille, uint64_t now_ms);

/* Evaluate whether to promote primary path (Make-Before-Break) or toggle bulk aggregation path.
 * `bulk_active_streams` = current concurrent streams on bulkPort. */
vlink_promote_action vlink_path_race_evaluate(vlink_path_race *r, uint64_t now_ms,
                                              unsigned bulk_active_streams,
                                              uint32_t *out_target_id);

#ifdef __cplusplus
}
#endif
#endif
