#ifndef VLINK_MULTIPATH_H
#define VLINK_MULTIPATH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Modular Three-Mode Multipath Bonding Scheduler (`vlink_multipath`, docs/36):
 * - Pure ISO C11 public header (ZERO OS headers leaked, ZERO core bloat).
 * - Supports:
 *     1. `VLINK_MP_MAIN_BACKUP`: tier-aware lowest-RTT primary with hysteresis failover.
 *     2. `VLINK_MP_REDUNDANT`: simultaneous multi-path send + 256-pkt sliding receiver `vlink_mp_dedup`.
 *     3. `VLINK_MP_ECF_STREAM`: Earliest-Completion-First per-stream striping with slow-path guard.
 */

#define VLINK_MP_MAX_PATHS 8u

typedef enum vlink_mp_mode {
    VLINK_MP_MAIN_BACKUP = 0,
    VLINK_MP_REDUNDANT   = 1,
    VLINK_MP_ECF_STREAM  = 2
} vlink_mp_mode;

typedef struct vlink_mp_path {
    int active;                /* 1 if registered */
    int healthy;               /* 1 if link is currently usable */
    uint32_t path_id;          /* Opaque caller-defined path ID */
    uint8_t tier;              /* Lower is preferred (0=LAN, 1=Direct IPv6/UDP, 2=Primary Relay, 3=Secondary) */
    uint32_t srtt_ms;          /* Smoothed RTT in ms (clamped >= 1) */
    uint32_t loss_permille;    /* 0..1000 (e.g. 50 = 5.0% loss) */
    uint64_t bw_bps;           /* Estimated path throughput in bytes/sec (default 1 MiB/s if 0) */
    uint64_t inflight_bytes;   /* Estimated queued/in-flight bytes on this path */
    uint32_t active_streams;   /* Active streams currently assigned to this path */
    uint64_t update_gen;       /* Telemetry epoch when this path was last updated */
} vlink_mp_path;

typedef struct vlink_mp_scheduler {
    vlink_mp_mode mode;
    vlink_mp_path paths[VLINK_MP_MAX_PATHS];
    int primary_idx;           /* Sticky active path index for MAIN_BACKUP hysteresis (-1 if none) */
    uint32_t max_loss_permille;/* Default 150 (15% loss triggers failover/avoidance) */
    uint32_t failover_rtt_ms;  /* Default 400 ms spike threshold vs better path */
    uint8_t promote_wins;      /* Consecutive telemetry-epoch wins required before promoting */
    uint8_t promote_watch_cur; /* 1=watch cur->update_gen (failover), 0=watch cand->update_gen (promotion) */
    uint8_t promote_threshold; /* Consecutive wins needed to promote/failover (default 2, range 1..16) */
    int promote_cand_idx;
    uint64_t telemetry_gen;    /* Incremented on each vlink_mp_update_path() call */
    uint64_t last_promote_gen; /* Watched path's update_gen when promote_wins last advanced */
} vlink_mp_scheduler;

void vlink_mp_init(vlink_mp_scheduler *mp, vlink_mp_mode mode);
void vlink_mp_set_mode(vlink_mp_scheduler *mp, vlink_mp_mode mode);
/* Runtime policy tuning for upper layers (pass 0 for any parameter to keep current value). */
void vlink_mp_configure(vlink_mp_scheduler *mp,
                        uint32_t max_loss_permille,
                        uint32_t failover_rtt_ms,
                        uint8_t promote_threshold);

/* Upsert/update telemetry for `path_id`. Returns 0 on success, -1 if invalid/full. */
int vlink_mp_update_path(vlink_mp_scheduler *mp, uint32_t path_id, uint8_t tier,
                         int healthy, uint32_t srtt_ms, uint32_t loss_permille, uint64_t bw_bps);

/* Remove a path from the scheduler. */
void vlink_mp_remove_path(vlink_mp_scheduler *mp, uint32_t path_id);

/* Select target path ID(s) for a new stream or datagram of `est_bytes`.
 * - `MAIN_BACKUP` / `ECF_STREAM`: writes 1 `path_id` into `out_ids[0]` and returns `1` (or `0` if no healthy path).
 * - `REDUNDANT`: writes all healthy `path_id`s (up to `out_cap`) ordered fastest-first and returns count.
 * Returns `-1` on invalid arguments. */
int vlink_mp_select(vlink_mp_scheduler *mp, uint64_t est_bytes,
                    uint32_t *out_ids, size_t out_cap);

/* Bookkeeping for `ECF_STREAM` inflight load accounting. */
int vlink_mp_on_stream_open(vlink_mp_scheduler *mp, uint32_t path_id, uint64_t est_bytes);
int vlink_mp_on_stream_close(vlink_mp_scheduler *mp, uint32_t path_id, uint64_t est_bytes);

/* ---- Zero-Allocation 256-Packet Sliding Deduplicator for `VLINK_MP_REDUNDANT` ---- */

#define VLINK_MP_DEDUP_WINDOW 256u

typedef struct vlink_mp_dedup {
    int initialized;
    uint32_t highest_seq;
    uint64_t window_bits[4]; /* 256-bit bitmap: bit i (0..255) == 1 means (highest_seq - 1 - i) delivered */
    uint64_t delivered;
    uint64_t duplicates;
    uint64_t stale_dropped;  /* Packets older than 256-packet window or exact 2^31 half-space tie */
} vlink_mp_dedup;

void vlink_mp_dedup_init(vlink_mp_dedup *d);
/* Returns 1 if `seq` is fresh (deliver to application), 0 if duplicate/stale (drop), -1 on NULL. */
int vlink_mp_dedup_accept(vlink_mp_dedup *d, uint32_t seq);

#ifdef __cplusplus
}
#endif
#endif
