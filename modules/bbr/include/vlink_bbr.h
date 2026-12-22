#ifndef VLINK_BBR_H
#define VLINK_BBR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Modular BBRv2-Style Congestion Controller (`vlink_bbr`, docs/37):
 * - Pure ISO C11 public header (ZERO OS headers leaked, ZERO floating-point required).
 * - Models Bottleneck Bandwidth (BtlBw, 10-round max filter) and Min Propagation RTT (RTprop, 10s).
 * - Tolerates stray random loss <= `loss_thresh_permille` (default 20 = 2.0%) without cwnd halving.
 */

#define VLINK_BBR_BW_WINDOW 10u

typedef enum vlink_bbr_state {
    VLINK_BBR_STARTUP   = 0,
    VLINK_BBR_DRAIN     = 1,
    VLINK_BBR_PROBE_BW  = 2,
    VLINK_BBR_PROBE_RTT = 3
} vlink_bbr_state;

typedef struct vlink_bbr {
    vlink_bbr_state state;
    uint32_t mss;                  /* Payload MSS in bytes (default 1200) */
    uint32_t cwnd_bytes;           /* Target congestion window in bytes */
    uint64_t pacing_rate_bps;      /* Target pacing rate in bytes/sec */
    uint64_t btl_bw_bps;           /* Current windowed max delivery rate (bytes/sec) */
    uint64_t bw_samples[VLINK_BBR_BW_WINDOW];
    uint32_t bw_idx;
    uint32_t round_count;

    uint32_t min_rtt_ms;           /* Current RTprop estimate in ms (0 if none yet) */
    uint64_t min_rtt_stamp_ms;     /* Monotonic timestamp when min_rtt_ms was last refreshed */
    uint64_t probe_rtt_start_ms;   /* Start timestamp of drained PROBE_RTT window (0 = waiting to drain) */
    uint64_t last_round_ms;        /* Last RTT round advance timestamp (true 10-round BtlBw window) */
    uint64_t last_loss_round_ms;   /* Per-round loss-bounding cooldown timestamp */

    uint32_t cycle_idx;            /* 0..7 PROBE_BW gain phase */
    uint64_t cycle_stamp_ms;

    uint64_t full_bw_bps;          /* Startup plateau tracking */
    uint8_t  full_bw_count;
    int      filled_pipe;

    uint32_t inflight_hi;          /* BBRv2 loss-triggered upper bound (0 = unconstrained) */
    uint8_t  clean_rounds;         /* Consecutive loss-free RTT rounds for fast post-drop recovery */
    uint32_t loss_thresh_permille; /* Default 20 (2.0% loss threshold before bounding inflight_hi) */
    uint32_t max_cwnd_bytes;       /* Default 4 MiB */
    uint32_t min_cwnd_bytes;       /* Default 4 * mss */
} vlink_bbr;

void vlink_bbr_init(vlink_bbr *b, uint32_t mss, uint64_t now_ms);

/* Feed an ACK delivery sample:
 * - `delivered_bytes`: bytes acknowledged in this sample
 * - `interval_ms`: elapsed delivery interval in ms (clamped >= 1)
 * - `rtt_ms`: measured sample RTT in ms (0 if unavailable)
 * - `inflight_bytes`: current bytes in flight
 * - `loss_permille`: recent round packet loss rate (0..1000)
 * - `is_app_limited`: 1 if sender was application-limited (do not shrink BtlBw or trigger plateau) */
void vlink_bbr_on_ack(vlink_bbr *b, uint64_t delivered_bytes, uint32_t interval_ms,
                      uint32_t rtt_ms, uint32_t inflight_bytes, uint32_t loss_permille,
                      int is_app_limited, uint64_t now_ms);

/* Query current outputs cleanly. */
uint32_t vlink_bbr_cwnd(const vlink_bbr *b);
uint64_t vlink_bbr_pacing_rate(const vlink_bbr *b);

#ifdef __cplusplus
}
#endif
#endif
