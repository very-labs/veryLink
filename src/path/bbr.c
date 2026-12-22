#include "vlink_bbr.h"
#include <string.h>

/* Fixed-point gains in units of 1/256 (Q8):
 * STARTUP  = 2.89x (740/256)
 * DRAIN    = 0.35x (90/256)
 * PROBE_BW = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0] */
static const uint32_t k_startup_gain_q8 = 740u;
static const uint32_t k_drain_gain_q8   = 90u;
static const uint32_t k_probe_bw_q8[8]  = {320u, 192u, 256u, 256u, 256u, 256u, 256u, 256u};
static const uint64_t k_max_bw_bps      = 10ULL * 1000ULL * 1000ULL * 1000ULL; /* 10 GB/s cap */
static const uint64_t k_rtprop_win_ms   = 10000ULL;
static const uint64_t k_probe_rtt_ms    = 200ULL;

static uint64_t scale_q8(uint64_t val, uint32_t gain_q8) {
    if (gain_q8 == 0u || val == 0ULL) return 0ULL;
    uint64_t q = val / 256ULL;
    uint64_t r = val % 256ULL;
    if (q > UINT64_MAX / (uint64_t)gain_q8) return UINT64_MAX;
    uint64_t hi = q * (uint64_t)gain_q8;
    uint64_t lo = (r * (uint64_t)gain_q8) / 256ULL;
    return (lo > UINT64_MAX - hi) ? UINT64_MAX : (hi + lo);
}

static uint32_t compute_bdp(uint64_t bw_bps, uint32_t rtt_ms, uint32_t max_cwnd) {
    if (bw_bps == 0ULL || rtt_ms == 0u) return 0u;
    uint64_t q = bw_bps / 1000ULL;
    uint64_t r = bw_bps % 1000ULL;
    if (q > (uint64_t)max_cwnd / (uint64_t)rtt_ms + 1ULL) return max_cwnd;
    uint64_t bdp = q * (uint64_t)rtt_ms + (r * (uint64_t)rtt_ms) / 1000ULL;
    return (bdp > (uint64_t)max_cwnd) ? max_cwnd : (uint32_t)bdp;
}

void vlink_bbr_init(vlink_bbr *b, uint32_t mss, uint64_t now_ms) {
    if (!b) return;
    memset(b, 0, sizeof *b);
    b->state = VLINK_BBR_STARTUP;
    b->mss = (mss >= 256u && mss <= 16384u) ? mss : 1200u;
    b->min_cwnd_bytes = 4u * b->mss;
    b->max_cwnd_bytes = 4u * 1024u * 1024u;
    b->cwnd_bytes = 10u * b->mss;
    b->btl_bw_bps = 128u * 1024u; /* Conservative 128 KiB/s initial pacing seed */
    b->pacing_rate_bps = scale_q8(b->btl_bw_bps, k_startup_gain_q8);
    b->min_rtt_stamp_ms = now_ms;
    b->last_round_ms = now_ms;
    b->cycle_stamp_ms = now_ms;
    b->loss_thresh_permille = 20u; /* BBRv2 2.0% loss threshold */
}

/* True RTT-round windowed max BtlBw filter (10 RTT rounds, NOT 10 ACKs) */
static void update_btl_bw(vlink_bbr *b, uint64_t sample_bps, int is_app_limited, int new_round) {
    if (sample_bps > k_max_bw_bps) sample_bps = k_max_bw_bps;
    if (is_app_limited && sample_bps < b->btl_bw_bps) return;
    if (new_round) {
        b->bw_idx = (b->bw_idx + 1u) % VLINK_BBR_BW_WINDOW;
        b->bw_samples[b->bw_idx] = sample_bps;
    } else if (sample_bps > b->bw_samples[b->bw_idx]) {
        b->bw_samples[b->bw_idx] = sample_bps;
    }
    uint64_t max_bw = 0ULL;
    for (uint32_t i = 0; i < VLINK_BBR_BW_WINDOW; ++i) {
        if (b->bw_samples[i] > max_bw) max_bw = b->bw_samples[i];
    }
    if (max_bw > 0ULL) b->btl_bw_bps = max_bw;
}

static void recompute_targets(vlink_bbr *b) {
    uint32_t rtt = b->min_rtt_ms ? b->min_rtt_ms : 40u;
    uint32_t bdp = compute_bdp(b->btl_bw_bps, rtt, b->max_cwnd_bytes);
    uint32_t pacing_q8 = 256u;
    uint32_t cwnd_q8   = 512u; /* 2.0x BDP default cwnd gain */

    switch (b->state) {
    case VLINK_BBR_STARTUP:
        pacing_q8 = k_startup_gain_q8;
        cwnd_q8   = 512u;
        break;
    case VLINK_BBR_DRAIN:
        pacing_q8 = k_drain_gain_q8;
        cwnd_q8   = 512u;
        break;
    case VLINK_BBR_PROBE_BW:
        pacing_q8 = k_probe_bw_q8[b->cycle_idx & 7u];
        cwnd_q8   = 384u; /* 1.5x BDP (low-queue BBRv2/v3 interactive profile: protects control p99) */
        break;
    case VLINK_BBR_PROBE_RTT:
        pacing_q8 = 256u;
        cwnd_q8   = 256u;
        break;
    }

    uint64_t pr = scale_q8(b->btl_bw_bps, pacing_q8);
    uint64_t min_pr = (uint64_t)b->mss * 4ULL;
    if (pr < min_pr) pr = min_pr;
    b->pacing_rate_bps = (pr > k_max_bw_bps) ? k_max_bw_bps : pr;

    if (b->state == VLINK_BBR_PROBE_RTT) {
        b->cwnd_bytes = b->min_cwnd_bytes;
        return;
    }

    uint64_t scaled_bdp = scale_q8((uint64_t)bdp, cwnd_q8);
    uint64_t pad = (uint64_t)b->mss * 2ULL;
    uint64_t target_cwnd = (pad > UINT64_MAX - scaled_bdp) ? UINT64_MAX : (scaled_bdp + pad);
    if (b->inflight_hi > 0u) {
        uint64_t cap = (b->state == VLINK_BBR_PROBE_BW && (b->cycle_idx & 7u) == 0u)
            ? (uint64_t)b->inflight_hi
            : scale_q8((uint64_t)b->inflight_hi, 218u); /* ~0.85x cruise headroom */
        if (target_cwnd > cap) target_cwnd = cap;
    }
    if (target_cwnd < (uint64_t)b->min_cwnd_bytes) target_cwnd = (uint64_t)b->min_cwnd_bytes;
    if (target_cwnd > (uint64_t)b->max_cwnd_bytes) target_cwnd = (uint64_t)b->max_cwnd_bytes;
    b->cwnd_bytes = (uint32_t)target_cwnd;
}

void vlink_bbr_on_ack(vlink_bbr *b, uint64_t delivered_bytes, uint32_t interval_ms,
                      uint32_t rtt_ms, uint32_t inflight_bytes, uint32_t loss_permille,
                      int is_app_limited, uint64_t now_ms) {
    if (!b) return;
    if (loss_permille > 1000u) loss_permille = 1000u;

    uint32_t round_rtt = b->min_rtt_ms ? b->min_rtt_ms : (rtt_ms ? rtt_ms : 20u);
    int new_round = (now_ms >= b->last_round_ms) && ((now_ms - b->last_round_ms) >= (uint64_t)round_rtt);
    if (new_round) {
        b->round_count++;
        b->last_round_ms = now_ms;
    }

    /* 1. Compute delivery bandwidth sample (overflow-safe) */
    if (delivered_bytes > 0ULL) {
        uint32_t dt = interval_ms ? interval_ms : 1u;
        uint64_t q = delivered_bytes / (uint64_t)dt;
        uint64_t r = delivered_bytes % (uint64_t)dt;
        uint64_t bps = (q > k_max_bw_bps / 1000ULL)
            ? k_max_bw_bps
            : (q * 1000ULL + (r * 1000ULL) / (uint64_t)dt);
        update_btl_bw(b, bps, is_app_limited, new_round);
    }

    /* 2. Update RTprop (10s windowed min RTT); during PROBE_RTT only refresh once queue drained */
    int rtt_expired = (b->min_rtt_ms > 0u) && (now_ms >= b->min_rtt_stamp_ms) &&
                      ((now_ms - b->min_rtt_stamp_ms) >= k_rtprop_win_ms);
    if (rtt_ms > 0u && (b->min_rtt_ms == 0u || rtt_ms <= b->min_rtt_ms)) {
        b->min_rtt_ms = rtt_ms;
        b->min_rtt_stamp_ms = now_ms;
        rtt_expired = 0;
    } else if (b->state == VLINK_BBR_PROBE_RTT && b->probe_rtt_start_ms == 0ULL &&
               inflight_bytes <= b->min_cwnd_bytes && rtt_ms > 0u) {
        /* Seed the fresh PROBE_RTT window minimum once drained; later samples only lower it. */
        b->min_rtt_ms = rtt_ms;
        b->min_rtt_stamp_ms = now_ms;
        rtt_expired = 0;
    }

    /* 3. BBRv2 loss-tolerant inflight_hi bounding:
     * - Stray <= 2.0% loss, app-limited, or PROBE_RTT samples are IGNORED.
     * - At most ONE 0.70x reduction per RTT round (prevents multi-ACK collapse to 4*MSS).
     * - Recovers cleanly (+25% per clean UP round) and clears inflight_hi=0 once unconstrained! */
    if (loss_permille > b->loss_thresh_permille && !is_app_limited && b->state != VLINK_BBR_PROBE_RTT) {
        b->clean_rounds = 0;
        int cooled = (b->last_loss_round_ms == 0ULL) ||
                     (now_ms >= b->last_loss_round_ms && (now_ms - b->last_loss_round_ms) >= (uint64_t)round_rtt);
        if (cooled) {
            uint32_t ref = inflight_bytes ? inflight_bytes : b->cwnd_bytes;
            uint32_t bounded = (uint32_t)scale_q8((uint64_t)ref, 179u); /* 0.70x */
            if (bounded < b->min_cwnd_bytes) bounded = b->min_cwnd_bytes;
            if (b->inflight_hi == 0u || bounded < b->inflight_hi) b->inflight_hi = bounded;
            b->last_loss_round_ms = now_ms;
            if (b->state == VLINK_BBR_STARTUP) {
                b->filled_pipe = 1;
                b->state = VLINK_BBR_DRAIN;
            }
        }
    } else if (b->inflight_hi > 0u && loss_permille <= b->loss_thresh_permille &&
               !is_app_limited && b->state != VLINK_BBR_PROBE_RTT && new_round) {
        /* Fast post-blackout recovery: 3 consecutive clean RTT rounds release inflight_hi back to full BDP */
        if (++b->clean_rounds >= 3u) {
            b->inflight_hi = 0u;
            b->clean_rounds = 0;
        } else {
            uint64_t grown = scale_q8((uint64_t)b->inflight_hi, 384u); /* +50% per clean round */
            if (grown >= (uint64_t)b->max_cwnd_bytes) b->inflight_hi = 0u;
            else b->inflight_hi = (uint32_t)grown;
        }
    }

    /* 4. State machine transitions */
    if (rtt_expired && b->state != VLINK_BBR_PROBE_RTT) {
        b->state = VLINK_BBR_PROBE_RTT;
        b->probe_rtt_start_ms = (inflight_bytes <= b->min_cwnd_bytes) ? now_ms : 0ULL;
    }

    switch (b->state) {
    case VLINK_BBR_STARTUP:
        if (!is_app_limited && new_round) {
            if (b->btl_bw_bps >= scale_q8(b->full_bw_bps, 320u)) { /* >= 1.25x growth */
                b->full_bw_bps = b->btl_bw_bps;
                b->full_bw_count = 0;
            } else if (++b->full_bw_count >= 3u) {
                b->filled_pipe = 1;
                b->state = VLINK_BBR_DRAIN;
            }
        }
        break;
    case VLINK_BBR_DRAIN: {
        uint32_t bdp = compute_bdp(b->btl_bw_bps, b->min_rtt_ms ? b->min_rtt_ms : 40u, b->max_cwnd_bytes);
        uint64_t target = (uint64_t)bdp + (uint64_t)b->mss;
        if ((uint64_t)inflight_bytes <= target) {
            b->state = VLINK_BBR_PROBE_BW;
            b->cycle_idx = 0;
            b->cycle_stamp_ms = now_ms;
        }
        break;
    }
    case VLINK_BBR_PROBE_BW: {
        uint64_t step_ms = b->min_rtt_ms ? (uint64_t)b->min_rtt_ms : 40ULL;
        if (now_ms >= b->cycle_stamp_ms && (now_ms - b->cycle_stamp_ms) >= step_ms) {
            b->cycle_idx = (b->cycle_idx + 1u) & 7u;
            b->cycle_stamp_ms = now_ms;
        }
        break;
    }
    case VLINK_BBR_PROBE_RTT: {
        if (b->probe_rtt_start_ms == 0ULL) {
            if (inflight_bytes <= b->min_cwnd_bytes) b->probe_rtt_start_ms = now_ms;
        } else {
            uint64_t hold_ms = ((uint64_t)round_rtt > k_probe_rtt_ms) ? (uint64_t)round_rtt : k_probe_rtt_ms;
            /* Exit safely on completion OR monotonic clock rollback */
            if (now_ms < b->probe_rtt_start_ms || (now_ms - b->probe_rtt_start_ms) >= hold_ms) {
                b->min_rtt_stamp_ms = now_ms;
                b->probe_rtt_start_ms = 0ULL;
                b->state = b->filled_pipe ? VLINK_BBR_PROBE_BW : VLINK_BBR_STARTUP;
                b->cycle_stamp_ms = now_ms;
            }
        }
        break;
    }
    }

    recompute_targets(b);
}

uint32_t vlink_bbr_cwnd(const vlink_bbr *b) {
    return b ? b->cwnd_bytes : 0u;
}

uint64_t vlink_bbr_pacing_rate(const vlink_bbr *b) {
    return b ? b->pacing_rate_bps : 0ULL;
}
