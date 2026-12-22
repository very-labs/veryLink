#include "core/cc.h"

#include <math.h>

/* logit(0.2) and logit(0.8) in Q16.16; their span is the full logit range
 * the controller maps onto rtt_span_ms. */
#define LOGIT_02_Q16 ((int32_t)-90852)
#define LOGIT_SPAN_Q16 181704u

#define Q_DEC_STAR (4.0f / 13.0f)
#define Q_INC_STAR (9.0f / 13.0f)
#define K_DEC 0.3f

static uint16_t logistic(int32_t z) {
    float zf = (float)z / 65536.0f;
    float qf;

    if (zf > 20.0f) zf = 20.0f;
    if (zf < -20.0f) zf = -20.0f;
    qf = 1.0f / (1.0f + expf(-zf));
    return (uint16_t)(qf * 65535.0f);
}

void vlink_cc_init(vlink_cc *cc, uint32_t mss) {
    cc->mss = mss ? mss : 1200u;
    cc->cwnd = VLINK_CC_IW_SEGS * cc->mss;
    cc->ssthresh = VLINK_CC_CWND_MAX;
    cc->phase = VLINK_CC_INC;
    cc->algo = VLINK_CC_ALGO_SSCP;
    cc->cong_q = 0;
    cc->cong_q_ema = 0;
    cc->z = 0;
    cc->d = 0;
    cc->gamma_q16 = LOGIT_02_Q16;
    cc->beta_q16 = (int32_t)(LOGIT_SPAN_Q16 / 80u);
    cc->rtt_base = 0;
    cc->srtt = 0;
    cc->p = 0;
    cc->p_ema = 0;
    cc->sent_cnt = 0;
    cc->loss_cnt = 0;
    cc->bbr_round_start_ms = 0;
    cc->bbr_round_delivered = 0;
    cc->bbr_round_sent = 0;
    cc->bbr_round_lost = 0;
    cc->bbr_inflated_streak = 0;
    cc->bbr_inited = 0;
    vlink_bbr_init(&cc->bbr, cc->mss, 0);
}

void vlink_cc_set_algo(vlink_cc *cc, int algo, uint64_t now_ms) {
    if (!cc) return;
    cc->algo = (algo == VLINK_CC_ALGO_BBR2) ? VLINK_CC_ALGO_BBR2 : VLINK_CC_ALGO_SSCP;
    if (cc->algo == VLINK_CC_ALGO_BBR2) {
        vlink_bbr_init(&cc->bbr, cc->mss, now_ms);
        cc->bbr_round_start_ms = now_ms;
        cc->bbr_round_delivered = 0;
        cc->bbr_inflated_streak = 0;
        if (now_ms == 0ULL) {
            cc->bbr_round_sent = 0;
            cc->bbr_round_lost = 0;
        }
        /* Defer timestamp initialization until the first real monotonic `now_ms > 0` ACK */
        cc->bbr_inited = (now_ms > 0ULL) ? 1 : 0;
        cc->cwnd = vlink_bbr_cwnd(&cc->bbr);
    }
}

int vlink_cc_configure(vlink_cc *cc, uint32_t rtt_span_ms, uint32_t loss_q16) {
    uint64_t d_min_ms;
    uint64_t beta_q16;
    int64_t gamma_q16;

    if (rtt_span_ms == 0) return -1;
    if (loss_q16 > VLINK_CC_Q16_ONE) return -1;

    /* d_min = loss * RTO_MIN(200ms), rounded. */
    d_min_ms = ((uint64_t)loss_q16 * 200u + (1ull << 15)) >> 16;
    if (d_min_ms + rtt_span_ms > (uint64_t)(INT32_MAX >> 16)) return -1;

    beta_q16 = ((uint64_t)LOGIT_SPAN_Q16 + rtt_span_ms / 2u) / rtt_span_ms;
    if (beta_q16 == 0) beta_q16 = 1;
    if (beta_q16 > (uint64_t)INT32_MAX) return -1;

    gamma_q16 = (int64_t)LOGIT_02_Q16 - (int64_t)beta_q16 * (int64_t)d_min_ms;
    if (gamma_q16 < INT32_MIN || gamma_q16 > INT32_MAX) return -1;

    cc->beta_q16 = (int32_t)beta_q16;
    cc->gamma_q16 = (int32_t)gamma_q16;

    cc->cong_q = 0;
    cc->cong_q_ema = 0;
    cc->z = 0;
    cc->phase = VLINK_CC_INC;
    return 0;
}

void vlink_cc_on_sent(vlink_cc *cc, uint32_t packets) {
    cc->sent_cnt += packets;
    cc->bbr_round_sent += packets;
}

void vlink_cc_on_lost(vlink_cc *cc, uint32_t packets) {
    cc->loss_cnt += packets;
    cc->bbr_round_lost += packets;
}

void vlink_cc_on_rtt(vlink_cc *cc, uint32_t srtt_ms) {
    if (srtt_ms == 0) return;
    cc->srtt = srtt_ms;
    if (cc->rtt_base == 0 || srtt_ms < cc->rtt_base) cc->rtt_base = srtt_ms;
    if (cc->algo == VLINK_CC_ALGO_BBR2 && cc->bbr.min_rtt_ms == 0u) {
        cc->bbr.min_rtt_ms = srtt_ms;
    }
}

static void update_loss(vlink_cc *cc) {
    uint64_t ps;
    uint32_t p_sample;

    if (cc->sent_cnt < VLINK_CC_P_WND) return;
    ps = ((uint64_t)cc->loss_cnt << 16) / cc->sent_cnt;
    if (ps > 65535u) ps = 65535u;
    p_sample = (uint32_t)ps;

    if (cc->p == 0) {
        cc->p = (uint16_t)p_sample;
    } else if (p_sample < cc->p) {
        /* Decay faster when loss subsides so cwnd does not stay pinned low. */
        cc->p = (uint16_t)(((uint32_t)cc->p * 3u + p_sample) >> 2);
    } else {
        cc->p = (uint16_t)(((uint32_t)cc->p * 7u + p_sample) >> 3);
    }
    if (cc->p_ema == 0) {
        cc->p_ema = (uint16_t)p_sample;
    } else {
        cc->p_ema = (uint16_t)(((uint32_t)cc->p_ema * 31u + p_sample) >> 5);
    }
    cc->sent_cnt = 0;
    cc->loss_cnt = 0;
}

static void compute_q(vlink_cc *cc) {
    int64_t d_q16 = 0;

    if (cc->rtt_base > 0 && cc->srtt > 0) {
        d_q16 = ((int64_t)cc->srtt - (int64_t)cc->rtt_base) * 65536ll;
        if (d_q16 < 0) d_q16 = 0;
    }
    /* SSCP-PROB: combine RTT inflation with loss-equivalent delay (p * 200ms).
     * Use the faster 7/8-smoothed `p` rather than the slow 31/32 `p_ema` so
     * cwnd recovers promptly once queue drops stop. */
    if (cc->p > 0) {
        d_q16 += (int64_t)cc->p * 200ll;
    }
    if (d_q16 > INT32_MAX) d_q16 = INT32_MAX;

    cc->d = (int32_t)d_q16;

    {
        int64_t z64 = (int64_t)cc->gamma_q16 + (((int64_t)cc->beta_q16 * cc->d) >> 16);
        if (z64 > INT32_MAX) z64 = INT32_MAX;
        if (z64 < INT32_MIN) z64 = INT32_MIN;
        cc->z = (int32_t)z64;
    }

    cc->cong_q = logistic(cc->z);
    if (cc->cong_q_ema == 0) {
        cc->cong_q_ema = cc->cong_q;
    } else {
        cc->cong_q_ema = (uint16_t)(((uint32_t)cc->cong_q_ema * 7u + cc->cong_q) >> 3);
    }
}

static void update_cwnd(vlink_cc *cc, uint32_t acked) {
    float q_inst = (float)cc->cong_q / 65535.0f;
    float q_ema = (float)cc->cong_q_ema / 65535.0f;
    float w = (float)cc->cwnd;
    float mss = (float)cc->mss;

    if (cc->phase == VLINK_CC_INC) {
        if (cc->cong_q >= VLINK_CC_Q_HIGH) {
            cc->phase = VLINK_CC_DEC;
            if (cc->cong_q_ema >= VLINK_CC_Q_HIGH && cc->ssthresh > cc->cwnd) {
                cc->ssthresh = cc->cwnd;
            }
        }
    } else if (cc->cong_q <= VLINK_CC_Q_LOW) {
        cc->phase = VLINK_CC_INC;
    }

    if (cc->phase == VLINK_CC_INC) {
        float x = q_inst / Q_INC_STAR;
        float weight;
        float add;

        if (x < 0.0f) x = 0.0f;
        if (x > 1.0f) x = 1.0f;
        weight = 1.0f - x * x;

        if (cc->cwnd < cc->ssthresh) {
            add = weight * (float)acked;
        } else {
            float denom = w > 1.0f ? w : 1.0f;
            add = weight * (mss * (float)acked / denom);
        }
        if (add < 1.0f) add = 1.0f;
        w += add;
    } else {
        float q_dec = q_ema > q_inst ? q_ema : q_inst;
        float x = (q_dec - Q_DEC_STAR) / (1.0f - Q_DEC_STAR);
        float g;
        float excess;
        float ratio;
        float dec;

        if (x < 0.0f) x = 0.0f;
        if (x > 1.0f) x = 1.0f;
        g = x * x;

        excess = w - mss;
        if (excess < 0.0f) excess = 0.0f;

        ratio = w > 0.0f ? ((float)acked / w) : 0.0f;
        if (ratio > 1.0f) ratio = 1.0f;

        dec = K_DEC * g * excess * ratio;
        if (dec > excess) dec = excess;
        w -= dec;
    }

    if (w < 4.0f * mss) w = 4.0f * mss;
    if (w > (float)VLINK_CC_CWND_MAX) w = (float)VLINK_CC_CWND_MAX;
    cc->cwnd = (uint32_t)w;
}

void vlink_cc_on_ack_ex(vlink_cc *cc, uint32_t acked_bytes, uint32_t inflight_bytes,
                        int is_app_limited, uint64_t now_ms) {
    update_loss(cc);
    if (cc->algo == VLINK_CC_ALGO_BBR2) {
        if (!cc->bbr_inited) {
            vlink_bbr_init(&cc->bbr, cc->mss, now_ms);
            cc->bbr_round_start_ms = now_ms;
            cc->bbr_round_delivered = 0;
            cc->bbr_round_sent = 0;
            cc->bbr_round_lost = 0;
            cc->bbr_inflated_streak = 0;
            cc->bbr_inited = 1;
        }
        uint32_t win_ms = cc->srtt ? cc->srtt : 20u;
        if (win_ms < 10u) win_ms = 10u;
        /* Reset round clock on resume from idle so idle gaps never deflate bandwidth samples. */
        if (now_ms < cc->bbr_round_start_ms ||
            (cc->bbr_round_delivered == 0 && (now_ms - cc->bbr_round_start_ms) > (uint64_t)win_ms * 2ULL)) {
            cc->bbr_round_start_ms = now_ms;
            cc->bbr_round_delivered = 0;
            cc->bbr_round_sent = 0;
            cc->bbr_round_lost = 0;
        }
        cc->bbr_round_delivered += (uint64_t)acked_bytes;
        /* Delay-aware Hystart++/BBRv2 STARTUP exit: require 2 consecutive non-app-limited inflated ACKs */
        int queue_inflated = (!is_app_limited && cc->bbr.btl_bw_bps > 0ULL &&
                              cc->bbr.min_rtt_ms > 0u && cc->srtt > cc->bbr.min_rtt_ms + 15u);
        if (queue_inflated) {
            if (cc->bbr_inflated_streak < 255u) cc->bbr_inflated_streak++;
        } else {
            cc->bbr_inflated_streak = 0;
        }
        if (cc->bbr.state == VLINK_BBR_STARTUP && acked_bytes > 0u && cc->bbr_inflated_streak < 2u) {
            uint64_t next_w = (uint64_t)cc->cwnd + (uint64_t)acked_bytes;
            if (next_w > VLINK_CC_CWND_MAX) next_w = VLINK_CC_CWND_MAX;
            cc->cwnd = (uint32_t)next_w;
        }
        if (cc->bbr_inflated_streak >= 2u && cc->bbr.state == VLINK_BBR_STARTUP) {
            cc->bbr.filled_pipe = 1;
            cc->bbr.state = VLINK_BBR_DRAIN;
        }
        if ((now_ms - cc->bbr_round_start_ms) >= (uint64_t)win_ms) {
            uint64_t elapsed = now_ms - cc->bbr_round_start_ms;
            uint32_t dt = (elapsed > 5000ULL) ? 5000u : (uint32_t)elapsed;
            /* Per-round loss rate: use bbr_round_sent normally; on pure-retransmit rounds (bbr_round_sent == 0)
             * detect sustained loss (>= 2 lost pkts) using delivered+lost without false-clamping a 1-pkt drop. */
            uint32_t mss_safe = cc->mss ? cc->mss : 1200u;
            uint64_t deliv_pkts = (cc->bbr_round_delivered + (uint64_t)mss_safe - 1ULL) / (uint64_t)mss_safe;
            uint32_t loss_pm = 0u;
            if (cc->bbr_round_sent > 0u) {
                loss_pm = (uint32_t)(((uint64_t)cc->bbr_round_lost * 1000ULL) / (uint64_t)cc->bbr_round_sent);
            } else if (cc->bbr_round_lost >= 2u) {
                loss_pm = (uint32_t)(((uint64_t)cc->bbr_round_lost * 1000ULL) / (deliv_pkts + (uint64_t)cc->bbr_round_lost));
            }
            if (loss_pm > 1000u) loss_pm = 1000u;
            vlink_bbr_on_ack(&cc->bbr, cc->bbr_round_delivered, dt, cc->srtt, inflight_bytes,
                             loss_pm, is_app_limited, now_ms);
            cc->bbr_round_delivered = 0;
            cc->bbr_round_sent = 0;
            cc->bbr_round_lost = 0;
            cc->bbr_round_start_ms = now_ms;
            uint32_t bw_cwnd = vlink_bbr_cwnd(&cc->bbr);
            if (bw_cwnd > VLINK_CC_CWND_MAX) bw_cwnd = VLINK_CC_CWND_MAX;
            if (cc->bbr.state != VLINK_BBR_STARTUP || bw_cwnd > cc->cwnd) cc->cwnd = bw_cwnd;
        }
        return;
    }
    compute_q(cc);
    if (acked_bytes > 0) update_cwnd(cc, acked_bytes);
}

void vlink_cc_on_ack(vlink_cc *cc, uint32_t acked_bytes) {
    update_loss(cc);
    compute_q(cc);
    if (acked_bytes > 0) update_cwnd(cc, acked_bytes);
}

uint32_t vlink_cc_gain_q16(const vlink_cc *cc) {
    if (cc->algo == VLINK_CC_ALGO_BBR2) {
        /* pacer.c paces at (cwnd * gain) / srtt, and bbr.c already scales cwnd by cwnd_gain
         * (2.0x in STARTUP/DRAIN, 1.5x in PROBE_BW). Divide pacing_gain by cwnd_gain to avoid double-multiplying. */
        switch (cc->bbr.state) {
        case VLINK_BBR_STARTUP:   return 65536u; /* 2.0 / 2.0 = 1.0x -> 2.0x BtlBw */
        case VLINK_BBR_DRAIN:     return 32768u; /* 0.50x drain (avoids pacer starvation when inflight_hi clamps cwnd) */
        case VLINK_BBR_PROBE_BW: {
            static const uint32_t k_q16[8] = {
                54613u, 32768u, 43691u, 43691u, 43691u, 43691u, 43691u, 43691u
            }; /* {1.25, 0.75, 1.0, ...} / 1.5 */
            return k_q16[cc->bbr.cycle_idx & 7u];
        }
        case VLINK_BBR_PROBE_RTT: return 65536u;
        }
    }
    return cc->cwnd < cc->ssthresh ? VLINK_CC_GAIN_SS : VLINK_CC_GAIN_CA;
}
