#ifndef VLINK_CORE_CC_H
#define VLINK_CORE_CC_H

#include "vlink_bbr.h"
#include <stdint.h>

/*
 * SSCP-PROB congestion controller, ported from SSCP (MIT).
 *
 * The congestion likelihood q is a logistic function of the smoothed RTT
 * inflation d = srtt - rtt_base:  z = gamma + beta*d,  q = logistic(z).
 * q is EWMA-smoothed, and the window follows a soft increase / soft decrease
 * branch (never a hard halving), exactly as SSCP does.
 *
 * Everything is integer or single precision float, as in the source; the
 * Q16.16 constants below are verbatim from SSCP.
 */

#define VLINK_CC_Q16_ONE 65536u
#define VLINK_CC_Q_LOW 26214u  /* 0.4 */
#define VLINK_CC_Q_HIGH 39321u /* 0.6 */
#define VLINK_CC_IW_SEGS 10u
#define VLINK_CC_CWND_MAX (1u << 20)
#define VLINK_CC_P_WND 32u

/* Pacing gains, Q16.16: 2*ln2 in slow start, 3*ln3/2 in congestion avoidance. */
#define VLINK_CC_GAIN_SS 90852u
#define VLINK_CC_GAIN_CA 107998u

enum vlink_cc_phase { VLINK_CC_INC = 0, VLINK_CC_DEC = 1 };
enum vlink_cc_algo  { VLINK_CC_ALGO_SSCP = 0, VLINK_CC_ALGO_BBR2 = 1 };

typedef struct vlink_cc {
    uint32_t mss;
    uint32_t cwnd;
    uint32_t ssthresh;
    int phase;
    int algo;

    uint16_t cong_q;
    uint16_t cong_q_ema;
    int32_t z;
    int32_t d;
    int32_t gamma_q16;
    int32_t beta_q16;

    uint32_t rtt_base;
    uint32_t srtt;

    uint16_t p;
    uint16_t p_ema;
    uint32_t sent_cnt;
    uint32_t loss_cnt;

    /* Embedded BBRv2 engine (default for live `vlink_conn` UDP links unless VLINK_CC_MODE=sscp) */
    vlink_bbr bbr;
    uint64_t bbr_round_start_ms;
    uint64_t bbr_round_delivered;
    uint32_t bbr_round_sent;
    uint32_t bbr_round_lost;
    uint8_t bbr_inflated_streak;
    int bbr_inited;
} vlink_cc;

void vlink_cc_init(vlink_cc *cc, uint32_t mss);
void vlink_cc_set_algo(vlink_cc *cc, int algo, uint64_t now_ms);

/* rtt_span_ms is the expected RTT variation range; loss_q16 the expected
 * loss (10% = 6554). Returns 0 on success. */
int vlink_cc_configure(vlink_cc *cc, uint32_t rtt_span_ms, uint32_t loss_q16);

void vlink_cc_on_sent(vlink_cc *cc, uint32_t packets);
void vlink_cc_on_lost(vlink_cc *cc, uint32_t packets);
void vlink_cc_on_rtt(vlink_cc *cc, uint32_t srtt_ms);
void vlink_cc_on_ack(vlink_cc *cc, uint32_t acked_bytes);
void vlink_cc_on_ack_ex(vlink_cc *cc, uint32_t acked_bytes, uint32_t inflight_bytes,
                        int is_app_limited, uint64_t now_ms);

/* Current pacing gain in Q16.16. */
uint32_t vlink_cc_gain_q16(const vlink_cc *cc);

#endif
