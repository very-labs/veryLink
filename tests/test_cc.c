#include "core/cc.h"
#include "test.h"

void test_cc(void);

static void test_init(void) {
    vlink_cc cc;
    vlink_cc_init(&cc, 1200);
    CHECK_EQ_U64(cc.cwnd, 10u * 1200u);
    CHECK_EQ_U64(cc.ssthresh, VLINK_CC_CWND_MAX);
    CHECK_EQ_U64(cc.phase, VLINK_CC_INC);
    CHECK_EQ_U64(cc.srtt, 0);
    CHECK_EQ_U64(cc.rtt_base, 0);
}

static void test_configure(void) {
    vlink_cc cc;
    vlink_cc_init(&cc, 1200);
    CHECK(vlink_cc_configure(&cc, 80, 6554) == 0);
    /* beta = round(181704 / 80) = 2271; d_min = round(6554*200/65536) = 20;
     * gamma = logit(0.2) - beta*d_min. */
    CHECK_EQ_U64(cc.beta_q16, 2271);
    CHECK_EQ_U64(cc.gamma_q16, (int64_t)-90852 - 2271 * 20);

    CHECK(vlink_cc_configure(&cc, 0, 6554) == -1);
    CHECK(vlink_cc_configure(&cc, 80, 65537) == -1);
}

static void test_low_load_grows(void) {
    vlink_cc cc;
    uint32_t before;

    vlink_cc_init(&cc, 1200);
    CHECK(vlink_cc_configure(&cc, 80, 6554) == 0);
    vlink_cc_on_rtt(&cc, 50);
    vlink_cc_on_sent(&cc, 10);

    before = cc.cwnd;
    vlink_cc_on_ack(&cc, 1200);
    CHECK(cc.cwnd > before);
    CHECK_EQ_U64(cc.phase, VLINK_CC_INC);
    CHECK(cc.cong_q > 0);
    CHECK(cc.cong_q < VLINK_CC_Q_HIGH);
}

static void test_rtt_inflation_shrinks(void) {
    vlink_cc cc;
    uint32_t before;

    vlink_cc_init(&cc, 1200);
    CHECK(vlink_cc_configure(&cc, 80, 6554) == 0);
    vlink_cc_on_rtt(&cc, 50);
    vlink_cc_on_sent(&cc, 10);
    vlink_cc_on_ack(&cc, 1200);

    before = cc.cwnd;
    /* Same loss, but the RTT triples: this is the delay signal PROB reacts to. */
    vlink_cc_on_rtt(&cc, 150);
    vlink_cc_on_ack(&cc, 1200);

    CHECK_EQ_U64(cc.phase, VLINK_CC_DEC);
    CHECK(cc.cong_q >= VLINK_CC_Q_HIGH);
    CHECK(cc.cwnd < before);

    /* ssthresh is only written on an INC->DEC transition whose smoothed q is
     * already high (SSCP behaviour). Here the transition happened while the
     * EMA was still low, so ssthresh stays open; cwnd keeps shrinking instead. */
    {
        int i;
        uint32_t after = cc.cwnd;
        for (i = 0; i < 8; i++) vlink_cc_on_ack(&cc, 1200);
        CHECK_EQ_U64(cc.ssthresh, VLINK_CC_CWND_MAX);
        CHECK(cc.cwnd <= after);
    }
}

static void test_loss_sampling(void) {
    vlink_cc cc;
    uint32_t i;

    vlink_cc_init(&cc, 1200);
    CHECK(vlink_cc_configure(&cc, 80, 6554) == 0);
    vlink_cc_on_rtt(&cc, 60);

    for (i = 0; i < VLINK_CC_P_WND; i++) vlink_cc_on_sent(&cc, 1);
    vlink_cc_on_lost(&cc, 16);
    vlink_cc_on_ack(&cc, 1200);

    /* 16 of 32 lost = 50% in Q16.16. */
    CHECK_EQ_U64(cc.p, 32768);
    CHECK_EQ_U64(cc.p_ema, 32768);
    CHECK_EQ_U64(cc.sent_cnt, 0);
}

static void test_algo_switch(void) {
    vlink_cc cc;
    vlink_cc_init(&cc, 1200);
    CHECK_EQ_U64(cc.algo, VLINK_CC_ALGO_SSCP);
    vlink_cc_set_algo(&cc, VLINK_CC_ALGO_BBR2, 1000);
    CHECK_EQ_U64(cc.algo, VLINK_CC_ALGO_BBR2);
    CHECK(cc.bbr_inited);
    vlink_cc_set_algo(&cc, VLINK_CC_ALGO_SSCP, 1000);
    CHECK_EQ_U64(cc.algo, VLINK_CC_ALGO_SSCP);
    CHECK_EQ_U64(vlink_cc_gain_q16(&cc), VLINK_CC_GAIN_SS);
}

static void test_gain(void) {
    vlink_cc cc;
    vlink_cc_init(&cc, 1200);
    CHECK_EQ_U64(vlink_cc_gain_q16(&cc), VLINK_CC_GAIN_SS);
    cc.cwnd = cc.ssthresh;
    CHECK_EQ_U64(vlink_cc_gain_q16(&cc), VLINK_CC_GAIN_CA);
}

static void test_bbr2_per_round_loss_and_pacing(void) {
    vlink_cc cc;
    vlink_cc_init(&cc, 1200);
    vlink_cc_set_algo(&cc, VLINK_CC_ALGO_BBR2, 1000);
    vlink_cc_on_rtt(&cc, 40);

    /* Gain must be pacing_gain / cwnd_gain so pacer.c does not double-multiply */
    CHECK_EQ_U64(vlink_cc_gain_q16(&cc), 65536u);

    /* Ramp bandwidth with a clean round */
    vlink_cc_on_sent(&cc, 32);
    vlink_cc_on_ack_ex(&cc, 32u * 1200u, 32u * 1200u, 0, 1050);
    CHECK(cc.bbr.btl_bw_bps > 0);

    /* Transient 25% loss burst freezes legacy 32-pkt cc.p high, then <32 pkts/round follow cleanly */
    vlink_cc_on_sent(&cc, 32);
    vlink_cc_on_lost(&cc, 8);
    vlink_cc_on_ack_ex(&cc, 24u * 1200u, 24u * 1200u, 0, 1100);
    CHECK(cc.p > 8000); /* Legacy 32-pkt EWMA still high */
    CHECK(cc.bbr.inflight_hi > 0);

    /* 3 clean rounds with only 10 pkts/round (<32 so legacy cc.p stays frozen) must release inflight_hi */
    for (uint64_t r = 1; r <= 4; ++r) {
        vlink_cc_on_sent(&cc, 10);
        vlink_cc_on_ack_ex(&cc, 10u * 1200u, 10u * 1200u, 0, 1100 + r * 50);
    }
    CHECK_EQ_U64(cc.bbr.inflight_hi, 0u);
    CHECK(cc.cwnd > 4u * 1200u);
}

void test_cc(void) {
    test_init();
    test_configure();
    test_low_load_grows();
    test_rtt_inflation_shrinks();
    test_loss_sampling();
    test_algo_switch();
    test_gain();
    test_bbr2_per_round_loss_and_pacing();
}
