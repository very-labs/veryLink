#include "core/pacer.h"
#include "test.h"

void test_pacer(void);

#define Q32(ms) ((uint64_t)(ms) << 32)

void test_pacer(void) {
    vlink_pacer p;

    vlink_pacer_init(&p);
    vlink_pacer_reset(&p, 1000);
    CHECK_EQ_U64(p.next_q32, Q32(1000));

    /* 1200 B at 100 ms RTT over a 12000 B window with gain 1.0: 10 ms. */
    {
        uint64_t a = vlink_pacer_slot(&p, 1000, 1200, 100, 12000, 65536);
        uint64_t b = vlink_pacer_slot(&p, 1000, 1200, 100, 12000, 65536);
        CHECK_EQ_U64(a, Q32(1000));
        CHECK_EQ_U64(b, Q32(1010));
        CHECK_EQ_U64(p.next_q32, Q32(1020));
    }

    /* The schedule advances even when the caller asks "now". */
    vlink_pacer_reset(&p, 1000);
    CHECK(vlink_pacer_ready(&p, 1000) == 1);
    (void)vlink_pacer_slot(&p, 1000, 1200, 100, 12000, 65536);
    CHECK(vlink_pacer_ready(&p, 1000) == 0);
    CHECK(vlink_pacer_ready(&p, 1009) == 0);
    CHECK(vlink_pacer_ready(&p, 1010) == 1);

    /* Twice the bytes, twice the interval. */
    vlink_pacer_reset(&p, 0);
    (void)vlink_pacer_slot(&p, 0, 2400, 100, 12000, 65536);
    CHECK_EQ_U64(p.next_q32, Q32(20));

    /* Slow start runs 1.386x faster than the cwnd/rtt rate: 10 / 1.386 ~= 7.2 ms. */
    vlink_pacer_reset(&p, 0);
    (void)vlink_pacer_slot(&p, 0, 1200, 100, 12000, 90852);
    CHECK(p.next_q32 > Q32(7));
    CHECK(p.next_q32 < Q32(8));

    /* Congestion avoidance's gain (1.648) is faster still. */
    vlink_pacer_reset(&p, 0);
    (void)vlink_pacer_slot(&p, 0, 1200, 100, 12000, 107998);
    CHECK(p.next_q32 > Q32(5));
    CHECK(p.next_q32 < Q32(7));

    /* Before the first RTT sample, packets are spaced 1 ms apart (SSCP's
     * fallback) rather than dumped back-to-back. */
    vlink_pacer_reset(&p, 500);
    {
        uint64_t a = vlink_pacer_slot(&p, 500, 1200, 0, 12000, 65536);
        CHECK_EQ_U64(a, Q32(500));
        CHECK(p.next_q32 > Q32(500));
        CHECK(p.next_q32 < Q32(502));
    }

    /* An idle period does not accumulate a burst: the next slot is "now". */
    vlink_pacer_reset(&p, 100);
    (void)vlink_pacer_slot(&p, 100, 1200, 100, 12000, 65536);
    {
        uint64_t a = vlink_pacer_slot(&p, 5000, 1200, 100, 12000, 65536);
        CHECK_EQ_U64(a, Q32(5000));
    }
}
