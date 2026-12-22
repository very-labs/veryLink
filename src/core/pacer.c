#include "core/pacer.h"

#define SHIFT 32u

void vlink_pacer_init(vlink_pacer *p) {
    p->next_q32 = 0;
    p->rto_backoff = 0;
}

void vlink_pacer_reset(vlink_pacer *p, uint64_t now_ms) {
    p->next_q32 = now_ms << SHIFT;
    p->rto_backoff = 0;
}

uint64_t vlink_pacer_slot(vlink_pacer *p, uint64_t now_ms, uint32_t bytes, uint32_t srtt_ms,
                          uint32_t cwnd, uint32_t gain_q16) {
    uint64_t now_q32 = now_ms << SHIFT;
    uint64_t interval = 0;
    uint64_t slot;

    if (p->next_q32 < now_q32) p->next_q32 = now_q32;

    if (cwnd > 0 && gain_q16 > 0) {
        uint64_t rtt = srtt_ms;
        uint64_t reciprocal_q32 = ((uint64_t)65536u << SHIFT) / gain_q16;

        /* Before the first RTT sample, space packets 1 ms apart (SSCP does the
         * same); sending the whole initial window back-to-back builds a queue
         * that then poisons the first delay measurement. */
        if (rtt == 0) rtt = 1;
        interval = ((uint64_t)bytes * rtt * reciprocal_q32) / cwnd;
    }

    slot = p->next_q32;
    p->next_q32 = slot + interval;
    return slot;
}

int vlink_pacer_ready(const vlink_pacer *p, uint64_t now_ms) {
    return p->next_q32 <= (now_ms << SHIFT);
}

int vlink_pacer_due(const vlink_pacer *p, uint64_t now_ms) {
    return p->next_q32 <= ((now_ms + 1) << SHIFT);
}
