#ifndef VLINK_CORE_PACER_H
#define VLINK_CORE_PACER_H

#include <stdint.h>

/*
 * Per-path send pacer. Times are kept in Q32.32 milliseconds so that
 * sub-millisecond spacing (1 Gbps links) survives the integer clock the
 * public API exposes.
 *
 * interval = bytes * rtt * (1/gain) / cwnd      (SSCP pacing_time)
 * slot     = max(next_slot, now) + interval
 *
 * `next_slot` persists across calls, so a burst cannot be injected after an
 * idle period: the first packet after idle is sent at once, the rest follow
 * at the paced interval (the "tail slot" trick from SSCP).
 */
typedef struct vlink_pacer {
    uint64_t next_q32;
    uint32_t rto_backoff;
} vlink_pacer;

void vlink_pacer_init(vlink_pacer *p);
void vlink_pacer_reset(vlink_pacer *p, uint64_t now_ms);
uint64_t vlink_pacer_slot(vlink_pacer *p, uint64_t now_ms, uint32_t bytes, uint32_t srtt_ms,
                          uint32_t cwnd, uint32_t gain_q16);
int vlink_pacer_ready(const vlink_pacer *p, uint64_t now_ms);

/* "May send within this clock tick": the API clock is whole milliseconds, so
 * a sub-millisecond interval would otherwise allow only one packet per tick.
 * Allowing everything due before now+1 ms keeps the long-run rate correct
 * while permitting a burst of up to 1 ms. */
int vlink_pacer_due(const vlink_pacer *p, uint64_t now_ms);

#endif
