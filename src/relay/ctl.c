#include "vlink_relay/ctl.h"
#include "vlink_relay/probe.h"

#include <stdio.h>
#include <string.h>

static const uint8_t kMagic[4] = {'V', 'L', 'R', 'C'};

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - i * 8));
}

static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

int vlink_rctl_is_packet(const uint8_t *buf, size_t len) {
    return (buf && len >= 16 && memcmp(buf, kMagic, 4) == 0 && buf[4] == VLINK_RCTL_VER) ? 1 : 0;
}

size_t vlink_rctl_build_backpressure(uint8_t *buf, size_t cap, const vlink_rctl_backpressure *bp) {
    if (!buf || !bp || cap < 26) return 0;
    memcpy(buf, kMagic, 4);
    buf[4] = VLINK_RCTL_VER;
    buf[5] = (uint8_t)VLINK_RCTL_BACKPRESSURE;
    buf[6] = bp->queue_pct > 100 ? 100 : bp->queue_pct;
    buf[7] = bp->reason_code;
    put64(buf + 8, bp->session_tag);
    put64(buf + 16, bp->suggested_bps);
    buf[24] = 0;
    buf[25] = 0;
    return 26;
}

int vlink_rctl_parse_backpressure(const uint8_t *buf, size_t len, vlink_rctl_backpressure *out) {
    if (!vlink_rctl_is_packet(buf, len) || len != 26 || buf[5] != (uint8_t)VLINK_RCTL_BACKPRESSURE)
        return -1;
    if (out) {
        out->queue_pct = buf[6] > 100 ? 100 : buf[6];
        out->reason_code = buf[7];
        out->session_tag = get64(buf + 8);
        out->suggested_bps = get64(buf + 16);
    }
    return 0;
}

size_t vlink_rctl_build_revoke(uint8_t *buf, size_t cap, const vlink_rctl_revoke *rv) {
    if (!buf || !rv || cap < 48) return 0;
    int all_zero = 1;
    for (int i = 0; i < 32; ++i) {
        if (rv->device_pub[i] != 0) { all_zero = 0; break; }
    }
    if (all_zero) return 0;
    memcpy(buf, kMagic, 4);
    buf[4] = VLINK_RCTL_VER;
    buf[5] = (uint8_t)VLINK_RCTL_REVOKE;
    buf[6] = 0;
    buf[7] = 0;
    put64(buf + 8, rv->session_tag);
    memcpy(buf + 16, rv->device_pub, 32);
    return 48;
}

int vlink_rctl_parse_revoke(const uint8_t *buf, size_t len, vlink_rctl_revoke *out) {
    if (!vlink_rctl_is_packet(buf, len) || len != 48 || buf[5] != (uint8_t)VLINK_RCTL_REVOKE)
        return -1;
    int all_zero = 1;
    for (int i = 0; i < 32; ++i) {
        if (buf[16 + i] != 0) { all_zero = 0; break; }
    }
    if (all_zero) return -1;
    if (out) {
        out->session_tag = get64(buf + 8);
        memcpy(out->device_pub, buf + 16, 32);
    }
    return 0;
}

uint64_t vlink_rctl_effective_bps(uint64_t ramp_bps, uint64_t backpressure_bps) {
    if (ramp_bps == 0) return backpressure_bps;
    if (backpressure_bps == 0) return ramp_bps;
    return ramp_bps < backpressure_bps ? ramp_bps : backpressure_bps;
}

void vlink_relay_pool_init(vlink_relay_pool *pool, uint64_t stale_ms) {
    if (!pool) return;
    memset(pool, 0, sizeof *pool);
    pool->active = -1;
    pool->stale_ms = stale_ms ? stale_ms : 30000u;
}

int vlink_relay_pool_add(vlink_relay_pool *pool, const char *label) {
    if (!pool || !label || !*label || pool->count >= VLINK_RCTL_MAX_POOL) return -1;
    int idx = pool->count++;
    pool->slots[idx].used = 1;
    pool->slots[idx].score = UINT32_MAX;
    snprintf(pool->slots[idx].label, sizeof pool->slots[idx].label, "%s", label);
    return idx;
}

void vlink_relay_pool_update(vlink_relay_pool *pool, int idx, uint32_t rtt_ms,
                             uint8_t load_pct, uint16_t queue_depth, uint8_t queue_pct,
                             int fake_ip, uint64_t now_ms) {
    if (!pool || idx < 0 || idx >= pool->count || !pool->slots[idx].used) return;
    vlink_relay_slot *s = &pool->slots[idx];
    s->fake_ip = fake_ip ? 1 : 0;
    s->queue_pct = queue_pct > 100 ? 100 : queue_pct;
    s->score = vlink_relay_probe_score(rtt_ms, load_pct, queue_depth, fake_ip);
    s->alive = (!fake_ip && s->score < UINT32_MAX) ? 1 : 0;
    s->last_ok_ms = now_ms;
}

void vlink_relay_pool_mark_down(vlink_relay_pool *pool, int idx) {
    if (!pool || idx < 0 || idx >= pool->count || !pool->slots[idx].used) return;
    pool->slots[idx].alive = 0;
    pool->slots[idx].score = UINT32_MAX;
}

static int slot_healthy(const vlink_relay_pool *pool, int idx, uint64_t now_ms) {
    const vlink_relay_slot *s = &pool->slots[idx];
    if (!s->used || !s->alive || s->fake_ip || s->score == UINT32_MAX) return 0;
    if (now_ms >= s->last_ok_ms && (now_ms - s->last_ok_ms) > pool->stale_ms) return 0;
    return 1;
}

int vlink_relay_pool_pick(vlink_relay_pool *pool, uint64_t now_ms) {
    if (!pool || pool->count <= 0) return -1;
    int best = -1;
    for (int i = 0; i < pool->count; ++i) {
        if (!slot_healthy(pool, i, now_ms)) continue;
        if (best < 0 || pool->slots[i].score < pool->slots[best].score) best = i;
    }
    if (best < 0) {
        pool->active = -1;
        return -1;
    }
    if (pool->active >= 0 && slot_healthy(pool, pool->active, now_ms)) {
        const vlink_relay_slot *cur = &pool->slots[pool->active];
        const vlink_relay_slot *cand = &pool->slots[best];
        /* Keep current relay unless congested (>85% queue) or alternate is >=20 pts better */
        if (cur->queue_pct <= 85 && (uint64_t)cand->score + 20u > (uint64_t)cur->score) {
            return pool->active;
        }
    }
    if (pool->active != best) {
        if (pool->active >= 0) pool->switch_count++;
        pool->active = best;
    }
    return best;
}
