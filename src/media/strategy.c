#include "vlink_media_strategy.h"
#include <string.h>

void vlink_gop_strategy_init(vlink_gop_strategy *s, uint64_t max_queue_bytes,
                             uint32_t default_ttl_ms, uint32_t pli_interval_ms,
                             vlink_media_pli_fn on_pli, void *pli_ctx) {
    if (!s) return;
    memset(s, 0, sizeof *s);
    s->max_queue_bytes = max_queue_bytes ? max_queue_bytes : (256u << 10);
    s->default_ttl_ms = default_ttl_ms ? default_ttl_ms : 150u;
    s->pli_interval_ms = pli_interval_ms ? pli_interval_ms : 500u;
    s->on_pli = on_pli;
    s->pli_ctx = pli_ctx;
}

static void maybe_emit_pli(vlink_gop_strategy *s, uint64_t now_ms) {
    if (!s->pli_sent_once ||
        (now_ms >= s->last_pli_ms && (now_ms - s->last_pli_ms) >= s->pli_interval_ms)) {
        s->pli_sent_once = 1;
        s->last_pli_ms = now_ms;
        s->pli_requests++;
        if (s->on_pli) s->on_pli(s->pli_ctx, now_ms);
    }
}

vlink_media_decision vlink_gop_strategy_decide(vlink_gop_strategy *s,
                                               const vlink_media_frame_meta *meta,
                                               const vlink_media_telemetry *tel,
                                               uint64_t now_ms) {
    if (!s || !meta) return VLINK_MEDIA_DROP_WAIT_IDR;

    /* Hot path (99% steady-state non-config P-frame while not awaiting IDR): single-pass branchless check */
    uint32_t ttl = meta->ttl_ms ? meta->ttl_ms : s->default_ttl_ms;
    int expired = (now_ms >= meta->capture_ms && (now_ms - meta->capture_ms) > ttl);
    int congested = (tel != NULL && tel->tx_queued_bytes > s->max_queue_bytes);

    if (!meta->is_config && !meta->is_keyframe && !s->awaiting_idr && !expired && !congested) {
        s->frames_sent++;
        return (tel != NULL && tel->max_dgram_bytes > 0 && meta->payload_len <= tel->max_dgram_bytes)
             ? VLINK_MEDIA_SEND_DATAGRAM
             : VLINK_MEDIA_SEND_STREAM;
    }

    /* 1. Codec config headers (SPS/PPS/VPS) are NEVER dropped and always go reliably. */
    if (meta->is_config) {
        s->frames_sent++;
        return VLINK_MEDIA_SEND_STREAM;
    }

    /* 2. Keyframe (IDR) clears `awaiting_idr` unless severely stale & congested (still request fresh IDR). */
    if (meta->is_keyframe) {
        if (expired && congested) {
            s->awaiting_idr = 1;
            s->frames_dropped++;
            maybe_emit_pli(s, now_ms);
            return VLINK_MEDIA_DROP_WAIT_IDR;
        }
        s->awaiting_idr = 0;
        s->frames_sent++;
        return VLINK_MEDIA_SEND_STREAM;
    }

    /* 3. Delta (P/B) frame dropped due to awaiting_idr / expired / congested -> trigger rate-limited PLI. */
    s->awaiting_idr = 1;
    s->frames_dropped++;
    maybe_emit_pli(s, now_ms);
    return VLINK_MEDIA_DROP_WAIT_IDR;
}

static vlink_media_decision gop_ops_decide(void *state, const vlink_media_frame_meta *meta,
                                           const vlink_media_telemetry *tel, uint64_t now_ms) {
    return vlink_gop_strategy_decide((vlink_gop_strategy *)state, meta, tel, now_ms);
}

static void gop_ops_reset(void *state) {
    vlink_gop_strategy *s = (vlink_gop_strategy *)state;
    if (!s) return;
    s->awaiting_idr = 0;
    s->pli_sent_once = 0;
    s->last_pli_ms = 0;
}

static const vlink_media_strategy_ops k_gop_ops = {
    .name = "gop-semi-reliable",
    .decide = gop_ops_decide,
    .reset = gop_ops_reset
};

const vlink_media_strategy_ops *vlink_gop_strategy_ops(void) {
    return &k_gop_ops;
}
