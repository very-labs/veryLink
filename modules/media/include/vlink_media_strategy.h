#ifndef VLINK_MEDIA_STRATEGY_H
#define VLINK_MEDIA_STRATEGY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standalone Pluggable Media Strategy Layer (`vlink_media_strategy`, docs/31 §2.5 & docs/33).
 *
 * Sits cleanly ABOVE Layer 2 (`vlink_session` — never bypasses Noise XXpsk3 encryption!).
 * Consumes end-to-end session telemetry (populated from `vlink_session_stats` / `VLINK_MSG_PROBE`
 * RTT & Layer 2 pending queue depth, avoiding loopback bufferbloat blindness on outsourced tunnels). */

typedef struct vlink_media_telemetry {
    uint64_t tx_queued_bytes; /* Layer 2 unsent bytes (e.g. session pending queue) */
    uint32_t srtt_ms;         /* End-to-end smoothed RTT from VLINK_MSG_PROBE */
    uint16_t loss_permille;   /* End-to-end loss 0..1000 */
    uint32_t max_dgram_bytes; /* Max single encrypted Lane R datagram payload (0 if stream-only) */
} vlink_media_telemetry;

typedef enum vlink_media_decision {
    VLINK_MEDIA_SEND_STREAM   = 0, /* Transmit on ordered encrypted vlink_stream */
    VLINK_MEDIA_SEND_DATAGRAM = 1, /* Transmit on encrypted Lane R datagram (zero HOL) */
    VLINK_MEDIA_DROP_WAIT_IDR = 2  /* Dropped stale/congested delta frame; waiting for keyframe */
} vlink_media_decision;

typedef struct vlink_media_frame_meta {
    uint64_t frame_id;
    uint64_t pts_us;
    uint64_t capture_ms; /* Monotonic ms */
    uint32_t payload_len;
    uint32_t ttl_ms;     /* 0 = use strategy default */
    uint8_t is_config;   /* 1 = SPS/PPS/VPS codec parameter set (NEVER drop) */
    uint8_t is_keyframe; /* 1 = IDR / Intra keyframe */
} vlink_media_frame_meta;

typedef void (*vlink_media_pli_fn)(void *ctx, uint64_t now_ms);

typedef struct vlink_media_strategy_ops {
    const char *name;
    vlink_media_decision (*decide)(void *state, const vlink_media_frame_meta *meta,
                                   const vlink_media_telemetry *tel, uint64_t now_ms);
    void (*reset)(void *state);
} vlink_media_strategy_ops;

typedef struct vlink_gop_strategy {
    uint64_t max_queue_bytes; /* Default 256 KiB */
    uint32_t default_ttl_ms;  /* Default 150 ms */
    uint32_t pli_interval_ms; /* Default 500 ms */
    int awaiting_idr;
    int pli_sent_once;
    uint64_t last_pli_ms;
    uint64_t frames_sent;
    uint64_t frames_dropped;
    uint64_t pli_requests;
    vlink_media_pli_fn on_pli;
    void *pli_ctx;
} vlink_gop_strategy;

void vlink_gop_strategy_init(vlink_gop_strategy *s, uint64_t max_queue_bytes,
                             uint32_t default_ttl_ms, uint32_t pli_interval_ms,
                             vlink_media_pli_fn on_pli, void *pli_ctx);

vlink_media_decision vlink_gop_strategy_decide(vlink_gop_strategy *s,
                                               const vlink_media_frame_meta *meta,
                                               const vlink_media_telemetry *tel,
                                               uint64_t now_ms);

const vlink_media_strategy_ops *vlink_gop_strategy_ops(void);

#ifdef __cplusplus
}
#endif
#endif
