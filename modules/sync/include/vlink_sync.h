#ifndef VLINK_SYNC_H
#define VLINK_SYNC_H

#include <stddef.h>
#include <stdint.h>
#include "vlink_ext.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Modular Realtime Sync & Mobile-Companion Extension (`vlink_sync`, docs/35):
 * - Pure ISO C11 public header (ZERO OS headers leaked, ZERO core bloat).
 * - Plugs into `vlink_ext_registry` on message range `0xA0..0xAF` (`cap_bit = 1u << 17`).
 * - Provides:
 *     1. `vlink_sync_ack`: 16-bit wrapping seq + 64-bit ACK/loss bitmask pattern
 *        firing exact per-packet `on_ack` / `on_loss` callbacks for Snapshot Delta & Unordered ARQ.
 *     2. `vlink_sync_clock`: EWMA RTT, RFC 3550 jitter, smooth clock offset, & adaptive jitter delay.
 *     3. `vlink_sync_replay_log`: Bounded monotonic `event_id` replay ring for seamless mobile
 *        Wi-Fi <-> 5G / background reconnect-resume (`VLINK_SYNC_GAP_TOO_OLD` on overrun).
 *     4. `vlink_sync_latest`: Keyed `UNRELIABLE_LATEST` coalesce queue (120Hz Transform / cursor / typing).
 */

#define VLINK_SYNC_CAP_BIT         (1u << 17)
#define VLINK_SYNC_MSG_MIN         0xa0u
#define VLINK_SYNC_MSG_DATAGRAM    0xa0u /* [12B ack header][payload] */
#define VLINK_SYNC_MSG_CLOCK_PING  0xa1u /* [client_send_ms_be64] */
#define VLINK_SYNC_MSG_CLOCK_PONG  0xa2u /* [client_send_ms_be64][server_recv_ms_be64] */
#define VLINK_SYNC_MSG_RESUME_REQ  0xa3u /* [last_seen_event_id_be64] */
#define VLINK_SYNC_MSG_MAX         0xafu

#define VLINK_SYNC_ACK_HDR_LEN     13u   /* [flags(1)][seq_be16(2)][ack_be16(2)][ack_bits_be64(8)] */
#define VLINK_SYNC_HDR_HAS_ACK     0x01u
#define VLINK_SYNC_ACK_WINDOW      256u
#define VLINK_SYNC_REPLAY_CAP      128u
#define VLINK_SYNC_REPLAY_MAX_BODY 1024u
#define VLINK_SYNC_LATEST_CAP      64u
#define VLINK_SYNC_LATEST_MAX_BODY 512u

#define VLINK_SYNC_OK              0
#define VLINK_SYNC_ERR            -1
#define VLINK_SYNC_GAP_TOO_OLD    -2

typedef enum vlink_sync_reliability {
    VLINK_SYNC_UNRELIABLE         = 0,
    VLINK_SYNC_UNRELIABLE_LATEST  = 1,
    VLINK_SYNC_RELIABLE_UNORDERED = 2,
    VLINK_SYNC_RELIABLE_ORDERED   = 3
} vlink_sync_reliability;

/* ---- 1. Per-Packet ACK / Loss Notification (64-bit bitmask pattern) ---- */

typedef void (*vlink_sync_ack_fn)(void *ctx, uint16_t seq, uint64_t user_tag, uint32_t rtt_ms);
typedef void (*vlink_sync_loss_fn)(void *ctx, uint16_t seq, uint64_t user_tag);

typedef struct vlink_sync_sent_slot {
    uint8_t active;
    uint16_t seq;
    uint64_t sent_ms;
    uint64_t user_tag;
} vlink_sync_sent_slot;

typedef struct vlink_sync_ack {
    uint16_t next_send_seq;
    int has_sent;
    int has_remote_seq;
    uint16_t remote_seq;
    uint64_t remote_bits; /* Bit i (0..63) == 1 means (remote_seq - 1 - i) was received */
    int has_peer_ack;
    uint16_t highest_peer_ack; /* Monotonic peer_ack gate prevents stale-packet false loss */
    vlink_sync_sent_slot sent[VLINK_SYNC_ACK_WINDOW];
    vlink_sync_ack_fn on_ack;
    vlink_sync_loss_fn on_loss;
    void *cb_ctx;
    uint64_t total_acked;
    uint64_t total_lost;
} vlink_sync_ack;

void vlink_sync_ack_init(vlink_sync_ack *a, vlink_sync_ack_fn on_ack,
                         vlink_sync_loss_fn on_loss, void *cb_ctx);

/* True if wrapping 16-bit sequence `a` is strictly newer than `b` (RFC 1982 half-space). */
int vlink_sync_seq_more_recent(uint16_t a, uint16_t b);

/* Allocate next outgoing sequence, record `user_tag` & `now_ms`, and encode 12-byte wire header.
 * Any unacknowledged slot overwritten (or older than loss_timeout_ms) fires `on_loss`. */
int vlink_sync_ack_write_hdr(vlink_sync_ack *a, uint64_t now_ms, uint64_t user_tag,
                             uint8_t out_hdr[VLINK_SYNC_ACK_HDR_LEN], uint16_t *out_seq);

/* Process incoming 12-byte wire header: updates recv window, fires `on_ack` for newly acknowledged
 * packets and `on_loss` for packets >64 sequences behind peer's `ack`. Returns 0 if fresh,
 * 1 if duplicate/stale packet, -1 on invalid args. */
int vlink_sync_ack_read_hdr(vlink_sync_ack *a, const uint8_t hdr[VLINK_SYNC_ACK_HDR_LEN],
                            uint64_t now_ms, uint16_t *out_remote_seq);

/* Sweep in-flight sent packets older than `loss_timeout_ms` and emit `on_loss`. */
void vlink_sync_ack_sweep_timeouts(vlink_sync_ack *a, uint64_t now_ms, uint64_t loss_timeout_ms);

/* ---- 2. Clock Sync & Adaptive Jitter Buffer ---- */

typedef struct vlink_sync_clock {
    int initialized;
    double srtt_ms;
    double jitter_ms;
    double offset_ms; /* estimated (server_ms - client_ms) */
    uint32_t last_rtt_ms;
    uint32_t samples;
} vlink_sync_clock;

void vlink_sync_clock_init(vlink_sync_clock *c);
int vlink_sync_clock_sample(vlink_sync_clock *c, uint64_t client_send_ms,
                            uint64_t server_recv_ms, uint64_t client_recv_ms);
/* Recommended client interpolation / jitter-buffer delay in ms (clamped to [min_ms, max_ms]). */
uint32_t vlink_sync_clock_target_delay_ms(const vlink_sync_clock *c, uint32_t min_ms, uint32_t max_ms);

/* ---- 3. Mobile Reconnect-Resume Bounded Event Replay Ring ---- */

typedef struct vlink_sync_event {
    uint64_t event_id;
    uint8_t channel;
    uint16_t len;
    uint8_t body[VLINK_SYNC_REPLAY_MAX_BODY];
} vlink_sync_event;

typedef struct vlink_sync_replay_log {
    vlink_sync_event ring[VLINK_SYNC_REPLAY_CAP];
    uint64_t next_event_id; /* Starts at 1 */
    size_t count;
} vlink_sync_replay_log;

typedef int (*vlink_sync_replay_cb)(void *ctx, const vlink_sync_event *ev);

void vlink_sync_replay_init(vlink_sync_replay_log *log);
int vlink_sync_replay_push(vlink_sync_replay_log *log, uint8_t channel,
                           const uint8_t *body, size_t len, uint64_t *out_event_id);
/* Replay all events strictly newer than `last_seen_id` in order.
 * Returns count replayed (>=0), `VLINK_SYNC_GAP_TOO_OLD` (-2) if client fell behind ring window, or -1. */
int vlink_sync_replay_since(const vlink_sync_replay_log *log, uint64_t last_seen_id,
                            vlink_sync_replay_cb cb, void *ctx);

/* ---- 4. Keyed UNRELIABLE_LATEST Coalesce Table ---- */

typedef struct vlink_sync_latest_slot {
    uint8_t dirty;
    uint8_t channel;
    uint64_t key;
    uint16_t len;
    uint8_t body[VLINK_SYNC_LATEST_MAX_BODY];
} vlink_sync_latest_slot;

typedef struct vlink_sync_latest {
    vlink_sync_latest_slot slots[VLINK_SYNC_LATEST_CAP];
    size_t pop_cursor; /* Round-robin cursor prevents starving high-index keys under 120Hz updates */
    uint64_t overwritten;
} vlink_sync_latest;

void vlink_sync_latest_init(vlink_sync_latest *q);
/* Insert or overwrite queued entry for `(channel, key)`. Returns 0 on success, -1 if full/invalid. */
int vlink_sync_latest_put(vlink_sync_latest *q, uint8_t channel, uint64_t key,
                          const uint8_t *body, size_t len);
/* Pop next dirty entry into caller buffer. Returns 1 if popped, 0 if empty, -1 on error. */
int vlink_sync_latest_pop(vlink_sync_latest *q, uint8_t *out_channel, uint64_t *out_key,
                          uint8_t *out_body, size_t cap, size_t *out_len);

/* ---- 5. Pluggable `vlink_ext` Registration (`0xA0..0xAF`, cap `1u << 17`) ---- */

typedef struct vlink_sync_ext_ctx {
    vlink_sync_ack *ack;
    vlink_sync_clock *clock;
    vlink_sync_replay_log *replay;
    uint64_t (*now_ms_fn)(void *user_ctx);
    void (*on_datagram)(void *user_ctx, uint16_t seq, const uint8_t *payload, size_t len);
    void (*on_clock_ping)(void *user_ctx, uint64_t client_send_ms);
    void (*on_resume_req)(void *user_ctx, uint64_t last_seen_event_id);
    int awaiting_pong;
    uint64_t pending_ping_ms;
    void *user_ctx;
} vlink_sync_ext_ctx;

int vlink_sync_register(vlink_ext_registry *reg, vlink_sync_ext_ctx *ctx);
int vlink_sync_encode_clock_ping(uint64_t client_send_ms, uint8_t out[8]);
int vlink_sync_encode_clock_pong(uint64_t client_send_ms, uint64_t server_recv_ms, uint8_t out[16]);
int vlink_sync_encode_resume_req(uint64_t last_seen_event_id, uint8_t out[8]);

#ifdef __cplusplus
}
#endif
#endif
