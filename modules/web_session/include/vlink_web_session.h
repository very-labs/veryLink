#ifndef VLINK_WEB_SESSION_H
#define VLINK_WEB_SESSION_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wire constants matching bindings/web/verylink-web.mjs byte-for-byte. */
#define VLINK_WEB_FRAME_HS1 0x01u
#define VLINK_WEB_FRAME_HS2 0x02u
#define VLINK_WEB_FRAME_HS3 0x03u
#define VLINK_WEB_FRAME_DATA 0x04u

#define VLINK_WEB_LANE_CTRL 0x01u
#define VLINK_WEB_LANE_REALTIME 0x02u
#define VLINK_WEB_LANE_BULK 0x03u

#define VLINK_WEB_MAX_FRAME (1u << 20)
#define VLINK_WEB_MAX_PAYLOAD (VLINK_WEB_MAX_FRAME - 64u)
/* Per budget class. Also bounds queue metadata for empty and very small frames. */
#define VLINK_WEB_SCHED_MAX_FRAMES 4096u

#define VLINK_WEB_KEY_LEN 32u
#define VLINK_WEB_TAG_LEN 16u
/* 9B wire header ([0x04][nonce_be64]) + 2B inner ([lane][msgType]) + 16B Poly1305 tag */
#define VLINK_WEB_DATA_OVERHEAD 27u

typedef enum vlink_web_result {
    VLINK_WEB_OK = 0,
    VLINK_WEB_ERR_INVALID_ARG = -1,
    VLINK_WEB_ERR_STATE = -2,
    VLINK_WEB_ERR_FRAME_LIMIT = -3,
    VLINK_WEB_ERR_AUTH_PIN = -4,
    VLINK_WEB_ERR_CRYPTO = -5,
    VLINK_WEB_ERR_REPLAY = -6,
    VLINK_WEB_ERR_BUFFER_TOO_SMALL = -7,
    VLINK_WEB_ERR_CLOSED = -8,
    VLINK_WEB_ERR_WOULD_BLOCK = -9,
    VLINK_WEB_ERR_CANCELLED = -10,
    VLINK_WEB_ERR_NOT_FOUND = -11
} vlink_web_result;

typedef enum vlink_web_priority {
    VLINK_WEB_PRIO_CRITICAL = 0, /* revocations, approvals, control acks */
    VLINK_WEB_PRIO_CONTROL = 1,  /* live sync deltas, replies, metadata */
    VLINK_WEB_PRIO_BULK = 2      /* artifact chunks */
} vlink_web_priority;

typedef struct vlink_web_session vlink_web_session;
typedef struct vlink_web_sched vlink_web_sched;

typedef struct vlink_web_sched_options {
    size_t ctrl_budget_bytes; /* 0 -> default 2 MiB */
    size_t bulk_budget_bytes; /* 0 -> default 4 MiB */
} vlink_web_sched_options;

typedef struct vlink_web_sched_stats {
    size_t ctrl_queued_bytes;
    size_t bulk_queued_bytes;
    size_t ctrl_queued_frames;
    size_t bulk_queued_frames;
    uint64_t ctrl_frames_sent;
    uint64_t bulk_frames_sent;
    uint64_t ctrl_preemptions;
    uint64_t bulk_budget_rejections;
    uint64_t bulk_bytes_cancelled;
    uint64_t transfers_cancelled;
    int bulk_paused;
} vlink_web_sched_stats;

typedef struct vlink_web_session_options {
    int initiator;
    const uint8_t *static_priv;       /* required, 32 bytes */
    const uint8_t *ephemeral_priv;    /* optional, 32 bytes (deterministic tests); NULL -> CSPRNG */
    const uint8_t *psk;               /* optional, 32 bytes; NULL -> all-zero PSK */
    const uint8_t *expected_peer_pub; /* optional, 32 bytes; constant-time pin verification */
    const uint8_t *prologue;          /* optional prologue bytes */
    size_t prologue_len;
    int allow_unauthenticated_peer;
} vlink_web_session_options;

vlink_web_result vlink_web_session_create(const vlink_web_session_options *opts,
                                          vlink_web_session **out);
void vlink_web_session_destroy(vlink_web_session *s);
void vlink_web_session_close(vlink_web_session *s);

int vlink_web_session_is_ready(const vlink_web_session *s);
int vlink_web_session_is_closed(const vlink_web_session *s);

vlink_web_result vlink_web_session_local_pub(const vlink_web_session *s,
                                             uint8_t out_pub[VLINK_WEB_KEY_LEN]);
vlink_web_result vlink_web_session_remote_pub(const vlink_web_session *s,
                                              uint8_t out_pub[VLINK_WEB_KEY_LEN]);

/* Initiator step 0 -> writes [0x01][hs1] frame. */
vlink_web_result vlink_web_session_write_hs1(vlink_web_session *s, uint8_t *out_frame, size_t cap,
                                             size_t *out_len);

/* Process incoming HS1/HS2/HS3 frame. Writes outgoing response frame if *out_len > 0. */
vlink_web_result vlink_web_session_feed_handshake(vlink_web_session *s, const uint8_t *in_frame,
                                                  size_t in_len, uint8_t *out_frame, size_t out_cap,
                                                  size_t *out_len);

/* Encrypt application frame onto Lane C (0x01) or Lane R (0x02). */
vlink_web_result vlink_web_session_seal(vlink_web_session *s, uint8_t lane, uint8_t msg_type,
                                        const uint8_t *payload, size_t payload_len,
                                        uint8_t *out_frame, size_t out_cap, size_t *out_len);

/* Verify header AAD, anti-replay window, decrypt and unpack [lane][msgType][payload]. */
vlink_web_result vlink_web_session_open(vlink_web_session *s, const uint8_t *in_frame,
                                        size_t in_len, uint8_t *out_lane, uint8_t *out_msg_type,
                                        uint8_t *out_payload, size_t out_cap,
                                        size_t *out_payload_len);

/* L2 priority scheduler with per-tier byte budgets, bulk pause, and transfer cancellation.
 * Frames are sealed at pop time so preempting control frames always receive earlier Noise nonces. */
vlink_web_result vlink_web_sched_create(const vlink_web_sched_options *opts,
                                        vlink_web_sched **out);
void vlink_web_sched_destroy(vlink_web_sched *q);

vlink_web_result vlink_web_sched_enqueue(vlink_web_sched *q,
                                         vlink_web_priority prio,
                                         uint8_t lane,
                                         uint8_t msg_type,
                                         uint64_t transfer_id,
                                         const uint8_t *payload,
                                         size_t payload_len);

vlink_web_result vlink_web_sched_pop_sealed(vlink_web_sched *q,
                                            vlink_web_session *sess,
                                            uint8_t *out_frame,
                                            size_t out_cap,
                                            size_t *out_len,
                                            vlink_web_priority *out_prio,
                                            uint64_t *out_transfer_id);

vlink_web_result vlink_web_sched_cancel_transfer(vlink_web_sched *q,
                                                 uint64_t transfer_id,
                                                 size_t *out_dropped_frames,
                                                 size_t *out_dropped_bytes);

vlink_web_result vlink_web_sched_set_bulk_paused(vlink_web_sched *q, int paused);
int vlink_web_sched_has_ready(const vlink_web_sched *q);
vlink_web_result vlink_web_sched_stats_get(const vlink_web_sched *q,
                                           vlink_web_sched_stats *out);

#ifdef __cplusplus
}
#endif

#endif
