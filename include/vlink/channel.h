#ifndef VLINK_CHANNEL_H
#define VLINK_CHANNEL_H

#include <stddef.h>
#include <stdint.h>
#include "error.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vlink_session;
typedef struct vlink_channel vlink_channel;
typedef enum vlink_channel_kind {
    VLINK_CHANNEL_CONTROL = 0,     /* reliable message, type 0x60 */
    VLINK_CHANNEL_INTERACTIVE = 1, /* reliable message, type 0x61 */
    VLINK_CHANNEL_REALTIME = 2,    /* lossy realtime datagram */
    VLINK_CHANNEL_BULK = 3,        /* reliable byte stream, explicit begin/end */
    VLINK_CHANNEL_BACKGROUND = 4   /* lossy telemetry datagram */
} vlink_channel_kind;

/* One borrowed view per kind per session; no allocation or wire negotiation.
 * Open both reliable message views before polling if using both. They share
 * flow control and MESSAGE notifications: drain both on each notification.
 * Do not mix channel and low-level readers on the same underlying lane. */
vlink_result vlink_channel_open(struct vlink_session *session, vlink_channel_kind kind,
                                vlink_channel **out);
vlink_result vlink_channel_send(vlink_channel *channel, const void *data, size_t len);
/* Datagram kinds only. Nonzero key replaces pending data with the same key
 * on this lane. TTL zero disables expiry. Payload must be 1..1100 bytes. */
vlink_result vlink_channel_send_latest(vlink_channel *channel, uint64_t key, uint16_t ttl_ms,
                                       const void *data, size_t len);
/* Messages and datagrams: BUFFER_TOO_SMALL reports required bytes without
 * consuming. BULK: partial reads, OK with zero bytes indicates stream EOF. */
vlink_result vlink_channel_recv(vlink_channel *channel, void *buf, size_t cap, size_t *len);
vlink_result vlink_channel_begin(vlink_channel *channel);
vlink_result vlink_channel_end(vlink_channel *channel);

#ifdef __cplusplus
}
#endif
#endif
