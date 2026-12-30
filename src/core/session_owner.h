#ifndef VL_SESSION_OWNER_H
#define VL_SESSION_OWNER_H

#include <vlink/vlink.h>

/* One budgeted receive slot. Only the consumer can publish STAGED data to
 * its application or make a slot EMPTY again. A length above cap is a size
 * error, never a truncated message. All access is on the owner thread. */
enum vl_slot_state { VL_SLOT_EMPTY, VL_SLOT_STAGED, VL_SLOT_READABLE };
typedef struct vl_message_slot {
    uint8_t *data;
    uint32_t cap, len;
    uint8_t type, state;
} vl_message_slot;

/* Private, single-owner lease on a dedicated framed session. The node never
 * depends on an adapter. Invalidation is synchronous, before storage is freed;
 * the internal handler must detach without invoking application callbacks. */
typedef struct vl_session_owner {
    void *ctx;
    void (*invalidate)(void *ctx, vlink_result reason);
    vl_message_slot rx;
} vl_session_owner;

vlink_result vl_session_claim(vlink_session *session, vl_session_owner *owner);
void vl_session_unclaim(vlink_session *session, vl_session_owner *owner);
vlink_result vl_session_write(vlink_session *s, const vl_session_owner *owner,
                              uint8_t type, const void *data, size_t len);
vlink_result vl_session_send_latest(vlink_session *s, const vl_session_owner *owner,
                                    uint64_t key, uint16_t ttl, const void *data, size_t len);
vlink_result vl_session_recv_latest(vlink_session *s, const vl_session_owner *owner,
                                    void *buf, size_t cap, size_t *len);
int vl_session_control_drained(const vlink_session *session);
#endif
