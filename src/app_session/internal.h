#ifndef VL_APP_INTERNAL_H
#define VL_APP_INTERNAL_H
#include <vlink_app_session.h>
#include "core/session_owner.h"

enum {
    VL_APP_DATA = VLINK_MSG_CONTROL, VL_APP_HELLO = 0x62, VL_APP_END = 0x63,
    VL_APP_SERVICE_MAX = 127, VL_APP_HELLO_FIXED = 17,
    VL_APP_HELLO_MAX = VL_APP_HELLO_FIXED + VL_APP_SERVICE_MAX,
    VL_APP_HELLO_STORAGE = VL_APP_HELLO_MAX + 32 /* optional IPC ring identifiers */
};

/* A blocked operation keeps its original buffer and arguments across steps.
 * A push backend stages into owner.rx during poll. A pull backend supplies
 * read() and stages into the same slot, never into an application buffer. */
typedef struct vl_app_ops {
    vlink_result (*identify)(vlink_app_session *s);
    vlink_result (*write)(vlink_app_session *s, uint8_t type, const void *data, uint32_t len);
    vlink_result (*read)(vlink_app_session *s, vl_message_slot *slot);
    int (*drained)(vlink_app_session *s);
    void (*close)(vlink_app_session *s);
    /* Optional datagram operations live entirely in the network adapter so
     * static IPC-only users need not link the network/crypto objects. */
    vlink_result (*send_latest)(vlink_app_session *, uint64_t, uint16_t, const void *, size_t);
    vlink_result (*recv_latest)(vlink_app_session *, void *, size_t, size_t *);
    vlink_result (*interest)(const vlink_app_session *, int *, uint32_t *);
    vlink_result (*rebind)(vlink_app_session *, vlink_session *, uint64_t);
} vl_app_ops;

typedef struct vl_app_frame {
    struct vl_app_frame *next;
    uint32_t len;
} vl_app_frame;

typedef struct vl_app_queue {
    vl_app_frame *first, *last, *spare;
} vl_app_queue;

enum vl_app_access { VL_APP_LOCAL, VL_APP_ADOPTED, VL_APP_DRIVING };

struct vlink_app_session {
    vlink_app_options opt;
    vlink_app_status status;
    vlink_app_peer_view peer;
    const vl_app_ops *ops;
    void *io;
    vl_session_owner owner;
    vl_app_queue tx;
    char device_id[65], service[VL_APP_SERVICE_MAX + 1];
    uint8_t hello[VL_APP_HELLO_STORAGE];
    uint8_t rx_buffered; /* unparsed stream bytes follow the readable message */
    uint16_t rx_offset;  /* readable payload within owner.rx.data */
    uint32_t offered, limit, hints;
    uint64_t now, deadline, reservation;
    uint8_t identified, hello_sent, end_sent, end_received, in_policy, access, ring_wake;
    uint8_t spare_count; /* equal-length frames on tx.spare */
};

static inline int vl_app_blocked(const vlink_app_session *s) {
    return s->in_policy || s->access == VL_APP_ADOPTED;
}

vlink_result vl_app_enqueue(vlink_app_session *s, const void *data, size_t len);
void vl_app_consume(vlink_app_session *s);
void vl_app_discard(vlink_app_session *s);

vlink_result vl_app_create(const vlink_app_options *opt, const vl_app_ops *ops,
                           uint32_t supported, uint32_t limit, size_t adapter_bytes,
                           vlink_app_session **out);
void vl_app_finish(vlink_app_session *s, vlink_result reason, int offline);
void vl_app_begin(vlink_app_session *s, uint64_t deadline);
vlink_result vl_app_advance(vlink_app_session *s, uint64_t now, uint32_t quota, int read_ready);

static inline uint32_t vl_app_get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void vl_app_put32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)(x >> 24); p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8); p[3] = (uint8_t)x;
}
#endif
