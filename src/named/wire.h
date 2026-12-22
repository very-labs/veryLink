#ifndef VLINK_NAMED_WIRE_H
#define VLINK_NAMED_WIRE_H
#include <vlink/vlink.h>

enum {
    VL_REGISTER = 1, VL_LEASE, VL_RENEW, VL_UNREGISTER, VL_OPEN, VL_OFFER,
    VL_READY, VL_REJECT, VL_GO, VL_CLOSE, VL_CANCEL, VL_BUSY, VL_UNAVAILABLE, VL_PROTOCOL,
    VL_ESTABLISHED
};
enum { VL_FRAME_MAX = 1024 };
typedef struct {
    uint8_t type;
    uint64_t request, lease, generation;
    uint32_t ttl;
    uint8_t route[12];
    char name[96], peer[65];
} vl_msg;

int vl_valid_name(const char *name);
int vl_valid_id(const char *id);
size_t vl_encode(uint8_t dst[VL_FRAME_MAX], const vl_msg *msg);
int vl_decode(vl_msg *out, const uint8_t *data, size_t len);
/* 0 success, 1 retry, -1 fatal (discard the session). */
int vl_send(vlink_session *s, const vl_msg *msg);
int vl_recv(vlink_session *s, vl_msg *msg);
#endif
