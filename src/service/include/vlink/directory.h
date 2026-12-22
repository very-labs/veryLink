#ifndef VLINK_DIRECTORY_H
#define VLINK_DIRECTORY_H

#include <vlink/service.h>
#include <vlink/vlink.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vlink_directory vlink_directory;

/* Exactly one consumer of this OPEN session's application message queue.
 * gateway_id must come from local trust, not a directory response. The caller
 * owns the session and continues driving vlink_poll on the node thread. */
vlink_result vlink_directory_open(vlink_session *s, const char *gateway_id, vlink_directory **out);
/* OK = copied and accepted, even under send backpressure. A second request
 * returns WOULD_BLOCK. timeout_ms must be nonzero, now_ms monotonic. */
vlink_result vlink_directory_request(vlink_directory *d, const char *line,
                                     uint64_t now_ms, uint32_t timeout_ms);
/* Poll after vlink_poll. WOULD_BLOCK while idle or pending. OK includes
 * DENIED, BUSY and END. On timeout/transport/protocol error discard the
 * directory AND its session: v1 has no correlation ID for a late reply. */
vlink_result vlink_directory_step(vlink_directory *d, uint64_t now_ms, char reply[1024]);
/* Releases the retained session without closing it. Close before node teardown. */
void vlink_directory_close(vlink_directory *d);

typedef enum vlink_directory_op {
    VLINK_DIR_PUBLISH, VLINK_DIR_RENEW, VLINK_DIR_WITHDRAW, VLINK_DIR_LIST,
    VLINK_DIR_STATUS, VLINK_DIR_INVITE, VLINK_DIR_DELEGATE, VLINK_DIR_ENROLL,
    VLINK_DIR_CANCEL, VLINK_DIR_RESOLVE, VLINK_DIR_REVOKE, VLINK_DIR_REVOKE_DEVICE,
    VLINK_DIR_GRANTS
} vlink_directory_op;

typedef struct vlink_directory_lease {
    uint64_t token, generation;
    uint32_t ttl_s;
} vlink_directory_lease;

/* Zero-initialize. Strings are borrowed only for submit(). */
typedef struct vlink_directory_command {
    vlink_directory_op op;
    const char *service;             /* except LIST and REVOKE_DEVICE */
    const char *key;                 /* DELEGATE, REVOKE, REVOKE_DEVICE */
    const char *ticket;              /* ENROLL */
    uint32_t index;                  /* LIST, GRANTS: first page is 1 */
    vlink_directory_lease lease;      /* RENEW, WITHDRAW */
} vlink_directory_command;

typedef enum vlink_directory_status {
    VLINK_DIR_OK, VLINK_DIR_DENIED, VLINK_DIR_BUSY, VLINK_DIR_END
} vlink_directory_status;

typedef struct vlink_directory_reply {
    vlink_directory_op op;
    vlink_directory_status status;
    vlink_directory_lease lease;     /* PUBLISH */
    vlink_service_id service;        /* LIST, STATUS */
    uint64_t remaining_ms;           /* STATUS */
    char device[65], subject[65];    /* GRANTS */
    char alias[32];                  /* RESOLVE */
    struct {
        char ticket[65], pairing[800];
        uint32_t ttl_s;
        uint16_t tcp_port;
    } invite;                        /* INVITE, DELEGATE: private, never log */
} vlink_directory_reply;

/* Same queue and deadline as request/step. step_typed requires a typed
 * submit, not a raw request. Reply fields are valid only on VLINK_OK. */
vlink_result vlink_directory_submit(vlink_directory *d, const vlink_directory_command *cmd,
                                    uint64_t now_ms, uint32_t timeout_ms);
vlink_result vlink_directory_step_typed(vlink_directory *d, uint64_t now_ms,
                                        vlink_directory_reply *reply);

#ifdef __cplusplus
}
#endif
#endif
