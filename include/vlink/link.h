#ifndef VLINK_LINK_H
#define VLINK_LINK_H

#include <vlink/race.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Dial-side relationship to one already paired identity. Drive vlink_poll.
 * One managed link per device per node. All inputs are copied. */
typedef struct vlink_link vlink_link;
typedef enum vlink_link_state {
    VLINK_LINK_CONNECTING = 0,
    VLINK_LINK_ONLINE = 1,
    VLINK_LINK_RECOVERING = 2,
    VLINK_LINK_STOPPED = 3
} vlink_link_state;

typedef struct vlink_link_status {
    vlink_link_state state;
    uint64_t generation; /* incremented only on a new authenticated session */
    vlink_session *session; /* borrowed until next poll or link close; online only */
    vlink_result result; /* last failure while retrying; terminal reason if stopped */
    int candidate; /* winning index while online, otherwise -1 */
} vlink_link_status;

/* window_ms is a fresh total budget for initial connection and each outage.
 * Closing the physical session triggers recovery. Close the link to stop.
 * No streams, queued messages or application acknowledgements cross generations. */
vlink_result vlink_link_open(vlink_node *node, const char *device_id, const vlink_policy_input *policy,
                             const vlink_endpoint *endpoints, uint32_t window_ms, vlink_link **out);
/* Replace candidates while connecting/recovering, without extending the window. */
vlink_result vlink_link_update(vlink_link *link, const vlink_policy_input *policy,
                               const vlink_endpoint *endpoints);
/* Read after poll. Retain a session explicitly to inspect it after a later poll. */
vlink_result vlink_link_get(const vlink_link *link, vlink_link_status *out);
#ifndef VLINK_OMIT_FORWARD
/* Keep a local TCP listener across generations. Same numeric bind rules as
 * vlink_forward_listen. Accepts while offline are closed, not queued by the
 * SDK. Old TCP connections never migrate. Closing/stopping the link or
 * forgetting the peer removes the listener. Call outside callbacks. */
vlink_result vlink_forward_listen_link(vlink_link *link, const char *host, uint16_t port,
                                       const char *service, uint16_t *actual_port);
#endif
/* All link operations are outside callbacks. Node destruction frees links. */
void vlink_link_close(vlink_link *link);

#ifdef __cplusplus
}
#endif
#endif
