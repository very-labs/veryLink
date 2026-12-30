#ifndef VLINK_WEB_ROUTE_H
#define VLINK_WEB_ROUTE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One zero-initialized state per pairing, driven serially by the socket owner.
 * Fields are internal; active is nonzero for a connecting or authorized socket.
 * No sockets, timers, tickets or application payloads are stored here. */
typedef struct vlink_web_route {
    uint64_t generation;
    unsigned active, paired, backup, index, failures, blocked;
} vlink_web_route;

typedef enum vlink_web_route_reason {
    VLINK_WEB_ROUTE_PROTOCOL = 0,
    VLINK_WEB_ROUTE_TRANSPORT,
    VLINK_WEB_ROUTE_TIMEOUT,
    VLINK_WEB_ROUTE_IDENTITY,
    VLINK_WEB_ROUTE_AUTH,
    VLINK_WEB_ROUTE_REVOKED,
    VLINK_WEB_ROUTE_NO_STATUS
} vlink_web_route_reason;

/* Manual backup only: ws://<canonical RFC1918 IPv4>:<port>[/]. Supply the
 * complete byte length. The caller confirms the address, excludes duplicates
 * and pins the original peer identity and scope on every connection. */
int vlink_web_route_private_url(const char *url, size_t len);

/* Close the previous socket before beginning another. Generations increase
 * strictly from 1 (gaps allowed). Returns 0 primary, 1 backup or -1 denied.
 * An unpaired attempt is allowed only once, on primary. */
int vlink_web_route_begin(vlink_web_route *route, uint64_t generation, int paired, int has_backup);

/* Call only after the host confirms the grant or authorized resubscription,
 * not on socket open or handshake alone. Returns 1 if current, 0 if stale. */
int vlink_web_route_ready(vlink_web_route *route, uint64_t generation);

/* End this attempt. Positive delay in milliseconds authorizes a reconnect;
 * zero forbids it. Only transport loss/timeout may switch endpoints. A lost
 * close status permits one same-route retry after ready on this generation.
 * Other failures lock this pairing. Never replay claims or writes. */
uint32_t vlink_web_route_fail(vlink_web_route *route, uint64_t generation,
                              vlink_web_route_reason reason);

/* Intentional teardown (e.g. backgrounding): no penalty, no route change. */
void vlink_web_route_cancel(vlink_web_route *route, uint64_t generation);

#ifdef __cplusplus
}
#endif
#endif
