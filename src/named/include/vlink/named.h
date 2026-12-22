#ifndef VLINK_NAMED_H
#define VLINK_NAMED_H

#include <vlink/vlink.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vlink_named vlink_named;
typedef enum vlink_named_role { VLINK_NAMED_PUBLISH, VLINK_NAMED_DIAL } vlink_named_role;

/* One dedicated secure node per endpoint, no other callbacks, sessions or
 * forwarding targets. Both IDs MUST be locally paired and trusted, never
 * obtained from a directory reply. Inputs copied. Call outside callbacks. */
vlink_result vlink_named_start(vlink_node *node, vlink_named_role role, const char *host,
                               uint16_t port, const char *relay_id, const char *peer_id,
                               const char *name, uint64_t now_ms, vlink_named **out);
/* Session mode leaves the node callbacks and service names to the caller.
 * Before starting a publisher install an accept handler which passes incoming
 * relay-only sessions to accept_session and rejects any non-OK result. Never
 * pass a direct session. There is one active inner peer per registration. */
vlink_result vlink_named_start_session(vlink_node *node, vlink_named_role role, const char *host,
                                      uint16_t port, const char *relay_id, const char *peer_id,
                                      const char *name, uint64_t now_ms, vlink_named **out);
vlink_result vlink_named_accept_session(vlink_named *client, vlink_session *session);
/* Borrow after step. Messages are enabled; retain before the next step if
 * needed. Drive named_step throughout the lifetime of the connection. */
vlink_session *vlink_named_session(const vlink_named *client);
/* After each vlink_poll call step with monotonic milliseconds. Any nonzero
 * result is terminal: close and recreate. OK includes waiting for a stream. */
vlink_result vlink_named_step(vlink_named *client, uint64_t now_ms);
int vlink_named_published(const vlink_named *client);
/* Nonzero while this slot has accepted an incoming offer or holds an active inner session. */
int vlink_named_busy(const vlink_named *client);
/* Currently bound inner peer 64-hex ID (for wildcard "*" publisher slots), or NULL if idle. */
const char *vlink_named_active_peer(const vlink_named *client);
/* Current outer carrier only, zeroed if disconnected. */
void vlink_named_carrier_stats(const vlink_named *client, vlink_stats *out);
/* One authorized stream per route. Borrow only until next poll/step/finish.
 * Do not close the stream separately. A NULL result means not yet ready. */
vlink_stream *vlink_named_stream(const vlink_named *client);
/* End a ready route. A dialer may request another OPEN on the same outer
 * session; a publisher automatically returns to waiting for offers. */
vlink_result vlink_named_finish(vlink_named *client, int reopen, uint64_t now_ms);
/* Call before closing node. Disconnect also releases registration at relay. */
void vlink_named_close(vlink_named *client);

#ifdef __cplusplus
}
#endif
#endif
