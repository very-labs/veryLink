#ifndef VLINK_APPLE_NETWORK_H
#define VLINK_APPLE_NETWORK_H
#include <vlink/carrier.h>
#include <Network/Network.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns owned TCP parameters with peer-to-peer enabled, not required.
 * No TLS layer: use only with identity-backed veryLink nodes. */
nw_parameters_t vlink_apple_peer_parameters(void);

/* Supply a fresh, unstarted TCP connection, without handlers or queue.
 * On success the adapter retains, starts and eventually cancels it. Release
 * the caller's reference separately. Failure leaves the connection untouched.
 * Drive poll on the node thread using its timer, not on Network callbacks. */
vlink_result vlink_apple_network_accept(vlink_node *node, nw_connection_t connection);
vlink_result vlink_apple_network_dial(vlink_node *node, nw_connection_t connection,
                                      const char *pairing_text, const char *device_id, vlink_session **out);
/* Both ends attach to matching OPEN UDP sessions. TCP setup counts toward
 * the 1500 ms validation budget. See vlink_carrier_attach_io. */
vlink_result vlink_apple_network_attach(vlink_session *session, nw_connection_t connection);

#ifdef __cplusplus
}
#endif
#endif
