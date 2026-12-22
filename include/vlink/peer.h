#ifndef VLINK_PEER_H
#define VLINK_PEER_H

#include <stddef.h>
#include <stdint.h>
#include "error.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vlink_node;
struct vlink_session;
struct vlink_dial_options;

/* Caller-owned record, independent of session and node lifetime. The name
 * is a display label, never an identity. added is the node clock in ms. */
typedef struct vlink_peer {
    uint8_t pub[32];
    char name[256];
    char via[16];
    uint64_t added;
} vlink_peer;

/* IDs are 64 hex digits, identical to vlink_node_public_key on the peer.
 * Enumeration indices are zero-based and may change on table updates. */
vlink_result vlink_peer_device_id(const vlink_peer *peer, char out[65]);
size_t vlink_node_peer_count(const struct vlink_node *node);
vlink_result vlink_node_peer_at(const struct vlink_node *node, size_t index, vlink_peer *out);
vlink_result vlink_node_peer(const struct vlink_node *node, const char *device_id, vlink_peer *out);
vlink_result vlink_session_peer(const struct vlink_session *session, vlink_peer *out);
/* Forget leaves the authenticated session alive but removes its access to
 * this node's forwarded TCP targets, including active target bridges. */
vlink_result vlink_node_forget_peer(struct vlink_node *node, const char *device_id);
/* Supply an address and ports, no pairing text. Require this exact device
 * even when another paired device answers at the supplied address. */
vlink_result vlink_dial_peer(struct vlink_node *node, const char *device_id,
                             const struct vlink_dial_options *options, struct vlink_session **out);

#ifdef __cplusplus
}
#endif
#endif
