#ifndef VLINK_RACE_H
#define VLINK_RACE_H

#include <vlink/vlink.h>
#include <vlink/endpoint.h>
#include <vlink/path/policy.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vlink_dial_race vlink_dial_race;

/* Reconnect one paired identity, never race a one-time invitation. Provide
 * policy->npaths numeric endpoints in policy index order. LAN/IPV6/PUNCH
 * use UDP, TCP uses TCP. The node supplies now_ms. Inputs are copied.
 * Drive vlink_poll and check take after each poll. Only a taken winner is
 * visible to the local event handler (starting with the next poll). */
vlink_result vlink_dial_race_open(vlink_node *node, const char *device_id,
                                  const vlink_policy_input *policy, const vlink_endpoint *endpoints,
                                  uint32_t timeout_ms, vlink_dial_race **out);
/* WOULD_BLOCK while pending. Take commits the final Noise flight only on
 * the winner. Call promptly before its deadline, outside callbacks. Success
 * is local, not a peer receipt. Session borrowed as for vlink_dial_peer;
 * index is optional. Take at most once. */
vlink_result vlink_dial_race_take(vlink_dial_race *race, vlink_session **out, int *index);
/* Required even after take. Cancels untaken attempts, never the taken session.
 * Open/take/close outside callbacks. Node destruction invalidates all handles. */
void vlink_dial_race_close(vlink_dial_race *race);

/* Opt in after taking an authenticated UDP session. Schedule a TCP carrier
 * on this same session, with automatic retry until drop_tcp or close. No
 * second handshake or application session. OK means scheduled, not ready. */
vlink_result vlink_session_maintain_tcp(vlink_session *session, const vlink_endpoint *endpoint);

typedef struct vlink_path_snapshot {
    uint32_t id;
    int validated, active;
    uint64_t sent_packets; /* accepted by UDP socket or stream output queue */
    uint64_t received_packets; /* accepted session packets, before stream deduplication */
} vlink_path_snapshot;
/* Index is in [0, path_count). Counters span reattachments of the same ID. */
vlink_result vlink_session_path_snapshot(vlink_session *session, int index, vlink_path_snapshot *out);

#ifndef VLINK_OMIT_PUNCH
/* Both paired peers opt in outside callbacks, each with one approved endpoint
 * and the same fresh random 32-byte secret from a confidential authenticated
 * channel. Never send the secret through RV02. Drive vlink_poll on both sides.
 * Success means a matching request and round trip, not a connected session.
 * Timeout 1..10000 ms. One slot per node. Take consumes a terminal status. */
vlink_result vlink_node_punch_start(vlink_node *node, const char *device_id,
                                    const vlink_endpoint *candidate, const uint8_t secret[32],
                                    uint32_t timeout_ms);
vlink_result vlink_node_punch_take(vlink_node *node);
void vlink_node_punch_cancel(vlink_node *node);
#endif

#ifndef VLINK_OMIT_RENDEZVOUS_CLIENT
/* Add a relay to an existing paired UDP session, not a new business session.
 * On the relay authorize A<->B with bridge; on A and B attach the respective
 * local business and relay sessions. Supply IDs from local policy, not from
 * packets. Use the same fresh nonzero 12-byte route on all three nodes.
 * One binding per session. Both outer legs use framed messages. Drive poll,
 * wait for validation then path_use(RELAY_ID); local stop on either session
 * removes only this binding. No recursive relaying. Call outside callbacks. */
#define VLINK_MSG_RELAY_PACKET 0x43
vlink_result vlink_relay_bridge(vlink_session *a, const char *id_a, vlink_session *b,
                                const char *id_b, const uint8_t route[12]);
vlink_result vlink_relay_attach(vlink_session *peer, const char *peer_id, vlink_session *via,
                                const char *relay_id, const uint8_t route[12]);
void vlink_relay_stop(vlink_session *session);
/* Relay-only reconnect, already paired peers only. First bridge on R, then
 * arm one accept on B, then dial on A. Same route, fresh for every attempt.
 * Each local timeout (1..10000 ms) includes waiting and handshake. Accept
 * delivers through the node callback after identity checks. Dial returns a
 * connecting session; wait for CONNECTED before I/O. Stop on via cancels a
 * pending accept or closes the relay-only session, not the outer session. */
vlink_result vlink_relay_accept(vlink_session *via, const char *relay_id, const char *peer_id,
                                const uint8_t route[12], uint32_t timeout_ms);
vlink_result vlink_relay_dial(vlink_session *via, const char *relay_id, const char *peer_id,
                              const uint8_t route[12], uint32_t timeout_ms, vlink_session **out);
/* Both ends of an open relay-only session opt into one exact UDP candidate.
 * Poll for path 0 validation before selecting it. Timeout (1..10000 ms)
 * discards the candidate, not the relay. Confirm both ends before detach. */
vlink_result vlink_relay_try_udp(vlink_session *session, const vlink_endpoint *peer,
                                  uint32_t timeout_ms);

/* Authenticated introductions over existing encrypted, framed sessions.
 * Server: explicitly authorize one direction by supplying BOTH expected
 * device IDs from local policy. The source must have sent an authenticated
 * UDP packet on path 0 within max_age_ms (1..60000). No RV01/02 fallback.
 * tx is a fresh application request ID (12 bytes), not an access grant.
 * OK means queued; the receiver must enforce its own request deadline. */
#define VLINK_MSG_COORD_OFFER 0x42
vlink_result vlink_coord_offer(vlink_session *recipient, const char *recipient_id,
                               vlink_session *source, const char *source_id,
                               const uint8_t tx[12], uint32_t max_age_ms);
/* Client: enable messages before polling. Consumes the next offer from this
 * coordinator only; a stale/malformed offer returns REJECTED. Serialize
 * requests, accept one reply per tx and enforce a local deadline. Other
 * messages remain queued. Only success changes the output candidate. */
vlink_result vlink_coord_take(vlink_session *session, const char *coordinator_id,
                              const char *source_id, const uint8_t tx[12], vlink_endpoint *candidate);

/* Explicit RV02 registration publishes the local public key and session UDP
 * address to the selected server. OK means sent, not acknowledged. TTL 1..600s.
 * Lookup only accepts a paired device ID. Requires transaction-aware RV02.
 * One outstanding lookup per node; take consumes a terminal result, NOT_FOUND
 * for a miss, CLOSED when idle. An address is an untrusted hint, not a peer. */
vlink_result vlink_node_rv_register(vlink_node *node, const vlink_endpoint *server, uint16_t ttl_s);
vlink_result vlink_node_rv_lookup(vlink_node *node, const vlink_endpoint *server,
                                  const char *device_id, uint32_t timeout_ms);
vlink_result vlink_node_rv_take(vlink_node *node, vlink_endpoint *candidate);
void vlink_node_rv_cancel(vlink_node *node);
#endif

#ifndef VLINK_OMIT_STUN
/* Binding query from the node's session UDP socket. One transaction per
 * node, including an untaken result. Drive poll; take returns WOULD_BLOCK
 * while pending and consumes a terminal result. Output changes on success
 * only. The observed address is not authenticated or proof of reachability.
 * Call outside callbacks. Cancel discards pending or completed results. */
vlink_result vlink_node_stun_start(vlink_node *node, const vlink_endpoint *server, uint32_t timeout_ms);
vlink_result vlink_node_stun_take(vlink_node *node, vlink_endpoint *mapped);
void vlink_node_stun_cancel(vlink_node *node);
#endif

#ifdef __cplusplus
}
#endif
#endif
