#ifndef VLINK_APP_SESSION_H
#define VLINK_APP_SESSION_H

#include <vlink/vlink.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Optional, single-owner application protocol. Both ends must opt in on a
 * dedicated connection. Use vlink_app_driver.h to transfer these bindings
 * into one host scheduler and use only value handles thereafter. */
typedef struct vlink_app_session vlink_app_session;
enum vlink_app_state {
    VLINK_APP_AUTHORIZING, VLINK_APP_READY, VLINK_APP_DRAINING,
    VLINK_APP_OFFLINE, VLINK_APP_CLOSED
};
enum vlink_app_feature {
    VLINK_APP_MESSAGE = 1u << 0, VLINK_APP_LATEST = 1u << 1,
    VLINK_APP_SHM = 1u << 2 /* only pre-provisioned, verified direct IPC */
};
enum vlink_app_event_kind {
    VLINK_APP_STATE_CHANGED, VLINK_APP_READABLE, VLINK_APP_WRITABLE,
    VLINK_APP_LATEST_READABLE
};
enum vlink_app_evidence {
    VLINK_APP_DEVICE_PIN = 1u << 0, VLINK_APP_LOCAL_UID = 1u << 1,
    VLINK_APP_LOCAL_SID = 1u << 2
};

typedef struct vlink_app_peer_view {
    size_t struct_size;
    uint32_t version, evidence;
    const char *device_id;       /* paired device, NULL for direct local IPC */
    const char *local_principal; /* decimal UID or SID, never a self-report */
    uint32_t pid;                /* diagnostic only, 0 if unavailable */
} vlink_app_peer_view;

/* Required, synchronous, no re-entry. Returns the permitted subset for this
 * principal and exact service. Zero denies. Called before advertising, on
 * each step and before application data access; keep it cheap. Removing any
 * negotiated grant closes the binding. The view is borrowed for this call. */
typedef uint32_t (*vlink_app_allow_fn)(void *ctx, const vlink_app_peer_view *peer,
                                       const char *service, uint32_t requested);

/* Optional pool shared by sessions on one owner thread. Initialize used to 0.
 * Reserves worst-case application storage until destroy, not kernel/core RAM. */
typedef struct vlink_app_budget { uint64_t limit, used; } vlink_app_budget;
typedef struct vlink_app_options {
    size_t struct_size;
    uint32_t version, required_features, optional_features;
    const char *service; /* copied; 1..127 ASCII letters, digits or ._-/ */
    uint32_t tx_bytes, rx_bytes, max_pending_frames; /* tx includes frame metadata */
    uint64_t authorize_deadline_ms; /* absolute monotonic, 0 = first step + 10 s */
    vlink_app_allow_fn allow;
    void *policy_ctx;          /* borrowed until destroy */
    vlink_app_budget *budget;  /* optional; same lifetime */
} vlink_app_options;
#define VLINK_APP_OPTIONS_INIT { sizeof(vlink_app_options), 1u, VLINK_APP_MESSAGE, 0u, \
    NULL, 262144u, 65535u, 64u, 0, NULL, NULL, NULL }

typedef struct vlink_app_status {
    size_t struct_size;
    uint32_t version, state, features, evidence;
    uint64_t generation; /* 0 until ready, changes on rebind, never on path change */
    uint32_t max_message, max_datagram;
    uint64_t queued_bytes; /* application queue including metadata, not in-flight */
    uint32_t queued_frames;
    vlink_result last_result;
    /* Diagnostic masks only. Authorize operations using features, not these. */
    uint32_t backend_features, allowed_features, peer_features;
} vlink_app_status;
#define VLINK_APP_STATUS_INIT { sizeof(vlink_app_status), 1u, 0, 0, 0, 0, 0, 0, 0, 0, VLINK_OK, 0, 0, 0 }

/* Call before polling a new dial, in accept, or on a dedicated open session.
 * On success the adapter pins it, enables framing and owns I/O and close.
 * Legacy data I/O is disabled for this connection, including earlier channel
 * views. Transport management and explicit disconnect remain available.
 * Failure leaves the session with the caller. A node close invalidates the
 * lease, not the app object. Always destroy the app object, even after close. */
vlink_result vlink_app_bind_core(vlink_session *core, const vlink_app_options *options,
                                 vlink_app_session **out);
/* Use exactly one of a paired device ID or a one-time dial->pairing_text. */
vlink_result vlink_app_dial(vlink_node *node, const char *device_id,
                            const vlink_dial_options *dial, const vlink_app_options *options,
                            vlink_app_session **out);
/* Only from OFFLINE, with a fresh OPEN session to the same paired device.
 * No messages, authorization or acknowledgements carry over. No auto-redial. */
vlink_result vlink_app_rebind_core(vlink_app_session *s, vlink_session *core,
                                   uint64_t authorize_deadline_ms);

/* Call after vlink_poll, outside node callbacks. Never sleeps or polls the node.
 * quota bounds duplex rounds per call. OK includes idle. Supply a monotonic
 * clock in milliseconds; keep driving through authorization and draining. */
vlink_result vlink_app_step(vlink_app_session *s, uint64_t now_ms, uint32_t quota);
vlink_result vlink_app_get_status(const vlink_app_session *s, vlink_app_status *out);
/* Coalesced hints, not a log. Drain events and messages to WOULD_BLOCK.
 * Re-read status on STATE_CHANGED. A new generation supersedes old hints. */
vlink_result vlink_app_next_event(vlink_app_session *s, uint32_t *kind, uint64_t *generation);

/* A whole message is copied, or nothing is consumed. OK is not a business
 * receipt. Stale generation = REJECTED. A short receive reports the required
 * size without consuming. OK + length 0 is a real message, never EOF. */
vlink_result vlink_app_send(vlink_app_session *s, uint64_t generation, const void *data, size_t len);
vlink_result vlink_app_recv(vlink_app_session *s, uint64_t generation,
                            void *buf, size_t cap, size_t *len);
/* Optional, lossy. Nonzero key coalesces queued updates, TTL 0 disables expiry. */
vlink_result vlink_app_send_latest(vlink_app_session *s, uint64_t generation,
                                   uint64_t key, uint16_t ttl_ms, const void *data, size_t len);
vlink_result vlink_app_recv_latest(vlink_app_session *s, uint64_t generation,
                                   void *buf, size_t cap, size_t *len);

/* Drain stops new sends. Both peers must still step and consume pending
 * messages. deadline_ms is absolute. Revoke discards pending work immediately;
 * neither close nor revoke can recall bytes already delivered to a transport. */
vlink_result vlink_app_drain(vlink_app_session *s, uint64_t deadline_ms);
void vlink_app_revoke(vlink_app_session *s);
void vlink_app_close(vlink_app_session *s);   /* idempotent */
void vlink_app_destroy(vlink_app_session *s); /* once, closes if necessary */

#ifdef __cplusplus
}
#endif
#endif
