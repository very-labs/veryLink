#ifndef VLINK_APP_DRIVER_H
#define VLINK_APP_DRIVER_H

#include <vlink_app_session.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One driver and all of its bindings belong to one host thread. No hidden
 * polling, waits or callbacks outside the synchronous operations below. */
typedef struct vlink_app_driver vlink_app_driver;
typedef struct vlink_app_handle {
    uint32_t instance, slot, version;
} vlink_app_handle;

typedef struct vlink_app_event {
    vlink_app_handle handle;
    uint32_t kind; /* enum vlink_app_event_kind; coalesced hint, not a log */
    uint64_t generation;
} vlink_app_event;

enum vlink_app_wait_flag {
    VLINK_APP_WAIT_READ  = 1u,  /* borrowed fd, level triggered */
    VLINK_APP_WAIT_WRITE = 2u,
    VLINK_APP_WAIT_PUMP  = 4u,  /* shared ring: fd alone is insufficient */
    VLINK_APP_WAIT_NODE  = 8u,  /* host polls the corresponding node first */
    VLINK_APP_WAIT_RUN   = 16u, /* scheduled work, no external wake needed */
    VLINK_APP_WAIT_EVENT = 32u, /* call next_event */
    VLINK_APP_WAIT_WAKE  = 64u  /* also watch the host's ring wake fd for read */
};
typedef struct vlink_app_wait {
    int fd; /* -1 if none. Never close or perform I/O on this descriptor. */
    uint32_t flags;
    uint64_t deadline_ms; /* absolute monotonic, 0 = no session timer */
} vlink_app_wait;

/* Fixed capacity (1..4096). pump_ms is the fallback shared-ring recheck
 * interval for WAIT_PUMP only. Zero requires explicit host wakeups. The slot
 * table is allocated once, separately from per-session application budgets. */
vlink_result vlink_app_driver_create(uint32_t capacity, uint32_t pump_ms, vlink_app_driver **out);
/* Success takes ownership and clears *session. Do not retain pointer aliases.
 * Failure leaves ownership unchanged. Handles are process-local identities,
 * not credentials. A removed handle never names its slot's next occupant. */
vlink_result vlink_app_driver_adopt(vlink_app_driver *d, vlink_app_session **session,
                                    vlink_app_handle *out);
vlink_result vlink_app_driver_remove(vlink_app_driver *d, vlink_app_handle h);
vlink_result vlink_app_driver_destroy(vlink_app_driver *d); /* closes and removes all bindings */

/* Re-query after every change. Notify after a node poll, fd readiness, ring
 * wake or policy change. Notifications coalesce. Also honor node watches and
 * vlink_next_timeout_ms: neither node I/O nor node timers run in this driver. */
vlink_result vlink_app_driver_get_wait(vlink_app_driver *d, vlink_app_handle h, vlink_app_wait *out);
vlink_result vlink_app_driver_notify(vlink_app_driver *d, vlink_app_handle h);
/* -1: no driver deadline; 0: scheduled, due or undelivered event. */
int vlink_app_driver_timeout_ms(const vlink_app_driver *d, uint64_t now_ms);
/* At most one duplex round per ready or expired binding, at most quota in
 * total. An individual failure becomes a state event + status.last_result,
 * not a group failure. Drain events even when *stepped == 0. */
vlink_result vlink_app_driver_step(vlink_app_driver *d, uint64_t now_ms, uint32_t quota,
                                   uint32_t *stepped);
vlink_result vlink_app_driver_next_event(vlink_app_driver *d, vlink_app_event *out);
vlink_result vlink_app_driver_get_status(vlink_app_driver *d, vlink_app_handle h, vlink_app_status *out);

/* Data and drain commands are scoped to a successful connection generation.
 * As with the single-session interface, a short buffer consumes nothing. */
vlink_result vlink_app_driver_send(vlink_app_driver *d, vlink_app_handle h, uint64_t generation,
                                   const void *data, size_t len);
vlink_result vlink_app_driver_recv(vlink_app_driver *d, vlink_app_handle h, uint64_t generation,
                                   void *buf, size_t cap, size_t *len);
vlink_result vlink_app_driver_send_latest(vlink_app_driver *d, vlink_app_handle h, uint64_t generation,
                                          uint64_t key, uint16_t ttl_ms, const void *data, size_t len);
vlink_result vlink_app_driver_recv_latest(vlink_app_driver *d, vlink_app_handle h, uint64_t generation,
                                          void *buf, size_t cap, size_t *len);
vlink_result vlink_app_driver_drain(vlink_app_driver *d, vlink_app_handle h, uint64_t generation,
                                    uint64_t deadline_ms);
/* Only for OFFLINE. The same handle survives; successful HELLO advances the
 * generation. An old reconnect request cannot replace a newer binding. */
vlink_result vlink_app_driver_rebind_core(vlink_app_driver *d, vlink_app_handle h, uint64_t generation,
                                          vlink_session *core, uint64_t authorize_deadline_ms);
/* Administrative actions cover the entire object, including reauthorization.
 * Both preserve a terminal status until remove or driver destruction. */
vlink_result vlink_app_driver_revoke(vlink_app_driver *d, vlink_app_handle h);
vlink_result vlink_app_driver_close(vlink_app_driver *d, vlink_app_handle h);

#ifdef __cplusplus
}
#endif
#endif
