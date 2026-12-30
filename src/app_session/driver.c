#include "internal.h"
#include <vlink_app_driver.h>
#include <limits.h>
#include <stdlib.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#else
#include <stdatomic.h>
#endif

/* Keep an external wake even when a local send is submitted in the same
 * turn. An internal write alone is not evidence that a socket is readable. */
enum { LOCAL_WORK = 1, HOST_WAKE = 2 };

typedef struct vl_entry {
    vlink_app_session *session;
    union {
        uint64_t pump_at;
        struct { uint32_t begin, end; } gap; /* only while unoccupied */
    };
    uint32_t version;
    int pending;
} vl_entry;

struct vlink_app_driver {
    uint64_t now;
    /* [0, span) includes any interior holes. Slots never move: handles and
     * their version history survive shrinking and regrowing the scan range. */
    uint32_t instance, span, pump_ms;
    /* No reusable slot precedes candidate, even after a slot retires.
     * The 4096-slot limit fits both cursors and the one-past-end candidate. */
    uint16_t cursor, event_cursor;
    uint16_t capacity, candidate;
    int busy;
    vl_entry entries[];
};

/* Separate owner threads can create independent drivers. Never reuse an ID
 * or use the address of a freed driver as a discriminator. No shared state
 * is accessed during scheduling or I/O. */
static uint32_t new_instance(void) {
#if defined(_MSC_VER) && !defined(__clang__)
    static volatile long last;
    long n = _InterlockedCompareExchange(&last, 0, 0);
    while (n != LONG_MAX) {
        long prior = _InterlockedCompareExchange(&last, n + 1, n);
        if (prior == n) return (uint32_t)n + 1;
        n = prior;
    }
#else
    static _Atomic uint32_t last;
    uint32_t n = atomic_load_explicit(&last, memory_order_relaxed);
    while (n != UINT32_MAX) {
        if (atomic_compare_exchange_weak_explicit(&last, &n, n + 1,
                                                  memory_order_relaxed, memory_order_relaxed))
            return n + 1;
    }
#endif
    return 0;
}

vlink_result vlink_app_driver_create(uint32_t capacity, uint32_t pump_ms, vlink_app_driver **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!capacity || capacity > 4096) return VLINK_E_INVALID_ARGUMENT;
    vlink_app_driver *d = calloc(1, sizeof *d + capacity * sizeof(vl_entry));
    if (!d) return VLINK_E_NO_MEMORY;
    d->instance = new_instance();
    if (!d->instance) { free(d); return VLINK_E_WOULD_BLOCK; }
    d->capacity = (uint16_t)capacity;
    d->pump_ms = pump_ms;
    *out = d;
    return VLINK_OK;
}

static vlink_app_handle handle(const vlink_app_driver *d, uint32_t index) {
    return (vlink_app_handle){d->instance, index, d->entries[index].version};
}

/* Empty runs store the exclusive end at their first slot and the beginning
 * at their last. Both cursors always point to a live slot or a run boundary.
 * A retired slot is its own run, never part of a reusable interval. */
static void mark_gap(vlink_app_driver *d, uint32_t begin, uint32_t end) {
    d->entries[begin].gap.end = end;
    d->entries[end - 1].gap.begin = begin;
}

static int reusable(const vl_entry *e) {
    return !e->session && e->version != UINT32_MAX;
}

static void vacant(vlink_app_driver *d, uint32_t i) {
    uint32_t begin = i, end = i + 1;
    if (d->entries[i].version != UINT32_MAX) {
        if (i < d->candidate) d->candidate = (uint16_t)i;
        if (i && reusable(&d->entries[i-1])) begin = d->entries[i-1].gap.begin;
        if (end < d->span && reusable(&d->entries[end])) end = d->entries[end].gap.end;
    }
    mark_gap(d, begin, end);
    if (end == d->span) {
        d->span = begin;
        while (d->span && !d->entries[d->span-1].session)
            d->span = d->entries[d->span-1].gap.begin;
        if (d->cursor >= d->span) d->cursor = 0;
        if (d->event_cursor >= d->span) d->event_cursor = 0;
    } else {
        if (d->cursor > begin && d->cursor < end) d->cursor = (uint16_t)begin;
        if (d->event_cursor > begin && d->event_cursor < end) d->event_cursor = (uint16_t)begin;
    }
}

vlink_result vlink_app_driver_adopt(vlink_app_driver *d, vlink_app_session **session,
                                    vlink_app_handle *out) {
    if (!d || !session || !*session || !out) return VLINK_E_INVALID_ARGUMENT;
    vlink_app_session *s = *session;
    if (d->busy || s->access != VL_APP_LOCAL || s->in_policy) return VLINK_E_WOULD_BLOCK;
    if (!s->io) return VLINK_E_CLOSED;
    for (uint32_t i = d->candidate; i < d->capacity; ++i) {
        vl_entry *e = &d->entries[i];
        if (!reusable(e)) continue;
        d->candidate = (uint16_t)(i + 1);
        if (i >= d->span) d->span = i + 1;
        else if (i + 1 < e->gap.end) mark_gap(d, i + 1, e->gap.end);
        ++e->version;
        e->session = s;
        e->pending = HOST_WAKE;
        e->pump_at = 0;
        if (s->now > d->now) d->now = s->now;
        s->access = VL_APP_ADOPTED;
        *out = handle(d, i);
        *session = NULL;
        return VLINK_OK;
    }
    d->candidate = d->capacity;
    return VLINK_E_WOULD_BLOCK;
}

static vlink_result lookup(vlink_app_driver *d, vlink_app_handle h, vl_entry **out) {
    if (!d) return VLINK_E_INVALID_ARGUMENT;
    if (d->busy) return VLINK_E_WOULD_BLOCK;
    if (h.instance != d->instance || h.slot >= d->capacity) return VLINK_E_NOT_FOUND;
    vl_entry *e = &d->entries[h.slot];
    if (!e->session || h.version != e->version) return VLINK_E_NOT_FOUND;
    *out = e;
    return VLINK_OK;
}

static void release(vl_entry *e) {
    vlink_app_session *s = e->session;
    e->session = NULL; /* invalidate before releasing the transport */
    s->access = VL_APP_LOCAL;
    vlink_app_destroy(s);
}

vlink_result vlink_app_driver_remove(vlink_app_driver *d, vlink_app_handle h) {
    vl_entry *e;
    vlink_result r = lookup(d, h, &e);
    if (r) return r;
    d->busy = 1;
    release(e);
    vacant(d, h.slot);
    d->busy = 0;
    return VLINK_OK;
}

vlink_result vlink_app_driver_destroy(vlink_app_driver *d) {
    if (!d) return VLINK_OK;
    if (d->busy) return VLINK_E_WOULD_BLOCK;
    d->busy = 1;
    for (uint32_t i = 0; i < d->span;) {
        vl_entry *e = &d->entries[i];
        if (!e->session) i = e->gap.end;
        else { release(e); ++i; }
    }
    free(d);
    return VLINK_OK;
}

/* Only the selected binding enters the shared single-session state machine.
 * During a policy callback in_policy rejects access even to this binding,
 * and busy rejects recursion through any handle of this driver. */
static vlink_result enter(vlink_app_driver *d, vlink_app_handle h, vl_entry **out) {
    vlink_result r = lookup(d, h, out);
    if (r) return r;
    d->busy = 1;
    (*out)->session->access = VL_APP_DRIVING;
    return VLINK_OK;
}

static vlink_result leave(vlink_app_driver *d, vl_entry *e, vlink_result r, int schedule) {
    if (!r && schedule) e->pending |= LOCAL_WORK;
    e->session->access = VL_APP_ADOPTED;
    d->busy = 0;
    return r;
}

vlink_result vlink_app_driver_notify(vlink_app_driver *d, vlink_app_handle h) {
    vl_entry *e;
    vlink_result r = lookup(d, h, &e);
    if (r) return r;
    if (!e->session->io) return VLINK_E_CLOSED;
    e->pending |= HOST_WAKE;
    return VLINK_OK;
}

static uint64_t due(const vl_entry *e) {
    uint64_t deadline = e->session->deadline;
    if (e->pump_at && (!deadline || e->pump_at < deadline)) return e->pump_at;
    return deadline;
}

static int scheduled(const vl_entry *e) {
    const vlink_app_session *s = e->session;
    return e->pending || (s->owner.rx.state == VL_SLOT_STAGED && s->hello_sent && !s->end_received);
}

vlink_result vlink_app_driver_get_wait(vlink_app_driver *d, vlink_app_handle h, vlink_app_wait *out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = (vlink_app_wait){-1, 0, 0};
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    vlink_app_session *s = e->session;
    if (s->io) {
        if (s->ops->interest) r = s->ops->interest(s, &out->fd, &out->flags);
        else out->flags = VLINK_APP_WAIT_NODE;
        out->deadline_ms = due(e);
        if (scheduled(e)) out->flags |= VLINK_APP_WAIT_RUN;
    }
    if (s->hints) out->flags |= VLINK_APP_WAIT_EVENT;
    return leave(d, e, r, 0);
}

int vlink_app_driver_timeout_ms(const vlink_app_driver *d, uint64_t now) {
    if (!d || d->busy) return -1;
    int best = -1;
    for (uint32_t i = 0; i < d->span;) {
        const vl_entry *e = &d->entries[i];
        if (!e->session) { i = e->gap.end; continue; }
        ++i;
        if (e->session->hints) return 0;
        if (!e->session->io) continue;
        if (scheduled(e)) return 0;
        uint64_t when = due(e);
        if (!when) continue;
        if (when <= now) return 0;
        int delay = when - now > INT_MAX ? INT_MAX : (int)(when - now);
        if (best < 0 || delay < best) best = delay;
    }
    return best;
}

/* A level-triggered socket only signals bytes still in the kernel. A ring,
 * a staged node message or the tail of a stream read needs a local turn. */
static int waits_for_read(const vlink_app_session *s) {
    return s->ops->interest && !(s->status.features & VLINK_APP_SHM) && !s->rx_buffered;
}

static void run_one(vl_entry *e, uint64_t now, uint32_t pump_ms) {
    vlink_app_session *s = e->session;
    uint32_t before = s->status.queued_frames;
    int remote_end = s->end_received;
    int read_ready = e->pending != LOCAL_WORK || !waits_for_read(s);
    e->pending = 0;
    e->pump_at = 0;
    s->access = VL_APP_DRIVING;
    /* All preconditions are checked by the driver; operational errors have
     * already closed or detached the binding and queued its state event. */
    (void)vl_app_advance(s, now, 1, read_ready);
    s->access = VL_APP_ADOPTED;
    if (!s->io) return;
    if (pump_ms && (s->status.features & VLINK_APP_SHM) && !s->ring_wake)
        e->pump_at = now > UINT64_MAX - pump_ms ? UINT64_MAX : now + pump_ms;
    /* Continue a successful burst or answer END. A blocked write must wait
     * for the host, not turn a full socket or ring into a busy loop. */
    if ((before != s->status.queued_frames || remote_end != s->end_received) &&
        (s->tx.first || (s->status.state == VLINK_APP_DRAINING && !s->end_sent))) e->pending = LOCAL_WORK;
}

/* Split a turn at wraparound. The busy guard keeps both ranges and their
 * gap boundaries stable, even while run_one calls external policy code. */
static uint32_t step_range(vlink_app_driver *d, uint32_t i, uint32_t end,
                           uint32_t quota, uint32_t *stepped) {
    while (i < end) {
        vl_entry *e = &d->entries[i];
        if (!e->session) { i = e->gap.end; continue; }
        ++i;
        if (!e->session->io) continue;
        uint64_t when = due(e);
        if (!scheduled(e) && (!when || when > d->now)) continue;
        run_one(e, d->now, d->pump_ms);
        if (++*stepped == quota) break;
    }
    return i;
}

vlink_result vlink_app_driver_step(vlink_app_driver *d, uint64_t now, uint32_t quota,
                                   uint32_t *stepped) {
    if (!stepped) return VLINK_E_INVALID_ARGUMENT;
    *stepped = 0;
    if (!d || !quota || now < d->now) return VLINK_E_INVALID_ARGUMENT;
    if (d->busy) return VLINK_E_WOULD_BLOCK;
    d->busy = 1;
    d->now = now;
    uint32_t i = step_range(d, d->cursor, d->span, quota, stepped);
    if (d->cursor && *stepped < quota) i = step_range(d, 0, d->cursor, quota, stepped);
    d->cursor = i == d->span ? 0 : (uint16_t)i;
    d->busy = 0;
    return VLINK_OK;
}

static uint32_t event_slot(const vlink_app_driver *d, uint32_t i, uint32_t end) {
    while (i < end) {
        const vl_entry *e = &d->entries[i];
        if (!e->session) { i = e->gap.end; continue; }
        if (e->session->hints) return i;
        ++i;
    }
    return d->span;
}

vlink_result vlink_app_driver_next_event(vlink_app_driver *d, vlink_app_event *out) {
    if (!d || !out) return VLINK_E_INVALID_ARGUMENT;
    if (d->busy) return VLINK_E_WOULD_BLOCK;
    uint32_t i = event_slot(d, d->event_cursor, d->span);
    if (i == d->span && d->event_cursor) i = event_slot(d, 0, d->event_cursor);
    if (i == d->span) return VLINK_E_WOULD_BLOCK;
    d->event_cursor = i + 1 == d->span ? 0 : (uint16_t)(i + 1);
    out->handle = handle(d, i);
    vlink_app_session *s = d->entries[i].session;
    s->access = VL_APP_DRIVING;
    vlink_result r = vlink_app_next_event(s, &out->kind, &out->generation);
    s->access = VL_APP_ADOPTED;
    return r;
}

vlink_result vlink_app_driver_get_status(vlink_app_driver *d, vlink_app_handle h, vlink_app_status *out) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    return leave(d, e, vlink_app_get_status(e->session, out), 0);
}

vlink_result vlink_app_driver_send(vlink_app_driver *d, vlink_app_handle h, uint64_t gen,
                                   const void *data, size_t len) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    return leave(d, e, vlink_app_send(e->session, gen, data, len), 1);
}

vlink_result vlink_app_driver_recv(vlink_app_driver *d, vlink_app_handle h, uint64_t gen,
                                   void *buf, size_t cap, size_t *len) {
    if (len) *len = 0;
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    r = vlink_app_recv(e->session, gen, buf, cap, len);
    return leave(d, e, r, !waits_for_read(e->session));
}

vlink_result vlink_app_driver_send_latest(vlink_app_driver *d, vlink_app_handle h, uint64_t gen,
                                          uint64_t key, uint16_t ttl, const void *data, size_t len) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    return leave(d, e, vlink_app_send_latest(e->session, gen, key, ttl, data, len), 1);
}

vlink_result vlink_app_driver_recv_latest(vlink_app_driver *d, vlink_app_handle h, uint64_t gen,
                                          void *buf, size_t cap, size_t *len) {
    if (len) *len = 0;
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    return leave(d, e, vlink_app_recv_latest(e->session, gen, buf, cap, len), 1);
}

vlink_result vlink_app_driver_drain(vlink_app_driver *d, vlink_app_handle h, uint64_t gen,
                                    uint64_t deadline) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    r = gen != e->session->status.generation ? VLINK_E_REJECTED : vlink_app_drain(e->session, deadline);
    return leave(d, e, r, 1);
}

vlink_result vlink_app_driver_rebind_core(vlink_app_driver *d, vlink_app_handle h, uint64_t gen,
                                          vlink_session *core, uint64_t deadline) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    vlink_app_session *s = e->session;
    if (gen != s->status.generation) r = VLINK_E_REJECTED;
    else if (!s->ops->rebind) r = VLINK_E_UNSUPPORTED;
    else r = s->ops->rebind(s, core, deadline);
    return leave(d, e, r, 1);
}

vlink_result vlink_app_driver_revoke(vlink_app_driver *d, vlink_app_handle h) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    vlink_app_revoke(e->session);
    return leave(d, e, VLINK_OK, 0);
}

vlink_result vlink_app_driver_close(vlink_app_driver *d, vlink_app_handle h) {
    vl_entry *e;
    vlink_result r = enter(d, h, &e);
    if (r) return r;
    vlink_app_close(e->session);
    return leave(d, e, VLINK_OK, 0);
}
