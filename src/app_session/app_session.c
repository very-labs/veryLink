#include "internal.h"
#include <stdlib.h>
#include <string.h>

#define HINT(kind) (1u << (kind))
#define DEFAULT_WAIT_MS 10000u

static vlink_result authorize(vlink_app_session *s);

static uint64_t expires(uint64_t now) {
    return now > UINT64_MAX - DEFAULT_WAIT_MS ? UINT64_MAX : now + DEFAULT_WAIT_MS;
}

static int valid_service(const char *p) {
    if (!p || !*p) return 0;
    for (size_t i = 0; p[i]; ++i) {
        char c = p[i];
        if (i >= VL_APP_SERVICE_MAX || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/')) return 0;
    }
    return 1;
}

/* The only writer of lifecycle state. READY is the sole generation boundary.
 * Draining preserves readable hints but must never solicit another send. */
static void transition(vlink_app_session *s, enum vlink_app_state state,
                       vlink_result reason, uint64_t deadline) {
    s->status.state = state;
    s->status.last_result = reason;
    s->deadline = deadline;
    s->hints = state == VLINK_APP_DRAINING ? s->hints & ~HINT(VLINK_APP_WRITABLE) : 0;
    s->hints |= HINT(VLINK_APP_STATE_CHANGED);
    if (state == VLINK_APP_READY) {
        ++s->status.generation;
        s->hints |= HINT(VLINK_APP_WRITABLE);
    }
}

void vl_app_begin(vlink_app_session *s, uint64_t deadline) {
    transition(s, VLINK_APP_AUTHORIZING, VLINK_OK, deadline);
    s->identified = s->hello_sent = s->end_sent = s->end_received = 0;
    s->offered = 0;
}

vlink_result vl_app_create(const vlink_app_options *opt, const vl_app_ops *ops,
                           uint32_t supported, uint32_t limit, size_t adapter_bytes,
                           vlink_app_session **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!opt || opt->struct_size < sizeof *opt) return VLINK_E_INVALID_ARGUMENT;
    if (opt->version != 1 || (opt->required_features & ~supported)) return VLINK_E_UNSUPPORTED;
    if (!opt->allow || !valid_service(opt->service) || !opt->max_pending_frames ||
        opt->tx_bytes <= sizeof(vl_app_frame) || !opt->rx_bytes ||
        !(opt->required_features & VLINK_APP_MESSAGE)) return VLINK_E_INVALID_ARGUMENT;

    uint32_t max_tx = opt->tx_bytes - (uint32_t)sizeof(vl_app_frame);
    if (limit > max_tx) limit = max_tx;
    if (limit > opt->rx_bytes) limit = opt->rx_bytes;
    uint32_t rx_cap = limit > VL_APP_HELLO_STORAGE ? limit : VL_APP_HELLO_STORAGE;
    uint64_t charge = (uint64_t)sizeof(vlink_app_session) + adapter_bytes + rx_cap + opt->tx_bytes;
    vlink_app_budget *pool = opt->budget;
    if (pool && (pool->used > pool->limit || charge > pool->limit - pool->used))
        return VLINK_E_WOULD_BLOCK;

    vlink_app_session *s = calloc(1, sizeof *s);
    if (!s) return VLINK_E_NO_MEMORY;
    s->owner.rx.data = malloc(rx_cap);
    if (!s->owner.rx.data) { free(s); return VLINK_E_NO_MEMORY; }
    s->opt = *opt;
    memcpy(s->service, opt->service, strlen(opt->service) + 1);
    s->opt.service = s->service;
    s->status.struct_size = sizeof s->status;
    s->peer.struct_size = sizeof s->peer;
    s->status.version = s->peer.version = 1;
    s->ops = ops;
    s->status.backend_features = supported;
    s->limit = limit;
    s->owner.rx.cap = rx_cap;
    s->reservation = charge;
    if (pool) pool->used += charge;
    vl_app_begin(s, opt->authorize_deadline_ms);
    *out = s;
    return VLINK_OK;
}

void vl_app_finish(vlink_app_session *s, vlink_result reason, int offline) {
    if (s->status.state == VLINK_APP_CLOSED) return;
    /* Cancel pending I/O before releasing any buffers owned by this binding. */
    if (s->io) s->ops->close(s);
    s->io = NULL;
    vl_app_discard(s);
    s->owner.rx.state = VL_SLOT_EMPTY;
    s->owner.rx.len = 0;
    s->rx_buffered = 0;
    s->rx_offset = 0;
    s->peer.local_principal = NULL;
    s->status.features = s->status.evidence = 0;
    s->status.allowed_features = s->status.peer_features = 0;
    s->status.max_message = s->status.max_datagram = 0;
    transition(s, offline ? VLINK_APP_OFFLINE : VLINK_APP_CLOSED, reason, 0);
}

void vlink_app_revoke(vlink_app_session *s) {
    if (s && !vl_app_blocked(s)) vl_app_finish(s, VLINK_E_REJECTED, 0);
}

void vlink_app_close(vlink_app_session *s) {
    if (s && !vl_app_blocked(s)) vl_app_finish(s, VLINK_OK, 0);
}

void vlink_app_destroy(vlink_app_session *s) {
    if (!s || s->in_policy || s->access != VL_APP_LOCAL) return;
    vlink_app_close(s);
    if (s->opt.budget) s->opt.budget->used -= s->reservation;
    free(s->owner.rx.data);
    free(s);
}

vlink_result vlink_app_get_status(const vlink_app_session *s, vlink_app_status *out) {
    if (!s || !out || out->struct_size < sizeof *out || vl_app_blocked(s)) return VLINK_E_INVALID_ARGUMENT;
    if (out->version != 1) return VLINK_E_UNSUPPORTED;
    *out = s->status;
    return VLINK_OK;
}

vlink_result vlink_app_next_event(vlink_app_session *s, uint32_t *kind, uint64_t *generation) {
    if (!s || !kind || !generation || vl_app_blocked(s)) return VLINK_E_INVALID_ARGUMENT;
    if (!s->hints) return VLINK_E_WOULD_BLOCK;
    uint32_t k = 0;
    while (!(s->hints & HINT(k))) ++k;
    s->hints &= ~HINT(k);
    *kind = k;
    *generation = s->status.generation;
    return VLINK_OK;
}

static vlink_result access_data(vlink_app_session *s, uint64_t generation, uint32_t feature, int writing) {
    if (!s || vl_app_blocked(s)) return VLINK_E_INVALID_ARGUMENT;
    if (!s->io) return VLINK_E_CLOSED;
    if (s->status.state == VLINK_APP_AUTHORIZING) return VLINK_E_WOULD_BLOCK;
    if (generation != s->status.generation) return VLINK_E_REJECTED;
    if (writing && s->status.state == VLINK_APP_DRAINING) return VLINK_E_CLOSED;
    /* A core may have closed during poll, before the owner next calls step. */
    if (s->device_id[0] && s->ops->identify(s) != VLINK_OK) return VLINK_E_CLOSED;
    if (!(s->status.features & feature)) return VLINK_E_UNSUPPORTED;
    /* A policy can expire between a readable event and its consumption, or
     * before a latest-value write which goes straight to the core. */
    vlink_result r = authorize(s);
    if (r) vl_app_finish(s, r, 0);
    return r;
}

vlink_result vlink_app_send(vlink_app_session *s, uint64_t generation, const void *data, size_t len) {
    vlink_result r = access_data(s, generation, VLINK_APP_MESSAGE, 1);
    if (r) return r;
    r = vl_app_enqueue(s, data, len);
    if (r == VLINK_E_WOULD_BLOCK || s->status.queued_frames == s->opt.max_pending_frames ||
        s->opt.tx_bytes - s->status.queued_bytes < sizeof(vl_app_frame))
        s->hints &= ~HINT(VLINK_APP_WRITABLE);
    return r;
}

vlink_result vlink_app_recv(vlink_app_session *s, uint64_t generation, void *buf, size_t cap, size_t *len) {
    if (!len || (!buf && cap)) return VLINK_E_INVALID_ARGUMENT;
    *len = 0;
    vlink_result r = access_data(s, generation, VLINK_APP_MESSAGE, 0);
    if (r) return r;
    vl_message_slot *slot = &s->owner.rx;
    if (slot->state != VL_SLOT_READABLE) return VLINK_E_WOULD_BLOCK;
    *len = slot->len;
    if (*len > cap) return VLINK_E_BUFFER_TOO_SMALL;
    if (*len) memcpy(buf, slot->data + s->rx_offset, *len);
    slot->state = VL_SLOT_EMPTY;
    s->hints &= ~HINT(VLINK_APP_READABLE);
    return VLINK_OK;
}

vlink_result vlink_app_send_latest(vlink_app_session *s, uint64_t generation, uint64_t key,
                                   uint16_t ttl, const void *data, size_t len) {
    vlink_result r = access_data(s, generation, VLINK_APP_LATEST, 1);
    if (r) return r;
    return s->ops->send_latest(s, key, ttl, data, len);
}

vlink_result vlink_app_recv_latest(vlink_app_session *s, uint64_t generation,
                                   void *buf, size_t cap, size_t *len) {
    if (!len || (!buf && cap)) return VLINK_E_INVALID_ARGUMENT;
    *len = 0;
    vlink_result r = access_data(s, generation, VLINK_APP_LATEST, 0);
    if (r) return r;
    r = s->ops->recv_latest(s, buf, cap, len);
    if (r == VLINK_E_WOULD_BLOCK || r == VLINK_OK) s->hints &= ~HINT(VLINK_APP_LATEST_READABLE);
    return r;
}

vlink_result vlink_app_drain(vlink_app_session *s, uint64_t deadline) {
    if (!s || vl_app_blocked(s) || !deadline) return VLINK_E_INVALID_ARGUMENT;
    if (!s->io) return VLINK_E_CLOSED;
    if (s->status.state == VLINK_APP_AUTHORIZING) return VLINK_E_WOULD_BLOCK;
    if (s->status.state != VLINK_APP_DRAINING || deadline < s->deadline)
        transition(s, VLINK_APP_DRAINING, VLINK_OK, deadline);
    return VLINK_OK;
}

/* Only an authenticated transport can reach the service protocol. Capability
 * bits are separate from device identity and from the core's VLCAPS mask. */
static vlink_result authorize(vlink_app_session *s) {
    uint32_t required = s->opt.required_features;
    uint32_t requested = (required | s->opt.optional_features) & s->status.backend_features;
    s->in_policy = 1;
    uint32_t granted = s->opt.allow(s->opt.policy_ctx, &s->peer, s->service, requested) & requested;
    s->in_policy = 0;
    if (!s->io) return VLINK_E_CLOSED;
    s->status.allowed_features = granted;
    if (s->offered) {
        uint32_t active = s->status.features ? s->status.features : s->offered;
        return (granted & active) == active ? VLINK_OK : VLINK_E_REJECTED;
    }
    if ((granted & required) != required) return VLINK_E_REJECTED;
    s->offered = granted;
    memcpy(s->hello, "VLAS\1", 5);
    vl_app_put32(s->hello + 5, granted);
    vl_app_put32(s->hello + 9, required);
    vl_app_put32(s->hello + 13, s->limit);
    memcpy(s->hello + VL_APP_HELLO_FIXED, s->service, strlen(s->service));
    return VLINK_OK;
}

static vlink_result accept_hello(vlink_app_session *s, const uint8_t *data, size_t len) {
    size_t n = strlen(s->service);
    if (len != VL_APP_HELLO_FIXED + n || memcmp(data, "VLAS\1", 5) ||
        memcmp(data + VL_APP_HELLO_FIXED, s->service, n)) return VLINK_E_REJECTED;
    uint32_t remote = vl_app_get32(data + 5);
    uint32_t common = s->offered & remote;
    uint32_t required = s->opt.required_features | vl_app_get32(data + 9);
    if ((common & required) != required) return VLINK_E_UNSUPPORTED;
    uint32_t remote_max = vl_app_get32(data + 13);
    if (!remote_max || s->status.generation == UINT64_MAX) return VLINK_E_REJECTED;
    s->status.peer_features = remote;
    s->status.features = common;
    s->status.max_message = remote_max < s->limit ? remote_max : s->limit;
    s->status.max_datagram = common & VLINK_APP_LATEST ? 1100u : 0u;
    transition(s, VLINK_APP_READY, VLINK_OK, 0);
    return VLINK_OK;
}

static vlink_result write_one(vlink_app_session *s) {
    if (!s->hello_sent) {
        uint32_t n = VL_APP_HELLO_FIXED + (uint32_t)strlen(s->service);
        vlink_result r = s->ops->write(s, VL_APP_HELLO, s->hello, n);
        if (!r) s->hello_sent = 1;
        return r;
    }
    const vl_app_frame *f = s->tx.first;
    if (f) {
        vlink_result r = s->ops->write(s, VL_APP_DATA, f + 1, f->len);
        if (!r) {
            vl_app_consume(s);
            if (s->status.state == VLINK_APP_READY) s->hints |= HINT(VLINK_APP_WRITABLE);
        }
        return r;
    }
    if (s->status.state == VLINK_APP_DRAINING && !s->end_sent) {
        vlink_result r = s->ops->write(s, VL_APP_END, NULL, 0);
        if (!r) s->end_sent = 1;
        return r;
    }
    return VLINK_E_WOULD_BLOCK;
}

static vlink_result read_one(vlink_app_session *s) {
    vl_message_slot *slot = &s->owner.rx;
    if (!s->hello_sent || slot->state == VL_SLOT_READABLE || s->end_received) return VLINK_E_WOULD_BLOCK;
    if (slot->state == VL_SLOT_EMPTY) {
        if (!s->ops->read) return VLINK_E_WOULD_BLOCK;
        vlink_result r = s->ops->read(s, slot);
        if (r) return r;
    }
    slot->state = VL_SLOT_EMPTY;
    if (s->rx_offset > slot->cap || slot->len > slot->cap - s->rx_offset) return VLINK_E_REJECTED;
    if (s->status.state == VLINK_APP_AUTHORIZING)
        return slot->type == VL_APP_HELLO ? accept_hello(s, slot->data, slot->len) : VLINK_E_REJECTED;
    if (slot->type == VL_APP_END && !slot->len) {
        s->end_received = 1;
        return vlink_app_drain(s, expires(s->now));
    }
    if (slot->type != VL_APP_DATA || slot->len > s->status.max_message) return VLINK_E_REJECTED;
    slot->state = VL_SLOT_READABLE;
    s->hints |= HINT(VLINK_APP_READABLE);
    return VLINK_OK;
}

static vlink_result fail(vlink_app_session *s, vlink_result r) {
    int offline = s->status.state == VLINK_APP_READY && s->device_id[0] &&
                  (r == VLINK_E_CLOSED || r == VLINK_E_UNREACHABLE || r == VLINK_E_IO);
    vl_app_finish(s, r, offline);
    return r;
}

vlink_result vlink_app_step(vlink_app_session *s, uint64_t now, uint32_t quota) {
    return vl_app_advance(s, now, quota, 1);
}

vlink_result vl_app_advance(vlink_app_session *s, uint64_t now, uint32_t quota, int read_ready) {
    if (!s || !quota || now < s->now || vl_app_blocked(s)) return VLINK_E_INVALID_ARGUMENT;
    if (!s->io) return VLINK_E_CLOSED;
    s->now = now;
    if (!s->deadline && s->status.state == VLINK_APP_AUTHORIZING) s->deadline = expires(now);
    if (s->deadline && now >= s->deadline) return fail(s, VLINK_E_TIMEOUT);
    vlink_result r = s->ops->identify(s);
    if (r == VLINK_E_WOULD_BLOCK) return VLINK_OK;
    /* poll may deliver the last transport ACK and the peer close together.
     * Only a fully exchanged END with no outstanding control bytes qualifies. */
    if (r == VLINK_E_CLOSED && s->end_received && s->end_sent && s->ops->drained(s)) {
        vl_app_finish(s, VLINK_OK, 0);
        return VLINK_OK;
    }
    if (r) return fail(s, r);
    s->identified = 1;
    s->status.evidence = s->peer.evidence;
    r = authorize(s);
    if (r) return fail(s, r);
    while (quota--) {
        vlink_result tx = write_one(s);
        if (tx && tx != VLINK_E_WOULD_BLOCK) return fail(s, tx);
        vlink_result rx = read_ready ? read_one(s) : VLINK_E_WOULD_BLOCK;
        if (rx && rx != VLINK_E_WOULD_BLOCK) return fail(s, rx);
        if (tx && rx) break;
    }
    if (s->status.features & VLINK_APP_LATEST) {
        size_t len = 0;
        r = s->ops->recv_latest(s, NULL, 0, &len);
        if (r == VLINK_E_BUFFER_TOO_SMALL) s->hints |= HINT(VLINK_APP_LATEST_READABLE);
        else if (r != VLINK_E_WOULD_BLOCK) return fail(s, r ? r : VLINK_E_REJECTED);
    }
    if (s->end_received && s->end_sent && s->ops->drained(s)) vl_app_finish(s, VLINK_OK, 0);
    return VLINK_OK;
}
