#include "core/transfer.h"
#include "monocypher.h"
#include <stdlib.h>
#include <string.h>

struct vlink_receiver {
    transfer_queue *owner;
    vlink_conn *conn;
    crypto_blake2b_ctx hash;
    uint8_t expected[32];
    uint8_t devices[64]; /* sender, receiver */
    int identified;
    uint64_t total, received, previous_fin;
    vlink_result result;
};

vlink_result vlink_transfer_digest(const void *data, size_t len, uint8_t digest[32]) {
    if ((!data && len) || !digest) return VLINK_E_INVALID_ARGUMENT;
    crypto_blake2b(digest, 32, data ? data : (const uint8_t *)"", len);
    return VLINK_OK;
}

vlink_result receiver_start(transfer_queue *q, vlink_conn *conn, uint64_t total,
                            const uint8_t digest[32], const uint8_t *local, vlink_receiver **out) {
    if (q->count || q->receiver || vlink_conn_xfer_active(conn) || vlink_conn_xfer_buffered(conn))
        return VLINK_E_WOULD_BLOCK;
    vlink_receiver *r = calloc(1, sizeof *r);
    if (!r) return VLINK_E_NO_MEMORY;
    r->owner = q;
    r->conn = conn;
    r->total = total;
    r->previous_fin = vlink_conn_xfer_fin_count(conn);
    memcpy(r->expected, digest, 32);
    if (local && vlink_conn_peer_static(conn)) {
        memcpy(r->devices, vlink_conn_peer_static(conn), 32);
        memcpy(r->devices + 32, local, 32);
        r->identified = 1;
    }
    crypto_blake2b_init(&r->hash, 32);
    q->receiver = r;
    *out = r;
    return VLINK_OK;
}

static vlink_result receiver_stop(vlink_receiver *r, vlink_result result) {
    r->owner->receiver = NULL;
    r->owner = NULL;
    r->conn = NULL;
    r->result = result;
    return result;
}

vlink_result vlink_receiver_read(vlink_receiver *r, void *buf, size_t cap, size_t *len) {
    if (!len) return VLINK_E_INVALID_ARGUMENT;
    *len = 0;
    if (!r || !buf || !cap) return VLINK_E_INVALID_ARGUMENT;
    if (!r->owner) return r->result;
    if (vlink_conn_state(r->conn) == VLINK_CONN_CLOSED) return receiver_stop(r, VLINK_E_CLOSED);
    size_t available = vlink_conn_xfer_buffered(r->conn);
    uint64_t fins = vlink_conn_xfer_fin_count(r->conn) - r->previous_fin;
    uint64_t remaining = r->total - r->received;
    if (fins > 1 || available > remaining || (fins && available != remaining))
        return receiver_stop(r, VLINK_E_INTEGRITY);
    if (available) {
        *len = vlink_conn_xfer_read(r->conn, buf, cap);
        crypto_blake2b_update(&r->hash, buf, *len);
        r->received += *len;
        return VLINK_OK;
    }
    if (!fins) return VLINK_E_WOULD_BLOCK;
    uint8_t actual[32];
    crypto_blake2b_final(&r->hash, actual);
    return receiver_stop(r, crypto_verify32(actual, r->expected) ? VLINK_E_INTEGRITY : VLINK_OK);
}

uint64_t vlink_receiver_bytes(const vlink_receiver *r) { return r ? r->received : 0; }

void vlink_receiver_release(vlink_receiver *r) {
    if (!r) return;
    if (r->owner) receiver_stop(r, VLINK_E_CLOSED);
    free(r);
}

/* VLR1 | total:u64be | offset:u64be | full hash | prefix hash | sender | receiver */
struct vlink_prefix {
    vlink_checkpoint record;
    crypto_blake2b_ctx hash;
    uint64_t total, offset, replayed;
};

static void encode64(uint8_t *dst, uint64_t value) {
    for (int i = 7; i >= 0; i--, value >>= 8) dst[i] = (uint8_t)value;
}

static uint64_t decode64(const uint8_t *src) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) value = (value << 8) | src[i];
    return value;
}

vlink_result vlink_receiver_checkpoint(const vlink_receiver *r, vlink_checkpoint *out) {
    if (!r || !out) return VLINK_E_INVALID_ARGUMENT;
    if (!r->identified) return VLINK_E_UNSUPPORTED;
    /* A disconnect preserves the incremental state; verified EOF finalizes it. */
    if (!r->owner && r->result != VLINK_E_CLOSED) return VLINK_E_CLOSED;
    uint8_t *b = out->bytes;
    memcpy(b, "VLR1", 4);
    encode64(b + 4, r->total);
    encode64(b + 12, r->received);
    memcpy(b + 20, r->expected, 32);
    crypto_blake2b_ctx snapshot = r->hash;
    crypto_blake2b_final(&snapshot, b + 52);
    memcpy(b + 84, r->devices, 64);
    return VLINK_OK;
}

vlink_result vlink_prefix_create(const vlink_checkpoint *record, uint64_t total,
                                const uint8_t digest[32], vlink_prefix **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!record || !digest) return VLINK_E_INVALID_ARGUMENT;
    const uint8_t *b = record->bytes;
    if (memcmp(b, "VLR1", 4)) return VLINK_E_UNSUPPORTED;
    uint64_t offset = decode64(b + 12);
    if (offset > total || decode64(b + 4) != total || crypto_verify32(digest, b + 20))
        return VLINK_E_INTEGRITY;
    vlink_prefix *p = calloc(1, sizeof *p);
    if (!p) return VLINK_E_NO_MEMORY;
    p->record = *record;
    p->total = total;
    p->offset = offset;
    crypto_blake2b_init(&p->hash, 32);
    *out = p;
    return VLINK_OK;
}

uint64_t vlink_prefix_offset(const vlink_prefix *p) { return p ? p->offset : 0; }

vlink_result vlink_prefix_update(vlink_prefix *p, const void *data, size_t len) {
    if (!p || (!data && len) || len > p->offset - p->replayed) return VLINK_E_INVALID_ARGUMENT;
    if (len) crypto_blake2b_update(&p->hash, data, len);
    p->replayed += len;
    return VLINK_OK;
}

void vlink_prefix_release(vlink_prefix *p) { free(p); }

vlink_result transfer_restore_start(transfer_queue *q, vlink_conn *conn, const uint8_t *local,
                                    const vlink_prefix *p, vlink_receiver **rx, vlink_transfer **tx) {
    const uint8_t *b = p->record.bytes;
    const uint8_t *peer = vlink_conn_peer_static(conn);
    if (!peer || crypto_verify32(local, b + (rx ? 116 : 84)) ||
        crypto_verify32(peer, b + (rx ? 84 : 116))) return VLINK_E_REJECTED;
    if (p->replayed != p->offset) return VLINK_E_INTEGRITY;
    crypto_blake2b_ctx copy = p->hash;
    uint8_t actual[32];
    crypto_blake2b_final(&copy, actual);
    if (crypto_verify32(actual, b + 52) || (p->offset == p->total && crypto_verify32(actual, b + 20)))
        return VLINK_E_INTEGRITY;
    if (q->count || q->receiver || vlink_conn_xfer_active(conn) || vlink_conn_xfer_buffered(conn))
        return VLINK_E_WOULD_BLOCK;
    if (tx) return transfer_enqueue(q, conn, p->total - p->offset, tx);
    vlink_result result = receiver_start(q, conn, p->total, b + 20, local, rx);
    if (!result) {
        (*rx)->hash = p->hash;
        (*rx)->received = p->offset;
    }
    return result;
}

struct vlink_transfer {
    transfer_queue *owner;
    vlink_conn *conn;
    uint64_t base;
    vlink_transfer_progress progress;
};

static void detach(vlink_transfer *t, vlink_transfer_state state, vlink_result result) {
    transfer_queue *q = t->owner;
    for (size_t i = 0; i < q->count; i++) {
        if (q->items[i] != t) continue;
        q->count--;
        memmove(q->items + i, q->items + i + 1, (q->count - i) * sizeof q->items[0]);
        q->items[q->count] = NULL;
        break;
    }
    t->progress.state = state;
    t->progress.result = result;
    t->owner = NULL;
    t->conn = NULL;
}

static void update_ack(vlink_transfer *t) {
    if (t->progress.state == VLINK_TRANSFER_QUEUED) return;
    uint64_t ack = vlink_conn_xfer_acked(t->conn);
    if (ack >= t->base && ack - t->base <= t->progress.submitted)
        t->progress.acknowledged = ack - t->base;
}

void transfer_shutdown(transfer_queue *q) {
    if (q->receiver) receiver_stop(q->receiver, VLINK_E_CLOSED);
    while (q->count) {
        update_ack(q->items[0]);
        detach(q->items[0], VLINK_TRANSFER_FAILED, VLINK_E_CLOSED);
    }
}

void transfer_pump(transfer_queue *q) {
    if (q->receiver && vlink_conn_state(q->receiver->conn) == VLINK_CONN_CLOSED)
        receiver_stop(q->receiver, VLINK_E_CLOSED);
    while (q->count) {
        vlink_transfer *t = q->items[0];
        vlink_transfer_progress *p = &t->progress;
        if (vlink_conn_state(t->conn) == VLINK_CONN_CLOSED) {
            transfer_shutdown(q);
            return;
        }
        if (p->state == VLINK_TRANSFER_QUEUED) {
            const char *err = vlink_conn_xfer_open(t->conn);
            if (err) {
                if (!strcmp(err, "busy")) return;
                detach(t, VLINK_TRANSFER_FAILED, vlink_result_from_reason(err));
                continue;
            }
            t->base = vlink_conn_xfer_acked(t->conn);
            p->state = VLINK_TRANSFER_WRITING;
        }
        update_ack(t);
        if (!vlink_conn_xfer_active(t->conn) && !vlink_conn_xfer_done(t->conn)) {
            detach(t, VLINK_TRANSFER_FAILED, VLINK_E_REJECTED);
            continue;
        }
        if (p->state != VLINK_TRANSFER_DRAINING && p->state != VLINK_TRANSFER_CANCELLING) return;
        if (!vlink_conn_xfer_done(t->conn) || p->acknowledged != p->submitted) return;
        detach(t, p->state == VLINK_TRANSFER_DRAINING ? VLINK_TRANSFER_DONE : VLINK_TRANSFER_CANCELLED,
               VLINK_OK);
    }
}

vlink_result transfer_enqueue(transfer_queue *q, vlink_conn *conn, uint64_t total, vlink_transfer **out) {
    if (q->receiver || q->count == 16 || (!q->count && vlink_conn_xfer_active(conn)))
        return VLINK_E_WOULD_BLOCK;
    vlink_transfer *t = calloc(1, sizeof *t);
    if (!t) return VLINK_E_NO_MEMORY;
    t->owner = q;
    t->conn = conn;
    t->progress.total = total;
    q->items[q->count++] = t;
    *out = t;
    transfer_pump(q);
    return VLINK_OK;
}

vlink_result vlink_transfer_get_progress(const vlink_transfer *t, vlink_transfer_progress *out) {
    if (!t || !out) return VLINK_E_INVALID_ARGUMENT;
    *out = t->progress;
    return VLINK_OK;
}

size_t vlink_transfer_space(const vlink_transfer *t) {
    if (!t || t->progress.state != VLINK_TRANSFER_WRITING ||
        vlink_conn_state(t->conn) != VLINK_CONN_OPEN) return 0;
    uint64_t remaining = t->progress.total - t->progress.submitted;
    size_t n = vlink_conn_xfer_space(t->conn);
    return remaining < n ? (size_t)remaining : n;
}

static vlink_result writable(vlink_transfer *t) {
    if (!t) return VLINK_E_INVALID_ARGUMENT;
    if (!t->owner || vlink_conn_state(t->conn) != VLINK_CONN_OPEN) return VLINK_E_CLOSED;
    if (t->progress.state == VLINK_TRANSFER_QUEUED || t->progress.state == VLINK_TRANSFER_PAUSED)
        return VLINK_E_WOULD_BLOCK;
    return t->progress.state == VLINK_TRANSFER_WRITING ? VLINK_OK : VLINK_E_CLOSED;
}

vlink_result vlink_transfer_write(vlink_transfer *t, const void *data, size_t len) {
    vlink_result r = writable(t);
    if (r) return r;
    if ((!data && len) || len > t->progress.total - t->progress.submitted) return VLINK_E_INVALID_ARGUMENT;
    if (len > vlink_transfer_space(t)) return VLINK_E_WOULD_BLOCK;
    r = vlink_result_from_reason(vlink_conn_xfer_write(t->conn, data, len));
    if (!r) t->progress.submitted += len;
    return r;
}

vlink_result vlink_transfer_finish(vlink_transfer *t) {
    vlink_result r = writable(t);
    if (r) return r;
    if (t->progress.submitted != t->progress.total) return VLINK_E_INVALID_ARGUMENT;
    r = vlink_result_from_reason(vlink_conn_xfer_finish(t->conn));
    if (!r) t->progress.state = VLINK_TRANSFER_DRAINING;
    return r;
}

vlink_result vlink_transfer_pause(vlink_transfer *t) {
    vlink_result r = writable(t);
    if (!r) t->progress.state = VLINK_TRANSFER_PAUSED;
    return r;
}

vlink_result vlink_transfer_resume(vlink_transfer *t) {
    if (!t || t->progress.state != VLINK_TRANSFER_PAUSED) return VLINK_E_INVALID_ARGUMENT;
    if (vlink_conn_state(t->conn) != VLINK_CONN_OPEN) return VLINK_E_CLOSED;
    t->progress.state = VLINK_TRANSFER_WRITING;
    return VLINK_OK;
}

vlink_result vlink_transfer_cancel(vlink_transfer *t) {
    if (!t) return VLINK_E_INVALID_ARGUMENT;
    if (!t->owner || vlink_conn_state(t->conn) != VLINK_CONN_OPEN) return VLINK_E_CLOSED;
    if (t->progress.state == VLINK_TRANSFER_QUEUED) {
        detach(t, VLINK_TRANSFER_CANCELLED, VLINK_OK);
        return VLINK_OK;
    }
    if (t->progress.state != VLINK_TRANSFER_WRITING && t->progress.state != VLINK_TRANSFER_PAUSED)
        return VLINK_E_CLOSED;
    vlink_result r = vlink_result_from_reason(vlink_conn_xfer_finish(t->conn));
    if (!r) t->progress.state = VLINK_TRANSFER_CANCELLING;
    return r;
}

vlink_result vlink_transfer_release(vlink_transfer *t) {
    if (!t) return VLINK_E_INVALID_ARGUMENT;
    if (t->owner) return VLINK_E_WOULD_BLOCK;
    free(t);
    return VLINK_OK;
}
