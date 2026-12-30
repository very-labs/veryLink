#include "internal.h"
#include <stdlib.h>
#include <string.h>

/* A consumed frame may move to a small equal-size free list. An enqueue
 * transfers one back at identical cost, or drops the list BEFORE allocating.
 * Thus queued + cached frames fit both admission limits without reserving
 * any extra storage or charging spare frames against the caller's credits. */
enum { REUSE_MAX = 256, REUSE_FRAMES = 4, REUSE_BYTES = 320 };

static void drop_spares(vlink_app_session *s) {
    while (s->tx.spare) {
        vl_app_frame *f = s->tx.spare;
        s->tx.spare = f->next;
        free(f);
    }
    s->spare_count = 0;
}

vlink_result vl_app_enqueue(vlink_app_session *s, const void *data, size_t len) {
    if ((!data && len) || len > s->status.max_message) return VLINK_E_INVALID_ARGUMENT;
    const size_t charge = sizeof(vl_app_frame) + len;
    if (s->status.queued_frames >= s->opt.max_pending_frames ||
        charge > s->opt.tx_bytes - s->status.queued_bytes) return VLINK_E_WOULD_BLOCK;

    vl_app_queue *q = &s->tx;
    vl_app_frame *f = q->spare;
    if (f && f->len == len) {
        q->spare = f->next;
        --s->spare_count;
    } else {
        if (f) drop_spares(s);
        f = malloc(charge);
        if (!f) return VLINK_E_NO_MEMORY;
        f->len = (uint32_t)len;
    }
    f->next = NULL;
    if (len) memcpy(f + 1, data, len);
    if (q->last) q->last->next = f;
    else q->first = f;
    q->last = f;
    ++s->status.queued_frames;
    s->status.queued_bytes += charge;
    return VLINK_OK;
}

/* A partial socket write never calls consume: the head remains stable until
 * its last byte is accepted, even if another producer call appends a frame. */
void vl_app_consume(vlink_app_session *s) {
    vl_app_queue *q = &s->tx;
    vl_app_frame *f = q->first;
    q->first = f->next;
    if (!q->first) q->last = NULL;
    --s->status.queued_frames;
    const size_t charge = sizeof *f + f->len;
    s->status.queued_bytes -= charge;
    if (f->len <= REUSE_MAX && s->spare_count < REUSE_FRAMES &&
        (!q->spare || q->spare->len == f->len) && (s->spare_count + 1u) * charge <= REUSE_BYTES) {
        f->next = q->spare;
        q->spare = f;
        ++s->spare_count;
    } else {
        free(f);
    }
}

void vl_app_discard(vlink_app_session *s) {
    while (s->tx.first) vl_app_consume(s);
    drop_spares(s);
}
