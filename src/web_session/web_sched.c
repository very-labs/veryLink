#include "vlink_web_session.h"

#include <stdlib.h>
#include <string.h>

#define VLINK_WEB_DEFAULT_CTRL_BUDGET (2u * 1024u * 1024u)
#define VLINK_WEB_DEFAULT_BULK_BUDGET (4u * 1024u * 1024u)
#define VLINK_WEB_CANCEL_RING_CAP 64u

typedef struct vlink_sched_node {
    struct vlink_sched_node *next;
    vlink_web_priority prio;
    uint8_t lane;
    uint8_t msg_type;
    uint64_t transfer_id;
    size_t len;
    uint8_t *payload;
} vlink_sched_node;

typedef struct vlink_sched_fifo {
    vlink_sched_node *head;
    vlink_sched_node *tail;
} vlink_sched_fifo;

struct vlink_web_sched {
    size_t ctrl_budget_bytes;
    size_t bulk_budget_bytes;
    vlink_sched_fifo queues[3];
    vlink_web_sched_stats stats;
    uint64_t cancelled_ring[VLINK_WEB_CANCEL_RING_CAP];
    size_t cancelled_count;
    size_t cancelled_next;
};

static int sched_is_cancelled(const vlink_web_sched *q, uint64_t transfer_id) {
    size_t idx;
    if (transfer_id == 0u) return 0;
    for (idx = 0u; idx < q->cancelled_count; ++idx) {
        if (q->cancelled_ring[idx] == transfer_id) return 1;
    }
    return 0;
}

static void sched_record_cancelled(vlink_web_sched *q, uint64_t transfer_id) {
    if (transfer_id == 0u || sched_is_cancelled(q, transfer_id)) return;
    q->cancelled_ring[q->cancelled_next] = transfer_id;
    q->cancelled_next = (q->cancelled_next + 1u) % VLINK_WEB_CANCEL_RING_CAP;
    if (q->cancelled_count < VLINK_WEB_CANCEL_RING_CAP) {
        q->cancelled_count += 1u;
    }
}

static void sched_free_node(vlink_sched_node *node) {
    if (!node) return;
    free(node->payload);
    free(node);
}

static void sched_fifo_push(vlink_sched_fifo *fifo, vlink_sched_node *node) {
    node->next = NULL;
    if (!fifo->tail) {
        fifo->head = node;
        fifo->tail = node;
    } else {
        fifo->tail->next = node;
        fifo->tail = node;
    }
}

static vlink_sched_node *sched_fifo_pop(vlink_sched_fifo *fifo) {
    vlink_sched_node *node = fifo->head;
    if (!node) return NULL;
    fifo->head = node->next;
    if (!fifo->head) fifo->tail = NULL;
    node->next = NULL;
    return node;
}

vlink_web_result vlink_web_sched_create(const vlink_web_sched_options *opts,
                                        vlink_web_sched **out) {
    vlink_web_sched *q;
    if (!out) return VLINK_WEB_ERR_INVALID_ARG;
    *out = NULL;
    q = (vlink_web_sched *)calloc(1, sizeof(*q));
    if (!q) return VLINK_WEB_ERR_INVALID_ARG;
    q->ctrl_budget_bytes = (opts && opts->ctrl_budget_bytes > 0u)
                               ? opts->ctrl_budget_bytes
                               : VLINK_WEB_DEFAULT_CTRL_BUDGET;
    q->bulk_budget_bytes = (opts && opts->bulk_budget_bytes > 0u)
                               ? opts->bulk_budget_bytes
                               : VLINK_WEB_DEFAULT_BULK_BUDGET;
    *out = q;
    return VLINK_WEB_OK;
}

void vlink_web_sched_destroy(vlink_web_sched *q) {
    size_t qi;
    if (!q) return;
    for (qi = 0u; qi < 3u; ++qi) {
        vlink_sched_node *cur = q->queues[qi].head;
        while (cur) {
            vlink_sched_node *nxt = cur->next;
            sched_free_node(cur);
            cur = nxt;
        }
    }
    free(q);
}

vlink_web_result vlink_web_sched_enqueue(vlink_web_sched *q,
                                         vlink_web_priority prio,
                                         uint8_t lane,
                                         uint8_t msg_type,
                                         uint64_t transfer_id,
                                         const uint8_t *payload,
                                         size_t payload_len) {
    vlink_sched_node *node;
    int is_bulk;
    if (!q) return VLINK_WEB_ERR_INVALID_ARG;
    if (prio != VLINK_WEB_PRIO_CRITICAL &&
        prio != VLINK_WEB_PRIO_CONTROL &&
        prio != VLINK_WEB_PRIO_BULK) {
        return VLINK_WEB_ERR_INVALID_ARG;
    }
    if (payload_len > 0u && !payload) return VLINK_WEB_ERR_INVALID_ARG;
    if (payload_len > VLINK_WEB_MAX_PAYLOAD) return VLINK_WEB_ERR_FRAME_LIMIT;
    if (transfer_id != 0u && sched_is_cancelled(q, transfer_id)) {
        return VLINK_WEB_ERR_CANCELLED;
    }

    is_bulk = (prio == VLINK_WEB_PRIO_BULK);
    if (is_bulk) {
        if (q->stats.bulk_paused || q->stats.bulk_queued_frames >= VLINK_WEB_SCHED_MAX_FRAMES ||
            payload_len > q->bulk_budget_bytes ||
            q->stats.bulk_queued_bytes > q->bulk_budget_bytes - payload_len) {
            q->stats.bulk_budget_rejections += 1u;
            return VLINK_WEB_ERR_WOULD_BLOCK;
        }
    } else {
        if (q->stats.ctrl_queued_frames >= VLINK_WEB_SCHED_MAX_FRAMES || payload_len > q->ctrl_budget_bytes ||
            q->stats.ctrl_queued_bytes > q->ctrl_budget_bytes - payload_len) {
            return VLINK_WEB_ERR_WOULD_BLOCK;
        }
    }

    node = (vlink_sched_node *)calloc(1, sizeof(*node));
    if (!node) return VLINK_WEB_ERR_WOULD_BLOCK;
    if (payload_len > 0u) {
        node->payload = (uint8_t *)malloc(payload_len);
        if (!node->payload) {
            free(node);
            return VLINK_WEB_ERR_WOULD_BLOCK;
        }
        memcpy(node->payload, payload, payload_len);
    }
    node->prio = prio;
    node->lane = lane;
    node->msg_type = msg_type;
    node->transfer_id = transfer_id;
    node->len = payload_len;

    sched_fifo_push(&q->queues[(size_t)prio], node);
    if (is_bulk) {
        q->stats.bulk_queued_bytes += payload_len;
        q->stats.bulk_queued_frames += 1u;
    } else {
        q->stats.ctrl_queued_bytes += payload_len;
        q->stats.ctrl_queued_frames += 1u;
    }
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_sched_pop_sealed(vlink_web_sched *q,
                                            vlink_web_session *sess,
                                            uint8_t *out_frame,
                                            size_t out_cap,
                                            size_t *out_len,
                                            vlink_web_priority *out_prio,
                                            uint64_t *out_transfer_id) {
    int chosen = -1;
    vlink_sched_node *head;
    vlink_sched_node *node;
    vlink_web_result sr;
    size_t needed;

    if (!q || !sess || !out_frame || !out_len) return VLINK_WEB_ERR_INVALID_ARG;
    *out_len = 0u;
    if (!vlink_web_session_is_ready(sess)) {
        return vlink_web_session_is_closed(sess) ? VLINK_WEB_ERR_CLOSED : VLINK_WEB_ERR_STATE;
    }

    if (q->queues[VLINK_WEB_PRIO_CRITICAL].head) {
        chosen = (int)VLINK_WEB_PRIO_CRITICAL;
    } else if (q->queues[VLINK_WEB_PRIO_CONTROL].head) {
        chosen = (int)VLINK_WEB_PRIO_CONTROL;
    } else if (!q->stats.bulk_paused && q->queues[VLINK_WEB_PRIO_BULK].head) {
        chosen = (int)VLINK_WEB_PRIO_BULK;
    } else {
        return VLINK_WEB_ERR_WOULD_BLOCK;
    }

    head = q->queues[chosen].head;
    needed = head->len + VLINK_WEB_DATA_OVERHEAD;
    if (out_cap < needed) {
        *out_len = needed;
        return VLINK_WEB_ERR_BUFFER_TOO_SMALL;
    }

    /* Seal while peeking head so a seal error never discards the queued frame. */
    sr = vlink_web_session_seal(sess, head->lane, head->msg_type,
                                head->payload, head->len,
                                out_frame, out_cap, out_len);
    if (sr != VLINK_WEB_OK) {
        return sr;
    }

    node = sched_fifo_pop(&q->queues[chosen]);
    if (chosen == (int)VLINK_WEB_PRIO_BULK) {
        q->stats.bulk_queued_bytes -= node->len;
        q->stats.bulk_queued_frames -= 1u;
        q->stats.bulk_frames_sent += 1u;
    } else {
        if (q->stats.bulk_queued_frames > 0u) {
            q->stats.ctrl_preemptions += 1u;
        }
        q->stats.ctrl_queued_bytes -= node->len;
        q->stats.ctrl_queued_frames -= 1u;
        q->stats.ctrl_frames_sent += 1u;
    }
    if (out_prio) *out_prio = node->prio;
    if (out_transfer_id) *out_transfer_id = node->transfer_id;
    sched_free_node(node);
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_sched_cancel_transfer(vlink_web_sched *q,
                                                 uint64_t transfer_id,
                                                 size_t *out_dropped_frames,
                                                 size_t *out_dropped_bytes) {
    vlink_sched_fifo *bulk;
    vlink_sched_node *prev = NULL;
    vlink_sched_node *cur;
    size_t dropped_frames = 0u;
    size_t dropped_bytes = 0u;
    int already;

    if (!q || transfer_id == 0u) return VLINK_WEB_ERR_INVALID_ARG;
    already = sched_is_cancelled(q, transfer_id);
    sched_record_cancelled(q, transfer_id);

    bulk = &q->queues[VLINK_WEB_PRIO_BULK];
    cur = bulk->head;
    while (cur) {
        vlink_sched_node *nxt = cur->next;
        if (cur->transfer_id == transfer_id) {
            if (prev) prev->next = nxt;
            else bulk->head = nxt;
            if (cur == bulk->tail) bulk->tail = prev;
            q->stats.bulk_queued_bytes -= cur->len;
            q->stats.bulk_queued_frames -= 1u;
            dropped_frames += 1u;
            dropped_bytes += cur->len;
            sched_free_node(cur);
        } else {
            prev = cur;
        }
        cur = nxt;
    }

    q->stats.bulk_bytes_cancelled += dropped_bytes;
    if (!already || dropped_frames > 0u) {
        q->stats.transfers_cancelled += 1u;
    }
    if (out_dropped_frames) *out_dropped_frames = dropped_frames;
    if (out_dropped_bytes) *out_dropped_bytes = dropped_bytes;
    return VLINK_WEB_OK;
}

vlink_web_result vlink_web_sched_set_bulk_paused(vlink_web_sched *q, int paused) {
    if (!q) return VLINK_WEB_ERR_INVALID_ARG;
    q->stats.bulk_paused = paused ? 1 : 0;
    return VLINK_WEB_OK;
}

int vlink_web_sched_has_ready(const vlink_web_sched *q) {
    if (!q) return 0;
    if (q->queues[VLINK_WEB_PRIO_CRITICAL].head) return 1;
    if (q->queues[VLINK_WEB_PRIO_CONTROL].head) return 1;
    if (!q->stats.bulk_paused && q->queues[VLINK_WEB_PRIO_BULK].head) return 1;
    return 0;
}

vlink_web_result vlink_web_sched_stats_get(const vlink_web_sched *q,
                                           vlink_web_sched_stats *out) {
    if (!q || !out) return VLINK_WEB_ERR_INVALID_ARG;
    *out = q->stats;
    return VLINK_WEB_OK;
}
