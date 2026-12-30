#include "vlink_ipc_outbox.h"
#if !defined(_WIN32)
#include "lease.h"
#endif
#include <stdlib.h>
#include <string.h>

typedef struct queued_frame {
    struct queued_frame *next;
    uint64_t transfer;
    uint32_t len;
    uint8_t lane, type;
} queued_frame;

typedef struct frame_list {
    queued_frame *head, *tail;
    size_t budget, used;
} frame_list;

struct vlink_ipc_outbox {
    vlink_ipc_conn *conn;
    frame_list control, bulk;
    int paused;
};

static void discard(frame_list *list, queued_frame *prev, queued_frame *item) {
    if (prev) prev->next = item->next;
    else list->head = item->next;
    if (list->tail == item) list->tail = prev;
    list->used -= sizeof(*item) + item->len;
    free(item);
}

vlink_ipc_outbox *vlink_ipc_outbox_create(vlink_ipc_conn *conn, size_t control, size_t bulk) {
    vlink_ipc_peer_cred peer;
    if (control < sizeof(queued_frame) || bulk < sizeof(queued_frame) || !conn ||
        vlink_ipc_peer_credentials(conn, &peer) != 0 || !peer.verified) return NULL;
    vlink_ipc_outbox *q = (vlink_ipc_outbox *)calloc(1, sizeof(*q));
    if (q) {
#if !defined(_WIN32)
        if (vl_ipc_use_legacy(conn)) { free(q); return NULL; }
#endif
        q->conn = conn;
        q->control.budget = control;
        q->bulk.budget = bulk;
    }
    return q;
}

void vlink_ipc_outbox_destroy(vlink_ipc_outbox *q) {
    if (!q) return;
    while (q->control.head) discard(&q->control, NULL, q->control.head);
    while (q->bulk.head) discard(&q->bulk, NULL, q->bulk.head);
    free(q);
}

size_t vlink_ipc_outbox_bytes(const vlink_ipc_outbox *q, uint8_t lane) {
    if (!q) return 0;
    if (lane == VLINK_IPC_CONTROL) return q->control.used;
    return lane == VLINK_IPC_BULK ? q->bulk.used : 0;
}

int vlink_ipc_outbox_writable(const vlink_ipc_outbox *q, uint8_t lane, uint32_t len) {
    if (!q || !q->conn || len > VLINK_IPC_MAX_FRAME) return 0;
    if (lane != VLINK_IPC_CONTROL && (lane != VLINK_IPC_BULK || q->paused)) return 0;
    const frame_list *list = lane == VLINK_IPC_CONTROL ? &q->control : &q->bulk;
    return sizeof(queued_frame) + len <= list->budget - list->used;
}

int vlink_ipc_outbox_enqueue(vlink_ipc_outbox *q, uint8_t lane, uint8_t type,
                             uint64_t transfer, const void *data, uint32_t len) {
    if (!q || !q->conn || (len && !data) || len > VLINK_IPC_MAX_FRAME ||
        (lane != VLINK_IPC_CONTROL && lane != VLINK_IPC_BULK) ||
        (lane == VLINK_IPC_CONTROL ? transfer != 0 : transfer == 0)) return -1;
    frame_list *list = lane == VLINK_IPC_CONTROL ? &q->control : &q->bulk;
    if (sizeof(queued_frame) + len > list->budget) return -1;
    if (!vlink_ipc_outbox_writable(q, lane, len)) return -2;
    queued_frame *item = (queued_frame *)malloc(sizeof(*item) + len);
    if (!item) return -2;
    item->next = NULL;
    item->transfer = transfer;
    item->len = len;
    item->lane = lane;
    item->type = type;
    if (len) memcpy(item + 1, data, len);
    if (list->tail) list->tail->next = item;
    else list->head = item;
    list->tail = item;
    list->used += sizeof(*item) + len;
    return 0;
}

int vlink_ipc_outbox_enqueue_chunks(vlink_ipc_outbox *q, uint8_t type, uint64_t transfer,
                                    const void *data, uint32_t len, uint32_t chunk_bytes) {
    if (!q || !q->conn || !transfer || (len && !data) || len > VLINK_IPC_MAX_FRAME ||
        chunk_bytes < 4096 || chunk_bytes > VLINK_IPC_MAX_FRAME) return -1;
    uint32_t count = len ? (len - 1) / chunk_bytes + 1 : 1;
    size_t charge = len + count * sizeof(queued_frame);
    if (charge > q->bulk.budget) return -1;
    if (q->paused || charge > q->bulk.budget - q->bulk.used) return -2;
    /* Stage a detached list: even allocation failure cannot leave a prefix. */
    vlink_ipc_outbox tmp = {0};
    tmp.conn = q->conn;
    tmp.bulk.budget = charge;
    for (uint32_t i = 0, off = 0; i < count; ++i) {
        uint32_t n = len - off < chunk_bytes ? len - off : chunk_bytes;
        const void *part = n ? (const uint8_t *)data + off : NULL;
        int rc = vlink_ipc_outbox_enqueue(&tmp, VLINK_IPC_BULK, type, transfer, part, n);
        if (rc) {
            while (tmp.bulk.head) discard(&tmp.bulk, NULL, tmp.bulk.head);
            return rc;
        }
        off += n;
    }
    if (q->bulk.tail) q->bulk.tail->next = tmp.bulk.head;
    else q->bulk.head = tmp.bulk.head;
    q->bulk.tail = tmp.bulk.tail;
    q->bulk.used += tmp.bulk.used;
    return 0;
}

int vlink_ipc_outbox_step(vlink_ipc_outbox *q, int timeout_ms) {
    if (!q || !q->conn) return -1;
    frame_list *list = q->control.head ? &q->control : &q->bulk;
    queued_frame *item = list->head;
    if (!item || (q->paused && list == &q->bulk)) return 0;
    int rc = vlink_ipc_send_frame(q->conn, item->lane, item->type, item + 1, item->len, timeout_ms);
    if (rc == -2) return -2;
    if (rc != 0) {
        q->conn = NULL;
        return -1;
    }
    discard(list, NULL, item);
    return 1;
}

void vlink_ipc_outbox_pause_bulk(vlink_ipc_outbox *q, int paused) {
    if (q) q->paused = paused != 0;
}

size_t vlink_ipc_outbox_cancel(vlink_ipc_outbox *q, uint64_t transfer) {
    if (!q || !transfer) return 0;
    size_t count = 0;
    queued_frame *prev = NULL, *item = q->bulk.head;
    while (item) {
        queued_frame *next = item->next;
        if (item->transfer == transfer) {
            discard(&q->bulk, prev, item);
            ++count;
        } else prev = item;
        item = next;
    }
    return count;
}
