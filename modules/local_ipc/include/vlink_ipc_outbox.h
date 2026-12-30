#ifndef VLINK_IPC_OUTBOX_H
#define VLINK_IPC_OUTBOX_H
#include "vlink_local_ipc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vlink_ipc_outbox vlink_ipc_outbox;
enum { VLINK_IPC_CONTROL = 1, VLINK_IPC_BULK = 3 };

/* One serialized writer, bound to one verified connection. Destroy before closing
 * the borrowed connection. Budgets count payload and per-message storage. */
vlink_ipc_outbox *vlink_ipc_outbox_create(vlink_ipc_conn *conn, size_t control, size_t bulk);
void vlink_ipc_outbox_destroy(vlink_ipc_outbox *q);
size_t vlink_ipc_outbox_bytes(const vlink_ipc_outbox *q, uint8_t lane);
int vlink_ipc_outbox_writable(const vlink_ipc_outbox *q, uint8_t lane, uint32_t len);

/* 0: copied, -2: backpressure, -1: invalid or disconnected. Transfer IDs
 * must be nonzero for bulk, zero for control. FIFO within each lane. */
int vlink_ipc_outbox_enqueue(vlink_ipc_outbox *q, uint8_t lane, uint8_t type,
                             uint64_t transfer, const void *data, uint32_t len);
/* Enqueue a whole bulk run (up to MAX_FRAME) or nothing. chunk_bytes must
 * be 4096..MAX_FRAME. Each chunk is a separate, ordinary bulk frame with
 * the same type; transfer is a local cancellation key, NOT a wire header.
 * Supply application-level transfer metadata/reassembly where needed.
 * Pending controls can preempt between chunks, never inside a frame. */
int vlink_ipc_outbox_enqueue_chunks(vlink_ipc_outbox *q, uint8_t type, uint64_t transfer,
                                    const void *data, uint32_t len, uint32_t chunk_bytes);
/* One frame, control first. 1: sent, 0: idle, -2: retry later, -1: reconnect. */
int vlink_ipc_outbox_step(vlink_ipc_outbox *q, int timeout_ms);
void vlink_ipc_outbox_pause_bulk(vlink_ipc_outbox *q, int paused);
/* Discard only queued bulk frames. The caller also stops that producer. */
size_t vlink_ipc_outbox_cancel(vlink_ipc_outbox *q, uint64_t transfer);

#ifdef __cplusplus
}
#endif
#endif
