#ifndef VLINK_CORE_TRANSFER_H
#define VLINK_CORE_TRANSFER_H
#include "vlink/transfer.h"
#include "core/conn.h"

typedef struct transfer_queue {
    vlink_receiver *receiver;
    vlink_transfer *items[16];
    size_t count;
} transfer_queue;

vlink_result transfer_enqueue(transfer_queue *queue, vlink_conn *conn, uint64_t total,
                              vlink_transfer **out);
void transfer_pump(transfer_queue *queue);
void transfer_shutdown(transfer_queue *queue);
vlink_result receiver_start(transfer_queue *queue, vlink_conn *conn, uint64_t total,
                            const uint8_t digest[32], const uint8_t *local, vlink_receiver **out);
vlink_result transfer_restore_start(transfer_queue *q, vlink_conn *conn, const uint8_t *local,
                                    const vlink_prefix *prefix, vlink_receiver **rx, vlink_transfer **tx);
#endif
