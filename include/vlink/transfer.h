#ifndef VLINK_TRANSFER_H
#define VLINK_TRANSFER_H
#include <stddef.h>
#include <stdint.h>
#include "error.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vlink_session;
typedef struct vlink_transfer vlink_transfer;
typedef enum vlink_transfer_state {
    VLINK_TRANSFER_QUEUED = 0,
    VLINK_TRANSFER_WRITING = 1,
    VLINK_TRANSFER_PAUSED = 2,
    VLINK_TRANSFER_DRAINING = 3,
    VLINK_TRANSFER_CANCELLING = 4,
    VLINK_TRANSFER_DONE = 5,
    VLINK_TRANSFER_CANCELLED = 6,
    VLINK_TRANSFER_FAILED = 7
} vlink_transfer_state;

typedef struct vlink_transfer_progress {
    vlink_transfer_state state;
    vlink_result result;
    uint64_t total, submitted, acknowledged;
} vlink_transfer_progress;

/* Local sender tasks, FIFO on the session's single bulk stream (16 pending).
 * Coordinate lengths and direction with the receiver separately. DONE means
 * transport ACK of all bytes and FIN, not durable storage by the application.
 * Caller owns the handle; release after a terminal state, even on node close. */
vlink_result vlink_transfer_create(struct vlink_session *session, uint64_t total, vlink_transfer **out);
vlink_result vlink_transfer_get_progress(const vlink_transfer *task, vlink_transfer_progress *out);
/* All or nothing. Split large writes using space. Finish requires exactly total. */
size_t vlink_transfer_space(const vlink_transfer *task);
vlink_result vlink_transfer_write(vlink_transfer *task, const void *data, size_t len);
vlink_result vlink_transfer_finish(vlink_transfer *task);
/* Pause blocks new writes only. Active cancellation drains the submitted
 * prefix with FIN. Queued cancellation does not touch the wire. */
vlink_result vlink_transfer_pause(vlink_transfer *task);
vlink_result vlink_transfer_resume(vlink_transfer *task);
vlink_result vlink_transfer_cancel(vlink_transfer *task);
vlink_result vlink_transfer_release(vlink_transfer *task);

/* Register before the peer sends. Exchange total and the trusted BLAKE2b-256
 * digest separately. Do not start another stream before receiver completion.
 * Returned bytes are provisional: commit only after verified EOF (OK, len=0).
 * On error/abandonment discard provisional output and close the session before
 * reusing bulk. Releasing a receiver never sends cancellation to the peer. */
typedef struct vlink_receiver vlink_receiver;
vlink_result vlink_transfer_digest(const void *data, size_t len, uint8_t digest[32]);
vlink_result vlink_receiver_create(struct vlink_session *session, uint64_t total,
                                   const uint8_t digest[32], vlink_receiver **out);
vlink_result vlink_receiver_read(vlink_receiver *receiver, void *buf, size_t cap, size_t *len);
uint64_t vlink_receiver_bytes(const vlink_receiver *receiver);
void vlink_receiver_release(vlink_receiver *receiver);

/* V1 checkpoint: fixed byte encoding, not a serialized hash context. Save only
 * after persisting the bytes returned by read. Exchange over an authenticated
 * channel. Each side independently replays its local prefix in bounded chunks
 * before starting the suffix. total and digest must come from trusted metadata. */
typedef struct vlink_checkpoint { uint8_t bytes[148]; } vlink_checkpoint;
typedef struct vlink_prefix vlink_prefix;
vlink_result vlink_receiver_checkpoint(const vlink_receiver *receiver, vlink_checkpoint *out);
vlink_result vlink_prefix_create(const vlink_checkpoint *checkpoint, uint64_t total,
                                const uint8_t digest[32], vlink_prefix **out);
uint64_t vlink_prefix_offset(const vlink_prefix *prefix);
vlink_result vlink_prefix_update(vlink_prefix *prefix, const void *data, size_t len);
void vlink_prefix_release(vlink_prefix *prefix);
/* Use a fresh session with the same device identities and direction. The
 * receiver counts the whole object; sender progress covers the suffix only.
 * Prefix objects can be released immediately after these calls. */
vlink_result vlink_receiver_restore(struct vlink_session *session, const vlink_prefix *prefix,
                                    vlink_receiver **out);
vlink_result vlink_transfer_restore(struct vlink_session *session, const vlink_prefix *prefix,
                                    vlink_transfer **out);

#ifdef __cplusplus
}
#endif
#endif
