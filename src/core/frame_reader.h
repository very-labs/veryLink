#ifndef VL_FRAME_READER_H
#define VL_FRAME_READER_H

#include "core/conn.h"
#include <vlink/vlink.h>
#include <stdlib.h>
#include <string.h>

/* One stream reassembly window. A view lives only until the next read on
 * this owner thread. Do not retain a pointer in an event or an app queue. */
typedef struct vl_frame_reader {
    uint8_t *data;
    size_t start, used;
} vl_frame_reader;

/* Wire length includes the type, not the four-byte prefix. SIZE_MAX means
 * no complete view, distinct from a complete zero-byte payload. */
static inline size_t vl_frame_next(vl_frame_reader *r, vlink_conn *conn, uint8_t *type,
                                   const uint8_t **payload) {
    const size_t capacity = VLINK_MESSAGE_MAX + 5u;
    if (!r->data) {
        r->data = malloc(capacity);
        if (!r->data) {
            vlink_conn_close(conn, 0x02, "no-memory");
            return SIZE_MAX;
        }
    }
    for (;;) {
        const uint8_t *p = r->data + r->start;
        if (r->used >= 4) {
            uint32_t len = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                           ((uint32_t)p[2] << 8) | p[3];
            if (!len || len > capacity - 4) {
                vlink_conn_close(conn, 0x03, "bad-message");
                return SIZE_MAX;
            }
            if (r->used >= 4 + len) {
                *type = p[4];
                *payload = p + 5;
                r->used -= 4 + len;
                r->start = r->used ? r->start + 4 + len : 0;
                return len - 1;
            }
        }
        /* Never slide a suffix for each decoded frame. Only a split frame
         * at the end of a full window needs compaction. */
        if (r->start + r->used == capacity) {
            memmove(r->data, p, r->used);
            r->start = 0;
        }
        size_t end = r->start + r->used;
        size_t got = vlink_conn_read(conn, r->data + end, capacity - end);
        if (!got) return SIZE_MAX;
        r->used += got;
    }
}
#endif
