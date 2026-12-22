#ifndef VLINK_WIRE_FRAME_H
#define VLINK_WIRE_FRAME_H

#include <stddef.h>
#include <stdint.h>

#include "util/buf.h"

/* Frame types (docs/03-protocol.md §2.2). */
enum vlink_frame_type {
    VLINK_FRAME_PADDING = 0x00,
    VLINK_FRAME_HANDSHAKE = 0x01,
    VLINK_FRAME_PING = 0x02,
    VLINK_FRAME_ACK = 0x03,
    VLINK_FRAME_STREAM = 0x04,
    VLINK_FRAME_MAX_DATA = 0x05,
    VLINK_FRAME_MAX_STREAM_DATA = 0x06,
    VLINK_FRAME_DATA_BLOCKED = 0x07,
    VLINK_FRAME_STREAM_DATA_BLOCKED = 0x08,
    VLINK_FRAME_RESET_STREAM = 0x09,
    VLINK_FRAME_STOP_SENDING = 0x0a,
    VLINK_FRAME_NEW_CID = 0x0b,
    VLINK_FRAME_RETIRE_CID = 0x0c,
    VLINK_FRAME_PATH_ADD = 0x0d,
    VLINK_FRAME_PATH_CHALLENGE = 0x0e,
    VLINK_FRAME_PATH_RESPONSE = 0x0f,
    VLINK_FRAME_PATH_STATUS = 0x10,
    VLINK_FRAME_DATAGRAM = 0x11,
    VLINK_FRAME_CONNECTION_CLOSE = 0x12,
    VLINK_FRAME_FEC = 0x13
};

/* STREAM frame flags. */
enum vlink_stream_flags {
    VLINK_STREAM_FIN = 0x01,
    VLINK_STREAM_HAS_OFFSET = 0x02
};

/* DATAGRAM lanes (0 is control and must never appear here). */
enum vlink_lane { VLINK_LANE_REALTIME = 1, VLINK_LANE_TELEMETRY = 2 };

typedef struct vlink_ack_range {
    uint64_t gap; /* packets missing immediately below the previous range */
    uint64_t len; /* extra packets covered by this range (count - 1) */
} vlink_ack_range;

/* ---- writers: append one frame; return 0 on success, -1 on failure ---- */

int vframe_padding(vbuf *b, size_t n);
int vframe_ping(vbuf *b);
int vframe_ack(vbuf *b, uint64_t largest, uint64_t delay_us, const vlink_ack_range *ranges, size_t count);
int vframe_stream(vbuf *b, uint64_t stream_id, uint64_t offset, uint8_t flags, const uint8_t *data,
                  size_t len);
int vframe_max_data(vbuf *b, uint64_t max);
int vframe_data_blocked(vbuf *b, uint64_t limit);
int vframe_max_stream_data(vbuf *b, uint64_t stream_id, uint64_t max);
int vframe_reset_stream(vbuf *b, uint64_t stream_id, uint64_t code, const char *reason);
int vframe_stop_sending(vbuf *b, uint64_t stream_id, uint64_t code);
int vframe_path_add(vbuf *b, uint32_t path_id);
int vframe_path_status(vbuf *b, uint32_t path_id, uint8_t state);
int vframe_path_challenge(vbuf *b, uint64_t data);
int vframe_path_response(vbuf *b, uint64_t data);
int vframe_datagram(vbuf *b, uint8_t lane, uint32_t seq, uint16_t ttl_ms, const uint8_t *data,
                    size_t len);
int vframe_connection_close(vbuf *b, uint16_t code, uint8_t scope, const char *reason);
int vframe_handshake(vbuf *b, uint8_t msg_no, const uint8_t *data, size_t len);

/* ---- reader ---- */

typedef struct vframe_iter {
    const uint8_t *p;
    size_t len;
    size_t pos;
} vframe_iter;

void vframe_iter_init(vframe_iter *it, const uint8_t *p, size_t len);

/*
 * Yields the next frame. PADDING frames are consumed silently (they carry no
 * payload and exist only to pad a packet). Returns 1 when a frame was read,
 * 0 at the end, -1 on a malformed frame. Unknown types are skipped by their
 * explicit length, exactly as the protocol requires.
 */
int vframe_next(vframe_iter *it, uint8_t *type, const uint8_t **payload, size_t *plen);

/*
 * Typed decoders. Each returns 0 on success, -1 when the payload does not
 * have the shape its frame type demands.
 */
int vframe_read_stream(const uint8_t *p, size_t len, uint64_t *stream_id, uint64_t *offset,
                       uint8_t *flags, const uint8_t **data, size_t *data_len);
int vframe_read_ack(const uint8_t *p, size_t len, uint64_t *largest, uint64_t *delay_us,
                    vlink_ack_range *ranges, size_t cap, size_t *count);
int vframe_read_max_stream_data(const uint8_t *p, size_t len, uint64_t *stream_id, uint64_t *max);
int vframe_read_uint(const uint8_t *p, size_t len, uint64_t *v);
int vframe_read_datagram(const uint8_t *p, size_t len, uint8_t *lane, uint32_t *seq, uint16_t *ttl,
                         const uint8_t **data, size_t *data_len);
int vframe_read_reset_stream(const uint8_t *p, size_t len, uint64_t *stream_id, uint64_t *code,
                             const char **reason, size_t *reason_len);
int vframe_read_connection_close(const uint8_t *p, size_t len, uint16_t *code, uint8_t *scope,
                                 const char **reason, size_t *reason_len);

#endif
