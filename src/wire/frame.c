#include "wire/frame.h"

#include <string.h>

#include "util/varint.h"

static size_t varint_len(uint64_t v) { return vlink_varint_size(v); }

static int put_varint(vbuf *b, uint64_t v) {
    uint8_t tmp[8];
    size_t n;
    if (vlink_varint_write(tmp, sizeof tmp, v, &n) != 0) return -1;
    return vbuf_put(b, tmp, n);
}

static int begin(vbuf *b, uint8_t type, size_t payload_len) {
    if (payload_len > VLINK_VARINT_MAX) return -1;
    if (vbuf_u8(b, type) != 0) return -1;
    return put_varint(b, (uint64_t)payload_len);
}

int vframe_padding(vbuf *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (vbuf_u8(b, VLINK_FRAME_PADDING) != 0) return -1;
    }
    return 0;
}

int vframe_ping(vbuf *b) { return begin(b, VLINK_FRAME_PING, 0); }

int vframe_ack(vbuf *b, uint64_t largest, uint64_t delay_us, const vlink_ack_range *ranges,
               size_t count) {
    size_t i;
    size_t payload;

    payload = varint_len(largest) + varint_len(delay_us) + varint_len(count);
    for (i = 0; i < count; i++) {
        payload += varint_len(ranges[i].gap) + varint_len(ranges[i].len);
    }

    if (begin(b, VLINK_FRAME_ACK, payload) != 0) return -1;
    if (put_varint(b, largest) != 0) return -1;
    if (put_varint(b, delay_us) != 0) return -1;
    if (put_varint(b, (uint64_t)count) != 0) return -1;
    for (i = 0; i < count; i++) {
        if (put_varint(b, ranges[i].gap) != 0) return -1;
        if (put_varint(b, ranges[i].len) != 0) return -1;
    }
    return 0;
}

int vframe_stream(vbuf *b, uint64_t stream_id, uint64_t offset, uint8_t flags,
                  const uint8_t *data, size_t len) {
    size_t payload = varint_len(stream_id) + varint_len(offset) + 1 + len;

    if (len > VLINK_VARINT_MAX) return -1;
    if (begin(b, VLINK_FRAME_STREAM, payload) != 0) return -1;
    if (put_varint(b, stream_id) != 0) return -1;
    if (put_varint(b, offset) != 0) return -1;
    /* The offset field is always present in v3, so the bit is always set. */
    if (vbuf_u8(b, (uint8_t)(flags | VLINK_STREAM_HAS_OFFSET)) != 0) return -1;
    return vbuf_put(b, data, len);
}

int vframe_max_data(vbuf *b, uint64_t max) {
    if (begin(b, VLINK_FRAME_MAX_DATA, varint_len(max)) != 0) return -1;
    return put_varint(b, max);
}

int vframe_data_blocked(vbuf *b, uint64_t limit) {
    if (begin(b, VLINK_FRAME_DATA_BLOCKED, varint_len(limit)) != 0) return -1;
    return put_varint(b, limit);
}

int vframe_max_stream_data(vbuf *b, uint64_t stream_id, uint64_t max) {
    if (begin(b, VLINK_FRAME_MAX_STREAM_DATA, varint_len(stream_id) + varint_len(max)) != 0) return -1;
    if (put_varint(b, stream_id) != 0) return -1;
    return put_varint(b, max);
}

int vframe_reset_stream(vbuf *b, uint64_t stream_id, uint64_t code, const char *reason) {
    size_t reason_len = reason ? strlen(reason) : 0;
    size_t payload = varint_len(stream_id) + varint_len(code) + reason_len;

    if (begin(b, VLINK_FRAME_RESET_STREAM, payload) != 0) return -1;
    if (put_varint(b, stream_id) != 0) return -1;
    if (put_varint(b, code) != 0) return -1;
    return vbuf_put(b, reason, reason_len);
}

int vframe_stop_sending(vbuf *b, uint64_t stream_id, uint64_t code) {
    if (begin(b, VLINK_FRAME_STOP_SENDING, varint_len(stream_id) + varint_len(code)) != 0) return -1;
    if (put_varint(b, stream_id) != 0) return -1;
    return put_varint(b, code);
}

int vframe_path_add(vbuf *b, uint32_t path_id) {
    if (begin(b, VLINK_FRAME_PATH_ADD, 4) != 0) return -1;
    return vbuf_u32(b, path_id);
}

int vframe_path_status(vbuf *b, uint32_t path_id, uint8_t state) {
    if (begin(b, VLINK_FRAME_PATH_STATUS, 5) != 0) return -1;
    if (vbuf_u32(b, path_id) != 0) return -1;
    return vbuf_u8(b, state);
}

int vframe_path_challenge(vbuf *b, uint64_t data) {
    if (begin(b, VLINK_FRAME_PATH_CHALLENGE, 8) != 0) return -1;
    return vbuf_u64(b, data);
}

int vframe_path_response(vbuf *b, uint64_t data) {
    if (begin(b, VLINK_FRAME_PATH_RESPONSE, 8) != 0) return -1;
    return vbuf_u64(b, data);
}

int vframe_datagram(vbuf *b, uint8_t lane, uint32_t seq, uint16_t ttl_ms, const uint8_t *data,
                    size_t len) {
    size_t payload = 1 + 4 + 2 + len;

    if (len > VLINK_VARINT_MAX) return -1;
    if (begin(b, VLINK_FRAME_DATAGRAM, payload) != 0) return -1;
    if (vbuf_u8(b, lane) != 0) return -1;
    if (vbuf_u32(b, seq) != 0) return -1;
    if (vbuf_u16(b, ttl_ms) != 0) return -1;
    return vbuf_put(b, data, len);
}

int vframe_connection_close(vbuf *b, uint16_t code, uint8_t scope, const char *reason) {
    size_t reason_len = reason ? strlen(reason) : 0;
    size_t payload = 2 + 1 + reason_len;

    if (begin(b, VLINK_FRAME_CONNECTION_CLOSE, payload) != 0) return -1;
    if (vbuf_u16(b, code) != 0) return -1;
    if (vbuf_u8(b, scope) != 0) return -1;
    return vbuf_put(b, reason, reason_len);
}

int vframe_handshake(vbuf *b, uint8_t msg_no, const uint8_t *data, size_t len) {
    if (len > VLINK_VARINT_MAX) return -1;
    if (begin(b, VLINK_FRAME_HANDSHAKE, 1 + len) != 0) return -1;
    if (vbuf_u8(b, msg_no) != 0) return -1;
    return vbuf_put(b, data, len);
}

/* ---- reader ---- */

static int frame_is_known(uint8_t t) {
    /* Frames this build knows how to act on. Anything else is skipped by its
     * explicit length so a newer peer can add frame types (03 §2.2). */
    /* PADDING is 0, so only the upper bound is meaningful on a uint8_t. */
    return t <= VLINK_FRAME_FEC;
}

void vframe_iter_init(vframe_iter *it, const uint8_t *p, size_t len) {
    it->p = p;
    it->len = len;
    it->pos = 0;
}

int vframe_next(vframe_iter *it, uint8_t *type, const uint8_t **payload, size_t *plen) {
    while (it->pos < it->len) {
        uint8_t t = it->p[it->pos];
        uint64_t len = 0;
        size_t n = 0;

        it->pos++;
        if (t == VLINK_FRAME_PADDING) {
            /* No length field: each zero byte is one empty frame. */
            continue;
        }
        if (vlink_varint_read(it->p + it->pos, it->len - it->pos, &len, &n) != 0) return -1;
        it->pos += n;
        if (len > it->len - it->pos) return -1;
        if (!frame_is_known(t)) {
            it->pos += (size_t)len;
            continue;
        }
        *type = t;
        *payload = it->p + it->pos;
        *plen = (size_t)len;
        it->pos += (size_t)len;
        return 1;
    }
    return 0;
}

int vframe_read_stream(const uint8_t *p, size_t len, uint64_t *stream_id, uint64_t *offset,
                       uint8_t *flags, const uint8_t **data, size_t *data_len) {
    size_t n = 0;
    size_t pos = 0;

    if (vlink_varint_read(p + pos, len - pos, stream_id, &n) != 0) return -1;
    pos += n;
    if (vlink_varint_read(p + pos, len - pos, offset, &n) != 0) return -1;
    pos += n;
    if (pos >= len) return -1;
    *flags = p[pos++];
    if ((*flags & VLINK_STREAM_HAS_OFFSET) == 0) return -1;
    if (data) *data = p + pos;
    if (data_len) *data_len = len - pos;
    return 0;
}

int vframe_read_ack(const uint8_t *p, size_t len, uint64_t *largest, uint64_t *delay_us,
                    vlink_ack_range *ranges, size_t cap, size_t *count) {
    size_t pos = 0;
    size_t n = 0;
    uint64_t c = 0;
    size_t i;
    uint64_t prev_low;

    if (vlink_varint_read(p + pos, len - pos, largest, &n) != 0) return -1;
    pos += n;
    if (vlink_varint_read(p + pos, len - pos, delay_us, &n) != 0) return -1;
    pos += n;
    if (vlink_varint_read(p + pos, len - pos, &c, &n) != 0) return -1;
    pos += n;
    if (c == 0 || c > cap || c > 64) return -1;

    prev_low = *largest;
    for (i = 0; i < (size_t)c; i++) {
        uint64_t gap = 0;
        uint64_t extra = 0;
        uint64_t high;
        uint64_t low;

        if (vlink_varint_read(p + pos, len - pos, &gap, &n) != 0) return -1;
        pos += n;
        if (vlink_varint_read(p + pos, len - pos, &extra, &n) != 0) return -1;
        pos += n;

        if (i == 0) {
            /* The first range starts at `largest`; its gap must be zero. */
            if (gap != 0) return -1;
            high = *largest;
        } else {
            /* gap counts the missing packets between the previous range's
             * low end and this range's high end (docs/03 §2.2). */
            if (gap + 1 > prev_low) return -1;
            high = prev_low - gap - 1;
        }
        if (extra > high) return -1;
        low = high - extra;

        ranges[i].gap = gap;
        ranges[i].len = extra;
        prev_low = low;
    }
    *count = (size_t)c;
    return 0;
}

int vframe_read_uint(const uint8_t *p, size_t len, uint64_t *v) {
    return vlink_varint_read(p, len, v, NULL);
}

int vframe_read_max_stream_data(const uint8_t *p, size_t len, uint64_t *stream_id, uint64_t *max) {
    size_t n = 0;
    size_t pos = 0;

    if (vlink_varint_read(p + pos, len - pos, stream_id, &n) != 0) return -1;
    pos += n;
    return vlink_varint_read(p + pos, len - pos, max, &n);
}

int vframe_read_datagram(const uint8_t *p, size_t len, uint8_t *lane, uint32_t *seq, uint16_t *ttl,
                         const uint8_t **data, size_t *data_len) {
    if (len < 7) return -1;
    *lane = p[0];
    *seq = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 8) | p[4];
    *ttl = (uint16_t)(((uint16_t)p[5] << 8) | p[6]);
    if (data) *data = p + 7;
    if (data_len) *data_len = len - 7;
    return 0;
}

int vframe_read_reset_stream(const uint8_t *p, size_t len, uint64_t *stream_id, uint64_t *code,
                             const char **reason, size_t *reason_len) {
    size_t n = 0;
    size_t pos = 0;

    if (vlink_varint_read(p + pos, len - pos, stream_id, &n) != 0) return -1;
    pos += n;
    if (vlink_varint_read(p + pos, len - pos, code, &n) != 0) return -1;
    pos += n;
    if (reason) *reason = (const char *)(p + pos);
    if (reason_len) *reason_len = len - pos;
    return 0;
}

int vframe_read_connection_close(const uint8_t *p, size_t len, uint16_t *code, uint8_t *scope,
                                 const char **reason, size_t *reason_len) {
    if (len < 3) return -1;
    *code = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    *scope = p[2];
    if (reason) *reason = (const char *)(p + 3);
    if (reason_len) *reason_len = len - 3;
    return 0;
}
