#include "wire/packet.h"

#include <string.h>

#include "util/varint.h"

int vpacket_write_short(vbuf *out, uint64_t dcid, uint32_t pn, int has_path, uint32_t path_id,
                        uint8_t key_phase, const uint8_t *frames, size_t len, size_t tag_len) {
    uint8_t flags = (uint8_t)(VLINK_PKT_SHORT | (uint8_t)(key_phase & 1u));

    if (has_path) flags = (uint8_t)(flags | 0x02u);

    if (vbuf_u8(out, flags) != 0) return -1;
    if (vbuf_u8(out, 0) != 0) return -1;
    if (vbuf_u64(out, dcid) != 0) return -1;
    if (has_path && vbuf_u32(out, path_id) != 0) return -1;
    if (vbuf_u32(out, pn) != 0) return -1;
    if (vbuf_put(out, frames, len) != 0) return -1;
    if (vbuf_zero(out, tag_len) != 0) return -1;
    return 0;
}

int vpacket_write_initial(vbuf *out, uint64_t dcid, uint64_t scid, uint32_t pn, uint8_t mode,
                          const uint8_t *frames, size_t len) {
    uint8_t tmp[8];
    size_t n = 0;

    if (vbuf_u8(out, VLINK_PKT_INITIAL) != 0) return -1;
    if (vbuf_u8(out, 0x01) != 0) return -1; /* has CID */
    if (vbuf_u32(out, VLINK_PROTOCOL_VERSION) != 0) return -1;
    if (vbuf_u64(out, dcid) != 0) return -1;
    if (vbuf_u64(out, scid) != 0) return -1;
    if (vlink_varint_write(tmp, sizeof tmp, pn, &n) != 0) return -1;
    if (vbuf_put(out, tmp, n) != 0) return -1;
    if (vbuf_u8(out, mode) != 0) return -1;
    return vbuf_put(out, frames, len);
}

int vpacket_write_retry(vbuf *out, uint64_t dcid, uint64_t scid, const uint8_t *token,
                        size_t token_len) {
    if (vbuf_u8(out, VLINK_PKT_RETRY) != 0) return -1;
    if (vbuf_u8(out, 0x01) != 0) return -1;
    if (vbuf_u32(out, VLINK_PROTOCOL_VERSION) != 0) return -1;
    if (vbuf_u64(out, dcid) != 0) return -1;
    if (vbuf_u64(out, scid) != 0) return -1;
    return vbuf_put(out, token, token_len);
}

static int read_u64(const uint8_t *p, size_t len, size_t *pos, uint64_t *v) {
    if (len - *pos < 8) return -1;
    *v = ((uint64_t)p[*pos] << 56) | ((uint64_t)p[*pos + 1] << 48) | ((uint64_t)p[*pos + 2] << 40) |
         ((uint64_t)p[*pos + 3] << 32) | ((uint64_t)p[*pos + 4] << 24) |
         ((uint64_t)p[*pos + 5] << 16) | ((uint64_t)p[*pos + 6] << 8) | (uint64_t)p[*pos + 7];
    *pos += 8;
    return 0;
}

static int read_u32(const uint8_t *p, size_t len, size_t *pos, uint32_t *v) {
    if (len - *pos < 4) return -1;
    *v = ((uint32_t)p[*pos] << 24) | ((uint32_t)p[*pos + 1] << 16) | ((uint32_t)p[*pos + 2] << 8) |
         (uint32_t)p[*pos + 3];
    *pos += 4;
    return 0;
}

int vpacket_parse(const uint8_t *data, size_t len, size_t tag_len, vlink_packet *out) {
    size_t pos = 0;
    uint8_t first;

    if (len < VLINK_HEADER_MIN) return -1;
    memset(out, 0, sizeof *out);
    first = data[pos++];

    if ((first & 0x80u) == 0) return -1; /* no short-header bit: not ours */

    if ((first & 0xc0u) == 0x80u) {
        /* Short header. */
        out->kind = VLINK_PKT_SHORT;
        out->flags = (uint8_t)(first & 0x7fu);
        if (data[pos++] != 0) return -1; /* reserved byte must be zero */
        if (read_u64(data, len, &pos, &out->dcid) != 0) return -1;
        out->has_path = (uint8_t)((out->flags >> 1) & 1u);
        if (out->has_path && read_u32(data, len, &pos, &out->path_id) != 0) return -1;
        if (read_u32(data, len, &pos, &out->pn) != 0) return -1;
        out->hdr_len = pos;
        if (len - pos < tag_len) return -1;
        out->payload = data + pos;
        out->payload_len = len - pos - tag_len;
        return 0;
    }

    if (first == VLINK_PKT_RETRY) {
        uint32_t version = 0;
        out->kind = VLINK_PKT_RETRY;
        out->flags = data[pos++];
        if (read_u32(data, len, &pos, &version) != 0) return -1;
        if (version != VLINK_PROTOCOL_VERSION) return -1;
        if (read_u64(data, len, &pos, &out->dcid) != 0) return -1;
        if (read_u64(data, len, &pos, &out->scid) != 0) return -1;
        out->payload = data + pos;
        out->payload_len = len - pos;
        return 0;
    }

    if (first == VLINK_PKT_INITIAL) {
        size_t n = 0;
        uint64_t pn = 0;

        out->kind = VLINK_PKT_INITIAL;
        out->flags = data[pos++];
        if (read_u32(data, len, &pos, &out->version) != 0) return -1;
        if (out->version != VLINK_PROTOCOL_VERSION) return -1;
        if (read_u64(data, len, &pos, &out->dcid) != 0) return -1;
        if (read_u64(data, len, &pos, &out->scid) != 0) return -1;
        if (vlink_varint_read(data + pos, len - pos, &pn, &n) != 0) return -1;
        if (pn > UINT32_MAX) return -1;
        pos += n;
        out->pn = (uint32_t)pn;
        if (pos >= len) return -1;
        out->mode = data[pos++];
        out->payload = data + pos;
        out->payload_len = len - pos;
        return 0;
    }

    return -1;
}
