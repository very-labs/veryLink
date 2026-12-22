#ifndef VLINK_WIRE_PACKET_H
#define VLINK_WIRE_PACKET_H

#include <stddef.h>
#include <stdint.h>

#include "util/buf.h"

/* Packet kinds (docs/03-protocol.md §1.3, §2.1). */
enum vlink_pkt_kind {
    VLINK_PKT_SHORT = 0x80,
    VLINK_PKT_INITIAL = 0xc0,
    VLINK_PKT_RETRY = 0xc1
};

#define VLINK_PROTOCOL_VERSION 3u
#define VLINK_HEADER_MIN 14u

typedef struct vlink_packet {
    uint8_t kind;
    uint8_t flags;
    uint32_t version;
    uint64_t dcid;
    uint64_t scid;
    uint32_t path_id;
    uint8_t has_path;
    uint32_t pn;
    uint8_t mode;
    size_t hdr_len; /* header bytes, used as the AEAD associated data */
    const uint8_t *payload;
    size_t payload_len;
} vlink_packet;

/*
 * Writes a 1-RTT packet. `tag_len` bytes are appended as an all-zero
 * placeholder until M1 replaces them with the AEAD tag; the layout (and the
 * parser) already accounts for them, so enabling crypto later does not move
 * any field.
 */
int vpacket_write_short(vbuf *out, uint64_t dcid, uint32_t pn, int has_path, uint32_t path_id,
                        uint8_t key_phase, const uint8_t *frames, size_t len, size_t tag_len);

int vpacket_write_initial(vbuf *out, uint64_t dcid, uint64_t scid, uint32_t pn, uint8_t mode,
                          const uint8_t *frames, size_t len);

int vpacket_write_retry(vbuf *out, uint64_t dcid, uint64_t scid, const uint8_t *token,
                        size_t token_len);

/*
 * Parses one packet. `tag_len` must match what the connection agreed on;
 * the tag is stripped from payload_len but not validated (M1 validates it).
 * Returns 0 on success, -1 on a malformed or unsupported packet.
 */
int vpacket_parse(const uint8_t *data, size_t len, size_t tag_len, vlink_packet *out);

#endif
