#include "test.h"
#include "wire/frame.h"
#include "wire/packet.h"

void test_packet(void);

static void test_short_without_path(void) {
    vbuf b;
    vbuf frames;
    vlink_packet pkt;

    vbuf_init(&b);
    vbuf_init(&frames);
    CHECK(vframe_ping(&frames) == 0);

    CHECK(vpacket_write_short(&b, UINT64_C(0x1122334455667788), 7, 0, 0, 0, frames.p, frames.len, 16) == 0);
    CHECK(vpacket_parse(b.p, b.len, 16, &pkt) == 0);
    CHECK_EQ_U64(pkt.kind, VLINK_PKT_SHORT);
    CHECK_EQ_U64(pkt.dcid, UINT64_C(0x1122334455667788));
    CHECK_EQ_U64(pkt.pn, 7);
    CHECK_EQ_U64(pkt.has_path, 0);
    CHECK_EQ_U64(pkt.payload_len, frames.len);
    CHECK(memcmp(pkt.payload, frames.p, frames.len) == 0);
    vbuf_free(&frames);
    vbuf_free(&b);
}

static void test_short_with_path(void) {
    vbuf b;
    vbuf frames;
    vlink_packet pkt;

    vbuf_init(&b);
    vbuf_init(&frames);
    CHECK(vframe_ping(&frames) == 0);
    CHECK(vframe_ping(&frames) == 0);

    CHECK(vpacket_write_short(&b, 42, 9, 1, 0x80000004u, 1, frames.p, frames.len, 16) == 0);
    CHECK(vpacket_parse(b.p, b.len, 16, &pkt) == 0);
    CHECK_EQ_U64(pkt.has_path, 1);
    CHECK_EQ_U64(pkt.path_id, 0x80000004u);
    CHECK_EQ_U64(pkt.flags & 1u, 1u);
    CHECK_EQ_U64(pkt.pn, 9);
    vbuf_free(&frames);
    vbuf_free(&b);
}

static void test_initial(void) {
    vbuf b;
    vbuf frames;
    vlink_packet pkt;

    vbuf_init(&b);
    vbuf_init(&frames);
    CHECK(vframe_ping(&frames) == 0);

    CHECK(vpacket_write_initial(&b, 0xaaaa, 0xbbbb, 0, 0x01, frames.p, frames.len) == 0);
    CHECK(vpacket_parse(b.p, b.len, 0, &pkt) == 0);
    CHECK_EQ_U64(pkt.kind, VLINK_PKT_INITIAL);
    CHECK_EQ_U64(pkt.version, VLINK_PROTOCOL_VERSION);
    CHECK_EQ_U64(pkt.dcid, 0xaaaa);
    CHECK_EQ_U64(pkt.scid, 0xbbbb);
    CHECK_EQ_U64(pkt.mode, 0x01);
    CHECK_EQ_U64(pkt.payload_len, frames.len);
    vbuf_free(&frames);
    vbuf_free(&b);
}

static void test_rejects(void) {
    vbuf b;
    vbuf frames;
    vlink_packet pkt;
    uint8_t bad[64];

    vbuf_init(&b);
    vbuf_init(&frames);
    CHECK(vframe_ping(&frames) == 0);
    CHECK(vpacket_write_short(&b, 1, 0, 0, 0, 0, frames.p, frames.len, 16) == 0);

    /* Too short. */
    CHECK(vpacket_parse(b.p, 5, 16, &pkt) == -1);

    /* Reserved header byte must be zero. */
    memcpy(bad, b.p, b.len);
    bad[1] = 1;
    CHECK(vpacket_parse(bad, b.len, 16, &pkt) == -1);

    /* A tag that cannot fit in what is left. */
    CHECK(vpacket_parse(b.p, b.len, 32, &pkt) == -1);
    /* Shorter than the fixed header. */
    CHECK(vpacket_parse(b.p, VLINK_HEADER_MIN - 1, 16, &pkt) == -1);

    /* A long header with the wrong version is not ours. */
    memcpy(bad, b.p, b.len);
    bad[0] = VLINK_PKT_INITIAL;
    bad[1] = 0x01;
    bad[2] = 0;
    bad[3] = 0;
    bad[4] = 0;
    bad[5] = 2; /* version 2 */
    CHECK(vpacket_parse(bad, b.len, 0, &pkt) == -1);

    vbuf_free(&frames);
    vbuf_free(&b);
}

void test_packet(void) {
    test_short_without_path();
    test_short_with_path();
    test_initial();
    test_rejects();
}
