#include "test.h"
#include "wire/frame.h"

void test_frame(void);

static void test_stream_roundtrip(void) {
    vbuf b;
    vframe_iter it;
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    uint64_t sid = 0;
    uint64_t off = 0;
    uint8_t flags = 0;
    const uint8_t *data = NULL;
    size_t data_len = 0;
    const uint8_t body[5] = {1, 2, 3, 4, 5};

    vbuf_init(&b);
    CHECK(vframe_stream(&b, 8, 1000, 0, body, sizeof body) == 0);

    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 1);
    CHECK_EQ_U64(type, VLINK_FRAME_STREAM);
    CHECK(vframe_read_stream(payload, plen, &sid, &off, &flags, &data, &data_len) == 0);
    CHECK_EQ_U64(sid, 8);
    CHECK_EQ_U64(off, 1000);
    CHECK((flags & VLINK_STREAM_HAS_OFFSET) != 0);
    CHECK_EQ_U64(data_len, sizeof body);
    CHECK(memcmp(data, body, sizeof body) == 0);

    /* Padding is consumed silently and never surfaced as a frame. */
    CHECK(vframe_padding(&b, 3) == 0);
    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 1);
    CHECK_EQ_U64(type, VLINK_FRAME_STREAM);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 0);

    vbuf_free(&b);
}

static void test_acks(void) {
    vbuf b;
    vframe_iter it;
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    uint64_t largest = 0;
    uint64_t delay = 0;
    vlink_ack_range ranges[8];
    size_t count = 0;
    vlink_ack_range in[2];

    in[0].gap = 0;
    in[0].len = 2;
    in[1].gap = 3;
    in[1].len = 0;

    vbuf_init(&b);
    CHECK(vframe_ack(&b, 100, 25, in, 2) == 0);
    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 1);
    CHECK_EQ_U64(type, VLINK_FRAME_ACK);
    CHECK(vframe_read_ack(payload, plen, &largest, &delay, ranges, 8, &count) == 0);
    CHECK_EQ_U64(largest, 100);
    CHECK_EQ_U64(delay, 25);
    CHECK_EQ_U64(count, 2);
    CHECK_EQ_U64(ranges[0].gap, 0);
    CHECK_EQ_U64(ranges[0].len, 2);
    CHECK_EQ_U64(ranges[1].gap, 3);
    CHECK_EQ_U64(ranges[1].len, 0);
    vbuf_free(&b);
}

static void test_unknown_and_malformed(void) {
    vbuf b;
    vframe_iter it;
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;

    vbuf_init(&b);
    /* A frame type this build does not know: type + varint len + bytes. */
    CHECK(vbuf_u8(&b, 0x99) == 0);
    CHECK(vbuf_u8(&b, 3) == 0);
    CHECK(vbuf_put(&b, "abc", 3) == 0);
    CHECK(vframe_ping(&b) == 0);

    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 1);
    CHECK_EQ_U64(type, VLINK_FRAME_PING);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 0);
    vbuf_free(&b);

    /* Declared length beyond the buffer is rejected. */
    vbuf_init(&b);
    CHECK(vbuf_u8(&b, VLINK_FRAME_PING) == 0);
    CHECK(vbuf_u8(&b, 9) == 0);
    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == -1);
    vbuf_free(&b);

    /* A truncated varint inside a frame is rejected. */
    vbuf_init(&b);
    CHECK(vbuf_u8(&b, VLINK_FRAME_ACK) == 0);
    CHECK(vbuf_u8(&b, 0x40) == 0);
    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == -1);
    vbuf_free(&b);
}

static void test_datagram(void) {
    vbuf b;
    vframe_iter it;
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    uint8_t lane = 0;
    uint32_t seq = 0;
    uint16_t ttl = 0;
    const uint8_t *data = NULL;
    size_t data_len = 0;
    const uint8_t body[4] = {9, 8, 7, 6};

    vbuf_init(&b);
    CHECK(vframe_datagram(&b, VLINK_LANE_REALTIME, 42, 120, body, sizeof body) == 0);
    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 1);
    CHECK_EQ_U64(type, VLINK_FRAME_DATAGRAM);
    CHECK(vframe_read_datagram(payload, plen, &lane, &seq, &ttl, &data, &data_len) == 0);
    CHECK_EQ_U64(lane, VLINK_LANE_REALTIME);
    CHECK_EQ_U64(seq, 42);
    CHECK_EQ_U64(ttl, 120);
    CHECK_EQ_U64(data_len, sizeof body);
    CHECK(memcmp(data, body, sizeof body) == 0);
    vbuf_free(&b);
}

static void test_close(void) {
    vbuf b;
    vframe_iter it;
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t plen = 0;
    uint16_t code = 0;
    uint8_t scope = 0;
    const char *reason = NULL;
    size_t reason_len = 0;

    vbuf_init(&b);
    CHECK(vframe_connection_close(&b, 0x07, 0, "timeout") == 0);
    vframe_iter_init(&it, b.p, b.len);
    CHECK(vframe_next(&it, &type, &payload, &plen) == 1);
    CHECK_EQ_U64(type, VLINK_FRAME_CONNECTION_CLOSE);
    CHECK(vframe_read_connection_close(payload, plen, &code, &scope, &reason, &reason_len) == 0);
    CHECK_EQ_U64(code, 0x07);
    CHECK_EQ_U64(scope, 0);
    CHECK_EQ_U64(reason_len, 7);
    CHECK(memcmp(reason, "timeout", 7) == 0);
    vbuf_free(&b);
}

void test_frame(void) {
    test_stream_roundtrip();
    test_acks();
    test_unknown_and_malformed();
    test_datagram();
    test_close();
}
