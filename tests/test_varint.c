#include "test.h"
#include "util/varint.h"

static void roundtrip(uint64_t v) {
    uint8_t buf[8];
    size_t n = 0;
    uint64_t got = 0;
    size_t m = 0;

    CHECK_EQ_U64(vlink_varint_size(v), vlink_varint_size(v));
    CHECK(vlink_varint_write(buf, sizeof buf, v, &n) == 0);
    CHECK(n == vlink_varint_size(v));
    CHECK(vlink_varint_read(buf, n, &got, &m) == 0);
    CHECK_EQ_U64(got, v);
    CHECK_EQ_U64(m, n);
}

void test_varint(void) {
    roundtrip(0);
    roundtrip(1);
    roundtrip(63);
    roundtrip(64);
    roundtrip(255);
    roundtrip(16383);
    roundtrip(16384);
    roundtrip((UINT64_C(1) << 30) - 1);
    roundtrip(UINT64_C(1) << 30);
    roundtrip(VLINK_VARINT_MAX);

    /* Boundary widths. */
    CHECK_EQ_U64(vlink_varint_size(0), 1);
    CHECK_EQ_U64(vlink_varint_size(63), 1);
    CHECK_EQ_U64(vlink_varint_size(64), 2);
    CHECK_EQ_U64(vlink_varint_size(16383), 2);
    CHECK_EQ_U64(vlink_varint_size(16384), 4);
    CHECK_EQ_U64(vlink_varint_size((UINT64_C(1) << 30) - 1), 4);
    CHECK_EQ_U64(vlink_varint_size(UINT64_C(1) << 30), 8);

    /* Values that do not fit are rejected, not silently truncated. */
    {
        uint8_t buf[8];
        size_t n = 0;
        CHECK(vlink_varint_write(buf, sizeof buf, VLINK_VARINT_MAX + 1, &n) == -1);
    }

    /* Truncated input is rejected. */
    {
        uint8_t buf[8];
        size_t n = 0;
        uint64_t got = 0;
        CHECK(vlink_varint_write(buf, sizeof buf, 300, &n) == 0);
        CHECK(n == 2);
        CHECK(vlink_varint_read(buf, 1, &got, NULL) == -1);
    }

    /* Non-minimal encodings are accepted on read (legal input, not emitted). */
    {
        const uint8_t nonmin[2] = {0x40, 0x00};
        uint64_t got = 99;
        size_t n = 0;
        CHECK(vlink_varint_read(nonmin, sizeof nonmin, &got, &n) == 0);
        CHECK_EQ_U64(got, 0);
        CHECK_EQ_U64(n, 2);
    }
}
