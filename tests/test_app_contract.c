#include "app_pair.h"

static vlink_app_status state(vlink_app_session *s) {
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_get_status(s, &st));
    return st;
}

static void pump(test_pair *pair, uint64_t until) {
    CHECK(test_now() < until);
    pair_poll(pair);
    for (int i = 0; i < 2; ++i) {
        vlink_app_session *s = pair->end[i].app;
        if (state(s).state != VLINK_APP_CLOSED) CHECK(!vlink_app_step(s, test_now(), 1));
    }
}

static void bursts(test_pair *pair, uint64_t until) {
    vlink_app_session *a = pair->end[0].app, *b = pair->end[1].app;
    const unsigned sizes[][4] = {
        {64, 64, 64, 64}, {64, 64, 64, 64}, {0, 64, 257, 256}, {256, 1, 0, 1}
    };
    uint8_t data[257], result[257];
    for (unsigned j = 0; j < sizeof sizes / sizeof sizes[0]; ++j) {
        for (int i = 0; i < 4; ++i) {
            memset(data, (int)j * 4 + i, sizeof data);
            CHECK(!vlink_app_send(a, 1, data, sizes[j][i]));
        }
        CHECK(vlink_app_send(a, 1, NULL, 0) == VLINK_E_WOULD_BLOCK);
        for (int i = 0; i < 4; ++i) {
            size_t n;
            vlink_result r;
            while ((r = vlink_app_recv(b, 1, result, sizeof result, &n)) == VLINK_E_WOULD_BLOCK)
                pump(pair, until);
            memset(data, (int)j * 4 + i, sizeof data);
            CHECK(!r && n == sizes[j][i] && !memcmp(data, result, n));
        }
        CHECK(!state(a).queued_frames && !state(a).queued_bytes);
    }
}

static void replay(enum backend mode, int revoke) {
    test_pair pair;
    pair_open(&pair, mode);
    vlink_app_session *a = pair.end[0].app, *b = pair.end[1].app;
    uint64_t until = test_now() + 5000, reserved = pair.pool.used;
    CHECK(vlink_app_send(a, 0, NULL, 0) == VLINK_E_WOULD_BLOCK);
    while (state(a).state != VLINK_APP_READY || state(b).state != VLINK_APP_READY) pump(&pair, until);
    CHECK(state(a).generation == 1 && state(b).generation == 1 && state(a).max_message == 4096);
    CHECK(state(b).features == pair.end[1].allow && state(a).features == pair.end[0].allow);
    CHECK(vlink_app_send(a, 0, NULL, 0) == VLINK_E_REJECTED);
    CHECK(vlink_app_send_latest(a, 1, 1, 0, "x", 1) == VLINK_E_UNSUPPORTED);
    bursts(&pair, until);
    uint8_t data[4097], result[4096];
    size_t len;
    memset(data, 0x5a, sizeof data);
    CHECK(vlink_app_send(a, 1, data, sizeof data) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_app_send(a, 1, data, 4096));
    memset(data, 0, sizeof data);
    CHECK(vlink_app_send(a, 1, data, 64) == VLINK_E_WOULD_BLOCK);
    while (vlink_app_recv(b, 1, NULL, 0, &len) == VLINK_E_WOULD_BLOCK) pump(&pair, until);
    CHECK(len == 4096 && vlink_app_recv(b, 1, result, 4095, &len) == VLINK_E_BUFFER_TOO_SMALL);
    CHECK(!vlink_app_send(a, 1, NULL, 0));
    for (uint8_t n = 1; n <= 3; ++n) CHECK(!vlink_app_send(a, 1, &n, 1));
    CHECK(state(a).queued_frames == 4 && vlink_app_send(a, 1, NULL, 0) == VLINK_E_WOULD_BLOCK);
    if (revoke) {
        pair.end[1].allow = 0; /* permission expires while a readable item is held */
        CHECK(vlink_app_recv(b, 1, result, sizeof result, &len) == VLINK_E_REJECTED && !len);
        CHECK(state(b).state == VLINK_APP_CLOSED && state(b).last_result == VLINK_E_REJECTED);
        vlink_app_revoke(a);
        CHECK(!state(a).queued_frames && !state(a).queued_bytes && !state(a).features);
    } else {
        CHECK(!vlink_app_drain(a, until));
        CHECK(vlink_app_send(a, 1, NULL, 0) == VLINK_E_CLOSED);
        for (int i = 0; i < 32; ++i) pump(&pair, until);
        CHECK(state(b).state == VLINK_APP_READY);
        CHECK(!vlink_app_recv(b, 1, result, sizeof result, &len) && len == 4096);
        for (size_t i = 0; i < len; ++i) CHECK(result[i] == 0x5a);
        for (uint8_t n = 0; n <= 3; ++n) {
            vlink_result rc;
            while ((rc = vlink_app_recv(b, 1, result, sizeof result, &len)) == VLINK_E_WOULD_BLOCK)
                pump(&pair, until);
            CHECK(!rc && (n ? len == 1 && result[0] == n : len == 0));
        }
        while (state(a).state != VLINK_APP_CLOSED || state(b).state != VLINK_APP_CLOSED) pump(&pair, until);
        CHECK(!state(a).last_result && !state(b).last_result && !state(a).queued_bytes);
    }
    CHECK(pair.pool.used == reserved);
    pair_drop(&pair);
}

int main(void) {
    for (int i = DIRECT; i <= ENCRYPTED; ++i) {
        replay((enum backend)i, 0);
        replay((enum backend)i, 1);
    }
    puts("app contract: direct, shared and encrypted traces passed");
    return 0;
}
