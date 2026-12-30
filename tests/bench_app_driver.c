/* Optional POSIX microbenchmark. Run outside CTest: no timing assertions. */
#include "app_pair.h"
#include <vlink_app_driver.h>
#include <inttypes.h>

static uint64_t ns(void) {
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}

static void measure(unsigned capacity, unsigned count, unsigned keep, unsigned offset) {
    vlink_app_driver *d;
    test_pair pairs[32];
    vlink_app_handle h[64];
    CHECK(keep && keep + offset <= count && count <= 64 && !(count % 2) && !(keep % 2) && !(offset % 2));
    CHECK(!vlink_app_driver_create(capacity, 0, &d));
    for (unsigned i = 0; i < count; i += 2) {
        test_pair *p = &pairs[i/2];
        pair_open(p, DIRECT);
        pair_poll(p);
        for (unsigned k = 0; k < 2; ++k)
            CHECK(!vlink_app_driver_adopt(d, &p->end[k].app, &h[i+k]));
    }
    uint32_t ran;
    for (unsigned pass = 0; pass < 3; ++pass) {
        for (unsigned i = 0; i < count; ++i) CHECK(!vlink_app_driver_notify(d, h[i]));
        CHECK(!vlink_app_driver_step(d, 1, count, &ran) && ran == count);
    }
    vlink_app_event ev;
    for (unsigned i = 0; i < count; ++i) {
        vlink_app_status st = VLINK_APP_STATUS_INIT;
        CHECK(!vlink_app_driver_get_status(d, h[i], &st) && st.state == VLINK_APP_READY);
        if (i < offset || i >= offset + keep) CHECK(!vlink_app_driver_remove(d, h[i]));
    }
    while (!vlink_app_driver_next_event(d, &ev)) {}
    CHECK(vlink_app_driver_timeout_ms(d, 1) == -1);
    for (unsigned hot = 0; hot <= 1; ++hot) {
        const unsigned iterations = 30000;
        uint64_t start = 0;
        for (unsigned i = 0; i < iterations + 256; ++i) {
            if (i == 256) start = ns();
            CHECK(vlink_app_driver_timeout_ms(d, 1) == -1);
            if (hot) CHECK(!vlink_app_driver_notify(d, h[offset + i % keep]));
            CHECK(!vlink_app_driver_step(d, 1, capacity, &ran) && ran == hot);
            CHECK(vlink_app_driver_next_event(d, &ev) == VLINK_E_WOULD_BLOCK);
        }
        uint64_t elapsed = ns() - start;
        printf("%u,%u,%u,%u,%u,%" PRIu64 ",%u\n", capacity, count, keep, hot, iterations, elapsed, offset);
    }
    CHECK(!vlink_app_driver_destroy(d));
    for (unsigned i = 0; i < count/2; ++i) pair_drop(&pairs[i]);
}

int main(void) {
    puts("capacity,initial,retained,notified,iterations,elapsed_ns,first_slot");
    measure(2, 2, 2, 0);
    measure(64, 64, 64, 0);
    measure(64, 64, 2, 0);
    measure(64, 64, 2, 62);
    measure(4096, 2, 2, 0);
    measure(4096, 64, 64, 0);
    measure(4096, 64, 2, 62);
    return 0;
}
