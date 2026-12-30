/* Optional idle cost measurement, never a timing gate in CTest. */
#include "app_pair.h"
#include <inttypes.h>
#include <poll.h>

static uint64_t cpu_us(void) {
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts));
    return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

static void measure(int wake) {
    test_pair pair;
    pair_open(&pair, SHARED);
    pair_poll(&pair);
    int fd[2] = {-1, -1};
    if (wake) {
        CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, fd));
        for (int i = 0; i < 2; ++i) {
            CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
            CHECK(!vlink_app_ipc_set_wake_fd(pair.end[i].app, fd[i]));
        }
    }
    vlink_app_driver *d;
    vlink_app_handle h[2];
    CHECK(!vlink_app_driver_create(2, 1, &d));
    for (int i = 0; i < 2; ++i)
        CHECK(!vlink_app_driver_adopt(d, &pair.end[i].app, &h[i]));
    uint32_t ran;
    for (int pass = 0; pass < 3; ++pass) {
        for (int i = 0; i < 2; ++i) CHECK(!vlink_app_driver_notify(d, h[i]));
        CHECK(!vlink_app_driver_step(d, test_now(), 2, &ran) && ran == 2);
    }
    vlink_app_event ev;
    while (!vlink_app_driver_next_event(d, &ev)) {}
    struct pollfd fds[4];
    for (int i = 0; i < 2; ++i) {
        vlink_app_wait w;
        CHECK(!vlink_app_driver_get_wait(d, h[i], &w));
        CHECK(w.flags == (VLINK_APP_WAIT_READ | (wake ? VLINK_APP_WAIT_WAKE : VLINK_APP_WAIT_PUMP)));
        fds[i] = (struct pollfd){w.fd, POLLIN, 0};
        fds[2+i] = (struct pollfd){fd[i], POLLIN, 0};
    }
    unsigned wakes = 0, turns = 0;
    unsigned calls = pair.end[0].calls + pair.end[1].calls;
    uint64_t start = test_now(), stop = start + 500, now = start, cpu = cpu_us();
    while (now < stop) {
        int ms = vlink_app_driver_timeout_ms(d, now);
        if (ms < 0 || ms > (int)(stop - now)) ms = (int)(stop - now);
        CHECK(poll(fds, wake ? 4 : 2, ms) == 0);
        now = test_now();
        if (now >= stop) break;
        CHECK(!vlink_app_driver_step(d, now, 2, &ran));
        turns += ran;
        ++wakes;
    }
    cpu = cpu_us() - cpu;
    CHECK(pair.end[0].calls + pair.end[1].calls - calls == turns);
    printf("%s,%" PRIu64 ",%u,%u,%" PRIu64 "\n", wake ? "wake" : "timer", now - start, wakes, turns, cpu);
    CHECK(!vlink_app_driver_destroy(d));
    if (wake) { close(fd[0]); close(fd[1]); }
    pair_drop(&pair);
}

int main(int argc, char **argv) {
    CHECK(argc == 1 || (argc == 2 && !strcmp(argv[1], "--reverse")));
    puts("mode,elapsed_ms,idle_wakes,endpoint_turns,cpu_us");
    measure(argc == 2);
    measure(argc == 1);
    return 0;
}
