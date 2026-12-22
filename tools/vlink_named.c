#define _POSIX_C_SOURCE 200809L
#include <vlink/named.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile sig_atomic_t stopped;
static void stop(int signo) { (void)signo; stopped = 1; }

static uint64_t milliseconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(1);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static int number(const char *s, int limit) {
    if (!*s || strspn(s, "0123456789") != strlen(s)) return 0;
    long x = strtol(s, NULL, 10);
    return x > 0 && x <= limit ? (int)x : 0;
}

static vlink_result run(vlink_node *node, vlink_named *client, int publish, int count) {
    int announced = 0, sent = 0;
    uint8_t data[256], echo[sizeof data];
    size_t received = 0, pending = 0;
    uint64_t until = milliseconds() + 8000;
    while (!stopped) {
        if (vlink_poll(node, publish ? 10 : 2) < 0) return VLINK_E_IO;
        uint64_t now = milliseconds();
        vlink_result r = vlink_named_step(client, now);
        if (r) return r;
        if (publish && !announced && vlink_named_published(client)) {
            puts("PUBLISHED"); fflush(stdout);
            announced = 1;
        }
        if (!publish && now >= until) return VLINK_E_TIMEOUT;
        vlink_stream *s = vlink_named_stream(client);
        if (!s) { pending = 0; continue; }
        if (publish) {
            if (!pending) pending = vlink_stream_read(s, data, sizeof data);
            if (pending) {
                const char *err = vlink_stream_write(s, data, pending);
                if (!err) pending = 0;
                else if (vlink_result_from_reason(err) != VLINK_E_WOULD_BLOCK) return VLINK_E_IO;
            }
            continue;
        }
        if (!sent) {
            for (size_t i = 0; i < sizeof data; ++i) data[i] = (uint8_t)(i + count);
            if (vlink_stream_write(s, data, sizeof data)) return VLINK_E_IO;
            sent = 1;
        }
        received += vlink_stream_read(s, echo + received, sizeof echo - received);
        if (received != sizeof echo) continue;
        if (memcmp(data, echo, sizeof data)) return VLINK_E_INTEGRITY;
        r = vlink_named_finish(client, --count != 0, now);
        if (r) return r;
        if (!count) {
            if (vlink_poll(node, 0) < 0) return VLINK_E_IO;
            return VLINK_OK;
        }
        sent = 0;
        received = 0;
        until = now + 8000;
    }
    return VLINK_E_CLOSED;
}

int main(int argc, char **argv) {
    int publish = argc > 1 && !strcmp(argv[1], "publish");
    int port = argc >= 7 ? number(argv[3], 65535) : 0;
    int count = argc == 8 ? number(argv[7], 10000) : 1;
    if (!port || !count || argc > 8 || (!publish && strcmp(argv[1], "dial"))) {
        fprintf(stderr, "usage: vlink_named publish|dial HOME PORT RELAY_ID PEER_ID NAME [COUNT]\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = argv[2];
    options.config.bind_addr = "127.0.0.1";
    vlink_node *node;
    if (vlink_open(&options, &node)) return 1;
    vlink_result r;
    unsigned backoff = 250;
    do {
        vlink_named *client = NULL;
        r = vlink_named_start(node, publish ? VLINK_NAMED_PUBLISH : VLINK_NAMED_DIAL,
                              "127.0.0.1", (uint16_t)port, argv[4], argv[5], argv[6], milliseconds(), &client);
        if (!r) r = run(node, client, publish, count);
        if (vlink_named_published(client)) backoff = 250;
        vlink_named_close(client);
        if (!publish || stopped || r == VLINK_E_REJECTED || r == VLINK_E_NOT_PAIRED ||
            r == VLINK_E_INVALID_ARGUMENT || r == VLINK_E_IDENTITY || r == VLINK_E_INTEGRITY) break;
        uint64_t now = milliseconds();
        uint64_t retry = now + backoff + (now ^ (unsigned char)argv[5][0]) % (backoff / 2);
        if (backoff < 8000) backoff *= 2;
        while (!stopped && milliseconds() < retry && vlink_poll(node, 50) >= 0) {}
    } while (!stopped);
    vlink_node_close(node);
    if (stopped && publish) return 0;
    puts(!r ? "OK" : r == VLINK_E_WOULD_BLOCK ? "BUSY" : r == VLINK_E_TIMEOUT ? "TIMEOUT" : "UNAVAILABLE");
    return r ? 1 : 0;
}
