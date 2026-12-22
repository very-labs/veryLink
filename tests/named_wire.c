#include "wire.h"
#include <vlink/named.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "named_wire:%d: %s\n", __LINE__, #x); exit(1); } } while (0)

static void codec(void) {
    vl_msg src = {.request = UINT64_MAX, .lease = 8, .generation = 9, .ttl = 60,
                  .name = "my-space/studio/echo", .route = {42}}, dst;
    memset(src.peer, 'a', 64);
    uint8_t b[VL_FRAME_MAX], again[VL_FRAME_MAX];
    for (int type = VL_REGISTER; type <= VL_ESTABLISHED; ++type) {
        src.type = (uint8_t)type;
        size_t n = vl_encode(b, &src);
        CHECK(n >= 12 && n < sizeof b && !vl_decode(&dst, b, n));
        CHECK(vl_encode(again, &dst) == n && !memcmp(b, again, n));
        for (size_t i = 0; i < n; ++i) {
            if (i >= 12) b[3] = (uint8_t)(i - 12);
            CHECK(vl_decode(&dst, b, i));
        }
        b[3] = (uint8_t)(n - 11);
        b[n] = 1;
        CHECK(vl_decode(&dst, b, n + 1));
    }
    CHECK(!vl_valid_name("s/a/") && !vl_valid_name("s/-a/c") && !vl_valid_name("s/a-/c"));
    CHECK(!vl_valid_name("s/a/A") && !vl_valid_name("s/a/../b") && !vl_valid_name("s/a//b"));
    CHECK(!vl_valid_name("s/a/12345678901234567890123456789012"));
    src.type = VL_OFFER;
    size_t n = vl_encode(b, &src);
    for (size_t i = 0; i < n; ++i) {
        uint8_t save = b[i];
        b[i] = 0;
        if (i == 0 || i == 1 || (i >= 12 && i < n - 12) || i == n - 12) CHECK(vl_decode(&dst, b, n));
        b[i] = save;
    }
    src.request = 0;
    CHECK(!vl_encode(b, &src));
}

/* Keep the TCP connection alive but deliberately omit application renewals. */
static vlink_node *node;
static vlink_session *via;
static uint64_t clock_ms(void) {
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
static vl_msg exchange(vl_msg m, int type) {
    CHECK(!vl_send(via, &m));
    vl_msg result;
    uint64_t until = clock_ms() + 3000;
    while (clock_ms() < until) {
        CHECK(!vlink_poll(node, 2));
        int rc = vl_recv(via, &result);
        CHECK(rc >= 0);
        if (rc) continue;
        CHECK(result.type == type && result.request == m.request);
        return result;
    }
    exit(1);
}

/* Pause application reads, not transport polling. The publisher must still
 * renew its lease while the echo path is flow controlled. */
static void slow_reader(uint16_t port, const char *relay, const char *publisher) {
    vlink_named *client;
    CHECK(!vlink_named_start(node, VLINK_NAMED_DIAL, "127.0.0.1", port, relay, publisher,
                             "test/studio/echo", clock_ms(), &client));
    uint8_t data[4096], result[4096];
    size_t sent = 0, got = 0;
    uint64_t until = clock_ms() + 12000, resume = 0;
    while (!resume || got < sent) {
        CHECK(clock_ms() < until && !vlink_poll(node, 2));
        CHECK(!vlink_named_step(client, clock_ms()));
        vlink_stream *s = vlink_named_stream(client);
        if (!s) continue;
        if (!resume) {
            CHECK(sent < 1024 * 1024);
            memset(data, (int)(sent / sizeof data), sizeof data);
            const char *err = vlink_stream_write(s, data, sizeof data);
            if (!err) sent += sizeof data;
            else {
                CHECK(sent && vlink_result_from_reason(err) == VLINK_E_WOULD_BLOCK);
                resume = clock_ms() + 3500;
            }
        } else if (clock_ms() >= resume) {
            size_t n = vlink_stream_read(s, result, sizeof result);
            for (size_t i = 0; i < n; ++i) CHECK(result[i] == (uint8_t)((got + i) / sizeof data));
            got += n;
            CHECK(got <= sent);
        }
    }
    CHECK(!vlink_named_finish(client, 0, clock_ms()));
    /* finish queues VL_CLOSE. Drive the transport once before destroying the
     * node, just as the CLI does, so the next dial needn't await TCP expiry. */
    CHECK(!vlink_poll(node, 0));
    vlink_named_close(client);
}

int main(int argc, char **argv) {
    codec();
    if (argc == 1) return 0;
    CHECK(argc == 5 || argc == 6);
    vlink_options o = VLINK_OPTIONS_INIT;
    o.config.identity_home = argv[1];
    o.config.bind_addr = "127.0.0.1";
    CHECK(!vlink_open(&o, &node));
    if (argc == 6) {
        slow_reader((uint16_t)atoi(argv[2]), argv[3], argv[5]);
        vlink_node_close(node);
        return 0;
    }
    vlink_dial_options d = VLINK_DIAL_OPTIONS_INIT;
    d.host = o.config.bind_addr;
    d.transport = VLINK_TRANSPORT_TCP;
    d.tcp_port = (uint16_t)atoi(argv[2]);
    CHECK(!vlink_dial_peer(node, argv[3], &d, &via));
    CHECK(!vlink_session_retain(via) && !vlink_session_enable_messages(via));
    uint64_t until = clock_ms() + 3000;
    while (clock_ms() < until && vlink_session_get_state(via) != VLINK_OPEN) CHECK(!vlink_poll(node, 2));
    CHECK(vlink_session_get_state(via) == VLINK_OPEN);
    vl_msg reg = {.type = VL_REGISTER, .request = 1, .name = "test/studio/echo"};
    if (vl_valid_id(argv[4])) {
        reg.type = VL_OPEN;
        strcpy(reg.peer, argv[4]);
        vl_msg route = exchange(reg, VL_GO);
        puts("RESERVED"); fflush(stdout);
        /* Abandon the inner handshake without closing the outer carrier. */
        vl_msg close;
        until = clock_ms() + 9000;
        for (;;) {
            CHECK(clock_ms() < until && !vlink_poll(node, 10));
            int rc = vl_recv(via, &close);
            CHECK(rc >= 0);
            if (!rc) break;
        }
        CHECK(close.type == VL_CLOSE && close.request == reg.request && !memcmp(route.route, close.route, 12));
    } else if (!strcmp(argv[4], "denied")) exchange(reg, VL_UNAVAILABLE);
    else {
        vl_msg lease = exchange(reg, VL_LEASE);
        CHECK(exchange(reg, VL_LEASE).lease == lease.lease);
        vl_msg changed = reg;
        strcpy(changed.name, "test/studio/other");
        exchange(changed, VL_PROTOCOL);
        vl_msg renew = {.type = VL_RENEW, .request = 2, .generation = lease.generation + 1, .lease = lease.lease};
        exchange(renew, VL_UNAVAILABLE);
        renew.generation = lease.generation;
        renew.type = VL_UNREGISTER;
        ++renew.request;
        exchange(renew, VL_UNREGISTER);
        reg.request = 4;
        vl_msg fresh = exchange(reg, VL_LEASE);
        CHECK(fresh.generation != lease.generation);
        renew.type = VL_RENEW;
        renew.request = 5;
        exchange(renew, VL_UNAVAILABLE);
        until = clock_ms() + 1000 * fresh.ttl + 100;
        while (clock_ms() < until) CHECK(!vlink_poll(node, 20));
        renew.lease = fresh.lease;
        renew.generation = fresh.generation;
        ++renew.request;
        exchange(renew, VL_UNAVAILABLE);
    }
    vlink_session_release(via);
    vlink_node_close(node);
    return 0;
}
