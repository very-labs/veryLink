#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <poll.h>

#include "path/rendezvous.h"
#include "test.h"

void test_rendezvous(void);

static void test_register_lookup_relay(void) {
    vlink_rv_server *srv;
    vlink_rv_client *a;
    vlink_rv_client *b;
    struct sockaddr_in server_addr;
    uint8_t id_a[VLINK_RV_ID];
    uint8_t id_b[VLINK_RV_ID];
    vlink_rv_addr addrs[4];
    vlink_rv_addr observed;
    int i;
    int got = 0;

    memset(id_a, 0xa1, sizeof id_a);
    memset(id_b, 0xb2, sizeof id_b);

    srv = vlink_rv_server_open(0);
    CHECK(srv != NULL);
    if (!srv) return;
    memset(&server_addr, 0, sizeof server_addr);
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(0x7f000001u);
    server_addr.sin_port = htons(vlink_rv_server_port(srv));
    a = vlink_rv_client_open(&server_addr);
    b = vlink_rv_client_open(&server_addr);
    CHECK(a && b);
    if (!a || !b) return;

    CHECK(vlink_rv_client_register(a, id_a, 60) == 0);
    CHECK(vlink_rv_client_register(b, id_b, 60) == 0);
    CHECK(vlink_rv_client_lookup(b, id_a) == 0);

    for (i = 0; i < 500 && !got; i++) {
        (void)vlink_rv_server_poll(srv);
        (void)vlink_rv_server_poll(srv);
        if (vlink_rv_client_poll(b, addrs, 4, &observed) == 1) got = 1;
        usleep(1000);
    }
    CHECK_EQ_U64(got, 1);
    CHECK_EQ_U64(addrs[0].port, vlink_rv_client_port(a));
    CHECK_EQ_U64(observed.port, vlink_rv_client_port(a));
    CHECK_EQ_U64(observed.ip, 0x7f000001u);

    /* Relay a datagram from B to A. */
    {
        uint8_t from[VLINK_RV_ID];
        uint8_t buf[64];
        size_t n = 0;
        CHECK(vlink_rv_client_relay(b, id_a, "hello", 5) == 0);
        for (i = 0; i < 500 && n == 0; i++) {
            (void)vlink_rv_server_poll(srv);
            (void)vlink_rv_client_poll(a, addrs, 4, NULL);
            n = vlink_rv_client_recv_relay(a, from, buf, sizeof buf);
            usleep(1000);
        }
        CHECK_EQ_U64(n, 5);
        CHECK(memcmp(buf, "hello", 5) == 0);
        CHECK(memcmp(from, id_b, VLINK_RV_ID) == 0);
    }

    vlink_rv_client_close(a);
    vlink_rv_client_close(b);
    vlink_rv_server_close(srv);
}

/* A forged oversized RELAY must be dropped without touching the stack. */
static void test_oversized_relay(void) {
    vlink_rv_server *srv;
    vlink_rv_client *a;
    struct sockaddr_in server_addr;
    uint8_t id_a[VLINK_RV_ID];
    int fd;
    uint8_t buf[2100];
    size_t pos = 5;
    uint16_t big = 2000;
    vlink_rv_addr addrs[4];
    int i;
    int got = 0;

    memset(id_a, 0xc3, sizeof id_a);
    srv = vlink_rv_server_open(0);
    CHECK(srv != NULL);
    if (!srv) return;
    memset(&server_addr, 0, sizeof server_addr);
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(0x7f000001u);
    server_addr.sin_port = htons(vlink_rv_server_port(srv));
    a = vlink_rv_client_open(&server_addr);
    CHECK(vlink_rv_client_register(a, id_a, 60) == 0);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    /* magic + op + dst id + length 2000 + payload: larger than any reply buffer. */
    memset(buf, 0, sizeof buf);
    buf[0] = 0x52; buf[1] = 0x56; buf[2] = 0x30; buf[3] = 0x31;
    buf[4] = 0x03;
    memcpy(buf + pos, id_a, VLINK_RV_ID);
    pos += VLINK_RV_ID;
    buf[pos++] = (uint8_t)(big >> 8);
    buf[pos++] = (uint8_t)big;
    memset(buf + pos, 0x41, big);
    pos += big;
    (void)sendto(fd, buf, pos, 0, (struct sockaddr *)&server_addr, sizeof server_addr);
    for (i = 0; i < 200 && !got; i++) {
        if (vlink_rv_server_poll(srv) == 0) { usleep(1000); continue; }
        got = 1;
    }
    /* The server is still alive and serving. */
    CHECK(vlink_rv_client_lookup(a, id_a) == 0);
    {
        int ok = 0;
        for (i = 0; i < 300 && !ok; i++) {
            (void)vlink_rv_server_poll(srv);
            if (vlink_rv_client_poll(a, addrs, 4, NULL) == 1) ok = 1;
            usleep(1000);
        }
        CHECK_EQ_U64(ok, 1);
    }
    close(fd);
    vlink_rv_client_close(a);
    vlink_rv_server_close(srv);
}

static int ready(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, 500) == 1 && (p.revents & POLLIN);
}

static void serve(vlink_rv_server *s) {
    CHECK(ready(vlink_rv_server_fd(s)) && vlink_rv_server_poll(s) == 1);
}

static void test_dual_server(void) {
    vlink_rv_server *s = vlink_rv_server_bind("::", 0);
    CHECK(s);
    if (!s) return;
    uint16_t port = vlink_rv_server_port(s);
    vlink_endpoint ep[2] = {{.family = VLINK_IPV4, .address = {127,0,0,1}, .port = port},
                            {.family = VLINK_IPV6, .address = {[15] = 1}, .port = port}};
    struct sockaddr_in legacy = {.sin_family = AF_INET, .sin_port = htons(port),
                                 .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
    vlink_rv_client *c[3] = {vlink_rv_client_open_endpoint(&ep[0]),
                             vlink_rv_client_open_endpoint(&ep[1]), vlink_rv_client_open(&legacy)};
    const uint8_t ids[4][VLINK_RV_ID] = {{1}, {2}, {3}, {4}};
    CHECK(c[0] && c[1] && c[2]);
    if (!c[0] || !c[1] || !c[2]) goto done;
    for (int i = 0; i < 3; i++) {
        CHECK(!vlink_rv_client_register(c[i], ids[i], 60));
        serve(s);
        CHECK(ready(vlink_rv_client_fd(c[i])));
        if (i == 2) CHECK(!vlink_rv_client_poll(c[i], NULL, 0, NULL));
        else CHECK(!vlink_rv_client_poll_endpoint(c[i], NULL, NULL));
    }
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 4; j++) {
            uint8_t id[VLINK_RV_ID] = {0};
            vlink_endpoint result = {.family = 99};
            CHECK(!vlink_rv_client_lookup(c[i], ids[j]));
            serve(s);
            CHECK(ready(vlink_rv_client_fd(c[i])));
            CHECK(vlink_rv_client_poll_endpoint(c[i], id, &result) == 1);
            CHECK(!memcmp(id, ids[j], sizeof id));
            if (j == 3) CHECK(!result.family && !result.port);
            else {
                CHECK(result.family == ep[j % 2].family && result.port == vlink_rv_client_port(c[j]));
                CHECK(!memcmp(result.address, ep[j % 2].address, 16));
            }
        }
    }
    for (int i = 0; i < 2; i++) {
        vlink_rv_addr observed = {0};
        CHECK(!vlink_rv_client_lookup(c[2], ids[i]));
        serve(s);
        CHECK(ready(vlink_rv_client_fd(c[2])));
        CHECK(vlink_rv_client_poll(c[2], NULL, 0, &observed) == 1);
        CHECK(observed.port == (i ? 0 : vlink_rv_client_port(c[0])));
    }
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            if (i == j) continue;
            uint8_t id[VLINK_RV_ID] = {0}, data[1400], got[1400] = {0};
            memset(data, 1 + i * 3 + j, sizeof data);
            CHECK(!vlink_rv_client_relay(c[i], ids[j], data, sizeof data));
            serve(s);
            CHECK(ready(vlink_rv_client_fd(c[j])));
            if (j == 2) CHECK(!vlink_rv_client_poll(c[j], NULL, 0, NULL));
            else CHECK(!vlink_rv_client_poll_endpoint(c[j], NULL, NULL));
            CHECK(vlink_rv_client_recv_relay(c[j], id, got, sizeof got) == sizeof data);
            CHECK(!memcmp(id, ids[i], sizeof id) && !memcmp(data, got, sizeof data));
        }
    }
done:
    for (int i = 0; i < 3; i++) vlink_rv_client_close(c[i]);
    vlink_rv_server_close(s);
}

void test_rendezvous(void) {
    test_dual_server();
    test_register_lookup_relay();
    test_oversized_relay();
}
