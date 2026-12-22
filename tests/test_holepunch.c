#include <string.h>
#include <unistd.h>
#include <poll.h>

#include "path/holepunch.h"
#include "test.h"

void test_holepunch(void);

static void test_punch_exchange(void) {
    vlink_holepunch *a;
    vlink_holepunch *b;
    uint8_t id_a[VLINK_HP_ID];
    uint8_t id_b[VLINK_HP_ID];
    vlink_hp_addr to_b;
    vlink_hp_addr from;
    uint8_t peer[VLINK_HP_ID];
    int is_reply = -1;
    int i;

    memset(id_a, 0x51, sizeof id_a);
    memset(id_b, 0x52, sizeof id_b);
    a = vlink_hp_open(0, id_a, 0x1234);
    b = vlink_hp_open(0, id_b, 0x1234);
    CHECK(a && b);
    if (!a || !b) return;

    to_b.ip = 0x7f000001u;
    to_b.port = vlink_hp_port(b);
    CHECK(vlink_hp_punch(a, &to_b) == 0);

    /* B sees the punch, answers it, and learns A's address. */
    {
        int seen = 0;
        for (i = 0; i < 300 && !seen; i++) {
            if (vlink_hp_poll(b, &from, peer, &is_reply) == 1) {
                CHECK_EQ_U64(is_reply, 0);
                CHECK(memcmp(peer, id_a, VLINK_HP_ID) == 0);
                CHECK_EQ_U64(from.port, vlink_hp_port(a));
                seen = 1;
            }
            usleep(1000);
        }
        CHECK_EQ_U64(seen, 1);
    }

    /* A gets the reply: the mapping is open in both directions. */
    {
        int seen = 0;
        for (i = 0; i < 300 && !seen; i++) {
            if (vlink_hp_poll(a, &from, peer, &is_reply) == 1) {
                CHECK_EQ_U64(is_reply, 1);
                CHECK(memcmp(peer, id_b, VLINK_HP_ID) == 0);
                seen = 1;
            }
            usleep(1000);
        }
        CHECK_EQ_U64(seen, 1);
    }

    vlink_hp_close(a);
    vlink_hp_close(b);
}

static int receive(vlink_holepunch *h, vlink_endpoint *from, uint8_t *id, int *reply) {
    struct pollfd p = {vlink_hp_fd(h), POLLIN, 0};
    if (poll(&p, 1, 500) != 1) return -1;
    return vlink_hp_poll_endpoint(h, from, id, reply);
}

static void test_dual(void) {
    uint8_t ids[3][VLINK_HP_ID] = {{1}, {2}, {3}};
    vlink_holepunch *a = vlink_hp_bind("::", 0, ids[0], 77);
    vlink_holepunch *b[2] = {vlink_hp_bind("127.0.0.1", 0, ids[1], 77),
                            vlink_hp_bind("::1", 0, ids[2], 77)};
    vlink_holepunch *other = vlink_hp_bind("::1", 0, ids[1], 78);
    CHECK(a && b[0] && b[1] && other);
    if (!a || !b[0] || !b[1] || !other) goto done;
    vlink_endpoint dst[2] = {{.family = VLINK_IPV4, .address = {127,0,0,1}, .port = vlink_hp_port(b[0])},
                             {.family = VLINK_IPV6, .address = {[15] = 1}, .port = vlink_hp_port(b[1])}};
    CHECK(vlink_hp_send_endpoint(b[0], &dst[1]) == -1);
    CHECK(vlink_hp_send_endpoint(b[1], &dst[0]) == -1);
    vlink_endpoint invalid = dst[0];
    invalid.scope_id = 1;
    CHECK(vlink_hp_send_endpoint(a, &invalid) == -1);
    invalid = dst[1];
    invalid.port = 0;
    CHECK(vlink_hp_send_endpoint(a, &invalid) == -1);
    uint8_t peer[VLINK_HP_ID] = {0};
    int reply = -1;
    vlink_endpoint src = {.port = 123};
    CHECK(!vlink_hp_send_endpoint(other, &dst[1]));
    CHECK(receive(b[1], &src, peer, &reply) == 0);
    CHECK(src.port == 123 && reply == -1 && !peer[0]);
    for (int i = 0; i < 2; i++) CHECK(!vlink_hp_send_endpoint(a, &dst[i]));
    for (int i = 0; i < 2; i++) {
        CHECK(receive(b[i], &src, peer, &reply) == 1);
        CHECK(!reply && src.family == dst[i].family && src.port == vlink_hp_port(a));
        CHECK(!memcmp(src.address, dst[i].address, 16) && !memcmp(peer, ids[0], sizeof peer));
    }
    unsigned seen = 0;
    for (int i = 0; i < 2; i++) {
        CHECK(receive(a, &src, peer, &reply) == 1);
        unsigned j = src.family == VLINK_IPV4 ? 0 : 1;
        CHECK(reply == 1 && src.family == dst[j].family && src.port == dst[j].port);
        CHECK(!memcmp(src.address, dst[j].address, 16) && !memcmp(peer, ids[j + 1], sizeof peer));
        seen |= 1u << j;
    }
    CHECK(seen == 3);
done:
    vlink_hp_close(a);
    vlink_hp_close(b[0]);
    vlink_hp_close(b[1]);
    vlink_hp_close(other);
}

void test_holepunch(void) {
    test_punch_exchange();
    test_dual();
}
