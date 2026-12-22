#include <string.h>

#include "path/stun.h"
#include "test.h"

void test_stun(void);

static void test_round_trip(void) {
    uint8_t req[64];
    uint8_t resp[64];
    uint8_t txid[VLINK_STUN_TXID];
    struct sockaddr_in mapped;
    struct sockaddr_in want;
    size_t n;

    memset(txid, 0xa5, sizeof txid);
    n = vlink_stun_build_request(req, sizeof req, txid);
    CHECK_EQ_U64(n, 20);
    CHECK_EQ_U64(req[0], 0x00); /* Binding Request */
    CHECK_EQ_U64(req[1], 0x01);
    CHECK_EQ_U64(req[4], 0x21); /* magic cookie */

    memset(&want, 0, sizeof want);
    want.sin_family = AF_INET;
    want.sin_port = htons(54321);
    want.sin_addr.s_addr = htonl(0x0a0b0c0du); /* 10.11.12.13 */

    n = vlink_stun_build_response(resp, sizeof resp, txid, &want);
    CHECK(n > 20);
    CHECK(vlink_stun_parse_response(resp, n, txid, &mapped) == 0);
    CHECK_EQ_U64(mapped.sin_port, want.sin_port);
    CHECK_EQ_U64(mapped.sin_addr.s_addr, want.sin_addr.s_addr);

    /* A different transaction id must be rejected. */
    txid[0] ^= 1;
    CHECK(vlink_stun_parse_response(resp, n, txid, &mapped) != 0);
}

static void test_ipv6(void) {
    /* RFC 5769 section 2.3, retaining only XOR-MAPPED-ADDRESS. */
    const uint8_t vector[] = {
        0x01,0x01,0x00,0x18,0x21,0x12,0xa4,0x42,
        0xb7,0xe7,0xa7,0x01,0xbc,0x34,0xd6,0x86,0xfa,0x87,0xdf,0xae,
        0x00,0x20,0x00,0x14,0x00,0x02,0xa1,0x47,
        0x01,0x13,0xa9,0xfa,0xa5,0xd3,0xf1,0x79,
        0xbc,0x25,0xf4,0xb5,0xbe,0xd2,0xb9,0xd9
    };
    const uint8_t *id = vector + 8;
    const uint8_t addr[] = {0x20,1,0x0d,0xb8,0x12,0x34,0x56,0x78,0,0x11,0x22,0x33,0x44,0x55,0x66,0x77};
    uint8_t packet[52] = {0};
    vlink_endpoint ep = {0};
    CHECK(!vlink_stun_parse_endpoint(vector, sizeof vector, id, &ep));
    CHECK(ep.family == VLINK_IPV6 && ep.port == 32853 && !ep.scope_id);
    CHECK(!memcmp(ep.address, addr, sizeof addr));
    CHECK(!vlink_stun_build_endpoint(packet, 43, id, &ep));
    CHECK(vlink_stun_build_endpoint(packet, sizeof packet, id, &ep) == sizeof vector);
    CHECK(!memcmp(packet, vector, sizeof vector));
    CHECK(vlink_stun_parse_response(packet, 44, id, NULL) != 0);
    ep.scope_id = 7;
    CHECK(!vlink_stun_build_endpoint(packet, sizeof packet, id, &ep));
    for (size_t n = 0; n < sizeof vector; n++) CHECK(vlink_stun_parse_endpoint(vector, n, id, &ep));
    CHECK(vlink_stun_parse_endpoint(packet, 48, id, &ep));
    packet[25] = 1;
    CHECK(vlink_stun_parse_endpoint(packet, 44, id, &ep));
    packet[25] = 2;
    packet[3] = 28;
    packet[47] = 1;
    CHECK(vlink_stun_parse_endpoint(packet, 48, id, &ep));
    CHECK(ep.scope_id == 7);
    /* Skip an odd-length attribute with three bytes of padding. */
    memmove(packet + 28, packet + 20, 24);
    packet[3] = 32;
    packet[20] = 0x80;
    packet[23] = 1;
    CHECK(!vlink_stun_parse_endpoint(packet, sizeof packet, id, &ep));
    CHECK(ep.family == VLINK_IPV6 && !memcmp(ep.address, addr, sizeof addr));
}

static void test_fake_ip_and_parallel_race(void) {
    vlink_endpoint fake4 = {.family = VLINK_IPV4, .port = 40000, .address = {198, 18, 0, 5}};
    vlink_endpoint fake4b = {.family = VLINK_IPV4, .port = 40000, .address = {198, 19, 255, 1}};
    vlink_endpoint real4 = {.family = VLINK_IPV4, .port = 40001, .address = {38, 105, 29, 189}};
    vlink_endpoint real4_sym = {.family = VLINK_IPV4, .port = 40099, .address = {38, 105, 29, 189}};
    vlink_endpoint fake6 = {.family = VLINK_IPV6, .port = 40000,
                            .address = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 18, 1, 2}};
    vlink_endpoint real6 = {.family = VLINK_IPV6, .port = 40002,
                            .address = {0x24, 0x0e, 0x03, 0x8b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};

    CHECK(vlink_endpoint_is_fake_ip(&fake4) == 1);
    CHECK(vlink_endpoint_is_fake_ip(&fake4b) == 1);
    CHECK(vlink_endpoint_is_fake_ip(&fake6) == 1);
    CHECK(vlink_endpoint_is_fake_ip(&real4) == 0);
    CHECK(vlink_endpoint_is_fake_ip(&real6) == 0);

    vlink_stun_race race;
    vlink_stun_race_init(&race);
    uint8_t tx0[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 1};
    uint8_t tx1[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 2};
    uint8_t tx2[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 3};
    CHECK(vlink_stun_race_add(&race, tx0) == 0);
    CHECK(vlink_stun_race_add(&race, tx1) == 1);
    CHECK(vlink_stun_race_add(&race, tx2) == 2);

    uint8_t pkt[64];
    vlink_endpoint winner = {0};
    /* Slot 0 replies with Fake-IP -> rejected (-2), winner still -1 */
    size_t n0 = vlink_stun_build_endpoint(pkt, sizeof pkt, tx0, &fake4);
    CHECK(n0 > 0);
    CHECK(vlink_stun_race_on_reply(&race, pkt, n0, &winner) == -2);
    CHECK(race.fake_ip_seen == 1 && race.winner == -1);

    /* Slot 1 replies with valid public IPv4 -> wins */
    size_t n1 = vlink_stun_build_endpoint(pkt, sizeof pkt, tx1, &real4);
    CHECK(vlink_stun_race_on_reply(&race, pkt, n1, &winner) == 1);
    CHECK(race.winner == 1 && race.symmetric_nat == 0 && winner.port == 40001);

    /* Slot 2 replies with a different mapped port -> symmetric NAT detected */
    size_t n2 = vlink_stun_build_endpoint(pkt, sizeof pkt, tx2, &real4_sym);
    CHECK(vlink_stun_race_on_reply(&race, pkt, n2, &winner) == 2);
    CHECK(race.symmetric_nat == 1 && race.valid_responses == 2);
}

void test_stun(void) {
    test_round_trip();
    test_ipv6();
    test_fake_ip_and_parallel_race();
}
