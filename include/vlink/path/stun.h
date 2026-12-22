#ifndef VLINK_STUN_H
#define VLINK_STUN_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif
#include <stddef.h>
#include <stdint.h>
#include <vlink/endpoint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Minimal RFC 5389 Binding client (docs/03 §5.4): build a request, parse the
 * XOR-MAPPED-ADDRESS from a response. No authentication, no TURN.
 */
#define VLINK_STUN_TXID 12

size_t vlink_stun_build_request(uint8_t *buf, size_t cap, const uint8_t txid[VLINK_STUN_TXID]);
/* Exactly one Binding Success datagram. Returns 0 on success; output is
 * optional and unchanged on failure. STUN has no local scope identifier. */
int vlink_stun_parse_endpoint(const uint8_t *buf, size_t len, const uint8_t txid[VLINK_STUN_TXID],
                              vlink_endpoint *mapped);
/* Test/server helper: 32 bytes for IPv4, 44 for IPv6, 0 on failure. */
size_t vlink_stun_build_endpoint(uint8_t *buf, size_t cap, const uint8_t txid[VLINK_STUN_TXID],
                                 const vlink_endpoint *mapped);

/* IPv4-only compatibility functions. Never truncate an IPv6 result. */
int vlink_stun_parse_response(const uint8_t *buf, size_t len, const uint8_t txid[VLINK_STUN_TXID],
                              struct sockaddr_in *mapped);
/* Test/fake-server helper: build a Binding Success response. */
size_t vlink_stun_build_response(uint8_t *buf, size_t cap, const uint8_t txid[VLINK_STUN_TXID],
                                 const struct sockaddr_in *mapped);

/* Returns 1 if `ep` falls in RFC 2544 Fake-IP range (198.18.0.0/15 or ::ffff:198.18.0.0/111),
 * typically injected by local proxy DNS resolvers. */
int vlink_endpoint_is_fake_ip(const vlink_endpoint *ep);

/* Same-socket parallel STUN race (inspired by OpenUU automatic STUN selection):
 * race up to VLINK_STUN_RACE_MAX servers on one UDP socket, reject Fake-IP mappings,
 * pick the first valid public mapping, and detect symmetric NAT / split-egress when
 * two servers report different mapped endpoints. */
#define VLINK_STUN_RACE_MAX 6

typedef struct vlink_stun_race_slot {
    int used;
    int responded;
    int fake_ip_rejected;
    uint8_t txid[VLINK_STUN_TXID];
    vlink_endpoint mapped;
} vlink_stun_race_slot;

typedef struct vlink_stun_race {
    vlink_stun_race_slot slots[VLINK_STUN_RACE_MAX];
    int count;
    int winner;            /* slot index of first valid non-Fake-IP mapping, or -1 */
    int valid_responses;
    int fake_ip_seen;      /* 1 if any server returned a 198.18.0.0/15 Fake-IP */
    int symmetric_nat;     /* 1 if two valid servers disagreed on mapped IP or port */
} vlink_stun_race;

void vlink_stun_race_init(vlink_stun_race *race);
/* Register one server's txid into the race; returns slot index (0..5) or -1 if full. */
int vlink_stun_race_add(vlink_stun_race *race, const uint8_t txid[VLINK_STUN_TXID]);
/* Feed one incoming UDP datagram from the shared STUN socket.
 * Returns matched slot index (>=0) if accepted as valid, -2 if rejected as Fake-IP, -1 if unmatched/invalid. */
int vlink_stun_race_on_reply(vlink_stun_race *race, const uint8_t *buf, size_t len,
                             vlink_endpoint *winner_out);

#ifdef __cplusplus
}
#endif

#endif
